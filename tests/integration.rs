use axum::body::Body;
use axum::http::{Request, StatusCode};
use pinhole_mcp::args::{build_argv, tool_input_schema};
use pinhole_mcp::executor::{build_tool_env_from_host, execute_tool};
use pinhole_mcp::manifest::{
    load_and_validate_manifest, validate_manifest_schema, EnvDefault, EnvironmentSpec, Manifest,
    ToolEnvironmentOverride,
};
use pinhole_mcp::mcp::McpContext;
use pinhole_mcp::promote::{sync_pinhole_dir, validate_promote_paths};
use pinhole_mcp::security::{generate_bearer_token, verify_bearer_header, verify_profile_dir};
use pinhole_mcp::server::{build_router, parse_port_range, ServerState};
use pinhole_mcp::workspace::verify_workspace_allowed;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

fn write_file_mode(path: &Path, content: &str, mode: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
        fs::set_permissions(parent, Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(path, content).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn setup_profile_dir(manifest_yaml: &str, scripts: &[(&str, &str)]) -> TempDir {
    let tmp = TempDir::new().unwrap();
    fs::set_permissions(tmp.path(), Permissions::from_mode(0o755)).unwrap();
    write_file_mode(&tmp.path().join("manifest.yaml"), manifest_yaml, 0o644);
    for (rel, body) in scripts {
        write_file_mode(&tmp.path().join(rel), body, 0o755);
    }
    tmp
}

#[test]
fn manifest_validates_schema_and_rejects_invalid_definitions() {
    let valid_yaml = r#"
schema_version: 1
description: Test profile
workspace:
  required: true
  allow_prefixes:
    - ~/git/ZeePal
environment:
  default: baseline
  pass-add: [CUSTOM_VAR]
  pass-remove: [TERM]
  set:
    FOO: bar
tools:
  greet:
    description: Greet someone
    script: scripts/greet.sh
    timeout_seconds: 10
    args:
      mode:
        type: enum
        values: [fast, slow]
        flag: --mode
        default: fast
      verbose:
        type: boolean
        flag: --verbose
      count:
        type: integer
        min: 1
        max: 5
        flag: --count
      tags:
        type: array
        max_items: 3
        flag: --tag
        repeat_flag: true
        items:
          type: string
          pattern: '^[a-z0-9_-]+$'
          max_len: 16
      target:
        type: string
        pattern: '^[a-zA-Z0-9._-]+$'
        max_len: 32
        position: 0
        required: true
"#;
    let parsed: Manifest = serde_yaml::from_str(valid_yaml).unwrap();
    validate_manifest_schema(&parsed).unwrap();

    // Unsupported schema_version
    let bad_ver: Manifest = serde_yaml::from_str("schema_version: 2\n").unwrap();
    assert!(validate_manifest_schema(&bad_ver).is_err());

    // String missing pattern
    let missing_pattern: Manifest = serde_yaml::from_str(
        r#"
schema_version: 1
tools:
  t:
    description: test
    script: run.sh
    args:
      name:
        type: string
        max_len: 10
        flag: --name
"#,
    )
    .unwrap();
    assert!(validate_manifest_schema(&missing_pattern).is_err());

    // String missing max_len
    let missing_max_len: Manifest = serde_yaml::from_str(
        r#"
schema_version: 1
tools:
  t:
    description: test
    script: run.sh
    args:
      name:
        type: string
        pattern: '^[a-z]+$'
        flag: --name
"#,
    )
    .unwrap();
    assert!(validate_manifest_schema(&missing_max_len).is_err());

    // Array missing max_items
    let missing_max_items: Manifest = serde_yaml::from_str(
        r#"
schema_version: 1
tools:
  t:
    description: test
    script: run.sh
    args:
      items_arg:
        type: array
        flag: --item
        items:
          type: integer
"#,
    )
    .unwrap();
    assert!(validate_manifest_schema(&missing_max_items).is_err());

    // Path traversal in script
    let traversal: Manifest = serde_yaml::from_str(
        r#"
schema_version: 1
tools:
  t:
    description: test
    script: ../escape.sh
"#,
    )
    .unwrap();
    assert!(validate_manifest_schema(&traversal).is_err());
}

#[test]
fn security_rejects_symlinks_and_group_world_writable_paths() {
    let manifest = r#"
schema_version: 1
tools:
  echo:
    description: Echo
    script: echo.sh
"#;
    let tmp = setup_profile_dir(manifest, &[("echo.sh", "#!/bin/sh\necho ok\n")]);

    // Valid baseline succeeds
    let canonical = verify_profile_dir(tmp.path()).unwrap();
    load_and_validate_manifest(&canonical, true).unwrap();

    // Group-writable script must fail
    fs::set_permissions(tmp.path().join("echo.sh"), Permissions::from_mode(0o775)).unwrap();
    assert!(load_and_validate_manifest(&canonical, true).is_err());
    fs::set_permissions(tmp.path().join("echo.sh"), Permissions::from_mode(0o755)).unwrap();

    // Group-writable profile dir must fail
    fs::set_permissions(tmp.path(), Permissions::from_mode(0o775)).unwrap();
    assert!(verify_profile_dir(tmp.path()).is_err());
    fs::set_permissions(tmp.path(), Permissions::from_mode(0o755)).unwrap();

    // Symlink script must fail
    let outside = TempDir::new().unwrap();
    let outside_script = outside.path().join("evil.sh");
    write_file_mode(&outside_script, "#!/bin/sh\necho evil\n", 0o755);
    fs::remove_file(tmp.path().join("echo.sh")).unwrap();
    symlink(&outside_script, tmp.path().join("echo.sh")).unwrap();
    assert!(load_and_validate_manifest(&canonical, true).is_err());

    // Symlink profile dir must fail
    let link_parent = TempDir::new().unwrap();
    let link_dir = link_parent.path().join("profile-link");
    symlink(tmp.path(), &link_dir).unwrap();
    assert!(verify_profile_dir(&link_dir).is_err());
}

#[test]
fn arg_validation_blocks_injection_and_builds_expected_argv() {
    let yaml = r#"
schema_version: 1
tools:
  deploy:
    description: Deploy
    script: deploy.sh
    args:
      dry_run:
        type: boolean
        flag: --dry-run
      tags:
        type: array
        flag: --tag
        repeat_flag: true
        max_items: 2
        items:
          type: string
          pattern: '^[a-z0-9]+$'
          max_len: 10
      note:
        type: string
        flag: --note
        pattern: '^[a-zA-Z0-9 \n-]+$'
        max_len: 50
        allow_newlines: true
        allow_leading_dash: true
      target:
        type: string
        pattern: '^[a-z0-9._-]+$'
        max_len: 20
        position: 0
        required: true
      extra:
        type: string
        pattern: '^[a-z]+$'
        max_len: 10
        position: 1
"#;
    let manifest: Manifest = serde_yaml::from_str(yaml).unwrap();
    let tool = &manifest.tools["deploy"];

    // Valid call with flags + positional ordering after `--`
    let args = json!({
        "dry_run": true,
        "tags": ["v1", "v2"],
        "note": "-leading\nline2",
        "target": "prod",
        "extra": "ok"
    });
    let argv = build_argv(tool, args.as_object().unwrap()).unwrap();
    assert_eq!(
        argv,
        vec![
            "--dry-run",
            "--note",
            "-leading\nline2",
            "--tag",
            "v1",
            "--tag",
            "v2",
            "--",
            "prod",
            "ok"
        ]
    );

    // Reject leading dash when allow_leading_dash is false
    let dash_err = build_argv(tool, json!({"target": "-rf"}).as_object().unwrap());
    assert!(dash_err.is_err());

    // Reject NUL byte
    let nul_err = build_argv(tool, json!({"target": "a\0b"}).as_object().unwrap());
    assert!(nul_err.is_err());

    // Reject control char even when allow_newlines is true
    let ctrl_err = build_argv(
        tool,
        json!({"target": "prod", "note": "bad\x07bell"})
            .as_object()
            .unwrap(),
    );
    assert!(ctrl_err.is_err());

    // Reject unknown argument
    let unknown_err = build_argv(
        tool,
        json!({"target": "prod", "bogus": "x"}).as_object().unwrap(),
    );
    assert!(unknown_err.is_err());

    // Reject exceeding max_items
    let too_many = build_argv(
        tool,
        json!({"target": "prod", "tags": ["a", "b", "c"]})
            .as_object()
            .unwrap(),
    );
    assert!(too_many.is_err());

    // Verify JSON Schema generation
    let schema = tool_input_schema(tool);
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["required"], json!(["target"]));
}

#[test]
fn workspace_prefix_and_env_and_token_helpers() {
    let home = Path::new("/home/tester");
    verify_workspace_allowed(
        Path::new("/home/tester/git/proj"),
        true,
        &["~/git".to_string()],
        home,
    )
    .unwrap();

    // Must not match sibling prefix `/home/tester/git2`
    assert!(verify_workspace_allowed(
        Path::new("/home/tester/git2/proj"),
        true,
        &["~/git".to_string()],
        home,
    )
    .is_err());

    // Token generation & constant-time check
    let tok = generate_bearer_token().unwrap();
    assert_eq!(tok.len(), 64);
    assert!(verify_bearer_header(Some(&format!("Bearer {tok}")), &tok));
    assert!(!verify_bearer_header(Some("Bearer wrong"), &tok));
    assert!(!verify_bearer_header(Some(&tok), &tok));
    assert!(!verify_bearer_header(None, &tok));

    // Port range parsing
    assert_eq!(parse_port_range("4110-4999").unwrap(), (4110, 4999));
    assert!(parse_port_range("5000-4000").is_err());
    assert!(parse_port_range("0-100").is_err());

    // Environment building + trusted host env protection
    let mut host = BTreeMap::new();
    host.insert("HOME".to_string(), "/home/tester".to_string());
    host.insert("SECRET".to_string(), "do-not-leak".to_string());
    host.insert("ALLOWED".to_string(), "yes".to_string());

    let base = EnvironmentSpec {
        default: EnvDefault::Baseline,
        pass_add: vec!["ALLOWED".to_string()],
        pass_remove: vec![],
        set: BTreeMap::from([("ZP_PINHOLE_PROFILE".to_string(), "spoofed".to_string())]),
    };
    let tool_ov = ToolEnvironmentOverride {
        default: Some(EnvDefault::Clear),
        pass_add: vec![],
        pass_remove: vec!["ZP_PINHOLE_WORKSPACE".to_string()],
        set: BTreeMap::from([("TOOL_ONLY".to_string(), "1".to_string())]),
    };

    let env_map = build_tool_env_from_host(
        &base,
        Some(&tool_ov),
        &host,
        Path::new("/ws/repo"),
        "myprof",
    );
    assert!(!env_map.contains_key("HOME"));
    assert!(!env_map.contains_key("SECRET"));
    assert!(!env_map.contains_key("ALLOWED"));
    assert_eq!(env_map.get("TOOL_ONLY").map(String::as_str), Some("1"));
    assert_eq!(
        env_map.get("ZP_PINHOLE_WORKSPACE").map(String::as_str),
        Some("/ws/repo")
    );
    assert_eq!(
        env_map.get("ZP_PINHOLE_PROFILE").map(String::as_str),
        Some("myprof")
    );
}

#[tokio::test]
async fn http_server_enforces_bearer_auth_and_mcp_protocol() {
    let manifest = r#"
schema_version: 1
tools:
  echo_args:
    description: Echo args literally
    script: echo.sh
    args:
      msg:
        type: string
        pattern: '^.*$'
        max_len: 100
        position: 0
        required: true
"#;
    let script = "#!/bin/sh\nprintf '%s|%s|%s' \"$ZP_PINHOLE_PROFILE\" \"$1\" \"$2\"\n";
    let tmp = setup_profile_dir(manifest, &[("echo.sh", script)]);
    let canonical = verify_profile_dir(tmp.path()).unwrap();
    let loaded = load_and_validate_manifest(&canonical, true).unwrap();

    let token = generate_bearer_token().unwrap();
    let (notify_tx, _) = tokio::sync::broadcast::channel(16);
    let router = build_router(ServerState {
        mcp: Arc::new(McpContext::new(
            loaded,
            canonical.clone(),
            "testprof".to_string(),
            canonical.clone(),
        )),
        token: Arc::new(token.clone()),
        notify_tx,
    });

    // Unauthorized GET /mcp (SSE) must also be rejected
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/mcp")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Unauthorized without token
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Unauthorized with wrong token
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("Authorization", "Bearer badtoken")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Authorized tools/call with shell metacharacters (verifies direct execve, no shell eval)
    let call_body = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "echo_args",
            "arguments": { "msg": "hello; $(echo injected)" }
        }
    });
    let resp = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(Body::from(call_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json_resp: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(json_resp["result"]["isError"], false);
    assert_eq!(
        json_resp["result"]["content"][0]["text"],
        "testprof|--|hello; $(echo injected)"
    );
}

#[tokio::test]
async fn executor_enforces_timeout_and_kills_process_group() {
    let manifest = r#"
schema_version: 1
tools:
  slow:
    description: Sleeps too long
    script: slow.sh
    timeout_seconds: 1
"#;
    let script = "#!/bin/sh\nsleep 30 &\nsleep 30\n";
    let tmp = setup_profile_dir(manifest, &[("slow.sh", script)]);
    let canonical = verify_profile_dir(tmp.path()).unwrap();
    let loaded = load_and_validate_manifest(&canonical, true).unwrap();

    let out = execute_tool(&loaded, "slow", &[], &canonical, "p")
        .await
        .unwrap();
    assert!(out.timed_out);
    assert!(out.is_error());
    assert!(out.format_for_mcp().contains("timed out"));
}

#[test]
fn promote_validates_symlinks_and_syncs_with_strict_modes_and_prunes_stale() {
    let src = TempDir::new().unwrap();
    let dest = TempDir::new().unwrap();

    let manifest = r#"
schema_version: 1
tools:
  build:
    description: Build tool
    script: bin/build.sh
"#;
    write_file_mode(&src.path().join("manifest.yaml"), manifest, 0o664);
    write_file_mode(
        &src.path().join("bin/build.sh"),
        "#!/bin/sh\necho built\n",
        0o644,
    );

    // Pre-populate stale file in dest
    write_file_mode(&dest.path().join("stale.txt"), "old", 0o644);

    let loaded = validate_promote_paths(src.path(), dest.path()).unwrap();
    let removed = sync_pinhole_dir(src.path(), dest.path(), &loaded).unwrap();

    assert_eq!(removed, vec![dest.path().join("stale.txt")]);
    assert!(!dest.path().join("stale.txt").exists());

    let manifest_mode = fs::metadata(dest.path().join("manifest.yaml"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let script_mode = fs::metadata(dest.path().join("bin/build.sh"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(manifest_mode, 0o644);
    assert_eq!(script_mode, 0o755);

    // Symlink in src must be rejected before diffing
    symlink("/etc/passwd", src.path().join("bad_link")).unwrap();
    assert!(validate_promote_paths(src.path(), dest.path()).is_err());
}

#[test]
fn end_to_end_run_and_bridge_over_loopback() {
    let bin = env!("CARGO_BIN_EXE_pinhole-mcp");
    let fake_home = TempDir::new().unwrap();
    let workspace = fake_home.path().join("work/demo-repo");
    fs::create_dir_all(&workspace).unwrap();

    // 1. When profile dir does NOT exist, `run` execs child directly and propagates exit code.
    let status = Command::new(bin)
        .env("HOME", fake_home.path())
        .env_remove("ZP_PINHOLE_MCP_URL")
        .env_remove("ZP_PINHOLE_MCP_TOKEN")
        .args([
            "run",
            "--workspace",
            workspace.to_str().unwrap(),
            "--bind",
            "127.0.0.1",
            "--port-range",
            "4110-4999",
            "--",
            "sh",
            "-c",
            "test -z \"$ZP_PINHOLE_MCP_URL\" && test -z \"$ZP_PINHOLE_MCP_TOKEN\" && exit 42",
        ])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(42));

    // 2. `bridge` exits 0 immediately when env vars are unset.
    let bridge_status = Command::new(bin)
        .env_remove("ZP_PINHOLE_MCP_URL")
        .env_remove("ZP_PINHOLE_MCP_TOKEN")
        .arg("bridge")
        .status()
        .unwrap();
    assert!(bridge_status.success());

    // 3. Create valid profile dir and test full `run` -> `bridge` -> HTTP -> script roundtrip.
    let profile_dir = fake_home
        .path()
        .join(".config/ZeePal/pinhole-mcp/demo-repo");
    fs::create_dir_all(&profile_dir).unwrap();
    fs::set_permissions(&profile_dir, Permissions::from_mode(0o755)).unwrap();

    let manifest = r#"
schema_version: 1
description: Demo E2E
workspace:
  required: true
  allow_prefixes:
    - ~/work
tools:
  ping_host:
    description: Echo workspace and arg
    script: ping.sh
    args:
      who:
        type: string
        pattern: '^[a-z]+$'
        max_len: 16
        flag: --who
        required: true
"#;
    write_file_mode(&profile_dir.join("manifest.yaml"), manifest, 0o644);
    write_file_mode(
        &profile_dir.join("ping.sh"),
        "#!/bin/sh\nprintf 'hi:%s:%s:%s' \"$2\" \"$ZP_PINHOLE_PROFILE\" \"$ZP_PINHOLE_WORKSPACE\"\n",
        0o755,
    );

    let mut child = Command::new(bin)
        .env("HOME", fake_home.path())
        .args([
            "run",
            "--workspace",
            workspace.to_str().unwrap(),
            "--bind",
            "127.0.0.1",
            "--port-range",
            "4110-4999",
            "--",
            bin,
            "bridge",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ping_host","arguments":{"who":"alice"}}})
        )
        .unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<Value> = stdout_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines.len(),
        3,
        "expected 3 JSON-RPC responses, got {lines:?}"
    );
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "pinhole-mcp");
    assert_eq!(
        lines[0]["result"]["capabilities"]["tools"]["listChanged"],
        true
    );
    assert_eq!(lines[1]["id"], 2);
    assert_eq!(lines[1]["result"]["tools"][0]["name"], "ping_host");
    assert_eq!(lines[2]["id"], 3);
    assert_eq!(lines[2]["result"]["isError"], false);

    let canonical_ws: PathBuf = fs::canonicalize(&workspace).unwrap();
    let expected_text = format!("hi:alice:demo-repo:{}", canonical_ws.display());
    assert_eq!(lines[2]["result"]["content"][0]["text"], expected_text);
}

#[test]
fn end_to_end_manifest_hot_reload_pushes_list_changed_notification() {
    use std::io::{BufRead, BufReader};

    let bin = env!("CARGO_BIN_EXE_pinhole-mcp");
    let fake_home = TempDir::new().unwrap();
    let workspace = fake_home.path().join("work/reload-repo");
    fs::create_dir_all(&workspace).unwrap();

    let profile_dir = fake_home
        .path()
        .join(".config/ZeePal/pinhole-mcp/reload-repo");
    fs::create_dir_all(&profile_dir).unwrap();
    fs::set_permissions(&profile_dir, Permissions::from_mode(0o755)).unwrap();

    let initial_manifest = r#"
schema_version: 1
workspace:
  required: true
  allow_prefixes:
    - ~/work
tools:
  first_tool:
    description: Initial tool
    script: tool.sh
"#;
    write_file_mode(&profile_dir.join("manifest.yaml"), initial_manifest, 0o644);
    write_file_mode(&profile_dir.join("tool.sh"), "#!/bin/sh\necho ok\n", 0o755);

    let mut child = Command::new(bin)
        .env("HOME", fake_home.path())
        .args([
            "run",
            "--workspace",
            workspace.to_str().unwrap(),
            "--bind",
            "127.0.0.1",
            "--port-range",
            "4110-4999",
            "--",
            bin,
            "bridge",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let first_list: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(first_list["result"]["tools"].as_array().unwrap().len(), 1);

    // Give the bridge SSE listener a brief moment to establish GET /mcp.
    std::thread::sleep(std::time::Duration::from_millis(150));

    // Write invalid manifest first; must NOT break existing tools or emit change.
    write_file_mode(
        &profile_dir.join("manifest.yaml"),
        "schema_version: 999\n",
        0o644,
    );

    // Now write valid updated manifest adding a second tool.
    let updated_manifest = r#"
schema_version: 1
workspace:
  required: true
  allow_prefixes:
    - ~/work
tools:
  first_tool:
    description: Initial tool
    script: tool.sh
  second_tool:
    description: Newly promoted tool
    script: tool.sh
"#;
    write_file_mode(&profile_dir.join("manifest.yaml"), updated_manifest, 0o644);

    // Expect server-initiated notifications/tools/list_changed pushed over SSE -> bridge stdout.
    line.clear();
    reader.read_line(&mut line).unwrap();
    let notif: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(notif["method"], "notifications/tools/list_changed");

    // Subsequent tools/list reflects the new tool without restarting run/bridge.
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})
    )
    .unwrap();
    stdin.flush().unwrap();

    line.clear();
    reader.read_line(&mut line).unwrap();
    let second_list: Value = serde_json::from_str(&line).unwrap();
    let names: Vec<&str> = second_list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["first_tool", "second_tool"]);

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}

#[test]
fn tool_input_schema_appends_defaults_to_description_and_supports_yaml_anchors() {
    let yaml = r#"
schema_version: 1
environment:
  set:
    VM_VERSION: &vm_version "24.04"
tools:
  demo:
    description: Demo tool
    script: demo.sh
    args:
      version:
        type: string
        pattern: '^[0-9.]+$'
        max_len: 16
        flag: --version
        default: *vm_version
        description: Target Kubuntu release
      count:
        type: integer
        min: 1
        max: 10
        flag: --count
        default: 3
      already_doc:
        type: enum
        values: [fast, slow]
        flag: --mode
        default: fast
        description: "Execution mode (default: fast)"
      use_default_profile:
        type: boolean
        flag: --default-profile
        default: true
        description: Use default profile
      no_default:
        type: boolean
        flag: --verbose
        description: Verbose output
"#;
    let manifest: Manifest = serde_yaml::from_str(yaml).unwrap();
    validate_manifest_schema(&manifest).unwrap();
    assert_eq!(manifest.environment.set["VM_VERSION"], "24.04");

    let schema = tool_input_schema(&manifest.tools["demo"]);
    let props = &schema["properties"];

    assert_eq!(props["version"]["default"], "24.04");
    assert_eq!(
        props["version"]["description"],
        "Target Kubuntu release (default: \"24.04\")"
    );

    assert_eq!(props["count"]["default"], 3);
    assert_eq!(props["count"]["description"], "Default: 3");

    assert_eq!(props["already_doc"]["default"], "fast");
    assert_eq!(
        props["already_doc"]["description"],
        "Execution mode (default: fast)"
    );

    assert_eq!(props["use_default_profile"]["default"], true);
    assert_eq!(
        props["use_default_profile"]["description"],
        "Use default profile (default: true)"
    );

    assert!(props["no_default"].get("default").is_none());
    assert_eq!(props["no_default"]["description"], "Verbose output");
}
