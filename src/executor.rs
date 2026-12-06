use crate::manifest::{
    EnvDefault, EnvironmentSpec, LoadedManifest, ToolEnvironmentOverride, ToolSpec,
};
use crate::security::{open_file_strictly_inside, validate_relative_path};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::env;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

pub const BASELINE_ENV_VARS: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "PATH",
    "LANG",
    "TERM",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
];

#[derive(Debug, Clone)]
pub struct ExecutionOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
}

impl ExecutionOutput {
    pub fn is_error(&self) -> bool {
        self.timed_out || self.exit_code != Some(0)
    }

    pub fn format_for_mcp(&self) -> String {
        if self.timed_out {
            let mut msg = "Tool execution timed out and process group was terminated.".to_string();
            append_streams(&mut msg, &self.stdout, &self.stderr);
            return msg;
        }

        let mut msg = String::new();
        if !self.stdout.is_empty() {
            msg.push_str(&self.stdout);
        }
        if !self.stderr.is_empty() {
            if !msg.is_empty() && !msg.ends_with('\n') {
                msg.push('\n');
            }
            msg.push_str("[stderr]\n");
            msg.push_str(&self.stderr);
        }
        if self.exit_code != Some(0) {
            if !msg.is_empty() && !msg.ends_with('\n') {
                msg.push('\n');
            }
            match self.exit_code {
                Some(code) => msg.push_str(&format!("[exit status: {code}]")),
                None => msg.push_str("[terminated by signal]"),
            }
        }
        msg
    }
}

fn append_streams(msg: &mut String, stdout: &str, stderr: &str) {
    if !stdout.is_empty() {
        msg.push_str("\n[stdout]\n");
        msg.push_str(stdout);
    }
    if !stderr.is_empty() {
        msg.push_str("\n[stderr]\n");
        msg.push_str(stderr);
    }
}

/// Builds the exact child environment from manifest defaults, optional tool override,
/// and trusted host variables (`ZP_PINHOLE_WORKSPACE`, `ZP_PINHOLE_PROFILE`).
pub fn build_tool_env(
    base_env: &EnvironmentSpec,
    tool_override: Option<&ToolEnvironmentOverride>,
    workspace: &Path,
    profile: &str,
) -> BTreeMap<String, String> {
    let host_env: BTreeMap<String, String> = env::vars().collect();
    build_tool_env_from_host(base_env, tool_override, &host_env, workspace, profile)
}

/// Pure helper for building tool environment against an explicit host env map (unit-testable).
pub fn build_tool_env_from_host(
    base_env: &EnvironmentSpec,
    tool_override: Option<&ToolEnvironmentOverride>,
    host_env: &BTreeMap<String, String>,
    workspace: &Path,
    profile: &str,
) -> BTreeMap<String, String> {
    let reset_to_clear = tool_override
        .and_then(|o| o.default)
        .is_some_and(|d| d == EnvDefault::Clear);
    let effective_default = tool_override
        .and_then(|o| o.default)
        .unwrap_or(base_env.default);

    let mut result = BTreeMap::new();
    if effective_default == EnvDefault::Baseline {
        for key in BASELINE_ENV_VARS {
            if let Some(val) = host_env.get(*key) {
                result.insert((*key).to_string(), val.clone());
            }
        }
    }

    if !reset_to_clear {
        apply_env_layer(
            &mut result,
            host_env,
            &base_env.pass_add,
            &base_env.pass_remove,
            &base_env.set,
        );
    }

    if let Some(ov) = tool_override {
        apply_env_layer(
            &mut result,
            host_env,
            &ov.pass_add,
            &ov.pass_remove,
            &ov.set,
        );
    }

    // Trusted host variables always take precedence and cannot be clobbered by manifest config.
    result.insert(
        "ZP_PINHOLE_WORKSPACE".to_string(),
        workspace.to_string_lossy().into_owned(),
    );
    result.insert("ZP_PINHOLE_PROFILE".to_string(), profile.to_string());
    result
}

fn apply_env_layer(
    target: &mut BTreeMap<String, String>,
    host_env: &BTreeMap<String, String>,
    pass_add: &[String],
    pass_remove: &[String],
    set: &BTreeMap<String, String>,
) {
    for key in pass_add {
        if let Some(val) = host_env.get(key) {
            target.insert(key.clone(), val.clone());
        }
    }
    for key in pass_remove {
        target.remove(key);
    }
    for (key, val) in set {
        target.insert(key.clone(), val.clone());
    }
}

/// Prompts the host user via `kdialog --yesno` when `confirm: true` is configured on a tool.
pub async fn confirm_via_kdialog(profile: &str, tool_name: &str, argv: &[String]) -> Result<bool> {
    let args_preview = if argv.is_empty() {
        "(no arguments)".to_string()
    } else {
        argv.join(" ")
    };
    let prompt = format!(
        "Allow pinhole-mcp tool execution?\n\nProfile: {profile}\nTool: {tool_name}\nArgs: {args_preview}"
    );
    let status = Command::new("kdialog")
        .arg("--yesno")
        .arg(&prompt)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .context("Failed to launch kdialog for confirmation prompt")?;
    Ok(status.success())
}

/// Executes a validated tool script directly via `execve` (never via shell),
/// enforcing `timeout_seconds` by killing the entire process group on timeout.
pub async fn execute_tool(
    loaded: &LoadedManifest,
    tool_name: &str,
    argv: &[String],
    workspace: &Path,
    profile: &str,
) -> Result<ExecutionOutput> {
    let tool = loaded
        .manifest
        .tools
        .get(tool_name)
        .with_context(|| format!("Unknown tool '{tool_name}'"))?;

    if tool.confirm {
        let confirmed = confirm_via_kdialog(profile, tool_name, argv).await?;
        if !confirmed {
            bail!("Execution of tool '{tool_name}' was declined by user");
        }
    }

    // Re-verify script path with O_NOFOLLOW + fstat right before exec to minimize TOCTOU.
    let rel_script = validate_relative_path(&tool.script)?;
    let (_, script_path) = open_file_strictly_inside(&loaded.profile_dir, &rel_script, true)?;

    let env_map = build_tool_env(
        &loaded.manifest.environment,
        tool.environment.as_ref(),
        workspace,
        profile,
    );

    spawn_with_timeout(&script_path, tool, argv, workspace, &env_map).await
}

async fn spawn_with_timeout(
    script_path: &Path,
    tool: &ToolSpec,
    argv: &[String],
    workspace: &Path,
    env_map: &BTreeMap<String, String>,
) -> Result<ExecutionOutput> {
    let mut cmd = Command::new(script_path);
    cmd.args(argv)
        .current_dir(workspace)
        .env_clear()
        .envs(env_map)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to exec script '{}'", script_path.display()))?;

    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(read_pipe(stdout_pipe));
    let stderr_task = tokio::spawn(read_pipe(stderr_pipe));

    let timeout = Duration::from_secs(tool.timeout_seconds);
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(wait_res) => {
            let status = wait_res.context("Failed waiting for tool child process")?;
            let stdout = stdout_task.await.unwrap_or_default();
            let stderr = stderr_task.await.unwrap_or_default();
            Ok(ExecutionOutput {
                stdout,
                stderr,
                exit_code: status.code(),
                timed_out: false,
            })
        }
        Err(_) => {
            if let Some(pid) = child_pid {
                kill_process_group(pid);
            }
            let _ = child.wait().await;
            let stdout = stdout_task.await.unwrap_or_default();
            let stderr = stderr_task.await.unwrap_or_default();
            Ok(ExecutionOutput {
                stdout,
                stderr,
                exit_code: None,
                timed_out: true,
            })
        }
    }
}

async fn read_pipe<R: tokio::io::AsyncRead + Unpin>(pipe: Option<R>) -> String {
    let Some(mut reader) = pipe else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = reader.read_to_end(&mut buf).await;
    String::from_utf8_lossy(&buf).into_owned()
}

fn kill_process_group(pid: u32) {
    if let Ok(pgid) = i32::try_from(pid) {
        if pgid > 0 {
            // SAFETY: Killing the negative pgid targets the child's own process group created via process_group(0).
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
}
