use crate::args::{build_argv, tool_input_schema};
use crate::executor::execute_tool;
use crate::manifest::{load_and_validate_manifest, LoadedManifest, MANIFEST_FILENAME};
use crate::security::{open_file_strictly_inside, verify_profile_dir};
use crate::workspace::verify_workspace_allowed;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Debug)]
struct ManifestState {
    loaded: LoadedManifest,
    raw_bytes: Vec<u8>,
}

#[derive(Debug)]
pub struct McpContext {
    state: RwLock<ManifestState>,
    pub workspace: PathBuf,
    pub profile: String,
    pub home: PathBuf,
}

impl McpContext {
    /// Creates a new MCP context with an initial validated manifest.
    pub fn new(loaded: LoadedManifest, workspace: PathBuf, profile: String, home: PathBuf) -> Self {
        let raw_bytes = read_manifest_bytes_secure(&loaded.profile_dir).unwrap_or_default();
        Self {
            state: RwLock::new(ManifestState { loaded, raw_bytes }),
            workspace,
            profile,
            home,
        }
    }

    /// Returns a cloned snapshot of the current validated manifest.
    pub fn current_manifest(&self) -> LoadedManifest {
        self.state
            .read()
            .expect("manifest RwLock poisoned")
            .loaded
            .clone()
    }

    /// Re-reads and validates `manifest.yaml` if its bytes changed on disk.
    /// Returns `true` if a new valid manifest was swapped in, `false` if unchanged or invalid
    /// (keeping the last-known-good manifest on error).
    pub fn reload_if_changed(&self) -> bool {
        let profile_dir = self.current_manifest().profile_dir;
        let Ok(new_bytes) = read_manifest_bytes_secure(&profile_dir) else {
            return false;
        };

        {
            let guard = self.state.read().expect("manifest RwLock poisoned");
            if guard.raw_bytes == new_bytes {
                return false;
            }
        }

        match self.load_verified_manifest(&profile_dir) {
            Ok(loaded) => {
                let mut guard = self.state.write().expect("manifest RwLock poisoned");
                if guard.raw_bytes == new_bytes {
                    return false;
                }
                guard.loaded = loaded;
                guard.raw_bytes = new_bytes;
                true
            }
            Err(err) => {
                eprintln!(
                    "pinhole-mcp: ignoring invalid manifest reload in '{}': {err:#}",
                    profile_dir.display()
                );
                false
            }
        }
    }

    fn load_verified_manifest(&self, profile_dir: &Path) -> Result<LoadedManifest> {
        let canonical = verify_profile_dir(profile_dir)?;
        let loaded = load_and_validate_manifest(&canonical, true)?;
        verify_workspace_allowed(
            &self.workspace,
            loaded.manifest.workspace.required,
            &loaded.manifest.workspace.allow_prefixes,
            &self.home,
        )?;
        Ok(loaded)
    }
}

fn read_manifest_bytes_secure(profile_dir: &Path) -> Result<Vec<u8>> {
    let (mut file, _) = open_file_strictly_inside(profile_dir, Path::new(MANIFEST_FILENAME), true)?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    pub params: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Handles a single MCP JSON-RPC message.
/// Returns `None` for notifications (no response body expected).
pub async fn handle_rpc(ctx: &McpContext, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
    if req.method == "notifications/initialized" || req.id.is_none() {
        return None;
    }
    let id = req.id.unwrap_or(Value::Null);

    if req.jsonrpc.as_deref() != Some("2.0") {
        return Some(JsonRpcResponse::err(
            id,
            -32600,
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }

    match req.method.as_str() {
        "initialize" => Some(handle_initialize(id, req.params.as_ref())),
        "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
        "tools/list" => {
            let _ = ctx.reload_if_changed();
            Some(handle_tools_list(id, ctx))
        }
        "tools/call" => {
            let _ = ctx.reload_if_changed();
            Some(handle_tools_call(id, ctx, req.params.as_ref()).await)
        }
        other => Some(JsonRpcResponse::err(
            id,
            -32601,
            format!("Method not found: {other}"),
        )),
    }
}

fn handle_initialize(id: Value, params: Option<&Value>) -> JsonRpcResponse {
    let version = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);

    JsonRpcResponse::ok(
        id,
        json!({
            "protocolVersion": version,
            "capabilities": {
                "tools": {
                    "listChanged": true
                }
            },
            "serverInfo": {
                "name": "pinhole-mcp",
                "version": env!("CARGO_PKG_VERSION")
            }
        }),
    )
}

fn handle_tools_list(id: Value, ctx: &McpContext) -> JsonRpcResponse {
    let loaded = ctx.current_manifest();
    let tools: Vec<Value> = loaded
        .manifest
        .tools
        .iter()
        .map(|(name, spec)| {
            json!({
                "name": name,
                "description": spec.description,
                "inputSchema": tool_input_schema(spec),
            })
        })
        .collect();

    JsonRpcResponse::ok(id, json!({ "tools": tools }))
}

async fn handle_tools_call(id: Value, ctx: &McpContext, params: Option<&Value>) -> JsonRpcResponse {
    let Some(params_obj) = params.and_then(Value::as_object) else {
        return JsonRpcResponse::err(id, -32602, "Invalid params: expected object");
    };
    let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
        return JsonRpcResponse::err(id, -32602, "Invalid params: missing string field 'name'");
    };

    let loaded = ctx.current_manifest();
    let Some(tool_spec) = loaded.manifest.tools.get(tool_name) else {
        return JsonRpcResponse::err(id, -32602, format!("Unknown tool '{tool_name}'"));
    };

    let args_map = match extract_args_map(params_obj.get("arguments")) {
        Ok(m) => m,
        Err(msg) => return JsonRpcResponse::err(id, -32602, msg),
    };

    let argv = match build_argv(tool_spec, &args_map) {
        Ok(v) => v,
        Err(e) => return JsonRpcResponse::err(id, -32602, format!("Invalid arguments: {e:#}")),
    };

    match execute_tool(&loaded, tool_name, &argv, &ctx.workspace, &ctx.profile).await {
        Ok(output) => JsonRpcResponse::ok(
            id,
            json!({
                "content": [{ "type": "text", "text": output.format_for_mcp() }],
                "isError": output.is_error()
            }),
        ),
        Err(e) => JsonRpcResponse::ok(
            id,
            json!({
                "content": [{ "type": "text", "text": format!("{e:#}") }],
                "isError": true
            }),
        ),
    }
}

fn extract_args_map(raw: Option<&Value>) -> Result<Map<String, Value>, &'static str> {
    match raw {
        None | Some(Value::Null) => Ok(Map::new()),
        Some(Value::Object(map)) => Ok(map.clone()),
        Some(_) => Err("Invalid params: 'arguments' must be an object"),
    }
}
