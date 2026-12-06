use crate::mcp::JsonRpcResponse;
use anyhow::{Context, Result};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::Client;
use serde_json::Value;
use std::env;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

const SSE_RECONNECT_DELAY: Duration = Duration::from_millis(500);

/// Runs `pinhole-mcp bridge`: proxies newline-delimited JSON-RPC over stdio to HTTP POST,
/// and forwards server-sent MCP notifications (`notifications/tools/list_changed`) from `GET /mcp`.
/// Exits immediately with status 0 if `ZP_PINHOLE_MCP_URL` or `ZP_PINHOLE_MCP_TOKEN` is unset/empty.
pub async fn bridge_command() -> Result<ExitCode> {
    let url = env::var("ZP_PINHOLE_MCP_URL").unwrap_or_default();
    let token = env::var("ZP_PINHOLE_MCP_TOKEN").unwrap_or_default();

    if url.is_empty() || token.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }

    let client = Client::builder()
        .no_proxy()
        .build()
        .context("Failed to initialize HTTP client for bridge")?;

    let stdout = Arc::new(Mutex::new(io::stdout()));
    let sse_handle = spawn_sse_listener(client.clone(), url.clone(), token.clone(), stdout.clone());

    let stdin = BufReader::new(io::stdin());
    let mut lines = stdin.lines();

    while let Some(line) = lines.next_line().await.context("Failed reading stdin")? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        forward_line(&client, &url, &token, trimmed, &stdout).await?;
    }

    sse_handle.abort();
    Ok(ExitCode::SUCCESS)
}

fn spawn_sse_listener(
    client: Client,
    url: String,
    token: String,
    stdout: Arc<Mutex<io::Stdout>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let _ = consume_sse_once(&client, &url, &token, &stdout).await;
            tokio::time::sleep(SSE_RECONNECT_DELAY).await;
        }
    })
}

async fn consume_sse_once(
    client: &Client,
    url: &str,
    token: &str,
    stdout: &Arc<Mutex<io::Stdout>>,
) -> Result<()> {
    let mut resp = client
        .get(url)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(ACCEPT, "text/event-stream")
        .send()
        .await?;

    if !resp.status().is_success() {
        return Ok(());
    }

    let mut buffer = String::new();
    while let Some(chunk) = resp.chunk().await? {
        buffer.push_str(&String::from_utf8_lossy(&chunk));
        while let Some(pos) = buffer.find('\n') {
            let line = buffer[..pos].trim_end_matches('\r').to_string();
            buffer.drain(..=pos);
            if let Some(data) = line.strip_prefix("data:") {
                let payload = data.trim();
                if !payload.is_empty() {
                    write_json_line(stdout, payload).await?;
                }
            }
        }
    }
    Ok(())
}

async fn forward_line<W: AsyncWriteExt + Unpin>(
    client: &Client,
    url: &str,
    token: &str,
    line: &str,
    stdout: &Arc<Mutex<W>>,
) -> Result<()> {
    let req_id = extract_request_id(line);
    let resp = client
        .post(url)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json, text/event-stream")
        .body(line.to_string())
        .send()
        .await;

    let response = match resp {
        Ok(r) => r,
        Err(e) => {
            eprintln!("pinhole-mcp bridge HTTP error: {e}");
            write_error_if_needed(stdout, req_id, format!("Bridge transport error: {e}")).await?;
            return Ok(());
        }
    };

    let status = response.status();
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    if status.as_u16() == 202 || status.as_u16() == 204 {
        return Ok(());
    }

    let body = response
        .text()
        .await
        .context("Failed reading HTTP response body")?;

    if !status.is_success() {
        eprintln!("pinhole-mcp bridge HTTP {status}: {body}");
        write_error_if_needed(
            stdout,
            req_id,
            format!("Bridge upstream HTTP {status}: {}", body.trim()),
        )
        .await?;
        return Ok(());
    }

    write_success_body(stdout, &content_type, &body).await
}

async fn write_success_body<W: AsyncWriteExt + Unpin>(
    stdout: &Arc<Mutex<W>>,
    content_type: &str,
    body: &str,
) -> Result<()> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    if content_type.contains("text/event-stream") {
        for raw_line in trimmed.lines() {
            if let Some(data) = raw_line.strip_prefix("data:") {
                let payload = data.trim();
                if !payload.is_empty() {
                    write_json_line(stdout, payload).await?;
                }
            }
        }
        return Ok(());
    }

    // Compact JSON to a single line so stdio framing stays newline-delimited.
    let single_line = match serde_json::from_str::<Value>(trimmed) {
        Ok(val) => serde_json::to_string(&val)?,
        Err(_) => trimmed.replace(['\r', '\n'], " "),
    };
    write_json_line(stdout, &single_line).await
}

async fn write_error_if_needed<W: AsyncWriteExt + Unpin>(
    stdout: &Arc<Mutex<W>>,
    req_id: Option<Value>,
    message: String,
) -> Result<()> {
    if let Some(id) = req_id {
        let err_resp = JsonRpcResponse::err(id, -32000, message);
        let serialized = serde_json::to_string(&err_resp)?;
        write_json_line(stdout, &serialized).await?;
    }
    Ok(())
}

async fn write_json_line<W: AsyncWriteExt + Unpin>(
    stdout: &Arc<Mutex<W>>,
    line: &str,
) -> Result<()> {
    let mut guard = stdout.lock().await;
    guard.write_all(line.as_bytes()).await?;
    guard.write_all(b"\n").await?;
    guard.flush().await?;
    Ok(())
}

fn extract_request_id(line: &str) -> Option<Value> {
    let val: Value = serde_json::from_str(line).ok()?;
    val.get("id").cloned()
}
