use crate::mcp::{handle_rpc, JsonRpcRequest, JsonRpcResponse, McpContext};
use crate::security::verify_bearer_header;
use anyhow::{bail, Context, Result};
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use futures_core::Stream;
use serde_json::Value;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc};

pub const TOOLS_LIST_CHANGED_JSON: &str =
    r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#;

#[derive(Clone)]
pub struct ServerState {
    pub mcp: Arc<McpContext>,
    pub token: Arc<String>,
    pub notify_tx: broadcast::Sender<()>,
}

/// Parses an inclusive port range string like `"4110-4999"`.
pub fn parse_port_range(raw: &str) -> Result<(u16, u16)> {
    let (start_s, end_s) = raw
        .split_once('-')
        .with_context(|| format!("Invalid port range '{raw}': expected <start>-<end>"))?;
    let start: u16 = start_s
        .trim()
        .parse()
        .with_context(|| format!("Invalid start port in '{raw}'"))?;
    let end: u16 = end_s
        .trim()
        .parse()
        .with_context(|| format!("Invalid end port in '{raw}'"))?;
    if start == 0 || start > end {
        bail!("Invalid port range '{raw}': require 1 <= start <= end");
    }
    Ok((start, end))
}

/// Binds a free TCP port on `bind_ip` within the inclusive range `start..=end`.
pub async fn bind_in_port_range(
    bind_ip: IpAddr,
    start: u16,
    end: u16,
) -> Result<(TcpListener, SocketAddr)> {
    let span = u32::from(end - start) + 1;
    let offset = random_offset(span);

    for i in 0..span {
        let port = start + ((offset + i) % span) as u16;
        let addr = SocketAddr::new(bind_ip, port);
        if let Ok(listener) = TcpListener::bind(addr).await {
            let bound = listener.local_addr()?;
            return Ok((listener, bound));
        }
    }

    bail!("No free TCP port available on {bind_ip} in range {start}-{end}")
}

fn random_offset(span: u32) -> u32 {
    let mut bytes = [0u8; 4];
    if getrandom::fill(&mut bytes).is_ok() {
        u32::from_le_bytes(bytes) % span
    } else {
        0
    }
}

/// Builds the Axum router with constant-time Bearer auth enforced on every HTTP request.
pub fn build_router(state: ServerState) -> Router {
    Router::new()
        .route("/mcp", get(sse_handler).post(mcp_handler))
        .fallback(fallback_handler)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state)
}

async fn auth_middleware(State(state): State<ServerState>, req: Request, next: Next) -> Response {
    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    if !verify_bearer_header(auth_header, &state.token) {
        let mut resp = (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
        resp.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return resp;
    }

    next.run(req).await
}

async fn fallback_handler() -> StatusCode {
    StatusCode::NOT_FOUND
}

async fn mcp_handler(State(state): State<ServerState>, body: Bytes) -> Response {
    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            let err = JsonRpcResponse::err(Value::Null, -32700, format!("Parse error: {e}"));
            return (StatusCode::BAD_REQUEST, Json(err)).into_response();
        }
    };

    if state.mcp.reload_if_changed() {
        let _ = state.notify_tx.send(());
    }

    match handle_rpc(&state.mcp, req).await {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn sse_handler(
    State(state): State<ServerState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let mut rx = state.notify_tx.subscribe();
    let (tx, event_rx) = mpsc::channel::<Result<Event, Infallible>>(16);

    tokio::spawn(async move {
        while let Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) = rx.recv().await {
            let event = Event::default().data(TOOLS_LIST_CHANGED_JSON);
            if tx.send(Ok(event)).await.is_err() {
                break;
            }
        }
    });

    Sse::new(MpscEventStream(event_rx)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

struct MpscEventStream(mpsc::Receiver<Result<Event, Infallible>>);

impl Stream for MpscEventStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}
