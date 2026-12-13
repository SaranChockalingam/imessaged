//! How the daemon is reached: a Unix socket in the data directory (the CLI
//! and the stdio MCP server use it) and, if enabled, MCP over HTTP.
//!
//! Socket protocol: one JSON object per line each way.
//!   -> {"id": 1, "method": "status", "params": {}}
//!   <- {"id": 1, "result": {...}}   or   {"id": 1, "error": {"code": "...", "message": "..."}}
//! After a `watch` request the daemon also sends {"event": ...} lines as
//! things happen, until the client disconnects.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast;

use crate::daemon::{Api, Daemon};
use crate::mcp;

pub fn socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join("imessaged.sock")
}

/// Unix socket paths are limited to about a hundred bytes (104 on macOS, 108
/// on Linux). Say so plainly instead of failing with the system's wording.
pub fn check_socket_path(path: &Path) -> Result<(), String> {
    let len = path.as_os_str().len();
    if len >= 104 {
        return Err(format!(
            "the socket path {} is {len} characters, and a Unix socket path must be under 104. Use a shorter data directory, or put the socket elsewhere with --socket (IMESSAGED_SOCKET)",
            path.display()
        ));
    }
    Ok(())
}

pub async fn serve_socket(daemon: Arc<Daemon>, path: PathBuf) -> Result<()> {
    check_socket_path(&path).map_err(anyhow::Error::msg)?;
    // A socket left by a daemon that is gone can be replaced; one that
    // answers means another daemon owns this data directory.
    if path.exists() {
        if UnixStream::connect(&path).await.is_ok() {
            anyhow::bail!("another imessaged is already serving {}", path.display());
        }
        std::fs::remove_file(&path).with_context(|| format!("removing the stale socket {}", path.display()))?;
    }
    let listener = UnixListener::bind(&path).with_context(|| format!("binding {}", path.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    log::info!("listening on {}", path.display());
    loop {
        let (stream, _) = listener.accept().await?;
        let daemon = daemon.clone();
        tokio::spawn(async move {
            if let Err(e) = connection(daemon, stream).await {
                log::debug!("client connection ended: {e}");
            }
        });
    }
}

async fn connection(daemon: Arc<Daemon>, stream: UnixStream) -> Result<()> {
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let request: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                send(&mut write, &json!({"id": null, "error": {"code": "invalid", "message": format!("not JSON: {e}")}})).await?;
                continue;
            }
        };
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
        if method == "watch" {
            send(&mut write, &json!({"id": id, "result": {}})).await?;
            return watch(daemon, write, params).await;
        }
        let response = match daemon.call(method, params).await {
            Ok(result) => json!({"id": id, "result": result}),
            Err(e) => json!({"id": id, "error": e}),
        };
        send(&mut write, &response).await?;
    }
    Ok(())
}

async fn send(write: &mut tokio::net::unix::OwnedWriteHalf, value: &Value) -> Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    write.write_all(&line).await?;
    Ok(())
}

/// Stream new messages (and, unless `messages_only`, live events such as
/// typing) to a client until it goes away.
async fn watch(daemon: Arc<Daemon>, mut write: tokio::net::unix::OwnedWriteHalf, params: Value) -> Result<()> {
    let chat = params.get("chat").and_then(Value::as_str).map(String::from);
    let messages_only = params.get("messages_only").and_then(Value::as_bool).unwrap_or(false);
    let (mut arrivals, mut live) = daemon.subscribe();
    loop {
        tokio::select! {
            arrival = arrivals.recv() => match arrival {
                Ok(seq) => {
                    let Some(message) = daemon.message_by_seq(seq) else { continue };
                    if chat.as_deref().is_some_and(|c| message["chat"] != c) {
                        continue;
                    }
                    send(&mut write, &json!({"event": "message", "message": message})).await?;
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
            event = live.recv() => match event {
                Ok(event) => {
                    if messages_only || chat.as_deref().is_some_and(|c| event.get("chat").is_some_and(|v| v != c)) {
                        continue;
                    }
                    send(&mut write, &event).await?;
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
        }
    }
}

// ---- MCP over HTTP ----------------------------------------------------------

/// The bearer token for the HTTP endpoint: made once, kept in the data directory.
pub fn http_token(data_dir: &Path) -> Result<String> {
    let path = data_dir.join("http-token");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let existing = existing.trim().to_string();
        if existing.len() >= 32 {
            return Ok(existing);
        }
    }
    use rand::Rng;
    let bytes: [u8; 32] = rand::thread_rng().gen();
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&path).with_context(|| format!("writing {}", path.display()))?;
        f.write_all(token.as_bytes())?;
    }
    Ok(token)
}

#[derive(Clone)]
struct HttpState {
    daemon: Arc<Daemon>,
    token: Arc<String>,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn authorized(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|given| constant_time_eq(given.trim().as_bytes(), token.as_bytes()))
}

async fn mcp_post(State(state): State<HttpState>, headers: HeaderMap, body: String) -> axum::response::Response {
    if !authorized(&headers, &state.token) {
        return (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer")], "missing or wrong bearer token; print it with `imessaged token`\n").into_response();
    }
    let request: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(mcp::error_response(Value::Null, -32700, &format!("parse error: {e}")))).into_response(),
    };
    match mcp::handle(&state.daemon, request).await {
        Some(response) => Json(response).into_response(),
        // Notifications and responses get no body.
        None => StatusCode::ACCEPTED.into_response(),
    }
}

pub fn http_router(daemon: Arc<Daemon>, token: String) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        // This server never opens a stream of its own, so GET is not offered.
        .route("/mcp", post(mcp_post).get(|| async { (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]) }))
        .with_state(HttpState { daemon, token: Arc::new(token) })
}

pub async fn serve_http(daemon: Arc<Daemon>, addr: SocketAddr, token: String) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await.with_context(|| format!("binding {addr}"))?;
    log::info!("MCP over HTTP on http://{addr}/mcp");
    axum::serve(listener, http_router(daemon, token)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Client;
    use crate::daemon::tests::daemon_with;
    use crate::engine::mock::MockEngine;

    #[tokio::test]
    async fn socket_round_trip_and_watch() {
        let (daemon, _engine, dir) = daemon_with(MockEngine::signed_in());
        let path = socket_path(dir.path());
        let server = tokio::spawn(serve_socket(daemon.clone(), path.clone()));
        for _ in 0..100 {
            if path.exists() { break }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let mut client = Client::connect(&path).await.unwrap();
        assert_eq!(client.call("status", json!({})).await.unwrap()["state"], "ready");
        let err = client.call("no.such", json!({})).await.unwrap_err();
        assert_eq!(err.code, "invalid");

        let mut watcher = Client::connect(&path).await.unwrap();
        watcher.start_watch(json!({"messages_only": true})).await.unwrap();
        client.call("send", json!({"to": "a@x.com", "text": "seen by the watcher"})).await.unwrap();
        let event = tokio::time::timeout(std::time::Duration::from_secs(5), watcher.next_event()).await.unwrap().unwrap().unwrap();
        assert_eq!(event["event"], "message");
        assert_eq!(event["message"]["text"], "seen by the watcher");

        // A second daemon on the same data directory is refused.
        let second = serve_socket(daemon, path.clone()).await.unwrap_err();
        assert!(second.to_string().contains("already serving"));
        server.abort();
    }

    #[tokio::test]
    async fn http_needs_the_token() {
        let (daemon, _engine, dir) = daemon_with(MockEngine::signed_in());
        let token = http_token(dir.path()).unwrap();
        assert_eq!(http_token(dir.path()).unwrap(), token, "the token is stable across restarts");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = http_router(daemon, token.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let http = reqwest::Client::new();
        let url = format!("http://{addr}/mcp");
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});

        let denied = http.post(&url).json(&body).send().await.unwrap();
        assert_eq!(denied.status(), 401);
        let wrong = http.post(&url).bearer_auth("nope").json(&body).send().await.unwrap();
        assert_eq!(wrong.status(), 401);

        let ok = http.post(&url).bearer_auth(&token).json(&body).send().await.unwrap();
        assert_eq!(ok.status(), 200);
        let listed: Value = serde_json::from_str(&ok.text().await.unwrap()).unwrap();
        assert!(listed["result"]["tools"].as_array().unwrap().iter().any(|t| t["name"] == "send_message"));

        let note = http.post(&url).bearer_auth(&token).json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).send().await.unwrap();
        assert_eq!(note.status(), 202);
        assert_eq!(http.get(&url).send().await.unwrap().status(), 405);
        assert_eq!(http.get(format!("http://{addr}/healthz")).send().await.unwrap().status(), 200);
        server.abort();
    }
}
