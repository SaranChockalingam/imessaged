//! The CLI's side of the daemon socket.

use std::path::Path;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

use crate::daemon::{Api, ApiError, ApiResult};

pub struct Client {
    lines: Lines<BufReader<OwnedReadHalf>>,
    write: OwnedWriteHalf,
    next_id: u64,
}

fn gone() -> ApiError {
    ApiError { code: "failed", message: "the daemon closed the connection".into() }
}

impl Client {
    pub async fn connect(socket: &Path) -> Result<Client, ApiError> {
        crate::server::check_socket_path(socket).map_err(ApiError::failed)?;
        let stream = UnixStream::connect(socket).await.map_err(|e| {
            use std::io::ErrorKind::*;
            let message = match e.kind() {
                // No socket, or one nobody is listening on: the daemon is not up.
                NotFound | ConnectionRefused => format!("the imessaged daemon is not running (no answer at {}). Start it with `imessaged serve`, or `docker compose up -d`", socket.display()),
                PermissionDenied => format!("no permission to use {}: run this as the user the daemon runs as", socket.display()),
                _ => format!("cannot reach the imessaged daemon at {}: {e}", socket.display()),
            };
            ApiError { code: "failed", message }
        })?;
        let (read, write) = stream.into_split();
        Ok(Client { lines: BufReader::new(read).lines(), write, next_id: 1 })
    }

    async fn send(&mut self, value: &Value) -> Result<(), ApiError> {
        let mut line = serde_json::to_vec(value).map_err(ApiError::failed)?;
        line.push(b'\n');
        self.write.write_all(&line).await.map_err(|_| gone())
    }

    async fn read(&mut self) -> Result<Value, ApiError> {
        let line = self.lines.next_line().await.map_err(|_| gone())?.ok_or_else(gone)?;
        serde_json::from_str(&line).map_err(|e| ApiError::failed(format!("the daemon sent something unreadable: {e}")))
    }

    pub async fn call(&mut self, method: &str, params: Value) -> ApiResult {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({"id": id, "method": method, "params": params})).await?;
        let response = self.read().await?;
        if let Some(error) = response.get("error") {
            let code = match error.get("code").and_then(Value::as_str) {
                Some("not_ready") => "not_ready",
                Some("invalid") => "invalid",
                Some("not_found") => "not_found",
                _ => "failed",
            };
            return Err(ApiError { code, message: error.get("message").and_then(Value::as_str).unwrap_or("unknown error").to_string() });
        }
        Ok(response.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Turn this connection into an event stream; read it with `next_event`.
    pub async fn start_watch(&mut self, params: Value) -> Result<(), ApiError> {
        self.call("watch", params).await.map(|_| ())
    }

    pub async fn next_event(&mut self) -> Option<Result<Value, ApiError>> {
        match self.lines.next_line().await {
            Ok(Some(line)) => Some(serde_json::from_str(&line).map_err(|e| ApiError::failed(format!("the daemon sent something unreadable: {e}")))),
            Ok(None) => None,
            Err(_) => Some(Err(gone())),
        }
    }
}

/// A client that can be shared: the stdio MCP server answers tool calls
/// through one connection.
pub struct SharedClient(pub Mutex<Client>);

#[async_trait::async_trait]
impl Api for SharedClient {
    async fn call(&self, method: &str, params: Value) -> ApiResult {
        self.0.lock().await.call(method, params).await
    }
}
