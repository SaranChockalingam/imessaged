//! Anisette: the device attestation Apple wants with an Apple Account
//! sign-in and with every iCloud request. It is not needed to send or
//! receive messages once the account is registered.
//!
//! Two sources:
//!
//! * an anisette v3 server (`IMESSAGED_ANISETTE_URL`), self-hosted or public;
//! * a command (`IMESSAGED_ANISETTE_COMMAND`) that prints the headers as one
//!   JSON object, for taking them from a Mac with `scripts/mac-anisette.js`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use omnisette::remote_anisette_v3::RemoteAnisetteProviderV3;
use omnisette::{AnisetteError, AnisetteProvider, LoginClientInfo};

#[derive(Debug, Clone, PartialEq)]
pub enum Source {
    Server(String),
    Command(String),
}

pub enum Anisette {
    Server(Box<RemoteAnisetteProviderV3>),
    Command(String),
}

impl Anisette {
    pub fn new(source: &Source, info: LoginClientInfo, state_dir: PathBuf) -> Anisette {
        match source {
            Source::Server(url) => Anisette::Server(Box::new(RemoteAnisetteProviderV3::new(url.trim_end_matches('/').to_string(), info, state_dir))),
            Source::Command(command) => Anisette::Command(command.clone()),
        }
    }
}

const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const REQUIRED: &[&str] = &["X-Apple-I-MD", "X-Apple-I-MD-M"];

fn failed(reason: impl std::fmt::Display) -> AnisetteError {
    AnisetteError::Anyhow(anyhow::anyhow!("anisette command failed: {reason}"))
}

/// Parse a command's output. The headers are credentials: errors never quote them.
pub fn parse_headers(stdout: &[u8]) -> Result<HashMap<String, String>, String> {
    let text = String::from_utf8_lossy(stdout);
    // Tolerate banners before the JSON: take the last line that is an object.
    let line = text.lines().rev().map(str::trim).find(|l| l.starts_with('{')).ok_or("it printed no JSON object")?;
    let value: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("its output is not valid JSON ({e})"))?;
    let object = value.as_object().ok_or("its output is not a JSON object")?;
    let mut headers = HashMap::new();
    for (k, v) in object {
        if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
            headers.insert(k.clone(), s.to_string());
        }
    }
    for key in REQUIRED {
        if !headers.contains_key(*key) {
            return Err(format!("its output has no {key}"));
        }
    }
    headers.entry("X-Apple-I-MD-RINFO".into()).or_insert_with(|| "17106176".into());
    headers.entry("X-Apple-Locale".into()).or_insert_with(|| "en_US".into());
    headers.insert("X-Apple-I-Client-Time".into(), chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string());
    headers.insert("X-Apple-I-TimeZone".into(), "UTC".into());
    Ok(headers)
}

async fn run_command(command: &str) -> Result<HashMap<String, String>, AnisetteError> {
    let child = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| failed(format!("could not start it: {e}")))?;
    let output = tokio::time::timeout(COMMAND_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| failed(format!("no answer within {} seconds", COMMAND_TIMEOUT.as_secs())))?
        .map_err(failed)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let last = stderr.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("no error output");
        return Err(failed(format!("{} ({})", output.status, last.trim())));
    }
    parse_headers(&output.stdout).map_err(failed)
}

impl AnisetteProvider for Anisette {
    async fn get_anisette_headers(&mut self) -> Result<HashMap<String, String>, AnisetteError> {
        match self {
            Anisette::Server(provider) => provider.get_anisette_headers().await,
            Anisette::Command(command) => run_command(command).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_command_output() {
        let out = b"Warning: banner\n{\"X-Apple-I-MD\":\"otp\",\"X-Apple-I-MD-M\":\"mid\",\"X-Mme-Device-Id\":\"dev\",\"empty\":\"\"}\n";
        let h = parse_headers(out).unwrap();
        assert_eq!(h["X-Apple-I-MD"], "otp");
        assert_eq!(h["X-Mme-Device-Id"], "dev");
        assert_eq!(h["X-Apple-I-MD-RINFO"], "17106176");
        assert!(h.contains_key("X-Apple-I-Client-Time"));
        assert!(!h.contains_key("empty"));
    }

    #[test]
    fn rejects_incomplete_output_without_quoting_it() {
        let err = parse_headers(b"{\"X-Apple-I-MD\":\"secret-otp\"}").unwrap_err();
        assert!(err.contains("X-Apple-I-MD-M"));
        assert!(!err.contains("secret-otp"));
        assert!(parse_headers(b"not json").is_err());
        assert!(parse_headers(b"[1,2]").is_err());
    }

    #[tokio::test]
    async fn runs_a_command() {
        let h = run_command("echo '{\"X-Apple-I-MD\":\"a\",\"X-Apple-I-MD-M\":\"b\"}'").await.unwrap();
        assert_eq!(h["X-Apple-I-MD-M"], "b");
        let err = run_command("echo oops >&2; exit 3").await.unwrap_err().to_string();
        assert!(err.contains("oops"), "{err}");
    }
}
