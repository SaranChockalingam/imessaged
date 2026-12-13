//! The connection to Apple, behind a trait so the daemon, API, CLI and MCP
//! server can run against a stand-in (`IMESSAGED_MOCK=1`) as well as the real
//! thing.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::model::*;

pub mod anisette;
pub mod bluebubbles;
pub mod convert;
pub mod mock;
pub mod nac;
pub mod real;

pub type EngineResult<T> = Result<T, EngineError>;

#[derive(Debug, Clone)]
pub enum EngineError {
    /// The request cannot be served in the daemon's current state (no
    /// hardware key yet, not signed in, …). The text says what to do.
    NotReady(String),
    /// The caller's input is wrong.
    Invalid(String),
    /// Apple, the network or the protocol library failed.
    Failed(String),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::NotReady(s) | EngineError::Invalid(s) | EngineError::Failed(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for EngineError {}

/// Where the daemon is in its life: each state names the one thing missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    NeedsHardwareKey,
    NeedsLogin,
    NeedsCode,
    Starting,
    Ready,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatus {
    pub state: State,
    /// True while the push connection to Apple is up.
    pub connected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apple_id: Option<String>,
    /// Addresses this account can send from and receive at.
    pub handles: Vec<String>,
    /// The Mac model the hardware key describes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// The last thing that went wrong, if it still applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedPhone {
    pub id: u32,
    /// Masked, as Apple supplies it: `•• ••• ••67`.
    pub number: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum LoginStep {
    Done,
    /// Apple wants a six-digit code. `sent_to` is `devices` (a prompt on the
    /// account's trusted Apple devices) or `sms`.
    NeedsCode { sent_to: String, phones: Vec<TrustedPhone> },
}

#[derive(Debug, Clone)]
pub enum Outgoing {
    Text { text: String, subject: Option<String>, reply_to: Option<String>, files: Vec<PathBuf>, effect: Option<String> },
    /// `target_text` is the message being reacted to: older clients show
    /// tapbacks as text ("Liked “…”").
    React { target: String, target_text: String, reaction: String, remove: bool },
    Edit { target: String, text: String },
    Unsend { target: String },
    Typing(bool),
    /// Tell the sender (and this account's other devices) the chat was read.
    Read { last_message: String },
    Rename { name: String },
}

#[derive(Debug, Clone)]
pub struct Sent {
    pub guid: String,
    pub sent_at: Millis,
    pub sender: String,
    pub attachments: Vec<NewAttachment>,
    /// The conversation as sent: a new group has its id filled in here.
    pub chat: ChatRef,
}

/// A device whose passcode can admit this one to the account's iCloud
/// Keychain, which is what lets it read Messages in iCloud.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustDevice {
    pub id: String,
    pub serial: String,
    pub build: String,
    pub saved: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudZone {
    Chats,
    Messages,
    Attachments,
}

/// A chat as iCloud records it.
#[derive(Debug, Clone)]
pub struct CloudChatRow {
    /// What iCloud messages name as their chat.
    pub identifier: String,
    pub chat: ChatRef,
    pub is_group: bool,
}

/// A message as iCloud records it, before its chat is resolved.
#[derive(Debug, Clone)]
pub struct CloudMessageRow {
    pub guid: String,
    pub chat_identifier: String,
    pub sender: String,
    pub from_me: bool,
    pub text: String,
    pub subject: Option<String>,
    pub sent_at: Millis,
    pub service: String,
    pub reply_to: Option<String>,
    /// Set when this row is a tapback on another message.
    /// `(target guid, reaction, added)`.
    pub reaction: Option<(String, String, bool)>,
    pub read: bool,
    /// Guids of the attachments this message carries, in order.
    pub attachment_guids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CloudAttachmentRow {
    /// The iCloud record to download.
    pub record: String,
    /// The attachment's own guid, which the owning message refers to.
    pub guid: String,
    pub name: String,
    pub mime: String,
    pub size: i64,
}

#[derive(Debug, Default)]
pub struct CloudPage {
    pub token: Vec<u8>,
    pub chats: Vec<CloudChatRow>,
    pub messages: Vec<CloudMessageRow>,
    pub attachments: Vec<CloudAttachmentRow>,
    /// Records in the page, before filtering. Zero means the zone is drained.
    pub records: usize,
}

#[async_trait::async_trait]
pub trait Engine: Send + Sync {
    async fn status(&self) -> EngineStatus;
    async fn import_hardware_key(&self, key: &str) -> EngineResult<()>;

    async fn login_start(&self, apple_id: &str, password: &str) -> EngineResult<LoginStep>;
    async fn login_sms(&self, phone_id: Option<u32>) -> EngineResult<LoginStep>;
    async fn login_code(&self, code: &str) -> EngineResult<LoginStep>;
    async fn logout(&self) -> EngineResult<()>;

    /// Registered handles, plain form, preferred sender first.
    async fn my_handles(&self) -> Vec<String>;
    async fn send(&self, chat: &ChatRef, out: Outgoing) -> EngineResult<Sent>;
    /// Which of `handles` can receive iMessage.
    async fn lookup(&self, handles: &[String]) -> EngineResult<Vec<(String, bool)>>;
    async fn download(&self, locator: &str, dest: &Path) -> EngineResult<()>;
    fn events(&self) -> broadcast::Receiver<Event>;

    async fn cloud_trusted(&self) -> EngineResult<bool>;
    async fn cloud_devices(&self) -> EngineResult<Vec<TrustDevice>>;
    async fn cloud_join(&self, device_id: &str, passcode: &str) -> EngineResult<()>;
    async fn cloud_page(&self, zone: CloudZone, token: Option<Vec<u8>>) -> EngineResult<CloudPage>;
    async fn cloud_download(&self, record: &str, dest: &Path) -> EngineResult<()>;

    async fn shutdown(&self);
}
