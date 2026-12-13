//! Plain data types shared by the engine, the store and the API.

use serde::{Deserialize, Serialize};

/// Milliseconds since the Unix epoch.
pub type Millis = i64;

pub fn now_ms() -> Millis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Turn what a person types (`+1 (555) 123-4567`, `a@b.com`, `tel:+1555…`,
/// `mailto:a@b.com`) into the plain handle the archive stores: `+15551234567`
/// or `a@b.com`.
pub fn normalize_handle(input: &str) -> Result<String, String> {
    let s = input.trim();
    let s = s.strip_prefix("tel:").or_else(|| s.strip_prefix("mailto:")).unwrap_or(s);
    if s.is_empty() {
        return Err("empty handle".into());
    }
    if s.contains('@') {
        if s.contains(char::is_whitespace) || s.starts_with('@') || s.ends_with('@') {
            return Err(format!("{input:?} is not an email address"));
        }
        return Ok(s.to_lowercase());
    }
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    let junk = s.chars().any(|c| !(c.is_ascii_digit() || " +-().".contains(c)));
    if junk || digits.is_empty() {
        return Err(format!("{input:?} is not a phone number or email address"));
    }
    if s.starts_with('+') {
        Ok(format!("+{digits}"))
    } else if digits.len() == 10 {
        // A bare ten-digit number is read as North American.
        Ok(format!("+1{digits}"))
    } else if digits.len() == 11 && digits.starts_with('1') {
        Ok(format!("+{digits}"))
    } else if digits.len() <= 6 {
        // Short code.
        Ok(digits)
    } else {
        Err(format!("{input:?} needs a country code, for example +44…"))
    }
}

/// Plain handle to the URI form the protocol uses.
pub fn handle_to_uri(handle: &str) -> String {
    if handle.starts_with("tel:") || handle.starts_with("mailto:") {
        handle.to_string()
    } else if handle.contains('@') {
        format!("mailto:{handle}")
    } else {
        format!("tel:{handle}")
    }
}

/// Protocol URI to the plain handle.
pub fn uri_to_handle(uri: &str) -> String {
    let s = uri.strip_prefix("tel:").or_else(|| uri.strip_prefix("mailto:")).unwrap_or(uri);
    if s.contains('@') {
        s.to_lowercase()
    } else {
        s.to_string()
    }
}

/// Which conversation a message belongs to, as the protocol describes it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ChatRef {
    /// Plain handles of everyone in the conversation, this account included.
    pub participants: Vec<String>,
    /// The conversation's group id. One-to-one chats have one too, unused here.
    pub group_id: Option<String>,
    pub name: Option<String>,
}

impl ChatRef {
    /// The archive's id for this conversation: the other person's handle for a
    /// one-to-one chat, `group:<id>` for a group.
    pub fn chat_id(&self, my_handles: &[String]) -> String {
        let others: Vec<&String> = self.participants.iter().filter(|p| !my_handles.contains(p)).collect();
        let is_group = self.participants.len() > 2 || others.len() > 1;
        if is_group {
            match &self.group_id {
                Some(g) => format!("group:{}", g.to_lowercase()),
                None => {
                    let mut all: Vec<&str> = self.participants.iter().map(String::as_str).collect();
                    all.sort_unstable();
                    all.dedup();
                    format!("group:{}", all.join(","))
                }
            }
        } else if let Some(other) = others.first() {
            (*other).clone()
        } else {
            // A conversation with yourself.
            self.participants.first().cloned().unwrap_or_default()
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Chat {
    pub id: String,
    pub is_group: bool,
    pub name: Option<String>,
    /// Plain handles, this account's included.
    pub participants: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    pub last_message_at: Option<Millis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_message: Option<String>,
    pub unread: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AttachmentInfo {
    pub id: i64,
    pub name: String,
    pub mime: String,
    pub size: i64,
    /// Where the file is in the data directory, once downloaded.
    pub path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ReactionInfo {
    pub sender: String,
    pub from_me: bool,
    /// `love`, `like`, `dislike`, `laugh`, `emphasize`, `question` or an emoji.
    pub reaction: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Message {
    /// Position in the archive. Rises with arrival order, so it works as a cursor.
    pub seq: i64,
    pub guid: String,
    pub chat: String,
    pub sender: String,
    pub from_me: bool,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub sent_at: Millis,
    /// `iMessage` or `SMS`.
    pub service: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub attachments: Vec<AttachmentInfo>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub reactions: Vec<ReactionInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edited_at: Option<Millis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsent_at: Option<Millis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivered_at: Option<Millis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_at: Option<Millis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// An attachment as it arrives: where to get it, not yet on disk.
#[derive(Debug, Clone, Default)]
pub struct NewAttachment {
    pub name: String,
    pub mime: String,
    pub size: i64,
    /// Opaque to the store: the engine's description of how to download it.
    pub locator: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct NewMessage {
    pub guid: String,
    pub chat: ChatRef,
    pub sender: String,
    pub from_me: bool,
    pub text: String,
    pub subject: Option<String>,
    pub sent_at: Millis,
    pub service: String,
    pub reply_to: Option<String>,
    pub attachments: Vec<NewAttachment>,
    /// `live`, `sent` or `icloud`.
    pub source: &'static str,
    pub read: bool,
}

/// What the engine reports to the daemon.
#[derive(Debug, Clone)]
pub enum Event {
    Message(NewMessage),
    Reaction { chat: ChatRef, sender: String, from_me: bool, target: String, reaction: String, added: bool, sent_at: Millis },
    Edit { target: String, text: String, at: Millis },
    Unsend { target: String, at: Millis },
    Delivered { guid: String, at: Millis },
    Read { guid: String, at: Millis },
    /// This account read up to this message on another device.
    ReadByMe { guid: String },
    Rename { chat: ChatRef, name: String },
    Participants { chat: ChatRef, participants: Vec<String> },
    Typing { chat: ChatRef, sender: String, typing: bool },
    SendFailed { guid: String, reason: String },
}

/// The built-in tapbacks, by the name the CLI and MCP tools use.
pub const TAPBACKS: &[&str] = &["love", "like", "dislike", "laugh", "emphasize", "question"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles() {
        assert_eq!(normalize_handle("+1 (555) 123-4567").unwrap(), "+15551234567");
        assert_eq!(normalize_handle("5551234567").unwrap(), "+15551234567");
        assert_eq!(normalize_handle("15551234567").unwrap(), "+15551234567");
        assert_eq!(normalize_handle("tel:+447700900123").unwrap(), "+447700900123");
        assert_eq!(normalize_handle("mailto:Ada@Example.com").unwrap(), "ada@example.com");
        assert_eq!(normalize_handle("22000").unwrap(), "22000");
        assert!(normalize_handle("447700900123").is_err());
        assert!(normalize_handle("hello").is_err());
        assert!(normalize_handle("").is_err());
        assert_eq!(handle_to_uri("+15551234567"), "tel:+15551234567");
        assert_eq!(handle_to_uri("ada@example.com"), "mailto:ada@example.com");
        assert_eq!(uri_to_handle("mailto:Ada@Example.com"), "ada@example.com");
    }

    #[test]
    fn chat_ids() {
        let me = vec!["me@example.com".to_string(), "+15550000000".to_string()];
        let dm = ChatRef { participants: vec!["me@example.com".into(), "+15551234567".into()], group_id: Some("ABC".into()), name: None };
        assert_eq!(dm.chat_id(&me), "+15551234567");
        let group = ChatRef { participants: vec!["me@example.com".into(), "a@x.com".into(), "b@x.com".into()], group_id: Some("ABC-1".into()), name: None };
        assert_eq!(group.chat_id(&me), "group:abc-1");
        let selfchat = ChatRef { participants: vec!["me@example.com".into()], group_id: None, name: None };
        assert_eq!(selfchat.chat_id(&me), "me@example.com");
    }
}
