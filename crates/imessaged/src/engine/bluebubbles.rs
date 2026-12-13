//! An engine backed by a [BlueBubbles](https://bluebubbles.app) server running
//! on a Mac, instead of talking to Apple directly through rustpush.
//!
//! The Mac holds the Apple Account and runs Messages; this engine drives it
//! over the server's REST API and receives live messages over the same
//! outbound connection (an Engine.IO WebSocket), so it works wherever the REST
//! API is reachable. Setup (hardware key, sign-in, iCloud Keychain) belongs to
//! the Mac, so those steps here are no-ops that say so.
//!
//! Reactions, edits, unsends, typing and read receipts need the BlueBubbles
//! Private API enabled on the Mac; without it those calls return a clear error
//! and plain sending still works.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast;

use super::*;

pub struct Settings {
    /// The server's base URL, e.g. `http://192.168.1.50:1234`.
    pub url: String,
    pub password: String,
}

pub struct BlueBubblesEngine {
    http: reqwest::Client,
    /// `<url>/api/v1`.
    api: String,
    /// The server's base URL, for building the WebSocket URL.
    url: String,
    password: String,
    events: broadcast::Sender<Event>,
    private_api: AtomicBool,
    /// Our own handles, best-effort (the Mac owns the account).
    my: Mutex<Vec<String>>,
    /// Attachments seen while paging message history, drained by the
    /// attachments zone of `cloud_page`.
    cloud_attachments: Mutex<Vec<CloudAttachmentRow>>,
    /// The chat list captured when a history import starts, so the messages
    /// zone pages through a stable ordering without re-querying every page.
    cloud_chats: Mutex<Vec<BbChat>>,
}

// ---- BlueBubbles JSON shapes ------------------------------------------------

#[derive(Deserialize)]
struct Envelope<T> {
    status: i64,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    data: Option<T>,
}

#[derive(Deserialize, Default, Clone)]
struct BbHandle {
    #[serde(default)]
    address: String,
}

#[derive(Deserialize, Default)]
struct BbAttachment {
    #[serde(default)]
    guid: String,
    #[serde(rename = "transferName", default)]
    transfer_name: String,
    #[serde(rename = "mimeType", default)]
    mime_type: Option<String>,
    #[serde(rename = "totalBytes", default)]
    total_bytes: i64,
}

#[derive(Deserialize, Default, Clone)]
struct BbChat {
    #[serde(default)]
    guid: String,
    #[serde(rename = "chatIdentifier", default)]
    chat_identifier: String,
    #[serde(rename = "displayName", default)]
    display_name: Option<String>,
    #[serde(default)]
    participants: Vec<BbHandle>,
}

impl BbChat {
    /// The archive's identifier for this chat: the server GUID for a group, the
    /// other person's handle for a one-to-one chat.
    fn history_identifier(&self) -> (ChatRef, String) {
        let chat = chat_ref_from_bb(self);
        let identifier = if chat.group_id.is_some() {
            self.guid.clone()
        } else {
            chat.participants.first().cloned().unwrap_or_else(|| self.chat_identifier.clone())
        };
        (chat, identifier)
    }
}

#[derive(Deserialize, Default)]
struct BbMessage {
    #[serde(default)]
    guid: String,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    handle: Option<BbHandle>,
    #[serde(rename = "isFromMe", default)]
    is_from_me: bool,
    #[serde(rename = "dateCreated", default)]
    date_created: Option<i64>,
    #[serde(rename = "dateDelivered", default)]
    date_delivered: Option<i64>,
    #[serde(rename = "dateRead", default)]
    date_read: Option<i64>,
    #[serde(rename = "dateEdited", default)]
    date_edited: Option<i64>,
    #[serde(rename = "dateRetracted", default)]
    date_retracted: Option<i64>,
    #[serde(rename = "associatedMessageGuid", default)]
    associated_message_guid: Option<String>,
    #[serde(rename = "associatedMessageType", default)]
    associated_message_type: Option<Value>,
    #[serde(rename = "replyToGuid", default)]
    reply_to_guid: Option<String>,
    #[serde(rename = "threadOriginatorGuid", default)]
    thread_originator_guid: Option<String>,
    #[serde(default)]
    attachments: Vec<BbAttachment>,
    #[serde(default)]
    chats: Vec<BbChat>,
}

/// The six built-in tapbacks, indexed by their associated-message code offset.
const TAPBACK_NAMES: [&str; 6] = ["love", "like", "dislike", "laugh", "emphasize", "question"];

impl BlueBubblesEngine {
    pub async fn start(settings: Settings) -> anyhow::Result<BlueBubblesEngine> {
        let url = settings.url.trim().trim_end_matches('/').to_string();
        if url.is_empty() {
            anyhow::bail!("the BlueBubbles server URL is empty");
        }
        let http = reqwest::Client::builder().timeout(Duration::from_secs(60)).build()?;
        let engine = BlueBubblesEngine {
            http,
            api: format!("{url}/api/v1"),
            url,
            password: settings.password,
            events: broadcast::channel(1024).0,
            private_api: AtomicBool::new(false),
            my: Mutex::new(vec![]),
            cloud_attachments: Mutex::new(vec![]),
            cloud_chats: Mutex::new(vec![]),
        };
        // Confirm the server answers, and learn whether the Private API is on.
        match engine.server_info().await {
            Ok(private) => {
                engine.private_api.store(private, Ordering::Relaxed);
                log::info!("connected to BlueBubbles at {} (private API {})", engine.url, if private { "on" } else { "off" });
            }
            Err(e) => log::warn!("the BlueBubbles server did not answer yet ({e}); will keep trying"),
        }
        let _ = engine.refresh_handles().await;
        engine.spawn_socket();
        Ok(engine)
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.http.get(format!("{}{path}", self.api)).query(&[("guid", &self.password)])
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.http.post(format!("{}{path}", self.api)).query(&[("guid", &self.password)])
    }

    /// Unwrap a BlueBubbles response envelope, turning a non-200 status or a
    /// transport failure into an `EngineError`.
    async fn send_json<T: for<'de> Deserialize<'de> + Default>(&self, req: reqwest::RequestBuilder) -> EngineResult<T> {
        let resp = req.send().await.map_err(|e| EngineError::Failed(format!("the BlueBubbles server is not reachable: {e}")))?;
        let code = resp.status();
        let body = resp.text().await.map_err(|e| EngineError::Failed(e.to_string()))?;
        let env: Envelope<T> = serde_json::from_str(&body).map_err(|e| {
            EngineError::Failed(format!("the BlueBubbles server returned {} and an unreadable body ({e})", code.as_u16()))
        })?;
        if env.status < 200 || env.status >= 300 {
            let msg = env.message.unwrap_or_else(|| format!("status {}", env.status));
            // 401/403 are almost always a wrong server password.
            if env.status == 401 || env.status == 403 {
                return Err(EngineError::NotReady(format!("the BlueBubbles server rejected the password: {msg}")));
            }
            return Err(EngineError::Failed(format!("the BlueBubbles server said: {msg}")));
        }
        env.data.ok_or_else(|| EngineError::Failed("the BlueBubbles server returned no data".into()))
    }

    async fn server_info(&self) -> EngineResult<bool> {
        #[derive(Deserialize, Default)]
        struct Info {
            #[serde(default)]
            private_api: bool,
        }
        let info: Info = self.send_json(self.get("/server/info")).await?;
        Ok(info.private_api)
    }

    /// Learn the account's own handles, if the server exposes them. Best-effort:
    /// the account lives on the Mac, and most operations rely on each message's
    /// `isFromMe` flag rather than on knowing our addresses.
    async fn refresh_handles(&self) -> EngineResult<()> {
        #[derive(Deserialize, Default)]
        struct Account {
            #[serde(default)]
            apple_id: Option<String>,
            #[serde(default)]
            aliases: Vec<String>,
        }
        let account: Account = match self.send_json(self.get("/icloud/account")).await {
            Ok(a) => a,
            Err(_) => return Ok(()), // older servers lack this endpoint
        };
        let mut handles: Vec<String> = account.aliases.iter().filter_map(|a| normalize_handle(a).ok()).collect();
        if let Some(id) = account.apple_id.as_deref().and_then(|a| normalize_handle(a).ok()) {
            if !handles.contains(&id) {
                handles.insert(0, id);
            }
        }
        if !handles.is_empty() {
            *self.my.lock().unwrap() = handles;
        }
        Ok(())
    }

    fn my_handles_sync(&self) -> Vec<String> {
        self.my.lock().unwrap().clone()
    }

    fn method(&self) -> &'static str {
        if self.private_api.load(Ordering::Relaxed) { "private-api" } else { "apple-script" }
    }

    fn need_private_api(&self, what: &str) -> EngineResult<()> {
        if self.private_api.load(Ordering::Relaxed) {
            Ok(())
        } else {
            Err(EngineError::NotReady(format!("{what} needs the BlueBubbles Private API, which is off on the Mac. Turn it on in the BlueBubbles server settings.")))
        }
    }

    /// The server's chat GUID for a conversation: a group keeps the server's
    /// own GUID (carried in `group_id`); a one-to-one chat is addressed by the
    /// other person's handle.
    fn chat_guid(&self, chat: &ChatRef) -> EngineResult<String> {
        if let Some(g) = &chat.group_id {
            if g.contains(';') {
                return Ok(g.clone());
            }
        }
        let mine = self.my_handles_sync();
        let other = chat.participants.iter().find(|p| !mine.contains(p)).or_else(|| chat.participants.first());
        match other {
            Some(h) => Ok(format!("iMessage;-;{}", bb_address(h))),
            None => Err(EngineError::Invalid("no recipient in this conversation".into())),
        }
    }

    // ---- the live WebSocket ------------------------------------------------

    fn spawn_socket(&self) {
        let url = self.url.clone();
        let password = self.password.clone();
        let tx = self.events.clone();
        let my = self.my.lock().unwrap().clone();
        tokio::spawn(async move {
            let mut backoff = 1u64;
            loop {
                match run_socket(&url, &password, &tx, &my).await {
                    Ok(()) => backoff = 1,
                    Err(e) => log::debug!("BlueBubbles socket ended: {e}"),
                }
                tokio::time::sleep(Duration::from_secs(backoff)).await;
                backoff = (backoff * 2).min(30);
            }
        });
    }
}

/// Map a plain handle to the address form BlueBubbles expects in a chat GUID.
fn bb_address(handle: &str) -> String {
    handle.to_string()
}

/// Turn a BlueBubbles associated-message type into a tapback name and whether
/// it was added or removed. Accepts the numeric codes (2000–2005 add,
/// 3000–3005 remove) and plain names (with a leading `-` to remove).
fn reaction_from_type(t: &Value) -> Option<(String, bool)> {
    if let Some(n) = t.as_i64() {
        let (base, added) = if n >= 3000 { (n - 3000, false) } else if n >= 2000 { (n - 2000, true) } else { return None };
        return TAPBACK_NAMES.get(base as usize).map(|name| (name.to_string(), added));
    }
    let s = t.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<i64>() {
        return reaction_from_type(&Value::from(n));
    }
    let removed = s.starts_with('-');
    let name = s.trim_start_matches('-').to_string();
    Some((name, !removed))
}

/// The target of an associated message: BlueBubbles prefixes it with a part,
/// e.g. `p:0/<guid>`.
fn reaction_target(assoc: &str) -> String {
    assoc.rsplit('/').next().unwrap_or(assoc).to_string()
}

async fn run_socket(url: &str, password: &str, tx: &broadcast::Sender<Event>, my: &[String]) -> anyhow::Result<()> {
    use tokio_tungstenite::tungstenite::Message as Ws;
    let ws_url = {
        let scheme = if url.starts_with("https") { "wss" } else { "ws" };
        let host = url.splitn(2, "://").nth(1).unwrap_or(url);
        format!("{scheme}://{host}/socket.io/?guid={password}&EIO=4&transport=websocket")
    };
    let (mut socket, _) = tokio_tungstenite::connect_async(&ws_url).await?;
    // Engine.IO: open the default namespace.
    socket.send(Ws::Text("40".into())).await?;
    log::info!("BlueBubbles live connection open");
    while let Some(frame) = socket.next().await {
        let frame = frame?;
        let text = match frame {
            Ws::Text(t) => t,
            Ws::Ping(p) => {
                socket.send(Ws::Pong(p)).await?;
                continue;
            }
            Ws::Close(_) => break,
            _ => continue,
        };
        if text == "2" {
            // Engine.IO ping -> pong.
            socket.send(Ws::Text("3".into())).await?;
            continue;
        }
        if let Some(rest) = text.strip_prefix("42") {
            // A Socket.IO event: ["name", payload].
            if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(rest) {
                let name = arr.first().and_then(Value::as_str).unwrap_or("");
                let payload = arr.get(1).cloned().unwrap_or(Value::Null);
                dispatch_event(name, payload, tx, my);
            }
        }
    }
    Ok(())
}

fn dispatch_event(name: &str, payload: Value, tx: &broadcast::Sender<Event>, my: &[String]) {
    match name {
        "new-message" | "updated-message" => {
            if let Ok(msg) = serde_json::from_value::<BbMessage>(payload) {
                for event in message_to_events(&msg, my, "live") {
                    let _ = tx.send(event);
                }
            }
        }
        "typing-indicator" => {
            let chat_guid = payload.get("guid").and_then(Value::as_str).unwrap_or_default();
            let display = payload.get("display").and_then(Value::as_bool).unwrap_or(false);
            let other = guid_other_handle(chat_guid);
            let chat = ChatRef { participants: other.clone().into_iter().collect(), group_id: group_id_from_guid(chat_guid), name: None };
            let _ = tx.send(Event::Typing { chat, sender: other.unwrap_or_default(), typing: display });
        }
        _ => {} // participant/group/read-status changes: not surfaced yet
    }
}

/// The other party's handle encoded in a one-to-one chat GUID
/// (`iMessage;-;+15551234567`), or `None` for a group.
fn guid_other_handle(guid: &str) -> Option<String> {
    let mut parts = guid.split(';');
    let _service = parts.next();
    let kind = parts.next();
    let rest = parts.next()?;
    if kind == Some("-") {
        normalize_handle(rest).ok().or_else(|| Some(rest.to_string()))
    } else {
        None
    }
}

fn group_id_from_guid(guid: &str) -> Option<String> {
    if guid.contains(";+;") {
        Some(guid.to_string())
    } else {
        None
    }
}

/// Build a `ChatRef` from a BlueBubbles message's embedded chat, or from its
/// handle if no chat is attached (a one-to-one message).
fn chat_ref_of(msg: &BbMessage) -> ChatRef {
    if let Some(chat) = msg.chats.first() {
        return chat_ref_from_bb(chat);
    }
    let other = msg.handle.as_ref().map(|h| normalize_handle(&h.address).unwrap_or_else(|_| h.address.clone()));
    ChatRef { participants: other.into_iter().collect(), group_id: None, name: None }
}

fn chat_ref_from_bb(chat: &BbChat) -> ChatRef {
    let participants: Vec<String> = chat.participants.iter().map(|h| normalize_handle(&h.address).unwrap_or_else(|_| h.address.clone())).collect();
    let is_group = chat.guid.contains(";+;") || participants.len() > 1;
    ChatRef {
        participants,
        group_id: if is_group { Some(chat.guid.clone()) } else { None },
        name: chat.display_name.clone().filter(|n| !n.is_empty()),
    }
}

/// Turn a BlueBubbles message into the events it represents. A tapback becomes a
/// `Reaction`; an edit/unsend/read/delivery update becomes the matching event;
/// otherwise it is a `Message`.
fn message_to_events(msg: &BbMessage, my: &[String], source: &'static str) -> Vec<Event> {
    let at = msg.date_created.unwrap_or_else(now_ms);
    let chat = chat_ref_of(msg);
    let sender = if msg.is_from_me {
        my.first().cloned().unwrap_or_default()
    } else {
        msg.handle.as_ref().map(|h| normalize_handle(&h.address).unwrap_or_else(|_| h.address.clone())).unwrap_or_default()
    };

    // A tapback on another message.
    if let (Some(assoc), Some(t)) = (&msg.associated_message_guid, &msg.associated_message_type) {
        if let Some((reaction, added)) = reaction_from_type(t) {
            return vec![Event::Reaction {
                chat,
                sender,
                from_me: msg.is_from_me,
                target: reaction_target(assoc),
                reaction,
                added,
                sent_at: at,
            }];
        }
    }

    // An update to an existing message.
    if let Some(ts) = msg.date_retracted.filter(|v| *v > 0) {
        return vec![Event::Unsend { target: msg.guid.clone(), at: ts }];
    }
    if let Some(ts) = msg.date_edited.filter(|v| *v > 0) {
        return vec![Event::Edit { target: msg.guid.clone(), text: msg.text.clone().unwrap_or_default(), at: ts }];
    }

    // A plain message. For a `from_me` message the read/deliver receipts are
    // about the recipient; emit them alongside the message so an update frame
    // that only changes those is still reflected.
    let mut events = vec![Event::Message(NewMessage {
        guid: msg.guid.clone(),
        chat,
        sender,
        from_me: msg.is_from_me,
        text: msg.text.clone().unwrap_or_default(),
        subject: msg.subject.clone().filter(|s| !s.is_empty()),
        sent_at: at,
        service: "iMessage".into(),
        reply_to: msg.reply_to_guid.clone().or_else(|| msg.thread_originator_guid.clone()),
        attachments: msg.attachments.iter().map(new_attachment).collect(),
        source,
        read: msg.is_from_me || msg.date_read.unwrap_or(0) > 0,
    })];
    if let Some(ts) = msg.date_delivered.filter(|v| *v > 0) {
        events.push(Event::Delivered { guid: msg.guid.clone(), at: ts });
    }
    if let Some(ts) = msg.date_read.filter(|v| *v > 0) {
        events.push(Event::Read { guid: msg.guid.clone(), at: ts });
    }
    events
}

fn new_attachment(a: &BbAttachment) -> NewAttachment {
    NewAttachment {
        name: if a.transfer_name.is_empty() { a.guid.clone() } else { a.transfer_name.clone() },
        mime: a.mime_type.clone().unwrap_or_else(|| "application/octet-stream".into()),
        size: a.total_bytes,
        locator: Some(a.guid.clone()),
        path: None,
    }
}

#[async_trait::async_trait]
impl Engine for BlueBubblesEngine {
    async fn status(&self) -> EngineStatus {
        let (state, connected, error) = match self.server_info().await {
            Ok(private) => {
                self.private_api.store(private, Ordering::Relaxed);
                (State::Ready, true, None)
            }
            Err(e) => (State::Starting, false, Some(e.to_string())),
        };
        EngineStatus {
            state,
            connected,
            apple_id: self.my_handles_sync().first().cloned(),
            handles: self.my_handles_sync(),
            device: Some("BlueBubbles".into()),
            error,
        }
    }

    async fn import_hardware_key(&self, _key: &str) -> EngineResult<()> {
        Err(EngineError::Invalid("the BlueBubbles backend does not use a hardware key: the Mac holds the account".into()))
    }

    async fn login_start(&self, _apple_id: &str, _password: &str) -> EngineResult<LoginStep> {
        Err(EngineError::Invalid("sign in on the Mac, in Messages: the BlueBubbles backend uses that account".into()))
    }
    async fn login_sms(&self, _phone_id: Option<u32>) -> EngineResult<LoginStep> {
        Err(EngineError::Invalid("sign in on the Mac, in Messages".into()))
    }
    async fn login_code(&self, _code: &str) -> EngineResult<LoginStep> {
        Err(EngineError::Invalid("sign in on the Mac, in Messages".into()))
    }
    async fn logout(&self) -> EngineResult<()> {
        Err(EngineError::Invalid("sign out on the Mac, in Messages".into()))
    }

    async fn my_handles(&self) -> Vec<String> {
        self.my_handles_sync()
    }

    async fn send(&self, chat: &ChatRef, out: Outgoing) -> EngineResult<Sent> {
        let chat_guid = self.chat_guid(chat)?;
        match out {
            Outgoing::Text { text, subject, reply_to, files, effect } => {
                if text.trim().is_empty() && files.is_empty() {
                    return Err(EngineError::Invalid("nothing to send: give some text or a file".into()));
                }
                let mut attachments = vec![];
                let mut last_guid = None;
                let mut sent_at = now_ms();
                // One request per attachment, then the text.
                for file in &files {
                    let (guid, ts, att) = self.send_attachment(&chat_guid, file, reply_to.as_deref()).await?;
                    attachments.extend(att);
                    last_guid = Some(guid);
                    sent_at = ts;
                }
                if !text.trim().is_empty() || files.is_empty() {
                    let (guid, ts) = self.send_text(&chat_guid, &text, subject.as_deref(), reply_to.as_deref(), effect.as_deref()).await?;
                    last_guid = Some(guid);
                    sent_at = ts;
                }
                Ok(Sent {
                    guid: last_guid.unwrap_or_default(),
                    sent_at,
                    sender: self.my_handles_sync().first().cloned().unwrap_or_default(),
                    attachments,
                    chat: chat.clone(),
                })
            }
            Outgoing::React { target, reaction, remove, .. } => {
                self.need_private_api("reacting")?;
                let name = convert::reaction_from_name(&reaction).map(|_| reaction.clone()).unwrap_or(reaction);
                let body = json!({ "chatGuid": chat_guid, "selectedMessageGuid": target, "reaction": if remove { format!("-{name}") } else { name }, "partIndex": 0 });
                let msg: BbMessage = self.send_json(self.post("/message/react").json(&body)).await?;
                Ok(self.sent_of(&msg, chat))
            }
            Outgoing::Edit { target, text } => {
                self.need_private_api("editing")?;
                let body = json!({ "editedMessage": text, "backwardsCompatibilityMessage": format!("Edited to \u{201c}{text}\u{201d}"), "partIndex": 0 });
                let msg: BbMessage = self.send_json(self.post(&format!("/message/{target}/edit")).json(&body)).await?;
                Ok(self.sent_of(&msg, chat))
            }
            Outgoing::Unsend { target } => {
                self.need_private_api("unsending")?;
                let msg: BbMessage = self.send_json(self.post(&format!("/message/{target}/unsend")).json(&json!({ "partIndex": 0 }))).await?;
                Ok(self.sent_of(&msg, chat))
            }
            Outgoing::Typing(on) => {
                self.need_private_api("typing indicators")?;
                let req = if on { self.post(&format!("/chat/{chat_guid}/typing")) } else { self.http.delete(format!("{}/chat/{chat_guid}/typing", self.api)).query(&[("guid", &self.password)]) };
                let _: Value = self.send_json(req).await.unwrap_or(Value::Null);
                Ok(self.blank_sent(chat))
            }
            Outgoing::Read { .. } => {
                self.need_private_api("read receipts")?;
                let _: Value = self.send_json(self.post(&format!("/chat/{chat_guid}/read"))).await.unwrap_or(Value::Null);
                Ok(self.blank_sent(chat))
            }
            Outgoing::Rename { name } => {
                self.need_private_api("renaming a group")?;
                let _: Value = self.send_json(self.post(&format!("/chat/{chat_guid}")).json(&json!({ "displayName": name }))).await?;
                Ok(self.blank_sent(chat))
            }
        }
    }

    async fn lookup(&self, handles: &[String]) -> EngineResult<Vec<(String, bool)>> {
        #[derive(Deserialize, Default)]
        struct Resolved {
            #[serde(default)]
            service: Option<String>,
        }
        let mut out = vec![];
        for h in handles {
            let resolved: EngineResult<Resolved> = self.send_json(self.get(&format!("/handle/{}", bb_address(h)))).await;
            let available = matches!(resolved, Ok(r) if r.service.as_deref() == Some("iMessage"));
            out.push((h.clone(), available));
        }
        Ok(out)
    }

    async fn download(&self, locator: &str, dest: &Path) -> EngineResult<()> {
        let resp = self.get(&format!("/attachment/{locator}/download")).send().await.map_err(|e| EngineError::Failed(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(EngineError::Failed(format!("the BlueBubbles server returned {} downloading attachment {locator}", resp.status().as_u16())));
        }
        let bytes = resp.bytes().await.map_err(|e| EngineError::Failed(e.to_string()))?;
        std::fs::write(dest, &bytes).map_err(|e| EngineError::Failed(e.to_string()))
    }

    fn events(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    async fn cloud_trusted(&self) -> EngineResult<bool> {
        // History comes straight from the Mac's database; nothing to join.
        Ok(true)
    }
    async fn cloud_devices(&self) -> EngineResult<Vec<TrustDevice>> {
        Ok(vec![])
    }
    async fn cloud_join(&self, _device_id: &str, _passcode: &str) -> EngineResult<()> {
        Ok(())
    }

    async fn cloud_page(&self, zone: CloudZone, token: Option<Vec<u8>>) -> EngineResult<CloudPage> {
        match zone {
            CloudZone::Chats => self.history_chats(token).await,
            CloudZone::Messages => self.history_messages(token).await,
            CloudZone::Attachments => Ok(self.drain_cloud_attachments()),
        }
    }

    async fn cloud_download(&self, record: &str, dest: &Path) -> EngineResult<()> {
        self.download(record, dest).await
    }

    async fn shutdown(&self) {}
}

impl BlueBubblesEngine {
    async fn send_text(&self, chat_guid: &str, text: &str, subject: Option<&str>, reply_to: Option<&str>, effect: Option<&str>) -> EngineResult<(String, Millis)> {
        let mut body = json!({
            "chatGuid": chat_guid,
            "tempGuid": format!("temp-{}", uuid::Uuid::new_v4()),
            "method": self.method(),
            "message": text,
        });
        if let Some(s) = subject.filter(|s| !s.is_empty()) {
            body["subject"] = json!(s);
        }
        if let Some(r) = reply_to {
            body["selectedMessageGuid"] = json!(r);
            body["partIndex"] = json!(0);
        }
        if let Some(e) = effect {
            body["effectId"] = json!(e);
        }
        let msg: BbMessage = self.send_json(self.post("/message/text").json(&body)).await?;
        Ok((msg.guid, msg.date_created.unwrap_or_else(now_ms)))
    }

    async fn send_attachment(&self, chat_guid: &str, file: &Path, reply_to: Option<&str>) -> EngineResult<(String, Millis, Vec<NewAttachment>)> {
        let bytes = std::fs::read(file).map_err(|e| EngineError::Invalid(format!("cannot read {}: {e}", file.display())))?;
        let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "attachment".into());
        let mime = mime_guess::from_path(file).first_or_octet_stream().essence_str().to_string();
        let size = bytes.len() as i64;
        let part = reqwest::multipart::Part::bytes(bytes).file_name(name.clone()).mime_str(&mime).map_err(|e| EngineError::Failed(e.to_string()))?;
        let mut form = reqwest::multipart::Form::new()
            .text("chatGuid", chat_guid.to_string())
            .text("tempGuid", format!("temp-{}", uuid::Uuid::new_v4()))
            .text("name", name.clone())
            .text("method", self.method())
            .part("attachment", part);
        if let Some(r) = reply_to {
            form = form.text("selectedMessageGuid", r.to_string()).text("partIndex", "0");
        }
        let msg: BbMessage = self.send_json(self.post("/message/attachment").multipart(form)).await?;
        let atts: Vec<NewAttachment> = if msg.attachments.is_empty() {
            vec![NewAttachment { name, mime, size, locator: None, path: Some(file.to_string_lossy().into_owned()) }]
        } else {
            msg.attachments.iter().map(new_attachment).collect()
        };
        Ok((msg.guid, msg.date_created.unwrap_or_else(now_ms), atts))
    }

    fn sent_of(&self, msg: &BbMessage, chat: &ChatRef) -> Sent {
        Sent {
            guid: msg.guid.clone(),
            sent_at: msg.date_created.unwrap_or_else(now_ms),
            sender: self.my_handles_sync().first().cloned().unwrap_or_default(),
            attachments: msg.attachments.iter().map(new_attachment).collect(),
            chat: chat.clone(),
        }
    }

    fn blank_sent(&self, chat: &ChatRef) -> Sent {
        Sent { guid: String::new(), sent_at: now_ms(), sender: self.my_handles_sync().first().cloned().unwrap_or_default(), attachments: vec![], chat: chat.clone() }
    }

    /// Every chat, paged (the server caps a query at a page at a time).
    async fn chat_list(&self) -> EngineResult<Vec<BbChat>> {
        const PAGE: i64 = 1000;
        let mut all = vec![];
        let mut offset = 0i64;
        loop {
            let body = json!({ "limit": PAGE, "offset": offset, "with": ["participants"], "sort": "lastmessage" });
            let batch: Vec<BbChat> = self.send_json(self.post("/chat/query").json(&body)).await?;
            let n = batch.len() as i64;
            all.extend(batch);
            if n < PAGE {
                break;
            }
            offset += PAGE;
            if offset > 1_000_000 {
                break; // safety valve
            }
        }
        Ok(all)
    }

    /// The chats to page through for history: captured once at the start of an
    /// import and reused, so the messages zone sees a stable ordering.
    async fn history_chat_list(&self) -> EngineResult<Vec<BbChat>> {
        {
            let cached = self.cloud_chats.lock().unwrap();
            if !cached.is_empty() {
                return Ok(cached.clone());
            }
        }
        let chats = self.chat_list().await?;
        *self.cloud_chats.lock().unwrap() = chats.clone();
        Ok(chats)
    }

    /// The chats zone: all chats in the first page, then an empty page so the
    /// import loop knows the zone is drained. `token` is `None` the first time.
    async fn history_chats(&self, token: Option<Vec<u8>>) -> EngineResult<CloudPage> {
        if token.is_some() {
            return Ok(CloudPage::default());
        }
        // Start of an import: capture a fresh chat list.
        self.cloud_chats.lock().unwrap().clear();
        let chats = self.history_chat_list().await?;
        let rows: Vec<CloudChatRow> = chats
            .iter()
            .map(|c| {
                let (chat, identifier) = c.history_identifier();
                let is_group = chat.group_id.is_some();
                CloudChatRow { identifier, chat, is_group }
            })
            .collect();
        let records = rows.len();
        Ok(CloudPage { token: b"chats-done".to_vec(), chats: rows, records, ..Default::default() })
    }

    /// The messages zone: page across all chats. The token is `chat_index:offset`.
    async fn history_messages(&self, token: Option<Vec<u8>>) -> EngineResult<CloudPage> {
        const LIMIT: i64 = 200;
        let chats = self.history_chat_list().await?;
        let (chat_index, offset) = parse_token(token.as_deref());
        if (chat_index as usize) >= chats.len() {
            return Ok(CloudPage::default()); // all chats drained
        }
        let chat = &chats[chat_index as usize];
        let guid = &chat.guid;
        let messages: Vec<BbMessage> = self
            .send_json(
                self.get(&format!("/chat/{guid}/message"))
                    .query(&[("limit", LIMIT.to_string()), ("offset", offset.to_string()), ("sort", "DESC".into())])
                    .query(&[("with", "attachment,handle,message.attributedBody")]),
            )
            .await
            .unwrap_or_default();
        if messages.is_empty() {
            // This chat has no more; advance to the next one next time.
            return Ok(CloudPage { token: make_token(chat_index + 1, 0), records: 1, ..Default::default() });
        }
        let (_chat_ref, identifier) = chat.history_identifier();
        let mut rows = vec![];
        {
            let mut buffered = self.cloud_attachments.lock().unwrap();
            for m in &messages {
                for a in &m.attachments {
                    buffered.push(CloudAttachmentRow {
                        record: a.guid.clone(),
                        guid: a.guid.clone(),
                        name: if a.transfer_name.is_empty() { a.guid.clone() } else { a.transfer_name.clone() },
                        mime: a.mime_type.clone().unwrap_or_else(|| "application/octet-stream".into()),
                        size: a.total_bytes,
                    });
                }
                rows.push(cloud_message_row(m, &identifier));
            }
        }
        // Same chat at a deeper offset if it filled the page, else the next chat.
        let next = if (messages.len() as i64) < LIMIT { make_token(chat_index + 1, 0) } else { make_token(chat_index, offset + LIMIT) };
        Ok(CloudPage { token: next, messages: rows, records: messages.len(), ..Default::default() })
    }

    fn drain_cloud_attachments(&self) -> CloudPage {
        let rows = std::mem::take(&mut *self.cloud_attachments.lock().unwrap());
        let records = rows.len();
        CloudPage { token: vec![], attachments: rows, records, ..Default::default() }
    }
}

fn cloud_message_row(m: &BbMessage, chat_identifier: &str) -> CloudMessageRow {
    let reaction = match (&m.associated_message_guid, &m.associated_message_type) {
        (Some(assoc), Some(t)) => reaction_from_type(t).map(|(name, added)| (reaction_target(assoc), name, added)),
        _ => None,
    };
    CloudMessageRow {
        guid: m.guid.clone(),
        chat_identifier: chat_identifier.to_string(),
        sender: m.handle.as_ref().map(|h| normalize_handle(&h.address).unwrap_or_else(|_| h.address.clone())).unwrap_or_default(),
        from_me: m.is_from_me,
        text: m.text.clone().unwrap_or_default(),
        subject: m.subject.clone().filter(|s| !s.is_empty()),
        sent_at: m.date_created.unwrap_or(0),
        service: "iMessage".into(),
        reply_to: m.reply_to_guid.clone().or_else(|| m.thread_originator_guid.clone()),
        reaction,
        read: m.is_from_me || m.date_read.unwrap_or(0) > 0,
        attachment_guids: m.attachments.iter().map(|a| a.guid.clone()).collect(),
    }
}

fn parse_token(token: Option<&[u8]>) -> (i64, i64) {
    let Some(bytes) = token else { return (0, 0) };
    let s = std::str::from_utf8(bytes).unwrap_or("0:0");
    let mut parts = s.splitn(2, ':');
    let a = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let b = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    (a, b)
}

fn make_token(chat_index: i64, offset: i64) -> Vec<u8> {
    format!("{chat_index}:{offset}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tapback_codes_map_both_ways() {
        assert_eq!(reaction_from_type(&json!(2000)), Some(("love".into(), true)));
        assert_eq!(reaction_from_type(&json!(2005)), Some(("question".into(), true)));
        assert_eq!(reaction_from_type(&json!(3002)), Some(("dislike".into(), false)));
        assert_eq!(reaction_from_type(&json!("2001")), Some(("like".into(), true)));
        assert_eq!(reaction_from_type(&json!("love")), Some(("love".into(), true)));
        assert_eq!(reaction_from_type(&json!("-laugh")), Some(("laugh".into(), false)));
        assert_eq!(reaction_from_type(&json!(1999)), None);
    }

    #[test]
    fn reaction_target_strips_part_prefix() {
        assert_eq!(reaction_target("p:0/ABC-123"), "ABC-123");
        assert_eq!(reaction_target("ABC-123"), "ABC-123");
    }

    #[test]
    fn dm_guid_yields_the_other_handle() {
        assert_eq!(guid_other_handle("iMessage;-;+15551234567"), Some("+15551234567".to_string()));
        assert_eq!(guid_other_handle("iMessage;+;chat123"), None);
    }

    #[test]
    fn a_plain_message_becomes_one_message_event() {
        let msg = BbMessage {
            guid: "G1".into(),
            text: Some("hello".into()),
            handle: Some(BbHandle { address: "a@x.com".into() }),
            date_created: Some(1_700_000_000_000),
            ..Default::default()
        };
        let events = message_to_events(&msg, &[], "live");
        assert_eq!(events.len(), 1);
        match &events[0] {
            Event::Message(m) => {
                assert_eq!(m.guid, "G1");
                assert_eq!(m.text, "hello");
                assert_eq!(m.sender, "a@x.com");
                assert!(!m.from_me);
            }
            _ => panic!("expected a message"),
        }
    }

    #[test]
    fn a_tapback_becomes_a_reaction() {
        let msg = BbMessage {
            guid: "R1".into(),
            handle: Some(BbHandle { address: "a@x.com".into(), ..Default::default() }),
            associated_message_guid: Some("p:0/TARGET".into()),
            associated_message_type: Some(json!(2000)),
            date_created: Some(1_700_000_000_000),
            ..Default::default()
        };
        match &message_to_events(&msg, &[], "live")[0] {
            Event::Reaction { target, reaction, added, .. } => {
                assert_eq!(target, "TARGET");
                assert_eq!(reaction, "love");
                assert!(*added);
            }
            _ => panic!("expected a reaction"),
        }
    }

    #[test]
    fn a_retracted_message_becomes_an_unsend() {
        let msg = BbMessage { guid: "U1".into(), date_retracted: Some(1_700_000_001_000), ..Default::default() };
        assert!(matches!(&message_to_events(&msg, &[], "live")[0], Event::Unsend { target, .. } if target == "U1"));
    }

    #[test]
    fn group_chat_ref_carries_the_server_guid() {
        let chat = BbChat {
            guid: "iMessage;+;chat99".into(),
            display_name: Some("Friends".into()),
            participants: vec![BbHandle { address: "a@x.com".into(), ..Default::default() }, BbHandle { address: "+15551112222".into(), ..Default::default() }],
            ..Default::default()
        };
        let r = chat_ref_from_bb(&chat);
        assert_eq!(r.group_id.as_deref(), Some("iMessage;+;chat99"));
        assert_eq!(r.name.as_deref(), Some("Friends"));
        assert_eq!(r.participants.len(), 2);
    }

    #[test]
    fn history_token_round_trips() {
        assert_eq!(parse_token(Some(b"3:400")), (3, 400));
        assert_eq!(parse_token(None), (0, 0));
        assert_eq!(make_token(3, 400), b"3:400".to_vec());
    }

    // A stand-in BlueBubbles server, to check the HTTP contract (auth query
    // parameter, response envelope, send path) without a Mac.
    async fn fake_server() -> std::net::SocketAddr {
        use axum::extract::{Path as AxPath, RawQuery};
        use axum::routing::{get, post};
        use axum::{Json, Router};

        fn authed(q: &Option<String>) -> bool {
            q.as_deref().map(|s| s.split('&').any(|p| p == "guid=secret")).unwrap_or(false)
        }
        let app = Router::new()
            .route("/api/v1/server/info", get(|RawQuery(q): RawQuery| async move {
                if !authed(&q) { return (axum::http::StatusCode::UNAUTHORIZED, Json(json!({"status": 401, "message": "bad password"}))); }
                (axum::http::StatusCode::OK, Json(json!({"status": 200, "data": {"private_api": true}})))
            }))
            .route("/api/v1/message/text", post(|RawQuery(q): RawQuery, Json(body): Json<Value>| async move {
                if !authed(&q) { return Json(json!({"status": 401, "message": "bad password"})); }
                Json(json!({"status": 200, "data": {"guid": "SENT-1", "text": body["message"], "dateCreated": 1_700_000_000_000i64}}))
            }))
            .route("/api/v1/handle/:addr", get(|AxPath(addr): AxPath<String>| async move {
                Json(json!({"status": 200, "data": {"address": addr, "service": "iMessage"}}))
            }))
            .route("/api/v1/chat/query", post(|RawQuery(q): RawQuery, Json(body): Json<Value>| async move {
                if !authed(&q) { return Json(json!({"status": 401})); }
                let offset = body.get("offset").and_then(Value::as_i64).unwrap_or(0);
                // One chat on the first page, then none, so paging terminates.
                let data = if offset == 0 { json!([{"guid": "chatA", "chatIdentifier": "+15551234567", "participants": [{"address": "+15551234567"}]}]) } else { json!([]) };
                Json(json!({"status": 200, "data": data, "metadata": {"total": 1}}))
            }))
            .route("/api/v1/chat/:guid/message", get(|RawQuery(q): RawQuery| async move {
                if !authed(&q) { return Json(json!({"status": 401})); }
                let offset: i64 = q.as_deref().unwrap_or("").split('&').find_map(|p| p.strip_prefix("offset=")).and_then(|v| v.parse().ok()).unwrap_or(0);
                // One message on the first page of the chat, then none.
                let data = if offset == 0 { json!([{"guid": "HIST-1", "text": "an old message", "isFromMe": false, "dateCreated": 1_600_000_000_000i64, "handle": {"address": "+15551234567"}}]) } else { json!([]) };
                Json(json!({"status": 200, "data": data}))
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    #[tokio::test]
    async fn talks_to_a_bluebubbles_server() {
        let addr = fake_server().await;
        let engine = BlueBubblesEngine::start(Settings { url: format!("http://{addr}"), password: "secret".into() }).await.unwrap();

        let status = engine.status().await;
        assert_eq!(status.state, State::Ready);
        assert!(status.connected);
        assert!(engine.private_api.load(Ordering::Relaxed), "the server reported the private API is on");

        let chat = ChatRef { participants: vec!["+15551234567".into()], group_id: None, name: None };
        let sent = engine.send(&chat, Outgoing::Text { text: "hi there".into(), subject: None, reply_to: None, files: vec![], effect: None }).await.unwrap();
        assert_eq!(sent.guid, "SENT-1");
        assert_eq!(sent.sent_at, 1_700_000_000_000);

        let avail = engine.lookup(&["+15551234567".into()]).await.unwrap();
        assert_eq!(avail, vec![("+15551234567".to_string(), true)]);
    }

    #[tokio::test]
    async fn history_import_pages_and_terminates() {
        let addr = fake_server().await;
        let engine = BlueBubblesEngine::start(Settings { url: format!("http://{addr}"), password: "secret".into() }).await.unwrap();

        // Chats zone: one page of chats, then a drained (empty) page.
        let first = engine.cloud_page(CloudZone::Chats, None).await.unwrap();
        assert_eq!(first.chats.len(), 1);
        assert!(first.records > 0);
        let again = engine.cloud_page(CloudZone::Chats, Some(first.token.clone())).await.unwrap();
        assert_eq!(again.records, 0, "the chats zone must report drained on the second call");

        // Messages zone: walk the tokens until a drained page, as the importer does.
        let mut token = None;
        let mut collected = 0;
        for _ in 0..50 {
            let page = engine.cloud_page(CloudZone::Messages, token.clone()).await.unwrap();
            collected += page.messages.len();
            if page.records == 0 {
                token = None;
                break;
            }
            token = Some(page.token);
        }
        assert!(token.is_none(), "the messages zone must terminate");
        assert_eq!(collected, 1, "the one historical message is imported exactly once");
    }

    #[tokio::test]
    async fn a_wrong_password_is_a_clear_error() {
        let addr = fake_server().await;
        let engine = BlueBubblesEngine::start(Settings { url: format!("http://{addr}"), password: "wrong".into() }).await.unwrap();
        let status = engine.status().await;
        assert_eq!(status.state, State::Starting, "an unauthenticated server is not Ready");
        let err = engine.status().await.error.unwrap();
        assert!(err.contains("password"), "the error names the password: {err}");
    }
}
