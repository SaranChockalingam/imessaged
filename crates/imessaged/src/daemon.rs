//! The daemon's core: one engine, one archive, and the API every front end
//! (CLI over the Unix socket, MCP over stdio or HTTP) calls.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::broadcast;

use crate::engine::*;
use crate::model::*;
use crate::store::{MessageQuery, Store};

#[derive(Debug, Clone, Serialize)]
pub struct ApiError {
    /// `not_ready`, `invalid`, `not_found` or `failed`.
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn invalid(m: impl Into<String>) -> ApiError {
        ApiError { code: "invalid", message: m.into() }
    }
    pub fn not_found(m: impl Into<String>) -> ApiError {
        ApiError { code: "not_found", message: m.into() }
    }
    pub fn failed(m: impl std::fmt::Display) -> ApiError {
        ApiError { code: "failed", message: m.to_string() }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<EngineError> for ApiError {
    fn from(e: EngineError) -> ApiError {
        match e {
            EngineError::NotReady(m) => ApiError { code: "not_ready", message: m },
            EngineError::Invalid(m) => ApiError { code: "invalid", message: m },
            EngineError::Failed(m) => ApiError { code: "failed", message: m },
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> ApiError {
        ApiError::failed(format!("archive error: {e:#}"))
    }
}

pub type ApiResult = Result<Value, ApiError>;

/// Something that answers API calls: the daemon itself, or a client
/// connected to one.
#[async_trait::async_trait]
pub trait Api: Send + Sync {
    async fn call(&self, method: &str, params: Value) -> ApiResult;
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ImportStatus {
    pub running: bool,
    /// `chats`, `messages`, `attachments` or `done`.
    pub phase: String,
    pub chats: usize,
    pub messages: usize,
    pub attachments: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub struct Daemon {
    pub engine: Arc<dyn Engine>,
    pub store: Arc<Store>,
    pub data_dir: PathBuf,
    /// Attachments up to this size are fetched as they arrive. Zero: never.
    pub auto_download_max: u64,
    /// Fires with the `seq` of each message added to the archive.
    arrivals: broadcast::Sender<i64>,
    /// Things that happen but are not archived, such as typing.
    live: broadcast::Sender<Value>,
    import: Mutex<ImportStatus>,
}

fn iso(ms: Millis) -> String {
    chrono::DateTime::from_timestamp_millis(ms).map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)).unwrap_or_default()
}

/// A time given as Unix milliseconds, an RFC 3339 timestamp or a plain date.
pub fn parse_time(v: &Value, name: &str) -> Result<Option<Millis>, ApiError> {
    match v {
        Value::Null => Ok(None),
        Value::Number(n) => n.as_i64().map(Some).ok_or_else(|| ApiError::invalid(format!("{name} is not a whole number of milliseconds"))),
        Value::String(s) if s.trim().is_empty() => Ok(None),
        Value::String(s) => {
            let s = s.trim();
            if let Ok(n) = s.parse::<i64>() {
                return Ok(Some(n));
            }
            if let Ok(d) = chrono::DateTime::parse_from_rfc3339(s) {
                return Ok(Some(d.timestamp_millis()));
            }
            if let Ok(d) = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d") {
                return Ok(d.and_hms_opt(0, 0, 0).map(|t| t.and_utc().timestamp_millis()));
            }
            Err(ApiError::invalid(format!("{name} {s:?} is not a time: use 2025-01-31, 2025-01-31T18:00:00Z or Unix milliseconds")))
        }
        _ => Err(ApiError::invalid(format!("{name} is not a time"))),
    }
}

fn message_json(m: &Message) -> Value {
    let mut v = serde_json::to_value(m).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.insert("time".into(), json!(iso(m.sent_at)));
    }
    v
}

fn chat_json(c: &Chat) -> Value {
    let mut v = serde_json::to_value(c).unwrap_or(Value::Null);
    if let (Some(o), Some(at)) = (v.as_object_mut(), c.last_message_at) {
        o.insert("last_message_time".into(), json!(iso(at)));
    }
    v
}

fn str_param<'a>(p: &'a Value, name: &str) -> Result<&'a str, ApiError> {
    p.get(name).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| ApiError::invalid(format!("missing {name}")))
}

fn opt_str(p: &Value, name: &str) -> Option<String> {
    p.get(name).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

fn opt_usize(p: &Value, name: &str, default: usize, max: usize) -> Result<usize, ApiError> {
    match p.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v.as_u64().map(|n| (n as usize).clamp(1, max)).ok_or_else(|| ApiError::invalid(format!("{name} is not a positive whole number"))),
    }
}

/// `to` as a list: accepts one string or an array of strings.
fn string_list(p: &Value, name: &str) -> Result<Vec<String>, ApiError> {
    match p.get(name) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::String(s)) => Ok(s.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()),
        Some(Value::Array(a)) => a.iter().map(|v| v.as_str().map(|s| s.trim().to_string()).ok_or_else(|| ApiError::invalid(format!("{name} must be a list of strings")))).collect(),
        Some(_) => Err(ApiError::invalid(format!("{name} must be a string or a list of strings"))),
    }
}

fn safe_name(name: &str) -> String {
    let cleaned: String = name.chars().map(|c| if c.is_alphanumeric() || "._- ".contains(c) { c } else { '_' }).collect();
    let cleaned = cleaned.trim_matches(|c| c == '.' || c == ' ').to_string();
    if cleaned.is_empty() { "attachment".into() } else { cleaned.chars().take(120).collect() }
}

impl Daemon {
    pub fn new(engine: Arc<dyn Engine>, store: Arc<Store>, data_dir: PathBuf, auto_download_max: u64) -> Arc<Daemon> {
        Arc::new(Daemon { engine, store, data_dir, auto_download_max, arrivals: broadcast::channel(1024).0, live: broadcast::channel(256).0, import: Mutex::new(ImportStatus::default()) })
    }

    /// Apply engine events to the archive until the engine goes away.
    pub fn spawn_event_pump(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let me = self.clone();
        let mut events = self.engine.events();
        tokio::spawn(async move {
            loop {
                match events.recv().await {
                    Ok(event) => {
                        if let Err(e) = me.apply(event).await {
                            log::error!("could not archive an event: {}", e.message);
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => log::warn!("the archive fell behind; {n} events were dropped"),
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        })
    }

    pub async fn apply(self: &Arc<Self>, event: Event) -> Result<(), ApiError> {
        let mine = self.engine.my_handles().await;
        match event {
            Event::Message(m) => {
                let chat = m.chat.chat_id(&mine);
                if let Some(seq) = self.store.insert_message(&chat, &m)? {
                    let _ = self.arrivals.send(seq);
                    self.spawn_auto_download(&m.guid);
                }
            }
            Event::Reaction { chat, sender, from_me, target, reaction, added, sent_at } => {
                self.store.set_reaction(&target, &sender, from_me, &reaction, added, sent_at)?;
                let _ = self.live.send(json!({"event": "reaction", "chat": chat.chat_id(&mine), "message": target, "sender": sender, "reaction": reaction, "added": added}));
            }
            Event::Edit { target, text, at } => {
                self.store.edit_message(&target, &text, at)?;
            }
            Event::Unsend { target, at } => {
                self.store.unsend_message(&target, at)?;
            }
            Event::Delivered { guid, at } => self.store.set_delivered(&guid, at)?,
            Event::Read { guid, at } => self.store.set_read(&guid, at)?,
            Event::ReadByMe { guid } => {
                if let Some((chat, at)) = self.store.message_place(&guid)? {
                    self.store.mark_read(&chat, at)?;
                }
            }
            Event::Rename { chat, name } => {
                let id = chat.chat_id(&mine);
                self.store.ensure_chat(&id, &chat)?;
                self.store.rename_chat(&id, &name)?;
            }
            Event::Participants { chat, participants } => {
                let id = chat.chat_id(&mine);
                self.store.ensure_chat(&id, &chat)?;
                self.store.set_participants(&id, &participants)?;
            }
            Event::Typing { chat, sender, typing } => {
                let _ = self.live.send(json!({"event": "typing", "chat": chat.chat_id(&mine), "sender": sender, "typing": typing}));
            }
            Event::SendFailed { guid, reason } => {
                log::warn!("message {guid} was not delivered: {reason}");
                self.store.set_error(&guid, &reason)?;
                let _ = self.live.send(json!({"event": "send_failed", "message": guid, "reason": reason}));
            }
        }
        Ok(())
    }

    fn attachment_path(&self, message: &str, id: i64, name: &str) -> PathBuf {
        self.data_dir.join("attachments").join(safe_name(message)).join(format!("{id}-{}", safe_name(name)))
    }

    /// Make sure attachment `id` is on disk; returns where.
    pub async fn fetch_attachment(&self, id: i64) -> Result<String, ApiError> {
        let (message, name, _mime, locator, path) = self.store.attachment(id)?.ok_or_else(|| ApiError::not_found(format!("no attachment {id}")))?;
        if let Some(path) = path.filter(|p| Path::new(p).exists()) {
            return Ok(path);
        }
        let locator = locator.ok_or_else(|| ApiError::failed("this attachment can no longer be downloaded"))?;
        let dest = self.attachment_path(&message, id, &name);
        if let Some(dir) = dest.parent() {
            std::fs::create_dir_all(dir).map_err(ApiError::failed)?;
        }
        self.engine.download(&locator, &dest).await?;
        let path = dest.to_string_lossy().into_owned();
        self.store.set_attachment_path(id, &path)?;
        Ok(path)
    }

    fn spawn_auto_download(self: &Arc<Self>, guid: &str) {
        if self.auto_download_max == 0 {
            return;
        }
        let Ok(Some(m)) = self.store.message(guid) else { return };
        for a in m.attachments {
            if a.path.is_some() || a.size as u64 > self.auto_download_max {
                continue;
            }
            let me = self.clone();
            tokio::spawn(async move {
                if let Err(e) = me.fetch_attachment(a.id).await {
                    log::warn!("could not download attachment {} ({}): {}", a.id, a.name, e.message);
                }
            });
        }
    }

    /// Whether `path` is one of the daemon's own files: its keys, sign-in
    /// state, token or archive. Those must never leave as an attachment,
    /// whoever asks: an agent that can send files could otherwise be talked
    /// into sending the account itself.
    fn is_own_state(&self, path: &Path) -> bool {
        let (Ok(path), Ok(root)) = (path.canonicalize(), self.data_dir.canonicalize()) else { return false };
        let Ok(inside) = path.strip_prefix(&root) else { return false };
        let Some(first) = inside.components().next().map(|c| c.as_os_str().to_string_lossy().into_owned()) else { return true };
        // Under the data directory, only these are for sharing.
        !matches!(first.as_str(), "attachments" | "outbox" | "files")
    }

    /// Work out which conversation a request means. `chat` names one in the
    /// archive (or a single handle); `to` lists handles.
    async fn resolve_chat(&self, p: &Value) -> Result<ChatRef, ApiError> {
        let mine = self.engine.my_handles().await;
        let me = mine.first().cloned();
        let mut to = string_list(p, "to")?;
        if let Some(chat) = opt_str(p, "chat") {
            if let Some(found) = self.store.chat_ref(&chat)? {
                return Ok(found);
            }
            if chat.starts_with("group:") {
                return Err(ApiError::not_found(format!("no chat {chat}: list chats to see the ones in the archive")));
            }
            to.push(chat);
        }
        if to.is_empty() {
            return Err(ApiError::invalid("say who the message is for: a chat id, or one or more phone numbers or email addresses"));
        }
        let mut handles: Vec<String> = vec![];
        for t in &to {
            // A chat id passed in `to` works too.
            if t.starts_with("group:") {
                if to.len() > 1 {
                    return Err(ApiError::invalid("a group chat id cannot be combined with other recipients"));
                }
                return self.store.chat_ref(t)?.ok_or_else(|| ApiError::not_found(format!("no chat {t}")));
            }
            let h = normalize_handle(t).map_err(ApiError::invalid)?;
            if !handles.contains(&h) {
                handles.push(h);
            }
        }
        if handles.len() == 1 {
            if let Some(found) = self.store.chat_ref(&handles[0])? {
                return Ok(found);
            }
        }
        let mut participants = handles;
        if let Some(me) = me {
            if !participants.contains(&me) && !participants.iter().any(|p| mine.contains(p)) {
                participants.push(me);
            }
        }
        if participants.len() > 2 {
            if let Some(id) = self.store.find_group(&participants)? {
                if let Some(found) = self.store.chat_ref(&id)? {
                    return Ok(found);
                }
            }
        }
        Ok(ChatRef { participants, group_id: None, name: None })
    }

    /// The chat id a request names, for reading.
    fn chat_id_param(&self, p: &Value) -> Result<String, ApiError> {
        let chat = str_param(p, "chat")?;
        if self.store.chat(chat)?.is_some() {
            return Ok(chat.to_string());
        }
        // Accept a handle typed loosely ("555 123 4567").
        if let Ok(h) = normalize_handle(chat) {
            if self.store.chat(&h)?.is_some() {
                return Ok(h);
            }
        }
        Err(ApiError::not_found(format!("no chat {chat}: list chats to see the ones in the archive")))
    }

    async fn status(&self) -> ApiResult {
        let status = self.engine.status().await;
        let (chats, messages) = self.store.counts()?;
        let mut v = serde_json::to_value(&status).map_err(ApiError::failed)?;
        let next = match status.state {
            State::NeedsHardwareKey => "Generate a hardware key on a Mac (scripts/mac-hardware-key.js) and import it: imessaged hardware-key import",
            State::NeedsLogin => "Sign in: imessaged login",
            State::NeedsCode => "Enter the six-digit code Apple sent: imessaged login --code 123456",
            State::Starting => "Connecting to Apple.",
            State::Ready => "",
        };
        let o = v.as_object_mut().expect("status is an object");
        o.insert("version".into(), json!(env!("CARGO_PKG_VERSION")));
        o.insert("chats".into(), json!(chats));
        o.insert("messages".into(), json!(messages));
        o.insert("last_seq".into(), json!(self.store.max_seq()?));
        if !next.is_empty() {
            o.insert("next_step".into(), json!(next));
        }
        Ok(v)
    }

    async fn send(self: &Arc<Self>, p: &Value) -> ApiResult {
        let chat = self.resolve_chat(p).await?;
        let text = p.get("text").and_then(Value::as_str).unwrap_or("").to_string();
        let files: Vec<PathBuf> = string_list(p, "files")?.into_iter().map(PathBuf::from).collect();
        for f in &files {
            if !f.is_file() {
                return Err(ApiError::invalid(format!("{} is not a file the daemon can read (inside Docker, put it under the data directory)", f.display())));
            }
            if self.is_own_state(f) {
                return Err(ApiError::invalid(format!("{} is part of the daemon's own state (keys, sign-in or archive) and is never sent", f.display())));
            }
        }
        let reply_to = opt_str(p, "reply_to");
        let out = Outgoing::Text { text: text.clone(), subject: opt_str(p, "subject"), reply_to: reply_to.clone(), files, effect: opt_str(p, "effect") };
        let sent = self.engine.send(&chat, out).await?;
        let mine = self.engine.my_handles().await;
        let chat_id = sent.chat.chat_id(&mine);
        let record = NewMessage {
            guid: sent.guid.clone(),
            chat: sent.chat.clone(),
            sender: sent.sender.clone(),
            from_me: true,
            text,
            subject: opt_str(p, "subject"),
            sent_at: sent.sent_at,
            service: "iMessage".into(),
            reply_to,
            attachments: sent.attachments,
            source: "sent",
            read: true,
        };
        if let Some(seq) = self.store.insert_message(&chat_id, &record)? {
            let _ = self.arrivals.send(seq);
        }
        let stored = self.store.message(&sent.guid)?.ok_or_else(|| ApiError::failed("the sent message is missing from the archive"))?;
        Ok(message_json(&stored))
    }

    /// The archived message a request targets, for reactions, edits and unsends.
    fn target(&self, p: &Value) -> Result<Message, ApiError> {
        let guid = str_param(p, "message")?;
        self.store.message(guid)?.ok_or_else(|| ApiError::not_found(format!("no message {guid} in the archive")))
    }

    async fn messages(&self, p: &Value, search: bool) -> ApiResult {
        let mut q = MessageQuery {
            limit: opt_usize(p, "limit", if search { 25 } else { 50 }, 500)?,
            since: parse_time(p.get("since").unwrap_or(&Value::Null), "since")?,
            until: parse_time(p.get("until").unwrap_or(&Value::Null), "until")?,
            before_seq: p.get("before").and_then(Value::as_i64),
            from_me: p.get("from_me").and_then(Value::as_bool),
            ..Default::default()
        };
        if search {
            q.text = Some(str_param(p, "query")?.to_string());
            if opt_str(p, "chat").is_some() {
                q.chat = Some(self.chat_id_param(p)?);
            }
        } else {
            q.chat = Some(self.chat_id_param(p)?);
        }
        if let Some(sender) = opt_str(p, "from") {
            q.sender = Some(normalize_handle(&sender).map_err(ApiError::invalid)?);
        }
        let mut list = self.store.messages(&q)?;
        if !search {
            // A conversation reads oldest first.
            list.reverse();
        }
        Ok(json!({ "messages": list.iter().map(message_json).collect::<Vec<_>>() }))
    }

    /// Return messages after `after`, waiting up to `timeout` seconds for one.
    async fn wait(&self, p: &Value) -> ApiResult {
        let after = match p.get("after").and_then(Value::as_i64) {
            Some(n) => n,
            None => self.store.max_seq()?,
        };
        let timeout = p.get("timeout").and_then(Value::as_u64).unwrap_or(30).min(300);
        let chat = match opt_str(p, "chat") {
            Some(_) => Some(self.chat_id_param(p)?),
            None => None,
        };
        let incoming_only = p.get("incoming_only").and_then(Value::as_bool).unwrap_or(true);
        let query = MessageQuery { after_seq: Some(after), chat, from_me: incoming_only.then_some(false), limit: 100, ..Default::default() };
        let mut arrivals = self.arrivals.subscribe();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout);
        loop {
            let list = self.store.messages(&query)?;
            if !list.is_empty() || tokio::time::Instant::now() >= deadline {
                let last = list.last().map(|m| m.seq).unwrap_or(after);
                return Ok(json!({ "messages": list.iter().map(message_json).collect::<Vec<_>>(), "last_seq": last }));
            }
            match tokio::time::timeout_at(deadline, arrivals.recv()).await {
                Ok(Ok(_)) | Ok(Err(broadcast::error::RecvError::Lagged(_))) | Err(_) => {}
                Ok(Err(broadcast::error::RecvError::Closed)) => return Err(ApiError::failed("the daemon is shutting down")),
            }
        }
    }

    pub fn subscribe(&self) -> (broadcast::Receiver<i64>, broadcast::Receiver<Value>) {
        (self.arrivals.subscribe(), self.live.subscribe())
    }

    pub fn message_by_seq(&self, seq: i64) -> Option<Value> {
        let q = MessageQuery { after_seq: Some(seq - 1), limit: 1, ..Default::default() };
        self.store.messages(&q).ok()?.into_iter().find(|m| m.seq == seq).map(|m| message_json(&m))
    }

    // ---- iCloud history -------------------------------------------------

    fn import_update(&self, f: impl FnOnce(&mut ImportStatus)) {
        f(&mut self.import.lock().unwrap_or_else(|e| e.into_inner()));
    }

    fn import_status(&self) -> ImportStatus {
        self.import.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn start_import(self: &Arc<Self>, fresh: bool) -> Result<(), ApiError> {
        {
            let mut s = self.import.lock().unwrap_or_else(|e| e.into_inner());
            if s.running {
                return Err(ApiError::invalid("an import is already running: see `imessaged icloud status`"));
            }
            *s = ImportStatus { running: true, phase: "chats".into(), ..Default::default() };
        }
        let me = self.clone();
        tokio::spawn(async move {
            let result = me.run_import(fresh).await;
            me.import_update(|s| {
                s.running = false;
                match result {
                    Ok(()) => s.phase = "done".into(),
                    Err(e) => s.error = Some(e.message),
                }
            });
        });
        Ok(())
    }

    /// Page through one iCloud zone. The continuation token is saved after
    /// every page, so an interrupted import resumes and a later one only
    /// fetches what changed.
    async fn import_zone(self: &Arc<Self>, zone: CloudZone, fresh: bool) -> Result<(), ApiError> {
        let key = format!("icloud.token.{zone:?}").to_lowercase();
        if fresh {
            self.store.kv_delete(&key)?;
        }
        let mine = self.engine.my_handles().await;
        let mut token = self.store.kv_get(&key)?;
        // A zone ends with an empty page; the cap only stops a runaway loop.
        for _ in 0..100_000 {
            let page = self.engine.cloud_page(zone, token.clone()).await?;
            for row in &page.chats {
                let id = if row.is_group {
                    format!("group:{}", row.chat.group_id.as_deref().unwrap_or(&row.identifier).to_lowercase())
                } else {
                    normalize_handle(&row.identifier).unwrap_or_else(|_| row.identifier.clone())
                };
                self.store.ensure_chat(&id, &row.chat)?;
                self.store.cloud_chat_set(&row.identifier, &id)?;
                self.import_update(|s| s.chats += 1);
            }
            for row in &page.messages {
                if let Some((target, reaction, added)) = &row.reaction {
                    self.store.set_reaction(target, &row.sender, row.from_me, reaction, *added, row.sent_at)?;
                    continue;
                }
                let chat_id = match self.store.cloud_chat(&row.chat_identifier)? {
                    Some(id) => id,
                    // A message whose chat record was not in iCloud: a handle
                    // names a one-to-one chat, anything else a group.
                    None => normalize_handle(&row.chat_identifier).unwrap_or_else(|_| format!("group:{}", row.chat_identifier.to_lowercase())),
                };
                let mut participants = vec![];
                if !chat_id.starts_with("group:") {
                    participants.push(chat_id.clone());
                }
                if let Some(me) = mine.first() {
                    participants.push(me.clone());
                }
                let record = NewMessage {
                    guid: row.guid.clone(),
                    chat: ChatRef { participants, group_id: None, name: None },
                    sender: row.sender.clone(),
                    from_me: row.from_me,
                    text: row.text.clone(),
                    subject: row.subject.clone(),
                    sent_at: row.sent_at,
                    service: row.service.clone(),
                    reply_to: row.reply_to.clone(),
                    attachments: vec![],
                    source: "icloud",
                    read: row.read || row.from_me,
                };
                if self.store.insert_message(&chat_id, &record)?.is_some() {
                    self.import_update(|s| s.messages += 1);
                }
                for (idx, guid) in row.attachment_guids.iter().enumerate() {
                    self.store.cloud_ref_set(guid, &row.guid, idx)?;
                }
            }
            for row in &page.attachments {
                self.store.cloud_attachment_set(&row.guid, &row.record, &row.name, &row.mime, row.size)?;
            }
            let drained = page.records == 0 || token.as_deref() == Some(&page.token[..]);
            if !page.token.is_empty() {
                self.store.kv_set(&key, &page.token)?;
                token = Some(page.token);
            }
            if drained {
                break;
            }
        }
        Ok(())
    }

    async fn run_import(self: &Arc<Self>, fresh: bool) -> Result<(), ApiError> {
        if !self.engine.cloud_trusted().await? {
            return Err(ApiError {
                code: "not_ready",
                message: "this device cannot read Messages in iCloud yet: run `imessaged icloud join` first".into(),
            });
        }
        for (zone, phase) in [(CloudZone::Chats, "chats"), (CloudZone::Messages, "messages"), (CloudZone::Attachments, "attachments")] {
            self.import_update(|s| s.phase = phase.into());
            self.import_zone(zone, fresh).await?;
        }
        let linked = self.store.cloud_link_attachments()?;
        self.import_update(|s| s.attachments += linked);
        Ok(())
    }

    async fn dispatch(self: &Arc<Self>, method: &str, p: Value) -> ApiResult {
        match method {
            "status" => self.status().await,

            "hardware_key.import" => {
                self.engine.import_hardware_key(str_param(&p, "key")?).await?;
                self.status().await
            }
            "login.start" => {
                let step = self.engine.login_start(str_param(&p, "apple_id")?, p.get("password").and_then(Value::as_str).unwrap_or("")).await?;
                Ok(serde_json::to_value(step).map_err(ApiError::failed)?)
            }
            "login.sms" => {
                let step = self.engine.login_sms(p.get("phone_id").and_then(Value::as_u64).map(|n| n as u32)).await?;
                Ok(serde_json::to_value(step).map_err(ApiError::failed)?)
            }
            "login.code" => {
                let step = self.engine.login_code(str_param(&p, "code")?).await?;
                Ok(serde_json::to_value(step).map_err(ApiError::failed)?)
            }
            "logout" => {
                self.engine.logout().await?;
                self.status().await
            }

            "chats.list" => {
                let limit = opt_usize(&p, "limit", 50, 500)?;
                let offset = p.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let chats = self.store.chats(opt_str(&p, "query").as_deref(), limit, offset)?;
                Ok(json!({ "chats": chats.iter().map(chat_json).collect::<Vec<_>>() }))
            }
            "messages.list" => self.messages(&p, false).await,
            "messages.search" => self.messages(&p, true).await,
            "messages.get" => {
                let guid = str_param(&p, "message")?;
                self.store.message(guid)?.map(|m| message_json(&m)).ok_or_else(|| ApiError::not_found(format!("no message {guid} in the archive")))
            }
            "messages.wait" => self.wait(&p).await,

            "send" => self.send(&p).await,
            "react" => {
                let target = self.target(&p)?;
                let reaction = str_param(&p, "reaction")?.to_string();
                let remove = p.get("remove").and_then(Value::as_bool).unwrap_or(false);
                let chat = self.store.chat_ref(&target.chat)?.ok_or_else(|| ApiError::not_found("the message's chat is missing from the archive"))?;
                let out = Outgoing::React { target: target.guid.clone(), target_text: target.text.clone(), reaction: reaction.clone(), remove };
                let sent = self.engine.send(&chat, out).await?;
                // Store it under the name the engine would report it as.
                let name = convert::reaction_name(&convert::reaction_from_name(&reaction)?).unwrap_or(reaction);
                self.store.set_reaction(&target.guid, &sent.sender, true, &name, !remove, sent.sent_at)?;
                Ok(message_json(&self.target(&p)?))
            }
            "edit" => {
                let target = self.target(&p)?;
                if !target.from_me {
                    return Err(ApiError::invalid("only your own messages can be edited"));
                }
                let text = str_param(&p, "text")?.to_string();
                let chat = self.store.chat_ref(&target.chat)?.ok_or_else(|| ApiError::not_found("the message's chat is missing from the archive"))?;
                let sent = self.engine.send(&chat, Outgoing::Edit { target: target.guid.clone(), text: text.clone() }).await?;
                self.store.edit_message(&target.guid, &text, sent.sent_at)?;
                Ok(message_json(&self.target(&p)?))
            }
            "unsend" => {
                let target = self.target(&p)?;
                if !target.from_me {
                    return Err(ApiError::invalid("only your own messages can be unsent"));
                }
                let chat = self.store.chat_ref(&target.chat)?.ok_or_else(|| ApiError::not_found("the message's chat is missing from the archive"))?;
                let sent = self.engine.send(&chat, Outgoing::Unsend { target: target.guid.clone() }).await?;
                self.store.unsend_message(&target.guid, sent.sent_at)?;
                Ok(message_json(&self.target(&p)?))
            }
            "typing" => {
                let chat = self.resolve_chat(&p).await?;
                self.engine.send(&chat, Outgoing::Typing(p.get("typing").and_then(Value::as_bool).unwrap_or(true))).await?;
                Ok(json!({}))
            }
            "mark_read" => {
                let id = self.chat_id_param(&p)?;
                self.store.mark_read(&id, now_ms())?;
                // Telling the sender is opt-in: reading the archive should
                // not announce itself.
                let mut receipt_sent = false;
                if p.get("send_receipt").and_then(Value::as_bool).unwrap_or(false) {
                    if let (Some(last), Some(chat)) = (self.store.last_incoming(&id)?, self.store.chat_ref(&id)?) {
                        self.engine.send(&chat, Outgoing::Read { last_message: last }).await?;
                        receipt_sent = true;
                    }
                }
                Ok(json!({ "chat": id, "receipt_sent": receipt_sent }))
            }
            "rename" => {
                let id = self.chat_id_param(&p)?;
                if !id.starts_with("group:") {
                    return Err(ApiError::invalid("only group chats have a name"));
                }
                let name = str_param(&p, "name")?.to_string();
                let chat = self.store.chat_ref(&id)?.ok_or_else(|| ApiError::not_found("no such chat"))?;
                self.engine.send(&chat, Outgoing::Rename { name: name.clone() }).await?;
                self.store.rename_chat(&id, &name)?;
                Ok(json!({ "chat": id, "name": name }))
            }
            "lookup" => {
                let handles = string_list(&p, "handles")?.iter().map(|h| normalize_handle(h).map_err(ApiError::invalid)).collect::<Result<Vec<_>, _>>()?;
                if handles.is_empty() {
                    return Err(ApiError::invalid("give at least one phone number or email address"));
                }
                let found = self.engine.lookup(&handles).await?;
                Ok(json!({ "handles": found.into_iter().map(|(h, ok)| json!({"handle": h, "imessage": ok})).collect::<Vec<_>>() }))
            }
            "attachment.fetch" => {
                let id = p.get("id").and_then(Value::as_i64).ok_or_else(|| ApiError::invalid("missing id"))?;
                let path = self.fetch_attachment(id).await?;
                let (_, name, mime, _, _) = self.store.attachment(id)?.ok_or_else(|| ApiError::not_found("no such attachment"))?;
                Ok(json!({ "id": id, "name": name, "mime": mime, "path": path }))
            }

            "icloud.status" => {
                let trusted = match self.engine.cloud_trusted().await {
                    Ok(t) => json!(t),
                    Err(e) => json!({ "error": e.to_string() }),
                };
                Ok(json!({ "trusted": trusted, "import": self.import_status() }))
            }
            "icloud.devices" => Ok(json!({ "devices": self.engine.cloud_devices().await? })),
            "icloud.join" => {
                self.engine.cloud_join(str_param(&p, "device")?, p.get("passcode").and_then(Value::as_str).unwrap_or("")).await?;
                Ok(json!({ "trusted": true }))
            }
            "icloud.import" => {
                self.start_import(p.get("fresh").and_then(Value::as_bool).unwrap_or(false))?;
                Ok(json!({ "import": self.import_status() }))
            }

            other => Err(ApiError::invalid(format!("unknown method {other}"))),
        }
    }
}

#[async_trait::async_trait]
impl Api for Arc<Daemon> {
    async fn call(&self, method: &str, params: Value) -> ApiResult {
        self.dispatch(method, params).await
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::engine::mock::{MockEngine, MOCK_CODE};

    pub fn daemon_with(engine: MockEngine) -> (Arc<Daemon>, Arc<MockEngine>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let engine = Arc::new(engine);
        let d = Daemon::new(engine.clone(), Arc::new(Store::in_memory().unwrap()), dir.path().to_path_buf(), 1 << 20);
        (d, engine, dir)
    }

    fn incoming(guid: &str, from: &str, text: &str) -> Event {
        Event::Message(NewMessage {
            guid: guid.into(),
            chat: ChatRef { participants: vec![from.into(), "you@example.com".into()], group_id: None, name: None },
            sender: from.into(),
            text: text.into(),
            sent_at: now_ms(),
            service: "iMessage".into(),
            source: "live",
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn setup_walks_the_states() {
        let (d, _, _dir) = daemon_with(MockEngine::new(false));
        let state = |v: Value| v["state"].as_str().unwrap().to_string();
        assert_eq!(state(d.call("status", json!({})).await.unwrap()), "needs_hardware_key");
        let err = d.call("send", json!({"to": "a@x.com", "text": "hi"})).await.unwrap_err();
        assert_eq!(err.code, "not_ready");
        assert_eq!(state(d.call("hardware_key.import", json!({"key": "abc"})).await.unwrap()), "needs_login");
        let step = d.call("login.start", json!({"apple_id": "you@example.com", "password": "pw"})).await.unwrap();
        assert_eq!(step["step"], "needs_code");
        assert_eq!(state(d.call("status", json!({})).await.unwrap()), "needs_code");
        assert_eq!(d.call("login.code", json!({"code": "000000"})).await.unwrap_err().code, "invalid");
        assert_eq!(d.call("login.code", json!({"code": MOCK_CODE})).await.unwrap()["step"], "done");
        let status = d.call("status", json!({})).await.unwrap();
        assert_eq!(state(status.clone()), "ready");
        assert!(status.get("next_step").is_none());
    }

    #[tokio::test]
    async fn send_archives_and_reuses_the_chat() {
        let (d, _, _dir) = daemon_with(MockEngine::signed_in());
        let sent = d.call("send", json!({"to": "(555) 123-0001", "text": "hello"})).await.unwrap();
        assert_eq!(sent["chat"], "+15551230001");
        assert_eq!(sent["from_me"], true);
        assert!(sent["time"].as_str().unwrap().ends_with('Z'));
        d.call("send", json!({"chat": "+15551230001", "text": "again"})).await.unwrap();
        let chats = d.call("chats.list", json!({})).await.unwrap();
        assert_eq!(chats["chats"].as_array().unwrap().len(), 1);
        let list = d.call("messages.list", json!({"chat": "555-123-0001"})).await.unwrap();
        let texts: Vec<&str> = list["messages"].as_array().unwrap().iter().map(|m| m["text"].as_str().unwrap()).collect();
        assert_eq!(texts, ["hello", "again"], "a conversation reads oldest first");
        assert_eq!(d.call("send", json!({"text": "to nobody"})).await.unwrap_err().code, "invalid");
        assert_eq!(d.call("send", json!({"to": "not a handle", "text": "x"})).await.unwrap_err().code, "invalid");
        assert_eq!(d.call("send", json!({"to": "a@x.com", "text": " "})).await.unwrap_err().code, "invalid");
    }

    #[tokio::test]
    async fn groups_are_found_again_by_their_members() {
        let (d, _, _dir) = daemon_with(MockEngine::signed_in());
        let first = d.call("send", json!({"to": ["a@x.com", "b@x.com"], "text": "hi both"})).await.unwrap();
        let id = first["chat"].as_str().unwrap().to_string();
        assert!(id.starts_with("group:"));
        let second = d.call("send", json!({"to": "b@x.com, a@x.com", "text": "again"})).await.unwrap();
        assert_eq!(second["chat"], id, "the same members reach the same group");
        let third = d.call("send", json!({"chat": id, "text": "by id"})).await.unwrap();
        assert_eq!(third["chat"], id);
        assert_eq!(d.call("send", json!({"chat": "group:nope", "text": "x"})).await.unwrap_err().code, "not_found");
    }

    #[tokio::test]
    async fn incoming_search_react_and_read() {
        let (d, _, _dir) = daemon_with(MockEngine::signed_in());
        d.apply(incoming("IN-1", "ada@example.com", "lunch on thursday?")).await.unwrap();
        d.apply(incoming("IN-2", "+15551230002", "your parcel has shipped")).await.unwrap();
        let found = d.call("messages.search", json!({"query": "thurs"})).await.unwrap();
        assert_eq!(found["messages"][0]["guid"], "IN-1");
        let none = d.call("messages.search", json!({"query": "thurs", "from": "+1 555 123 0002"})).await.unwrap();
        assert!(none["messages"].as_array().unwrap().is_empty());

        let chats = d.call("chats.list", json!({})).await.unwrap();
        assert_eq!(chats["chats"][0]["unread"], 1);
        let reacted = d.call("react", json!({"message": "IN-1", "reaction": "like"})).await.unwrap();
        assert_eq!(reacted["reactions"][0]["reaction"], "like");
        assert_eq!(d.call("react", json!({"message": "IN-1", "reaction": "nonsense"})).await.unwrap_err().code, "invalid");
        assert_eq!(d.call("react", json!({"message": "NOPE", "reaction": "like"})).await.unwrap_err().code, "not_found");
        assert_eq!(d.call("edit", json!({"message": "IN-1", "text": "x"})).await.unwrap_err().code, "invalid", "not my message");

        let read = d.call("mark_read", json!({"chat": "ada@example.com"})).await.unwrap();
        assert_eq!(read["receipt_sent"], false);
        let chats = d.call("chats.list", json!({"query": "ada"})).await.unwrap();
        assert_eq!(chats["chats"][0]["unread"], 0);
    }

    #[tokio::test]
    async fn edit_and_unsend_my_own() {
        let (d, _, _dir) = daemon_with(MockEngine::signed_in());
        let sent = d.call("send", json!({"to": "a@x.com", "text": "tpyo"})).await.unwrap();
        let guid = sent["guid"].as_str().unwrap();
        let edited = d.call("edit", json!({"message": guid, "text": "typo"})).await.unwrap();
        assert_eq!(edited["text"], "typo");
        assert!(edited["edited_at"].is_i64());
        let unsent = d.call("unsend", json!({"message": guid})).await.unwrap();
        assert_eq!(unsent["text"], "");
        assert!(unsent["unsent_at"].is_i64());
    }

    #[tokio::test]
    async fn wait_returns_on_arrival_and_times_out_empty() {
        let (d, _, _dir) = daemon_with(MockEngine::signed_in());
        let empty = d.call("messages.wait", json!({"timeout": 0})).await.unwrap();
        assert!(empty["messages"].as_array().unwrap().is_empty());
        assert_eq!(empty["last_seq"], 0);

        let waiter = {
            let d = d.clone();
            tokio::spawn(async move { d.call("messages.wait", json!({"after": 0, "timeout": 10})).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        d.call("send", json!({"to": "a@x.com", "text": "mine does not wake an incoming-only wait"})).await.unwrap();
        d.apply(incoming("IN-9", "a@x.com", "ping")).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), waiter).await.unwrap().unwrap().unwrap();
        assert_eq!(got["messages"].as_array().unwrap().len(), 1);
        assert_eq!(got["messages"][0]["text"], "ping");
        let seq = got["last_seq"].as_i64().unwrap();
        let after = d.call("messages.wait", json!({"after": seq, "timeout": 0})).await.unwrap();
        assert!(after["messages"].as_array().unwrap().is_empty());
        assert_eq!(after["last_seq"], seq, "the cursor does not move backwards");
    }

    #[tokio::test]
    async fn attachments_download_on_demand() {
        let (d, _, _dir) = daemon_with(MockEngine::signed_in());
        let Event::Message(mut m) = incoming("IN-A", "a@x.com", "see attached") else { unreachable!() };
        m.attachments = vec![NewAttachment { name: "../../etc/pass wd.txt".into(), mime: "text/plain".into(), size: 4, locator: Some("DATA".into()), path: None }];
        let chat = m.chat.chat_id(&["you@example.com".to_string()]);
        d.store.insert_message(&chat, &m).unwrap();
        let id = d.store.message("IN-A").unwrap().unwrap().attachments[0].id;
        let got = d.call("attachment.fetch", json!({"id": id})).await.unwrap();
        let path = PathBuf::from(got["path"].as_str().unwrap());
        assert!(path.starts_with(&d.data_dir), "a hostile file name stays inside the data directory: {path:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "DATA");
        assert_eq!(d.call("attachment.fetch", json!({"id": 9999})).await.unwrap_err().code, "not_found");
    }

    #[tokio::test]
    async fn own_state_is_never_sent() {
        let (d, _, dir) = daemon_with(MockEngine::signed_in());
        std::fs::write(dir.path().join("keystore.plist"), b"keys").unwrap();
        std::fs::create_dir_all(dir.path().join("outbox")).unwrap();
        std::fs::create_dir_all(dir.path().join("anisette")).unwrap();
        std::fs::write(dir.path().join("outbox/photo.jpg"), b"jpg").unwrap();
        std::fs::write(dir.path().join("anisette/state.plist"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.path().join("keystore.plist"), dir.path().join("outbox/innocent.txt")).unwrap();
        let send = |file: &str| {
            let d = d.clone();
            let path = dir.path().join(file).to_string_lossy().into_owned();
            async move { d.call("send", json!({"to": "a@x.com", "files": [path]})).await }
        };
        for private in ["keystore.plist", "anisette/state.plist", "outbox/innocent.txt", "outbox/../keystore.plist"] {
            let err = send(private).await.unwrap_err();
            assert!(err.message.contains("never sent"), "{private}: {}", err.message);
        }
        let ok = send("outbox/photo.jpg").await.unwrap();
        assert_eq!(ok["attachments"][0]["name"], "photo.jpg");
        // Files outside the data directory are the caller's business.
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(outside.path(), b"hello").unwrap();
        d.call("send", json!({"to": "a@x.com", "files": [outside.path().to_string_lossy()]})).await.unwrap();
    }

    #[tokio::test]
    async fn icloud_import() {
        let (d, _, _dir) = daemon_with(MockEngine::signed_in());
        d.call("icloud.import", json!({})).await.unwrap();
        for _ in 0..100 {
            if !d.import_status().running { break }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(d.import_status().error.unwrap().contains("icloud join"), "importing before joining explains what to do");

        assert_eq!(d.call("icloud.devices", json!({})).await.unwrap()["devices"][0]["id"], "MOCK-DEVICE");
        assert_eq!(d.call("icloud.join", json!({"device": "MOCK-DEVICE", "passcode": "wrong"})).await.unwrap_err().code, "failed");
        d.call("icloud.join", json!({"device": "MOCK-DEVICE", "passcode": MOCK_CODE})).await.unwrap();
        d.call("icloud.import", json!({})).await.unwrap();
        for _ in 0..200 {
            if !d.import_status().running { break }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let status = d.import_status();
        assert_eq!((status.error, status.phase.as_str(), status.chats, status.messages, status.attachments), (None, "done", 2, 3, 1));

        let dm = d.call("messages.list", json!({"chat": "+15550100"})).await.unwrap();
        let dm = dm["messages"].as_array().unwrap();
        assert_eq!(dm.len(), 2);
        assert_eq!(dm[0]["reactions"][0]["reaction"], "love", "the tapback row became a reaction, not a message");
        let group = d.call("messages.list", json!({"chat": "group:aaaa-bbbb"})).await.unwrap();
        assert_eq!(group["messages"][0]["attachments"][0]["name"], "trip.jpg");
        let chats = d.call("chats.list", json!({"query": "Old friends"})).await.unwrap();
        assert_eq!(chats["chats"][0]["unread"], 0, "imported history is not unread");

        // Importing again adds nothing.
        d.call("icloud.import", json!({})).await.unwrap();
        for _ in 0..200 {
            if !d.import_status().running { break }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(d.import_status().messages, 0);
        assert_eq!(d.store.counts().unwrap().1, 3);
    }

    #[test]
    fn times() {
        assert_eq!(parse_time(&json!("2025-01-31"), "since").unwrap(), Some(1_738_281_600_000));
        assert_eq!(parse_time(&json!("2025-01-31T00:00:00Z"), "since").unwrap(), Some(1_738_281_600_000));
        assert_eq!(parse_time(&json!(5), "since").unwrap(), Some(5));
        assert_eq!(parse_time(&Value::Null, "since").unwrap(), None);
        assert!(parse_time(&json!("yesterday"), "since").is_err());
    }
}
