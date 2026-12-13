//! A stand-in engine (`IMESSAGED_MOCK=1`) for trying the CLI and MCP server,
//! and for tests, without an Apple Account. It walks the same states as the
//! real one and answers each message it is sent with an echo.

use std::path::Path;
use std::sync::Mutex;

use tokio::sync::broadcast;

use super::*;

pub const MOCK_CODE: &str = "123456";
const ME: &str = "you@example.com";

#[derive(Default)]
struct MockState {
    hardware_key: bool,
    pending: bool,
    apple_id: Option<String>,
    trusted: bool,
}

pub struct MockEngine {
    state: Mutex<MockState>,
    events: broadcast::Sender<Event>,
    echo: bool,
}

impl MockEngine {
    pub fn new(echo: bool) -> MockEngine {
        MockEngine { state: Mutex::new(MockState::default()), events: broadcast::channel(256).0, echo }
    }

    /// Ready to send, skipping setup.
    #[cfg(test)]
    pub fn signed_in() -> MockEngine {
        let e = MockEngine::new(false);
        {
            let mut s = e.state.lock().unwrap();
            s.hardware_key = true;
            s.apple_id = Some(ME.into());
        }
        e
    }

    fn ready(&self) -> EngineResult<()> {
        let s = self.state.lock().unwrap();
        if !s.hardware_key {
            return Err(EngineError::NotReady("no hardware key yet: run `imessaged hardware-key import`".into()));
        }
        if s.apple_id.is_none() {
            return Err(EngineError::NotReady("not signed in: run `imessaged login`".into()));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl Engine for MockEngine {
    async fn status(&self) -> EngineStatus {
        let s = self.state.lock().unwrap();
        let state = if !s.hardware_key {
            State::NeedsHardwareKey
        } else if s.pending {
            State::NeedsCode
        } else if s.apple_id.is_some() {
            State::Ready
        } else {
            State::NeedsLogin
        };
        EngineStatus {
            state,
            connected: s.hardware_key,
            apple_id: s.apple_id.clone(),
            handles: if s.apple_id.is_some() { vec![ME.into()] } else { vec![] },
            device: s.hardware_key.then(|| "Mock1,1".to_string()),
            error: None,
        }
    }

    async fn import_hardware_key(&self, key: &str) -> EngineResult<()> {
        if key.trim().is_empty() {
            return Err(EngineError::Invalid("the hardware key is empty".into()));
        }
        self.state.lock().unwrap().hardware_key = true;
        Ok(())
    }

    async fn login_start(&self, apple_id: &str, password: &str) -> EngineResult<LoginStep> {
        let mut s = self.state.lock().unwrap();
        if !s.hardware_key {
            return Err(EngineError::NotReady("no hardware key yet: run `imessaged hardware-key import`".into()));
        }
        if apple_id.trim().is_empty() || password.is_empty() {
            return Err(EngineError::Invalid("an Apple Account email and password are both needed".into()));
        }
        s.pending = true;
        Ok(LoginStep::NeedsCode { sent_to: "devices".into(), phones: vec![TrustedPhone { id: 1, number: "+1 (•••) •••-••67".into() }] })
    }

    async fn login_sms(&self, _phone_id: Option<u32>) -> EngineResult<LoginStep> {
        if !self.state.lock().unwrap().pending {
            return Err(EngineError::NotReady("no sign-in is waiting for a code: start with `imessaged login`".into()));
        }
        Ok(LoginStep::NeedsCode { sent_to: "sms".into(), phones: vec![] })
    }

    async fn login_code(&self, code: &str) -> EngineResult<LoginStep> {
        let mut s = self.state.lock().unwrap();
        if !s.pending {
            return Err(EngineError::NotReady("no sign-in is waiting for a code: start with `imessaged login`".into()));
        }
        if code.trim() != MOCK_CODE {
            return Err(EngineError::Invalid("Apple did not accept that code".into()));
        }
        s.pending = false;
        s.apple_id = Some(ME.into());
        Ok(LoginStep::Done)
    }

    async fn logout(&self) -> EngineResult<()> {
        let mut s = self.state.lock().unwrap();
        s.apple_id = None;
        s.pending = false;
        Ok(())
    }

    async fn my_handles(&self) -> Vec<String> {
        self.status().await.handles
    }

    async fn send(&self, chat: &ChatRef, out: Outgoing) -> EngineResult<Sent> {
        self.ready()?;
        let mut attachments = vec![];
        if let Outgoing::Text { text, files, .. } = &out {
            if text.trim().is_empty() && files.is_empty() {
                return Err(EngineError::Invalid("nothing to send: give some text or a file".into()));
            }
            for f in files {
                let meta = std::fs::metadata(f).map_err(|e| EngineError::Invalid(format!("cannot read {}: {e}", f.display())))?;
                attachments.push(NewAttachment {
                    name: f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                    mime: mime_guess::from_path(f).first_or_octet_stream().essence_str().to_string(),
                    size: meta.len() as i64,
                    locator: None,
                    path: Some(f.to_string_lossy().into_owned()),
                });
            }
        }
        if let Outgoing::React { reaction, .. } = &out {
            convert::reaction_from_name(reaction)?;
        }
        let mut chat = chat.clone();
        if !chat.participants.iter().any(|p| p == ME) {
            chat.participants.push(ME.into());
        }
        if chat.participants.len() > 2 && chat.group_id.is_none() {
            chat.group_id = Some(uuid::Uuid::new_v4().to_string());
        }
        let sent = Sent { guid: uuid::Uuid::new_v4().to_string().to_uppercase(), sent_at: now_ms(), sender: ME.into(), attachments, chat: chat.clone() };
        if let (true, Outgoing::Text { text, .. }) = (self.echo, &out) {
            if let Some(other) = chat.participants.iter().find(|p| *p != ME).cloned() {
                let reply = Event::Message(NewMessage {
                    guid: uuid::Uuid::new_v4().to_string().to_uppercase(),
                    chat,
                    sender: other,
                    from_me: false,
                    text: format!("echo: {text}"),
                    sent_at: now_ms() + 1,
                    service: "iMessage".into(),
                    source: "live",
                    ..Default::default()
                });
                let events = self.events.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    let _ = events.send(reply);
                });
            }
        }
        Ok(sent)
    }

    async fn lookup(&self, handles: &[String]) -> EngineResult<Vec<(String, bool)>> {
        self.ready()?;
        // Mock rule: email addresses have iMessage, phone numbers do not.
        Ok(handles.iter().map(|h| (h.clone(), h.contains('@'))).collect())
    }

    async fn download(&self, locator: &str, dest: &Path) -> EngineResult<()> {
        std::fs::write(dest, locator.as_bytes()).map_err(|e| EngineError::Failed(e.to_string()))
    }

    fn events(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    async fn cloud_trusted(&self) -> EngineResult<bool> {
        self.ready()?;
        Ok(self.state.lock().unwrap().trusted)
    }

    async fn cloud_devices(&self) -> EngineResult<Vec<TrustDevice>> {
        self.ready()?;
        Ok(vec![TrustDevice { id: "MOCK-DEVICE".into(), serial: "C02MOCK0000".into(), build: "24A000".into(), saved: "2025-01-01 00:00:00".into() }])
    }

    async fn cloud_join(&self, device_id: &str, passcode: &str) -> EngineResult<()> {
        self.ready()?;
        if device_id != "MOCK-DEVICE" && device_id != "C02MOCK0000" {
            return Err(EngineError::Invalid(format!("no device {device_id} on this account")));
        }
        if passcode != MOCK_CODE {
            return Err(EngineError::Failed("could not join iCloud Keychain: wrong passcode".into()));
        }
        self.state.lock().unwrap().trusted = true;
        Ok(())
    }

    async fn cloud_page(&self, zone: CloudZone, token: Option<Vec<u8>>) -> EngineResult<CloudPage> {
        self.ready()?;
        if !self.state.lock().unwrap().trusted {
            return Err(EngineError::NotReady("this device is not in the account's iCloud Keychain yet".into()));
        }
        // One page of history per zone, then an empty page.
        if token.is_some() {
            return Ok(CloudPage { token: b"done".to_vec(), ..Default::default() });
        }
        let mut page = CloudPage { token: b"page1".to_vec(), ..Default::default() };
        match zone {
            CloudZone::Chats => {
                page.chats = vec![
                    CloudChatRow { identifier: "+15550100".into(), is_group: false, chat: ChatRef { participants: vec!["+15550100".into(), ME.into()], group_id: None, name: None } },
                    CloudChatRow {
                        identifier: "chat900".into(),
                        is_group: true,
                        chat: ChatRef { participants: vec!["+15550100".into(), "sam@example.com".into(), ME.into()], group_id: Some("AAAA-BBBB".into()), name: Some("Old friends".into()) },
                    },
                ];
            }
            CloudZone::Messages => {
                let row = |guid: &str, chat: &str, sender: &str, from_me: bool, text: &str, at: Millis| CloudMessageRow {
                    guid: guid.into(),
                    chat_identifier: chat.into(),
                    sender: sender.into(),
                    from_me,
                    text: text.into(),
                    subject: None,
                    sent_at: at,
                    service: "iMessage".into(),
                    reply_to: None,
                    reaction: None,
                    read: true,
                    attachment_guids: vec![],
                };
                let mut photo = row("ICLOUD-3", "chat900", "sam@example.com", false, "photo from the trip", 1_600_000_200_000);
                photo.attachment_guids = vec!["ATT-1".into()];
                let mut tapback = row("ICLOUD-4", "+15550100", ME, true, "", 1_600_000_300_000);
                tapback.reaction = Some(("ICLOUD-1".into(), "love".into(), true));
                page.messages = vec![
                    row("ICLOUD-1", "+15550100", "+15550100", false, "from the archive: hello", 1_600_000_000_000),
                    row("ICLOUD-2", "+15550100", ME, true, "from the archive: hi back", 1_600_000_100_000),
                    photo,
                    tapback,
                ];
            }
            CloudZone::Attachments => {
                page.attachments = vec![CloudAttachmentRow { record: "REC-1".into(), guid: "ATT-1".into(), name: "trip.jpg".into(), mime: "image/jpeg".into(), size: 5 }];
            }
        }
        page.records = page.chats.len() + page.messages.len() + page.attachments.len();
        Ok(page)
    }

    async fn cloud_download(&self, record: &str, dest: &Path) -> EngineResult<()> {
        std::fs::write(dest, record.as_bytes()).map_err(|e| EngineError::Failed(e.to_string()))
    }

    async fn shutdown(&self) {}
}
