//! Between rustpush's message types and the daemon's.

use rustpush::{
    ConversationData, EditMessage, IndexedMessagePart, Message as Rp, MessageInst, MessagePart, MessageParts, MessageType, NormalMessage,
    ReactMessage, ReactMessageType, Reaction, RenameMessage, UnsendMessage,
};

use super::{EngineError, EngineResult, Outgoing};
use crate::model::*;

pub fn chat_ref(conv: &ConversationData) -> ChatRef {
    let mut participants: Vec<String> = vec![];
    for p in &conv.participants {
        let h = uri_to_handle(p);
        if !participants.contains(&h) {
            participants.push(h);
        }
    }
    ChatRef { participants, group_id: conv.sender_guid.clone(), name: conv.cv_name.clone().filter(|n| !n.is_empty()) }
}

pub fn conversation(chat: &ChatRef) -> ConversationData {
    ConversationData {
        participants: chat.participants.iter().map(|h| handle_to_uri(h)).collect(),
        cv_name: chat.name.clone(),
        sender_guid: chat.group_id.clone(),
        after_guid: None,
    }
}

pub fn reaction_name(r: &Reaction) -> Option<String> {
    Some(match r {
        Reaction::Heart => "love".into(),
        Reaction::Like => "like".into(),
        Reaction::Dislike => "dislike".into(),
        Reaction::Laugh => "laugh".into(),
        Reaction::Emphasize => "emphasize".into(),
        Reaction::Question => "question".into(),
        Reaction::Emoji(e) => e.clone(),
        Reaction::Sticker { .. } => return None,
    })
}

pub fn reaction_from_name(name: &str) -> EngineResult<Reaction> {
    let n = name.trim();
    Ok(match n.to_lowercase().as_str() {
        "love" | "heart" => Reaction::Heart,
        "like" => Reaction::Like,
        "dislike" => Reaction::Dislike,
        "laugh" | "haha" => Reaction::Laugh,
        "emphasize" | "emphasis" => Reaction::Emphasize,
        "question" => Reaction::Question,
        "" => return Err(EngineError::Invalid("no reaction given".into())),
        // Anything that is not plain ASCII is taken as an emoji tapback.
        _ if !n.is_ascii() => Reaction::Emoji(n.to_string()),
        _ => return Err(EngineError::Invalid(format!("unknown reaction {n:?}: use {} or an emoji", TAPBACKS.join(", ")))),
    })
}

/// Message text without the placeholder characters that stand for attachments.
fn text_of(parts: &MessageParts) -> String {
    parts.raw_text().replace(['\u{fffc}', '\u{fffd}'], "").trim().to_string()
}

fn attachments_of(parts: &MessageParts) -> Vec<NewAttachment> {
    parts
        .0
        .iter()
        .filter_map(|p| match &p.part {
            MessagePart::Attachment(a) => Some(NewAttachment {
                name: if a.name.is_empty() { "attachment".into() } else { a.name.clone() },
                mime: if a.mime.is_empty() { "application/octet-stream".into() } else { a.mime.clone() },
                size: a.get_size() as i64,
                locator: serde_json::to_string(a).ok(),
                path: None,
            }),
            _ => None,
        })
        .collect()
}

/// What an incoming protocol message means for the archive.
pub fn events(inst: &MessageInst, my_handles: &[String]) -> Vec<Event> {
    let sender = inst.sender.as_deref().map(uri_to_handle).unwrap_or_default();
    let from_me = !sender.is_empty() && my_handles.contains(&sender);
    let at = if inst.sent_timestamp > 0 { inst.sent_timestamp as Millis } else { now_ms() };
    let chat = inst.conversation.as_ref().map(chat_ref);

    match &inst.message {
        Rp::Message(m) => {
            let Some(chat) = chat else { return vec![] };
            let attachments = attachments_of(&m.parts);
            let text = text_of(&m.parts);
            if text.is_empty() && attachments.is_empty() && m.subject.is_none() {
                return vec![];
            }
            vec![Event::Message(NewMessage {
                guid: inst.id.clone(),
                chat,
                sender,
                from_me,
                text,
                subject: m.subject.clone(),
                sent_at: at,
                service: match m.service {
                    MessageType::IMessage => "iMessage".into(),
                    MessageType::SMS { .. } => "SMS".into(),
                },
                reply_to: m.reply_guid.clone(),
                attachments,
                source: "live",
                read: false,
            })]
        }
        Rp::React(r) => {
            let (Some(chat), ReactMessageType::React { reaction, enable }) = (chat, &r.reaction) else { return vec![] };
            let Some(name) = reaction_name(reaction) else { return vec![] };
            vec![Event::Reaction { chat, sender, from_me, target: r.to_uuid.clone(), reaction: name, added: *enable, sent_at: at }]
        }
        Rp::Edit(e) => vec![Event::Edit { target: e.tuuid.clone(), text: text_of(&e.new_parts), at }],
        Rp::Unsend(u) => vec![Event::Unsend { target: u.tuuid.clone(), at }],
        Rp::Delivered if !from_me => vec![Event::Delivered { guid: inst.id.clone(), at }],
        Rp::Read if from_me => vec![Event::ReadByMe { guid: inst.id.clone() }],
        Rp::Read => vec![Event::Read { guid: inst.id.clone(), at }],
        Rp::RenameMessage(r) => chat.map(|chat| vec![Event::Rename { chat, name: r.new_name.clone() }]).unwrap_or_default(),
        Rp::ChangeParticipants(c) => chat
            .map(|chat| vec![Event::Participants { chat, participants: c.new_participants.iter().map(|p| uri_to_handle(p)).collect() }])
            .unwrap_or_default(),
        Rp::Typing(typing, _) => chat.map(|chat| vec![Event::Typing { chat, sender, typing: *typing }]).unwrap_or_default(),
        Rp::Error(e) => vec![Event::SendFailed { guid: e.for_uuid.clone(), reason: format!("{} (status {})", e.status_str, e.status) }],
        _ => vec![],
    }
}

fn text_part(text: &str) -> IndexedMessagePart {
    IndexedMessagePart { part: MessagePart::Text(text.to_string(), Default::default()), idx: None, ext: None }
}

/// Build the protocol message for a request. Attachments are uploaded by the
/// caller and passed in as ready-made parts.
pub fn outgoing(out: &Outgoing, attachment_parts: Vec<IndexedMessagePart>) -> EngineResult<Rp> {
    Ok(match out {
        Outgoing::Text { text, subject, reply_to, effect, .. } => {
            if text.trim().is_empty() && attachment_parts.is_empty() {
                return Err(EngineError::Invalid("nothing to send: give some text or a file".into()));
            }
            let mut m = NormalMessage::new(text.clone(), MessageType::IMessage);
            if !attachment_parts.is_empty() {
                let mut parts = attachment_parts;
                if !text.is_empty() {
                    parts.push(text_part(text));
                }
                m.parts = MessageParts(parts);
            }
            m.subject = subject.clone().filter(|s| !s.is_empty());
            m.effect = effect.clone().filter(|s| !s.is_empty());
            if let Some(guid) = reply_to.clone().filter(|s| !s.is_empty()) {
                m.reply_guid = Some(guid);
                // rustpush requires a part alongside a reply; 0 is the first.
                m.reply_part = Some("0".into());
            }
            Rp::Message(m)
        }
        Outgoing::React { target, target_text, reaction, remove } => Rp::React(ReactMessage {
            to_uuid: target.clone(),
            to_part: Some(0),
            reaction: ReactMessageType::React { reaction: reaction_from_name(reaction)?, enable: !remove },
            to_text: target_text.clone(),
            embedded_profile: None,
        }),
        Outgoing::Edit { target, text } => {
            if text.trim().is_empty() {
                return Err(EngineError::Invalid("an edit needs some text; use unsend to take a message back".into()));
            }
            Rp::Edit(EditMessage { tuuid: target.clone(), edit_part: 0, new_parts: MessageParts(vec![text_part(text)]) })
        }
        Outgoing::Unsend { target } => Rp::Unsend(UnsendMessage { tuuid: target.clone(), edit_part: 0 }),
        Outgoing::Typing(on) => Rp::Typing(*on, None),
        Outgoing::Read { .. } => Rp::Read,
        Outgoing::Rename { name } => Rp::RenameMessage(RenameMessage { new_name: name.clone() }),
    })
}

/// A uniform type identifier for a MIME type, as far as Messages cares.
pub fn uti_for_mime(mime: &str) -> &'static str {
    match mime {
        "image/jpeg" => "public.jpeg",
        "image/png" => "public.png",
        "image/gif" => "com.compuserve.gif",
        "image/heic" => "public.heic",
        "image/heif" => "public.heif",
        "image/webp" => "org.webmproject.webp",
        "image/tiff" => "public.tiff",
        "video/mp4" => "public.mpeg-4",
        "video/quicktime" => "com.apple.quicktime-movie",
        "audio/mpeg" => "public.mp3",
        "audio/mp4" | "audio/x-m4a" => "com.apple.m4a-audio",
        "audio/x-caf" => "com.apple.coreaudio-format",
        "audio/wav" | "audio/x-wav" => "com.microsoft.waveform-audio",
        "application/pdf" => "com.adobe.pdf",
        "text/plain" => "public.plain-text",
        "text/vcard" | "text/x-vcard" => "public.vcard",
        "application/zip" => "public.zip-archive",
        _ => "public.data",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> Vec<String> {
        vec!["me@example.com".to_string()]
    }

    fn inst(sender: &str, message: Rp) -> MessageInst {
        let conv = ConversationData {
            participants: vec!["mailto:me@example.com".into(), "tel:+15551230001".into()],
            cv_name: None,
            sender_guid: Some("G".into()),
            after_guid: None,
        };
        let mut i = MessageInst::new(conv, sender, message);
        i.id = "MSG-1".into();
        i.sent_timestamp = 5000;
        i
    }

    #[test]
    fn incoming_text() {
        let i = inst("tel:+15551230001", Rp::Message(NormalMessage::new("hello".into(), MessageType::IMessage)));
        let ev = events(&i, &me());
        let [Event::Message(m)] = &ev[..] else { panic!("{ev:?}") };
        assert_eq!((m.guid.as_str(), m.sender.as_str(), m.from_me, m.text.as_str(), m.sent_at), ("MSG-1", "+15551230001", false, "hello", 5000));
        assert_eq!(m.chat.chat_id(&me()), "+15551230001");
        assert_eq!(m.service, "iMessage");
    }

    #[test]
    fn own_message_from_another_device() {
        let i = inst("mailto:me@example.com", Rp::Message(NormalMessage::new("sent from my phone".into(), MessageType::IMessage)));
        let [Event::Message(m)] = &events(&i, &me())[..] else { panic!() };
        assert!(m.from_me);
        assert_eq!(m.chat.chat_id(&me()), "+15551230001");
    }

    #[test]
    fn reactions_round_trip() {
        for name in TAPBACKS {
            assert_eq!(reaction_name(&reaction_from_name(name).unwrap()).as_deref(), Some(*name));
        }
        assert_eq!(reaction_name(&reaction_from_name("🎉").unwrap()).as_deref(), Some("🎉"));
        assert!(reaction_from_name("meh").is_err());
        let out = Outgoing::React { target: "T".into(), target_text: "hi".into(), reaction: "laugh".into(), remove: true };
        let Rp::React(r) = outgoing(&out, vec![]).unwrap() else { panic!() };
        let i = inst("tel:+15551230001", Rp::React(r));
        let [Event::Reaction { target, reaction, added, .. }] = &events(&i, &me())[..] else { panic!() };
        assert_eq!((target.as_str(), reaction.as_str(), *added), ("T", "laugh", false));
    }

    #[test]
    fn receipts() {
        let delivered = inst("tel:+15551230001", Rp::Delivered);
        assert!(matches!(&events(&delivered, &me())[..], [Event::Delivered { guid, .. }] if guid == "MSG-1"));
        let read_elsewhere = inst("mailto:me@example.com", Rp::Read);
        assert!(matches!(&events(&read_elsewhere, &me())[..], [Event::ReadByMe { guid }] if guid == "MSG-1"));
        let read = inst("tel:+15551230001", Rp::Read);
        assert!(matches!(&events(&read, &me())[..], [Event::Read { .. }]));
    }

    #[test]
    fn outgoing_text_and_reply() {
        let out = Outgoing::Text { text: "ok".into(), subject: None, reply_to: Some("ORIG".into()), files: vec![], effect: None };
        let Rp::Message(m) = outgoing(&out, vec![]).unwrap() else { panic!() };
        assert_eq!(m.reply_guid.as_deref(), Some("ORIG"));
        assert!(m.reply_part.is_some(), "rustpush unwraps reply_part when reply_guid is set");
        let empty = Outgoing::Text { text: "  ".into(), subject: None, reply_to: None, files: vec![], effect: None };
        assert!(outgoing(&empty, vec![]).is_err());
        assert!(outgoing(&Outgoing::Edit { target: "T".into(), text: "".into() }, vec![]).is_err());
    }

    #[test]
    fn conversation_round_trip() {
        let chat = ChatRef { participants: vec!["me@example.com".into(), "+15551230001".into()], group_id: Some("G".into()), name: None };
        let conv = conversation(&chat);
        assert_eq!(conv.participants, ["mailto:me@example.com", "tel:+15551230001"]);
        assert_eq!(chat_ref(&conv), chat);
    }
}
