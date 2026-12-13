//! The local archive: chats, messages, reactions and attachments in SQLite,
//! with full-text search over message text.

use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::model::*;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS chats (
    id              TEXT PRIMARY KEY,
    is_group        INTEGER NOT NULL DEFAULT 0,
    name            TEXT,
    participants    TEXT NOT NULL DEFAULT '[]',
    group_id        TEXT,
    last_message_at INTEGER,
    last_read_at    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS messages (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    guid         TEXT NOT NULL UNIQUE,
    chat         TEXT NOT NULL REFERENCES chats(id),
    sender       TEXT NOT NULL,
    from_me      INTEGER NOT NULL,
    text         TEXT NOT NULL DEFAULT '',
    subject      TEXT,
    sent_at      INTEGER NOT NULL,
    service      TEXT NOT NULL DEFAULT 'iMessage',
    reply_to     TEXT,
    edited_at    INTEGER,
    unsent_at    INTEGER,
    delivered_at INTEGER,
    read_at      INTEGER,
    error        TEXT,
    source       TEXT NOT NULL DEFAULT 'live'
);
CREATE INDEX IF NOT EXISTS messages_chat_time ON messages(chat, sent_at);
CREATE INDEX IF NOT EXISTS messages_time ON messages(sent_at);

CREATE TABLE IF NOT EXISTS attachments (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    message TEXT NOT NULL,
    idx     INTEGER NOT NULL,
    name    TEXT NOT NULL,
    mime    TEXT NOT NULL,
    size    INTEGER NOT NULL DEFAULT 0,
    locator TEXT,
    path    TEXT,
    UNIQUE(message, idx)
);

CREATE TABLE IF NOT EXISTS reactions (
    message  TEXT NOT NULL,
    sender   TEXT NOT NULL,
    from_me  INTEGER NOT NULL,
    reaction TEXT NOT NULL,
    at       INTEGER NOT NULL,
    PRIMARY KEY (message, sender, reaction)
);

-- iCloud import bookkeeping: which archive chat an iCloud chat name means,
-- which message an attachment guid belongs to, and the attachment records seen.
CREATE TABLE IF NOT EXISTS cloud_chats (
    identifier TEXT PRIMARY KEY,
    chat       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cloud_refs (
    guid    TEXT PRIMARY KEY,
    message TEXT NOT NULL,
    idx     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cloud_attachments (
    guid   TEXT PRIMARY KEY,
    record TEXT NOT NULL,
    name   TEXT NOT NULL,
    mime   TEXT NOT NULL,
    size   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    text, content='messages', content_rowid='seq', tokenize='unicode61 remove_diacritics 2'
);
CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN
    INSERT INTO messages_fts(rowid, text) VALUES (new.seq, new.text);
END;
CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, text) VALUES ('delete', old.seq, old.text);
END;
CREATE TRIGGER IF NOT EXISTS messages_au AFTER UPDATE OF text ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, text) VALUES ('delete', old.seq, old.text);
    INSERT INTO messages_fts(rowid, text) VALUES (new.seq, new.text);
END;
"#;

pub struct Store {
    db: Mutex<Connection>,
}

#[derive(Debug, Default, Clone)]
pub struct MessageQuery {
    pub chat: Option<String>,
    /// Full-text query. Words are matched as whole words, all required.
    pub text: Option<String>,
    pub sender: Option<String>,
    pub from_me: Option<bool>,
    pub since: Option<Millis>,
    pub until: Option<Millis>,
    /// Only messages with `seq` above this (for following new arrivals).
    pub after_seq: Option<i64>,
    /// Only messages with `seq` below this (for paging backwards).
    pub before_seq: Option<i64>,
    pub limit: usize,
    /// Oldest first instead of newest first.
    pub ascending: bool,
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        // The archive is private correspondence: create it readable by its
        // owner only. SQLite gives its side files the same permissions.
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(path).with_context(|| format!("creating {}", path.display()))?;
        }
        let db = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::init(db)
    }

    #[cfg(test)]
    pub fn in_memory() -> Result<Store> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(db: Connection) -> Result<Store> {
        db.pragma_update(None, "journal_mode", "WAL").ok();
        db.pragma_update(None, "foreign_keys", "ON")?;
        db.busy_timeout(std::time::Duration::from_secs(10))?;
        db.execute_batch(SCHEMA).context("creating the archive schema")?;
        Ok(Store { db: Mutex::new(db) })
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ---- chats ----------------------------------------------------------

    /// Create chat `id` if it is new, and fill in what `chat` knows that the
    /// row does not.
    pub fn ensure_chat(&self, id: &str, chat: &ChatRef) -> Result<()> {
        let is_group = id.starts_with("group:");
        let db = self.db();
        let existing: Option<(String, Option<String>, Option<String>)> = db
            .query_row("SELECT participants, name, group_id FROM chats WHERE id = ?1", [&id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        match existing {
            None => {
                db.execute(
                    "INSERT INTO chats (id, is_group, name, participants, group_id) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![id, is_group, chat.name, serde_json::to_string(&chat.participants)?, chat.group_id],
                )?;
            }
            Some((participants, name, group_id)) => {
                let known: Vec<String> = serde_json::from_str(&participants).unwrap_or_default();
                // A group message carries the current member list; a one-to-one
                // reference only ever adds a handle of mine it had not seen.
                let mut merged = known.clone();
                for p in &chat.participants {
                    if !merged.contains(p) {
                        merged.push(p.clone());
                    }
                }
                if merged != known {
                    db.execute("UPDATE chats SET participants = ?2 WHERE id = ?1", params![id, serde_json::to_string(&merged)?])?;
                }
                if name.is_none() && chat.name.is_some() {
                    db.execute("UPDATE chats SET name = ?2 WHERE id = ?1", params![id, chat.name])?;
                }
                if group_id.is_none() && chat.group_id.is_some() {
                    db.execute("UPDATE chats SET group_id = ?2 WHERE id = ?1", params![id, chat.group_id])?;
                }
            }
        }
        Ok(())
    }

    /// What is needed to address chat `id` again.
    pub fn chat_ref(&self, id: &str) -> Result<Option<ChatRef>> {
        Ok(self.chat(id)?.map(|c| ChatRef { participants: c.participants, group_id: c.group_id, name: c.name }))
    }

    /// An existing group with exactly these members.
    pub fn find_group(&self, participants: &[String]) -> Result<Option<String>> {
        let mut want: Vec<&str> = participants.iter().map(String::as_str).collect();
        want.sort_unstable();
        want.dedup();
        let db = self.db();
        let mut stmt = db.prepare("SELECT id, participants FROM chats WHERE is_group = 1 ORDER BY last_message_at DESC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (id, json) = row?;
            let mut have: Vec<String> = serde_json::from_str(&json).unwrap_or_default();
            have.sort_unstable();
            have.dedup();
            if have.iter().map(String::as_str).eq(want.iter().copied()) {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    pub fn rename_chat(&self, id: &str, name: &str) -> Result<()> {
        self.db().execute("UPDATE chats SET name = ?2 WHERE id = ?1", params![id, name])?;
        Ok(())
    }

    pub fn set_participants(&self, id: &str, participants: &[String]) -> Result<()> {
        self.db().execute("UPDATE chats SET participants = ?2 WHERE id = ?1", params![id, serde_json::to_string(participants)?])?;
        Ok(())
    }

    pub fn mark_read(&self, id: &str, at: Millis) -> Result<()> {
        self.db().execute("UPDATE chats SET last_read_at = MAX(last_read_at, ?2) WHERE id = ?1", params![id, at])?;
        Ok(())
    }

    fn chat_from_row(r: &Row) -> rusqlite::Result<Chat> {
        let participants: String = r.get("participants")?;
        Ok(Chat {
            id: r.get("id")?,
            is_group: r.get("is_group")?,
            name: r.get("name")?,
            participants: serde_json::from_str(&participants).unwrap_or_default(),
            group_id: r.get("group_id")?,
            last_message_at: r.get("last_message_at")?,
            last_message: r.get("last_message")?,
            unread: r.get("unread")?,
        })
    }

    const CHAT_SELECT: &'static str = "SELECT c.*, \
        (SELECT CASE WHEN m.text = '' AND EXISTS (SELECT 1 FROM attachments a WHERE a.message = m.guid) THEN '(attachment)' ELSE m.text END \
         FROM messages m WHERE m.chat = c.id ORDER BY m.sent_at DESC, m.seq DESC LIMIT 1) AS last_message, \
        (SELECT COUNT(*) FROM messages m WHERE m.chat = c.id AND m.from_me = 0 AND m.sent_at > c.last_read_at) AS unread \
        FROM chats c";

    pub fn chats(&self, query: Option<&str>, limit: usize, offset: usize) -> Result<Vec<Chat>> {
        let db = self.db();
        let like = query.map(|q| format!("%{}%", q.replace('%', "").replace('_', "")));
        let sql = format!(
            "{} WHERE (?1 IS NULL OR c.id LIKE ?1 OR c.name LIKE ?1 OR c.participants LIKE ?1) \
             ORDER BY c.last_message_at IS NULL, c.last_message_at DESC, c.id LIMIT ?2 OFFSET ?3",
            Self::CHAT_SELECT
        );
        let mut stmt = db.prepare(&sql)?;
        let rows = stmt.query_map(params![like, limit as i64, offset as i64], Self::chat_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn chat(&self, id: &str) -> Result<Option<Chat>> {
        let db = self.db();
        let sql = format!("{} WHERE c.id = ?1", Self::CHAT_SELECT);
        Ok(db.query_row(&sql, [id], Self::chat_from_row).optional()?)
    }

    // ---- messages -------------------------------------------------------

    /// Store a message in chat `chat`. Returns its `seq` if it was new, `None`
    /// if a message with this guid was already in the archive.
    pub fn insert_message(&self, chat: &str, m: &NewMessage) -> Result<Option<i64>> {
        self.ensure_chat(chat, &m.chat)?;
        let mut db = self.db();
        let tx = db.transaction()?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO messages (guid, chat, sender, from_me, text, subject, sent_at, service, reply_to, source) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![m.guid, chat, m.sender, m.from_me, m.text, m.subject, m.sent_at, m.service, m.reply_to, m.source],
        )?;
        if inserted == 0 {
            return Ok(None);
        }
        let seq = tx.last_insert_rowid();
        for (idx, a) in m.attachments.iter().enumerate() {
            tx.execute(
                "INSERT OR IGNORE INTO attachments (message, idx, name, mime, size, locator, path) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![m.guid, idx as i64, a.name, a.mime, a.size, a.locator, a.path],
            )?;
        }
        tx.execute(
            "UPDATE chats SET last_message_at = MAX(COALESCE(last_message_at, 0), ?2) WHERE id = ?1",
            params![chat, m.sent_at],
        )?;
        if m.from_me || m.read {
            tx.execute("UPDATE chats SET last_read_at = MAX(last_read_at, ?2) WHERE id = ?1", params![chat, m.sent_at])?;
        }
        tx.commit()?;
        Ok(Some(seq))
    }

    pub fn set_reaction(&self, target: &str, sender: &str, from_me: bool, reaction: &str, added: bool, at: Millis) -> Result<()> {
        let db = self.db();
        if added {
            // One tapback per person per message; an emoji replaces a tapback too.
            db.execute("DELETE FROM reactions WHERE message = ?1 AND sender = ?2", params![target, sender])?;
            db.execute(
                "INSERT OR REPLACE INTO reactions (message, sender, from_me, reaction, at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![target, sender, from_me, reaction, at],
            )?;
        } else {
            db.execute("DELETE FROM reactions WHERE message = ?1 AND sender = ?2 AND reaction = ?3", params![target, sender, reaction])?;
        }
        Ok(())
    }

    pub fn edit_message(&self, guid: &str, text: &str, at: Millis) -> Result<bool> {
        Ok(self.db().execute("UPDATE messages SET text = ?2, edited_at = ?3 WHERE guid = ?1", params![guid, text, at])? > 0)
    }

    pub fn unsend_message(&self, guid: &str, at: Millis) -> Result<bool> {
        Ok(self.db().execute("UPDATE messages SET text = '', unsent_at = ?2 WHERE guid = ?1", params![guid, at])? > 0)
    }

    pub fn set_delivered(&self, guid: &str, at: Millis) -> Result<()> {
        self.db().execute("UPDATE messages SET delivered_at = COALESCE(delivered_at, ?2) WHERE guid = ?1", params![guid, at])?;
        Ok(())
    }

    pub fn set_read(&self, guid: &str, at: Millis) -> Result<()> {
        self.db().execute(
            "UPDATE messages SET read_at = COALESCE(read_at, ?2), delivered_at = COALESCE(delivered_at, ?2) WHERE guid = ?1",
            params![guid, at],
        )?;
        Ok(())
    }

    pub fn set_error(&self, guid: &str, error: &str) -> Result<()> {
        self.db().execute("UPDATE messages SET error = ?2 WHERE guid = ?1", params![guid, error])?;
        Ok(())
    }

    fn message_from_row(r: &Row) -> rusqlite::Result<Message> {
        Ok(Message {
            seq: r.get("seq")?,
            guid: r.get("guid")?,
            chat: r.get("chat")?,
            sender: r.get("sender")?,
            from_me: r.get("from_me")?,
            text: r.get("text")?,
            subject: r.get("subject")?,
            sent_at: r.get("sent_at")?,
            service: r.get("service")?,
            reply_to: r.get("reply_to")?,
            attachments: vec![],
            reactions: vec![],
            edited_at: r.get("edited_at")?,
            unsent_at: r.get("unsent_at")?,
            delivered_at: r.get("delivered_at")?,
            read_at: r.get("read_at")?,
            error: r.get("error")?,
        })
    }

    fn decorate(db: &Connection, messages: &mut [Message]) -> Result<()> {
        let mut att = db.prepare_cached("SELECT id, name, mime, size, path FROM attachments WHERE message = ?1 ORDER BY idx")?;
        let mut rea = db.prepare_cached("SELECT sender, from_me, reaction FROM reactions WHERE message = ?1 ORDER BY at")?;
        for m in messages {
            m.attachments = att
                .query_map([&m.guid], |r| Ok(AttachmentInfo { id: r.get(0)?, name: r.get(1)?, mime: r.get(2)?, size: r.get(3)?, path: r.get(4)? }))?
                .collect::<rusqlite::Result<_>>()?;
            m.reactions = rea
                .query_map([&m.guid], |r| Ok(ReactionInfo { sender: r.get(0)?, from_me: r.get(1)?, reaction: r.get(2)? }))?
                .collect::<rusqlite::Result<_>>()?;
        }
        Ok(())
    }

    pub fn message(&self, guid: &str) -> Result<Option<Message>> {
        let db = self.db();
        let m = db.query_row("SELECT * FROM messages WHERE guid = ?1", [guid], Self::message_from_row).optional()?;
        match m {
            Some(m) => {
                let mut v = [m];
                Self::decorate(&db, &mut v)?;
                let [m] = v;
                Ok(Some(m))
            }
            None => Ok(None),
        }
    }

    pub fn messages(&self, q: &MessageQuery) -> Result<Vec<Message>> {
        let db = self.db();
        let mut sql = String::from("SELECT m.* FROM messages m");
        let mut args: Vec<Box<dyn rusqlite::ToSql>> = vec![];
        let mut wheres: Vec<String> = vec![];
        let fts = q.text.as_deref().map(fts_query).filter(|s| !s.is_empty());
        if let Some(fts) = fts {
            sql.push_str(" JOIN messages_fts f ON f.rowid = m.seq");
            args.push(Box::new(fts));
            wheres.push(format!("messages_fts MATCH ?{}", args.len()));
        }
        let mut add = |cond: &str, v: Box<dyn rusqlite::ToSql>| {
            args.push(v);
            wheres.push(cond.replace("{}", &format!("?{}", args.len())));
        };
        if let Some(v) = &q.chat { add("m.chat = {}", Box::new(v.clone())); }
        if let Some(v) = &q.sender { add("m.sender = {}", Box::new(v.clone())); }
        if let Some(v) = q.from_me { add("m.from_me = {}", Box::new(v)); }
        if let Some(v) = q.since { add("m.sent_at >= {}", Box::new(v)); }
        if let Some(v) = q.until { add("m.sent_at <= {}", Box::new(v)); }
        if let Some(v) = q.after_seq { add("m.seq > {}", Box::new(v)); }
        if let Some(v) = q.before_seq { add("m.seq < {}", Box::new(v)); }
        if !wheres.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&wheres.join(" AND "));
        }
        // Following by seq wants arrival order; everything else reads by time.
        let order = if q.after_seq.is_some() {
            "m.seq ASC"
        } else if q.ascending {
            "m.sent_at ASC, m.seq ASC"
        } else {
            "m.sent_at DESC, m.seq DESC"
        };
        sql.push_str(&format!(" ORDER BY {order} LIMIT {}", q.limit.clamp(1, 1000)));
        let mut stmt = db.prepare(&sql)?;
        let refs: Vec<&dyn rusqlite::ToSql> = args.iter().map(|b| b.as_ref()).collect();
        let mut out: Vec<Message> = stmt.query_map(&refs[..], Self::message_from_row)?.collect::<rusqlite::Result<_>>()?;
        Self::decorate(&db, &mut out)?;
        Ok(out)
    }

    pub fn max_seq(&self) -> Result<i64> {
        Ok(self.db().query_row("SELECT COALESCE(MAX(seq), 0) FROM messages", [], |r| r.get(0))?)
    }

    pub fn counts(&self) -> Result<(i64, i64)> {
        let db = self.db();
        Ok((
            db.query_row("SELECT COUNT(*) FROM chats", [], |r| r.get(0))?,
            db.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))?,
        ))
    }

    // ---- attachments ----------------------------------------------------

    /// `(message guid, name, mime, locator, path)` of an attachment.
    pub fn attachment(&self, id: i64) -> Result<Option<(String, String, String, Option<String>, Option<String>)>> {
        Ok(self
            .db()
            .query_row("SELECT message, name, mime, locator, path FROM attachments WHERE id = ?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .optional()?)
    }

    pub fn set_attachment_path(&self, id: i64, path: &str) -> Result<()> {
        self.db().execute("UPDATE attachments SET path = ?2 WHERE id = ?1", params![id, path])?;
        Ok(())
    }

    // ---- key/value ------------------------------------------------------

    pub fn kv_get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.db().query_row("SELECT value FROM kv WHERE key = ?1", [key], |r| r.get(0)).optional()?)
    }

    pub fn kv_set(&self, key: &str, value: &[u8]) -> Result<()> {
        self.db().execute("INSERT INTO kv (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", params![key, value])?;
        Ok(())
    }

    pub fn kv_delete(&self, key: &str) -> Result<()> {
        self.db().execute("DELETE FROM kv WHERE key = ?1", [key])?;
        Ok(())
    }

    // ---- iCloud import --------------------------------------------------

    pub fn cloud_chat_set(&self, identifier: &str, chat: &str) -> Result<()> {
        self.db().execute("INSERT OR REPLACE INTO cloud_chats (identifier, chat) VALUES (?1, ?2)", params![identifier, chat])?;
        Ok(())
    }

    pub fn cloud_chat(&self, identifier: &str) -> Result<Option<String>> {
        Ok(self.db().query_row("SELECT chat FROM cloud_chats WHERE identifier = ?1", [identifier], |r| r.get(0)).optional()?)
    }

    pub fn cloud_ref_set(&self, attachment_guid: &str, message: &str, idx: usize) -> Result<()> {
        self.db().execute("INSERT OR REPLACE INTO cloud_refs (guid, message, idx) VALUES (?1, ?2, ?3)", params![attachment_guid, message, idx as i64])?;
        Ok(())
    }

    pub fn cloud_attachment_set(&self, guid: &str, record: &str, name: &str, mime: &str, size: i64) -> Result<()> {
        self.db().execute(
            "INSERT OR REPLACE INTO cloud_attachments (guid, record, name, mime, size) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![guid, record, name, mime, size],
        )?;
        Ok(())
    }

    /// Attach every iCloud attachment record to the message that refers to
    /// it. Returns how many attachments were added.
    pub fn cloud_link_attachments(&self) -> Result<usize> {
        Ok(self.db().execute(
            "INSERT OR IGNORE INTO attachments (message, idx, name, mime, size, locator) \
             SELECT r.message, r.idx, a.name, a.mime, a.size, 'icloud:' || a.record \
             FROM cloud_refs r JOIN cloud_attachments a ON a.guid = r.guid JOIN messages m ON m.guid = r.message",
            [],
        )?)
    }

    /// When message `guid` was sent, and in which chat.
    pub fn message_place(&self, guid: &str) -> Result<Option<(String, Millis)>> {
        Ok(self.db().query_row("SELECT chat, sent_at FROM messages WHERE guid = ?1", [guid], |r| Ok((r.get(0)?, r.get(1)?))).optional()?)
    }

    /// The newest message in `chat` that someone else sent.
    pub fn last_incoming(&self, chat: &str) -> Result<Option<String>> {
        Ok(self
            .db()
            .query_row("SELECT guid FROM messages WHERE chat = ?1 AND from_me = 0 ORDER BY sent_at DESC, seq DESC LIMIT 1", [chat], |r| r.get(0))
            .optional()?)
    }
}

/// Turn free text into an FTS5 query: every word must appear, and the last
/// word matches as a prefix so a half-typed word still finds things. A phrase
/// in double quotes is kept as a phrase.
fn fts_query(input: &str) -> String {
    let mut terms: Vec<String> = vec![];
    let mut rest = input.trim();
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('"') {
            let end = after.find('"').unwrap_or(after.len());
            let phrase = after[..end].trim();
            if !phrase.is_empty() {
                terms.push(format!("\"{}\"", phrase));
            }
            rest = after.get(end + 1..).unwrap_or("").trim_start();
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let word = rest[..end].replace('"', "");
            if !word.is_empty() {
                terms.push(format!("\"{}\"", word));
            }
            rest = rest[end..].trim_start();
        }
    }
    if let Some(last) = terms.last_mut() {
        // Only a bare word gets the prefix star; a quoted phrase stays exact.
        if !input.trim_end().ends_with('"') {
            last.push('*');
        }
    }
    terms.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Insert the way the daemon does: the chat id comes from the reference.
    fn put(s: &Store, m: &NewMessage) -> Option<i64> {
        let id = m.chat.chat_id(&["me@example.com".to_string()]);
        s.insert_message(&id, m).unwrap()
    }

    fn msg(guid: &str, other: &str, text: &str, at: Millis, from_me: bool) -> NewMessage {
        NewMessage {
            guid: guid.into(),
            chat: ChatRef { participants: vec!["me@example.com".into(), other.into()], group_id: None, name: None },
            sender: if from_me { "me@example.com".into() } else { other.into() },
            from_me,
            text: text.into(),
            sent_at: at,
            service: "iMessage".into(),
            source: "live",
            ..Default::default()
        }
    }

    #[test]
    fn insert_list_and_dedupe() {
        let s = Store::in_memory().unwrap();
        assert!(put(&s, &msg("A", "+15551230001", "dinner on friday?", 1000, false)).is_some());
        assert!(put(&s, &msg("B", "+15551230001", "yes, 7pm", 2000, true)).is_some());
        assert!(put(&s, &msg("A", "+15551230001", "duplicate", 3000, false)).is_none());
        let chats = s.chats(None, 10, 0).unwrap();
        assert_eq!(chats.len(), 1);
        assert_eq!(chats[0].id, "+15551230001");
        assert_eq!(chats[0].last_message.as_deref(), Some("yes, 7pm"));
        assert_eq!(chats[0].unread, 0, "my own reply marks the chat read");
        let list = s.messages(&MessageQuery { chat: Some("+15551230001".into()), limit: 10, ..Default::default() }).unwrap();
        assert_eq!(list.iter().map(|m| m.guid.as_str()).collect::<Vec<_>>(), ["B", "A"]);
        assert_eq!(s.counts().unwrap(), (1, 2));
    }

    #[test]
    fn unread_counts() {
        let s = Store::in_memory().unwrap();
        put(&s, &msg("A", "a@x.com", "one", 1000, false));
        put(&s, &msg("B", "a@x.com", "two", 2000, false));
        assert_eq!(s.chat("a@x.com").unwrap().unwrap().unread, 2);
        s.mark_read("a@x.com", 1500).unwrap();
        assert_eq!(s.chat("a@x.com").unwrap().unwrap().unread, 1);
    }

    #[test]
    fn search() {
        let s = Store::in_memory().unwrap();
        put(&s, &msg("A", "a@x.com", "The café reservation is at eight", 1000, false));
        put(&s, &msg("B", "b@x.com", "reserve the cafe for nine", 2000, false));
        put(&s, &msg("C", "b@x.com", "unrelated", 3000, true));
        let find = |text: &str| {
            let q = MessageQuery { text: Some(text.into()), limit: 10, ..Default::default() };
            s.messages(&q).unwrap().into_iter().map(|m| m.guid).collect::<Vec<_>>()
        };
        assert_eq!(find("cafe"), ["B", "A"], "diacritics fold");
        assert_eq!(find("cafe reserv"), ["B", "A"], "last word is a prefix");
        assert_eq!(find("\"cafe reservation\""), ["A"], "quoted phrase");
        assert_eq!(find("eight nine"), Vec::<String>::new(), "all words required");
        assert_eq!(find("it's \"quoted"), Vec::<String>::new(), "odd input does not error");
        let q = MessageQuery { text: Some("cafe".into()), chat: Some("a@x.com".into()), limit: 10, ..Default::default() };
        assert_eq!(s.messages(&q).unwrap().len(), 1);
        // An edit is searchable by its new text and not its old.
        s.edit_message("C", "now mentions espresso", 4000).unwrap();
        assert_eq!(find("espresso"), ["C"]);
        assert_eq!(find("unrelated"), Vec::<String>::new());
    }

    #[test]
    fn reactions_and_edits() {
        let s = Store::in_memory().unwrap();
        put(&s, &msg("A", "a@x.com", "hello", 1000, true));
        s.set_reaction("A", "a@x.com", false, "like", true, 1100).unwrap();
        s.set_reaction("A", "a@x.com", false, "love", true, 1200).unwrap();
        let m = s.message("A").unwrap().unwrap();
        assert_eq!(m.reactions.len(), 1, "a new tapback replaces the old one");
        assert_eq!(m.reactions[0].reaction, "love");
        s.set_reaction("A", "a@x.com", false, "love", false, 1300).unwrap();
        assert!(s.message("A").unwrap().unwrap().reactions.is_empty());
        s.set_read("A", 1400).unwrap();
        s.unsend_message("A", 1500).unwrap();
        let m = s.message("A").unwrap().unwrap();
        assert_eq!((m.text.as_str(), m.unsent_at, m.read_at, m.delivered_at), ("", Some(1500), Some(1400), Some(1400)));
    }

    #[test]
    fn groups_and_cursor() {
        let s = Store::in_memory().unwrap();
        let group = ChatRef { participants: vec!["me@example.com".into(), "a@x.com".into(), "b@x.com".into()], group_id: Some("G-1".into()), name: Some("Trip".into()) };
        let mut m = msg("A", "a@x.com", "hi all", 1000, false);
        m.chat = group.clone();
        m.attachments = vec![NewAttachment { name: "map.png".into(), mime: "image/png".into(), size: 10, locator: Some("{}".into()), path: None }];
        let seq = put(&s, &m).unwrap();
        let chat = s.chat("group:g-1").unwrap().unwrap();
        assert!(chat.is_group);
        assert_eq!(chat.name.as_deref(), Some("Trip"));
        assert_eq!(chat.participants.len(), 3);
        let after = s.messages(&MessageQuery { after_seq: Some(seq - 1), limit: 10, ..Default::default() }).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].attachments[0].name, "map.png");
        s.set_attachment_path(after[0].attachments[0].id, "/data/attachments/x").unwrap();
        assert_eq!(s.message("A").unwrap().unwrap().attachments[0].path.as_deref(), Some("/data/attachments/x"));
        assert!(s.messages(&MessageQuery { after_seq: Some(seq), limit: 10, ..Default::default() }).unwrap().is_empty());
        s.kv_set("k", b"v").unwrap();
        assert_eq!(s.kv_get("k").unwrap().as_deref(), Some(&b"v"[..]));
        let members = ["b@x.com".to_string(), "me@example.com".to_string(), "a@x.com".to_string()];
        assert_eq!(s.find_group(&members).unwrap().as_deref(), Some("group:g-1"), "member order does not matter");
        assert_eq!(s.find_group(&members[..2]).unwrap(), None);
        assert_eq!(s.chat_ref("group:g-1").unwrap().unwrap().group_id.as_deref(), Some("G-1"));
        assert_eq!(s.last_incoming("group:g-1").unwrap().as_deref(), Some("A"));
    }

    #[test]
    fn cloud_attachments_link_once_both_sides_are_known() {
        let s = Store::in_memory().unwrap();
        put(&s, &msg("M1", "a@x.com", "photo", 1000, false));
        s.cloud_ref_set("ATT-1", "M1", 0).unwrap();
        s.cloud_ref_set("ATT-2", "MISSING", 0).unwrap();
        assert_eq!(s.cloud_link_attachments().unwrap(), 0, "no record seen yet");
        s.cloud_attachment_set("ATT-1", "REC-1", "a.jpg", "image/jpeg", 9).unwrap();
        s.cloud_attachment_set("ATT-2", "REC-2", "b.jpg", "image/jpeg", 9).unwrap();
        assert_eq!(s.cloud_link_attachments().unwrap(), 1, "only the attachment whose message exists");
        assert_eq!(s.cloud_link_attachments().unwrap(), 0, "linking twice adds nothing");
        let m = s.message("M1").unwrap().unwrap();
        assert_eq!(m.attachments[0].name, "a.jpg");
        let (_, _, _, locator, _) = s.attachment(m.attachments[0].id).unwrap().unwrap();
        assert_eq!(locator.as_deref(), Some("icloud:REC-1"));
    }
}
