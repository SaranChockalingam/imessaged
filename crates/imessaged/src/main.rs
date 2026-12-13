//! imessaged: iMessage for your terminal and AI agents.
//!
//! One binary. `imessaged serve` is the daemon; every other command is a
//! client that talks to it over the Unix socket in the data directory.

mod client;
mod daemon;
mod engine;
mod hwkey;
mod mcp;
mod model;
mod server;
mod store;

use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use serde_json::{json, Value};

use client::{Client, SharedClient};
use daemon::{ApiError, Daemon};
use engine::anisette::Source;

#[derive(Parser)]
#[command(name = "imessaged", version, about = "iMessage for your terminal and AI agents", max_term_width = 100)]
struct Cli {
    /// Where the daemon keeps its state, archive and socket.
    #[arg(long, env = "IMESSAGED_DATA_DIR", global = true, value_name = "DIR")]
    data_dir: Option<PathBuf>,
    /// The daemon's socket, if not `imessaged.sock` in the data directory.
    /// Needed when the data directory's path is too long for a socket.
    #[arg(long, env = "IMESSAGED_SOCKET", global = true, value_name = "PATH")]
    socket: Option<PathBuf>,
    /// Print the daemon's JSON instead of formatted text.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the daemon.
    Serve(ServeArgs),
    /// Show whether iMessage is connected, and what to do next if not.
    Status,
    /// Import the hardware key generated on a Mac.
    HardwareKey {
        #[command(subcommand)]
        command: HardwareKeyCommand,
    },
    /// Sign in with an Apple Account and a 2FA code.
    Login(LoginArgs),
    /// Sign out: forget the account, keep the archive and the hardware key.
    Logout,
    /// List conversations, most recently active first.
    Chats {
        /// Only chats whose name, number or address contains this.
        query: Option<String>,
        #[arg(short = 'n', long, default_value_t = 30)]
        limit: usize,
    },
    /// Show the messages in a conversation.
    Messages {
        /// Chat id (a phone number, an email address, or group:…).
        chat: String,
        #[arg(short = 'n', long, default_value_t = 30)]
        limit: usize,
        /// Only messages from this date or time on (2025-01-31).
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
    },
    /// Search every message in the archive.
    Search {
        /// Words to find. Quote a phrase to match it exactly.
        query: String,
        #[arg(long)]
        chat: Option<String>,
        /// Only messages sent by this phone number or email address.
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(short = 'n', long, default_value_t = 25)]
        limit: usize,
    },
    /// Send a message. The text comes from -m, or from standard input.
    Send {
        /// A chat id, or one or more phone numbers or email addresses.
        #[arg(required = true)]
        to: Vec<String>,
        #[arg(short, long)]
        message: Option<String>,
        /// Attach a file (repeatable). The daemon reads it, so inside Docker
        /// the path must be under the data directory.
        #[arg(short, long = "file", value_name = "PATH")]
        files: Vec<PathBuf>,
        /// Reply in a thread to the message with this guid.
        #[arg(long, value_name = "GUID")]
        reply_to: Option<String>,
    },
    /// Add a tapback to a message: love, like, dislike, laugh, emphasize, question, or an emoji.
    React {
        message: String,
        reaction: String,
        /// Take the tapback back instead.
        #[arg(long)]
        remove: bool,
    },
    /// Replace the text of a message you sent.
    Edit { message: String, text: String },
    /// Take back a message you sent.
    Unsend { message: String },
    /// Mark a conversation as read in the archive.
    Read {
        chat: String,
        /// Also show the sender a read receipt.
        #[arg(long)]
        send_receipt: bool,
    },
    /// Check which phone numbers or email addresses can receive iMessage.
    Lookup {
        #[arg(required = true)]
        handles: Vec<String>,
    },
    /// Download an attachment and print where it is.
    Attachment { id: i64 },
    /// Print messages as they arrive, until interrupted.
    Watch {
        #[arg(long)]
        chat: Option<String>,
    },
    /// Import your Messages in iCloud history.
    Icloud {
        #[command(subcommand)]
        command: IcloudCommand,
    },
    /// Run an MCP server on standard input and output.
    Mcp,
    /// Print the bearer token for MCP over HTTP.
    Token,
}

#[derive(Args)]
struct ServeArgs {
    /// Serve MCP over HTTP on this address, for example 0.0.0.0:8787.
    #[arg(long, env = "IMESSAGED_HTTP_ADDR", value_name = "ADDR")]
    http: Option<std::net::SocketAddr>,
    /// Anisette v3 server to use when signing in.
    #[arg(long, env = "IMESSAGED_ANISETTE_URL", default_value = "https://ani.sidestore.io", value_name = "URL")]
    anisette_url: String,
    /// Take anisette from a command instead of a server (see scripts/mac-anisette.js).
    #[arg(long, env = "IMESSAGED_ANISETTE_COMMAND", value_name = "COMMAND")]
    anisette_command: Option<String>,
    /// Download attachments up to this many megabytes as they arrive. 0: only on request.
    #[arg(long, env = "IMESSAGED_AUTO_DOWNLOAD_MB", default_value_t = 50, value_name = "MB")]
    auto_download_mb: u64,
    /// Do not keep the Apple Account's hashed password and tokens on disk.
    /// Messaging is unaffected; iCloud features need a new sign-in after a restart.
    #[arg(long, env = "IMESSAGED_FORGET_CREDENTIALS")]
    forget_credentials: bool,
    /// Where to download Apple's IMDAppleServices binary from.
    #[arg(long, env = "IMESSAGED_NAC_URL", default_value = engine::nac::DEFAULT_URL, value_name = "URL", hide = true)]
    nac_url: String,
    /// Run without Apple: a stand-in that echoes what you send.
    #[arg(long, env = "IMESSAGED_MOCK")]
    mock: bool,
    /// Use a BlueBubbles server on a Mac instead of talking to Apple directly:
    /// its base URL, e.g. http://192.168.1.50:1234. Needs --bluebubbles-password.
    #[arg(long, env = "IMESSAGED_BLUEBUBBLES_URL", value_name = "URL")]
    bluebubbles_url: Option<String>,
    /// The BlueBubbles server password.
    #[arg(long, env = "IMESSAGED_BLUEBUBBLES_PASSWORD", value_name = "PASSWORD")]
    bluebubbles_password: Option<String>,
}

#[derive(Subcommand)]
enum HardwareKeyCommand {
    /// Import a key: pass it, a file holding it, or pipe it in.
    Import {
        /// The key, or the path of a file that holds it. Omit to read standard input.
        key: Option<String>,
    },
}

#[derive(Args)]
struct LoginArgs {
    /// Apple Account email. Asked for if omitted.
    #[arg(long, value_name = "EMAIL")]
    apple_id: Option<String>,
    /// Finish a sign-in that is waiting for its six-digit code.
    #[arg(long, value_name = "CODE")]
    code: Option<String>,
    /// Have the code sent by text message instead of to your Apple devices.
    #[arg(long)]
    sms: bool,
}

#[derive(Subcommand)]
enum IcloudCommand {
    /// Whether this device can read Messages in iCloud, and how an import is going.
    Status,
    /// List the devices whose passcode can admit this one to iCloud Keychain.
    Devices,
    /// Join iCloud Keychain using one of your devices' passcodes. Needed once before importing.
    Join {
        /// Device id or serial from `icloud devices`. Asked for if omitted.
        #[arg(long)]
        device: Option<String>,
    },
    /// Import the history. Run it again later to fetch what is new.
    Import {
        /// Start from the beginning instead of where the last import stopped.
        #[arg(long)]
        fresh: bool,
        /// Return at once instead of waiting for the import to finish.
        #[arg(long)]
        no_wait: bool,
    },
}

fn default_data_dir() -> PathBuf {
    if std::path::Path::new("/data").is_dir() {
        return PathBuf::from("/data");
    }
    let base = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share"))).unwrap_or_else(|| PathBuf::from("."));
    base.join("imessaged")
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let data_dir = cli.data_dir.clone().unwrap_or_else(default_data_dir);
    // The validation-data emulator finds Apple's binary through this
    // variable. Set it before any thread exists.
    std::env::set_var(engine::nac::PATH_ENV, engine::nac::binary_path(&data_dir));

    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("imessaged: could not start: {e}");
            return ExitCode::FAILURE;
        }
    };
    let socket = cli.socket.clone().unwrap_or_else(|| server::socket_path(&data_dir));
    let result = runtime.block_on(async {
        match cli.command {
            Command::Serve(args) => serve(data_dir, socket, args).await.map_err(|e| ApiError::failed(format!("{e:#}"))),
            command => run(command, data_dir, socket, cli.json).await,
        }
    });
    // The protocol library leaves tasks running; do not wait for them.
    runtime.shutdown_background();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("imessaged: {}", e.message);
            ExitCode::FAILURE
        }
    }
}

async fn serve(data_dir: PathBuf, socket_path: PathBuf, args: ServeArgs) -> anyhow::Result<()> {
    use anyhow::Context;
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info,rustpush=warn,open_absinthe=warn")).format_timestamp_secs().init();
    std::fs::create_dir_all(&data_dir).with_context(|| format!("creating {}", data_dir.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        // Everything in here is a credential or private correspondence.
        let _ = std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700));
    }
    // Fail now, with the fix, if the data directory is not ours to write:
    // the usual cause is a ./data that Docker created as root.
    let probe = data_dir.join(".write-test");
    std::fs::write(&probe, b"").with_context(|| {
        format!(
            "cannot write to the data directory {}. Create it as the user the daemon runs as (with Docker: `mkdir -p data` before the first `docker compose up`, and set IMESSAGED_UID / IMESSAGED_GID if you are not 1000:1000)",
            data_dir.display()
        )
    })?;
    let _ = std::fs::remove_file(&probe);
    log::info!("imessaged {} starting, data in {}", env!("CARGO_PKG_VERSION"), data_dir.display());

    let engine: Arc<dyn engine::Engine> = if args.mock {
        log::warn!("running in mock mode: nothing is sent to Apple (the sign-in code is {})", engine::mock::MOCK_CODE);
        Arc::new(engine::mock::MockEngine::new(true))
    } else if let Some(url) = args.bluebubbles_url.filter(|u| !u.trim().is_empty()) {
        let password = args.bluebubbles_password.unwrap_or_default();
        if password.trim().is_empty() {
            anyhow::bail!("--bluebubbles-password (IMESSAGED_BLUEBUBBLES_PASSWORD) is required with --bluebubbles-url");
        }
        log::info!("using the BlueBubbles backend at {url}");
        Arc::new(engine::bluebubbles::BlueBubblesEngine::start(engine::bluebubbles::Settings { url, password }).await?)
    } else {
        let anisette = match args.anisette_command.filter(|c| !c.trim().is_empty()) {
            Some(command) => Source::Command(command),
            None => Source::Server(args.anisette_url),
        };
        Arc::new(engine::real::RealEngine::start(engine::real::Settings { data_dir: data_dir.clone(), anisette, store_credentials: !args.forget_credentials, nac_url: args.nac_url }).await?)
    };
    let store = Arc::new(store::Store::open(&data_dir.join("imessaged.db"))?);
    let daemon = Daemon::new(engine.clone(), store, data_dir.clone(), args.auto_download_mb * 1024 * 1024);
    let pump = daemon.spawn_event_pump();

    let socket = tokio::spawn(server::serve_socket(daemon.clone(), socket_path.clone()));
    let http = match args.http {
        Some(addr) => {
            let token = server::http_token(&data_dir)?;
            Some(tokio::spawn(server::serve_http(daemon.clone(), addr, token)))
        }
        None => None,
    };
    let http_wait = async {
        match http {
            Some(h) => h.await,
            None => std::future::pending().await,
        }
    };

    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let outcome = tokio::select! {
        r = socket => r.map_err(anyhow::Error::from).and_then(|r| r).context("the socket server stopped"),
        r = http_wait => r.map_err(anyhow::Error::from).and_then(|r| r).context("the HTTP server stopped"),
        _ = tokio::signal::ctrl_c() => Ok(()),
        _ = terminate.recv() => Ok(()),
    };
    log::info!("shutting down");
    pump.abort();
    engine.shutdown().await;
    let _ = std::fs::remove_file(&socket_path);
    outcome
}

// ---- client commands --------------------------------------------------------

fn ask(prompt: &str) -> Result<String, ApiError> {
    eprint!("{prompt}");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(ApiError::failed)?;
    Ok(line.trim().to_string())
}

fn ask_secret(prompt: &str) -> Result<String, ApiError> {
    if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt).map_err(ApiError::failed)
    } else {
        // Piped in: read a line without trying to hide it.
        ask("")
    }
}

fn local_time(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms).map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string()).unwrap_or_default()
}

fn print_json(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn one_line(text: &str, max: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > max {
        format!("{}…", flat.chars().take(max.saturating_sub(1)).collect::<String>())
    } else {
        flat
    }
}

fn print_message(m: &Value, show_chat: bool) {
    let who = if m["from_me"] == true { "me".to_string() } else { m["sender"].as_str().unwrap_or("?").to_string() };
    let mut line = format!("{}  ", local_time(m["sent_at"].as_i64().unwrap_or(0)));
    if show_chat && m["chat"] != m["sender"] {
        line.push_str(&format!("[{}] ", m["chat"].as_str().unwrap_or("?")));
    }
    line.push_str(&format!("{who}: "));
    let text = m["text"].as_str().unwrap_or("");
    if m.get("unsent_at").is_some_and(|v| !v.is_null()) {
        line.push_str("(unsent)");
    } else {
        line.push_str(text);
    }
    for a in m["attachments"].as_array().into_iter().flatten() {
        line.push_str(&format!(" [attachment {}: {}]", a["id"], a["name"].as_str().unwrap_or("")));
    }
    let reactions: Vec<String> = m["reactions"].as_array().into_iter().flatten().map(|r| r["reaction"].as_str().unwrap_or("").to_string()).collect();
    if !reactions.is_empty() {
        line.push_str(&format!("  ({})", reactions.join(" ")));
    }
    if m.get("edited_at").is_some_and(|v| !v.is_null()) {
        line.push_str("  (edited)");
    }
    if let Some(e) = m.get("error").and_then(Value::as_str) {
        line.push_str(&format!("  (not delivered: {e})"));
    }
    println!("{line}");
    println!("    {}", m["guid"].as_str().unwrap_or(""));
}

fn print_status(v: &Value) {
    let state = v["state"].as_str().unwrap_or("?");
    let headline = match state {
        "ready" => "Ready.",
        "starting" => "Connecting to Apple.",
        "needs_code" => "Waiting for the sign-in code.",
        "needs_login" => "Not signed in.",
        "needs_hardware_key" => "No hardware key yet.",
        other => other,
    };
    println!("{headline}");
    if let Some(next) = v.get("next_step").and_then(Value::as_str) {
        println!("Next: {next}");
    }
    if let Some(id) = v.get("apple_id").and_then(Value::as_str) {
        println!("Apple Account: {id}");
    }
    let handles: Vec<&str> = v["handles"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    if !handles.is_empty() {
        println!("Addresses:     {}", handles.join(", "));
    }
    if let Some(device) = v.get("device").and_then(Value::as_str) {
        println!("Hardware key:  {device}");
    }
    println!("Push service:  {}", if v["connected"] == true { "connected" } else { "not connected" });
    println!("Archive:       {} messages in {} chats", v["messages"], v["chats"]);
    if let Some(e) = v.get("error").and_then(Value::as_str) {
        println!("Problem:       {e}");
    }
}

async fn finish_login(client: &mut Client, mut step: Value, json_out: bool) -> Result<(), ApiError> {
    loop {
        if step["step"] == "done" {
            let status = client.call("status", json!({})).await?;
            if json_out {
                print_json(&status);
            } else {
                let handles: Vec<&str> = status["handles"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                println!("Signed in. iMessage is registered for {}.", if handles.is_empty() { "this account".to_string() } else { handles.join(", ") });
            }
            return Ok(());
        }
        if !std::io::stdin().is_terminal() {
            // Not interactive: report what is needed and stop.
            if json_out {
                print_json(&step);
            } else {
                println!("Apple sent a six-digit code. Finish with: imessaged login --code <code>");
            }
            return Ok(());
        }
        let sms = step["sent_to"] == "sms";
        eprintln!("{}", if sms { "Apple sent a six-digit code by text message." } else { "Apple sent a six-digit code to your trusted devices." });
        let hint = if sms { "Code: " } else { "Code (or `sms` to get it by text message instead): " };
        let entered = ask(hint)?;
        let next = if entered.eq_ignore_ascii_case("sms") && !sms {
            client.call("login.sms", json!({})).await
        } else {
            client.call("login.code", json!({"code": entered})).await
        };
        match next {
            Ok(s) => step = s,
            // A mistyped code can be tried again; anything else ends the sign-in.
            Err(e) if e.code == "invalid" => eprintln!("{}", e.message),
            Err(e) => return Err(e),
        }
    }
}

async fn run(command: Command, data_dir: PathBuf, socket: PathBuf, json_out: bool) -> Result<(), ApiError> {
    if let Command::Token = command {
        let token = std::fs::read_to_string(data_dir.join("http-token")).map_err(|_| ApiError::failed("no token yet: it is created when the daemon starts with --http (IMESSAGED_HTTP_ADDR)"))?;
        println!("{}", token.trim());
        return Ok(());
    }
    let mut client = Client::connect(&socket).await?;

    match command {
        Command::Serve(_) | Command::Token => unreachable!(),
        Command::Mcp => {
            let shared = SharedClient(tokio::sync::Mutex::new(client));
            mcp::serve_stdio(&shared).await.map_err(ApiError::failed)?;
        }
        Command::Status => {
            let v = client.call("status", json!({})).await?;
            if json_out { print_json(&v) } else { print_status(&v) }
        }
        Command::HardwareKey { command: HardwareKeyCommand::Import { key } } => {
            let key = match key {
                Some(k) if std::path::Path::new(&k).is_file() => std::fs::read_to_string(&k).map_err(|e| ApiError::failed(format!("cannot read {k}: {e}")))?,
                Some(k) => k,
                None => {
                    if std::io::stdin().is_terminal() {
                        eprintln!("Paste the hardware key, then press Return:");
                        ask("")?
                    } else {
                        let mut s = String::new();
                        std::io::stdin().read_to_string(&mut s).map_err(ApiError::failed)?;
                        s
                    }
                }
            };
            let v = client.call("hardware_key.import", json!({"key": key})).await?;
            if json_out {
                print_json(&v);
            } else {
                println!("Hardware key imported ({}). Next: imessaged login", v["device"].as_str().unwrap_or("Mac"));
            }
        }
        Command::Login(args) => {
            let step = if let Some(code) = args.code {
                client.call("login.code", json!({"code": code})).await?
            } else if args.sms && client.call("status", json!({})).await?["state"] == "needs_code" {
                client.call("login.sms", json!({})).await?
            } else {
                let apple_id = match args.apple_id {
                    Some(a) => a,
                    None => ask("Apple Account email: ")?,
                };
                let password = ask_secret("Password: ")?;
                eprintln!("Signing in…");
                let mut step = client.call("login.start", json!({"apple_id": apple_id, "password": password})).await?;
                if args.sms && step["step"] == "needs_code" && step["sent_to"] != "sms" {
                    step = client.call("login.sms", json!({})).await?;
                }
                step
            };
            finish_login(&mut client, step, json_out).await?;
        }
        Command::Logout => {
            let v = client.call("logout", json!({})).await?;
            if json_out { print_json(&v) } else { println!("Signed out. The archive and the hardware key are kept.") }
        }
        Command::Chats { query, limit } => {
            let v = client.call("chats.list", json!({"query": query, "limit": limit})).await?;
            if json_out {
                print_json(&v);
            } else {
                let chats = v["chats"].as_array().cloned().unwrap_or_default();
                if chats.is_empty() {
                    println!("No chats in the archive yet.");
                }
                for c in chats {
                    let id = c["id"].as_str().unwrap_or("");
                    let mut title = c["name"].as_str().map(|n| format!("{n}  ({id})")).unwrap_or_else(|| id.to_string());
                    if c["unread"].as_i64().unwrap_or(0) > 0 {
                        title.push_str(&format!("  [{} unread]", c["unread"]));
                    }
                    println!("{title}");
                    if let Some(at) = c["last_message_at"].as_i64() {
                        println!("    {}  {}", local_time(at), one_line(c["last_message"].as_str().unwrap_or(""), 70));
                    }
                }
            }
        }
        Command::Messages { chat, limit, since, until } => {
            let v = client.call("messages.list", json!({"chat": chat, "limit": limit, "since": since, "until": until})).await?;
            if json_out {
                print_json(&v);
            } else {
                for m in v["messages"].as_array().into_iter().flatten() {
                    print_message(m, false);
                }
            }
        }
        Command::Search { query, chat, from, since, until, limit } => {
            let v = client.call("messages.search", json!({"query": query, "chat": chat, "from": from, "since": since, "until": until, "limit": limit})).await?;
            if json_out {
                print_json(&v);
            } else {
                let found = v["messages"].as_array().cloned().unwrap_or_default();
                if found.is_empty() {
                    println!("No messages match.");
                }
                for m in &found {
                    print_message(m, true);
                }
            }
        }
        Command::Send { to, message, files, reply_to } => {
            let text = match message {
                Some(m) => m,
                None if !std::io::stdin().is_terminal() => {
                    let mut s = String::new();
                    std::io::stdin().read_to_string(&mut s).map_err(ApiError::failed)?;
                    s.trim_end_matches('\n').to_string()
                }
                None if files.is_empty() => return Err(ApiError::invalid("nothing to send: give the text with -m, pipe it in, or attach a file with -f")),
                None => String::new(),
            };
            let files: Vec<String> = files.iter().map(|f| std::path::absolute(f).unwrap_or_else(|_| f.clone()).to_string_lossy().into_owned()).collect();
            let v = client.call("send", json!({"to": to, "text": text, "files": files, "reply_to": reply_to})).await?;
            if json_out { print_json(&v) } else { println!("Sent to {}.\n    {}", v["chat"].as_str().unwrap_or(""), v["guid"].as_str().unwrap_or("")) }
        }
        Command::React { message, reaction, remove } => {
            let v = client.call("react", json!({"message": message, "reaction": reaction, "remove": remove})).await?;
            if json_out { print_json(&v) } else { println!("{}", if remove { "Reaction removed." } else { "Reaction sent." }) }
        }
        Command::Edit { message, text } => {
            let v = client.call("edit", json!({"message": message, "text": text})).await?;
            if json_out { print_json(&v) } else { println!("Edit sent.") }
        }
        Command::Unsend { message } => {
            let v = client.call("unsend", json!({"message": message})).await?;
            if json_out { print_json(&v) } else { println!("Unsend sent.") }
        }
        Command::Read { chat, send_receipt } => {
            let v = client.call("mark_read", json!({"chat": chat, "send_receipt": send_receipt})).await?;
            if json_out { print_json(&v) } else { println!("Marked read{}.", if v["receipt_sent"] == true { ", and sent a read receipt" } else { "" }) }
        }
        Command::Lookup { handles } => {
            let v = client.call("lookup", json!({"handles": handles})).await?;
            if json_out {
                print_json(&v);
            } else {
                for h in v["handles"].as_array().into_iter().flatten() {
                    println!("{}  {}", h["handle"].as_str().unwrap_or(""), if h["imessage"] == true { "iMessage" } else { "no iMessage" });
                }
            }
        }
        Command::Attachment { id } => {
            let v = client.call("attachment.fetch", json!({"id": id})).await?;
            if json_out { print_json(&v) } else { println!("{}", v["path"].as_str().unwrap_or("")) }
        }
        Command::Watch { chat } => {
            client.start_watch(json!({"chat": chat, "messages_only": !json_out})).await?;
            while let Some(event) = client.next_event().await {
                let event = event?;
                if json_out {
                    // One event per line, for piping into other programs.
                    println!("{event}");
                } else if event["event"] == "message" {
                    print_message(&event["message"], true);
                }
            }
        }
        Command::Icloud { command } => icloud(&mut client, command, json_out).await?,
    }
    Ok(())
}

async fn icloud(client: &mut Client, command: IcloudCommand, json_out: bool) -> Result<(), ApiError> {
    match command {
        IcloudCommand::Status => {
            let v = client.call("icloud.status", json!({})).await?;
            if json_out {
                print_json(&v);
            } else {
                match &v["trusted"] {
                    Value::Bool(true) => println!("This device can read Messages in iCloud."),
                    Value::Bool(false) => println!("This device cannot read Messages in iCloud yet. Next: imessaged icloud join"),
                    other => println!("iCloud is not available: {}", other["error"].as_str().unwrap_or("unknown reason")),
                }
                print_import(&v["import"]);
            }
        }
        IcloudCommand::Devices => {
            let v = client.call("icloud.devices", json!({})).await?;
            if json_out { print_json(&v) } else { print_devices(&v) }
        }
        IcloudCommand::Join { device } => {
            let device = match device {
                Some(d) => d,
                None => {
                    let v = client.call("icloud.devices", json!({})).await?;
                    let devices = v["devices"].as_array().cloned().unwrap_or_default();
                    if devices.is_empty() {
                        return Err(ApiError::failed("the account has no device that can admit this one. iCloud Keychain needs to be on, on a device with a passcode"));
                    }
                    print_devices(&v);
                    if devices.len() == 1 {
                        devices[0]["id"].as_str().unwrap_or("").to_string()
                    } else {
                        let pick = ask("Which device (number)? ")?;
                        let n: usize = pick.parse().map_err(|_| ApiError::invalid("that is not one of the numbers listed"))?;
                        devices.get(n.wrapping_sub(1)).and_then(|d| d["id"].as_str()).ok_or_else(|| ApiError::invalid("that is not one of the numbers listed"))?.to_string()
                    }
                }
            };
            eprintln!("Joining adds this daemon to your iCloud Keychain as a trusted device, the way a new iPhone joins.");
            let passcode = ask_secret("Passcode of that device (what unlocks it): ")?;
            eprintln!("Joining…");
            let v = client.call("icloud.join", json!({"device": device, "passcode": passcode})).await?;
            if json_out { print_json(&v) } else { println!("Joined. Next: imessaged icloud import") }
        }
        IcloudCommand::Import { fresh, no_wait } => {
            let mut v = client.call("icloud.import", json!({"fresh": fresh})).await?;
            if !no_wait {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    v = client.call("icloud.status", json!({})).await?;
                    let import = &v["import"];
                    if !json_out {
                        eprint!("\r{}: {} chats, {} messages   ", import["phase"].as_str().unwrap_or(""), import["chats"], import["messages"]);
                    }
                    if import["running"] != true {
                        break;
                    }
                }
                if !json_out {
                    eprintln!();
                }
                if let Some(e) = v["import"]["error"].as_str() {
                    return Err(ApiError::failed(format!("the import stopped: {e}")));
                }
            }
            if json_out {
                print_json(&v);
            } else if no_wait {
                println!("Import started. Follow it with: imessaged icloud status");
            } else {
                print_import(&v["import"]);
            }
        }
    }
    Ok(())
}

fn print_devices(v: &Value) {
    for (n, d) in v["devices"].as_array().into_iter().flatten().enumerate() {
        println!("{}. serial {}  (software build {}, saved {})  id {}", n + 1, d["serial"].as_str().unwrap_or("?"), d["build"].as_str().unwrap_or("?"), d["saved"].as_str().unwrap_or("?"), d["id"].as_str().unwrap_or("?"));
    }
}

fn print_import(import: &Value) {
    let counts = format!("{} chats, {} messages, {} attachments", import["chats"], import["messages"], import["attachments"]);
    if import["running"] == true {
        println!("Import running ({}): {counts} so far.", import["phase"].as_str().unwrap_or(""));
    } else if let Some(e) = import["error"].as_str() {
        println!("The last import stopped: {e}");
    } else if import["phase"] == "done" {
        println!("Import finished: {counts} added.");
    }
}
