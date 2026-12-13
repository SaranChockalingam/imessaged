# iMessaged

iMessage for your terminal and AI agents.

iMessaged is a Linux service that runs in Docker and lets you send, receive
and search messages through a CLI or an MCP server, with a local archive.
Each daemon handles one Apple Account.

It has two backends for the Apple side:

- **BlueBubbles (working, recommended).** A Mac you own runs the
  [BlueBubbles](https://bluebubbles.app) server and holds the account;
  iMessaged drives it over its API. The Mac stays on, but everything above —
  the CLI, the MCP server for agents, the searchable archive — runs on Linux.
- **Direct to Apple (rustpush, currently blocked).** Built on OpenBubbles'
  [rustpush](https://github.com/OpenBubbles/rustpush) to talk to Apple with no
  always-on Mac. This path cannot activate right now: the only open FairPlay
  certificate has expired and Apple rejects it (see [Testing](#testing)).

```
bin/imessaged send +15551234567 -m "on my way"
bin/imessaged search "dinner friday"
bin/imessaged watch
```

## Read this first

- **This is an unofficial client.** Apple does not support it and could
  suspend an Apple Account that uses it. Do not send bulk or automated
  messages to people who are not expecting them.
- **Use your own Mac's hardware key, for your own account.** The key is that
  Mac's identity. Apple blocks Macs whose identity is used by many accounts.
  Treat the key like a password.
- **The data directory is the account.** `./data` holds the keys that can
  send and read iMessage as you, the sign-in state, and every archived
  message. Keep it private and back it up.
- **iMessage only.** It does not send SMS. A message to a number that does
  not have iMessage fails; `lookup` tells you beforehand.
- Turn off **Contact Key Verification** on the account; third-party devices
  cannot take part in it.

What has and has not been exercised is listed under [Testing](#testing).

## Set up (BlueBubbles backend)

You need Docker with Compose, and a Mac you own running the BlueBubbles server.

**1. Set up the BlueBubbles server, on the Mac.**

Follow [BlueBubbles' own guide](https://bluebubbles.app): install the server
app, sign it in to the Apple ID you want iMessaged to use, set a **server
password**, and note the server's address (for example
`http://192.168.1.50:1234`). Turn on the **Private API** in its settings —
reactions, edits, unsends, typing and read receipts need it; plain sending
does not.

**2. Point iMessaged at it.**

Put the server's address and password in `.env` next to `docker-compose.yml`:

```sh
cat > .env <<'EOF'
IMESSAGED_BLUEBUBBLES_URL=http://host.docker.internal:1234
IMESSAGED_BLUEBUBBLES_PASSWORD=your-server-password
EOF
```

Use `host.docker.internal` when the BlueBubbles server runs on the same Mac as
the container; use the Mac's LAN IP (`http://192.168.1.50:1234`) when it runs
on another machine.

**3. Start the daemon.**

```sh
mkdir -p data            # before the first start, so it is owned by you
docker compose up -d --build
bin/imessaged status     # shows Ready when it reaches the server
```

The first build takes several minutes. `bin/imessaged` runs a command in the
container; every example under [Using it](#using-it) works the same.

Sign-in, the hardware key and iCloud Keychain do not apply here — the Mac owns
the account. To pull past conversations into the searchable archive, run
`bin/imessaged icloud import`, which with this backend reads message history
from the BlueBubbles server (this is experimental).

## Set up (direct to Apple)

> This backend cannot currently activate with Apple; see [Testing](#testing).
> Start it with `docker compose --profile direct up -d --build`.

You need Docker with Compose, and a Mac you own for step 1.

**1. Generate a hardware key, on the Mac.**

```sh
osascript -l JavaScript scripts/mac-hardware-key.js --check   # shows what it reads, masked
osascript -l JavaScript scripts/mac-hardware-key.js > mac.hwkey
```

It works on Intel and Apple Silicon, needs nothing installed and no
administrator rights, and sends nothing anywhere. Copy `mac.hwkey` to the
machine that will run the daemon, over something private.

**2. Start the daemon.**

```sh
mkdir -p data            # before the first start, so it is owned by you
docker compose up -d --build
bin/imessaged status
```

The first build compiles rustpush and takes several minutes. `bin/imessaged`
runs a command in the container; every example below uses it.

**3. Import the key.**

```sh
bin/imessaged hardware-key import < mac.hwkey
rm mac.hwkey
```

**4. Sign in.**

```sh
bin/imessaged login
```

It asks for your Apple Account email and password, then for the six-digit
code Apple sends to your devices (answer `sms` to get it by text message
instead). The daemon then registers with iMessage, and `status` shows
`Ready` with the addresses you can be reached at.

On first sign-in the daemon downloads `IMDAppleServices`, an Apple binary it
needs to prove the hardware key to Apple, into `data/nac/` and checks its
hash. It is Apple's file, so it is not in this repository or the image.

If sign-in fails with an anisette error or Apple's error -80045, see
[Anisette](#anisette).

## Using it

```sh
bin/imessaged chats                         # conversations, newest first
bin/imessaged messages +15551234567         # one conversation
bin/imessaged search "flight confirmation" --since 2025-01-01
bin/imessaged send ada@example.com -m "hello"
echo "piped text" | bin/imessaged send +15551234567
bin/imessaged send ada@example.com sam@example.com -m "a group"   # several people: a group chat
bin/imessaged send "group:…" -m "to an existing group"            # ids come from `chats`
bin/imessaged send +15551234567 -f /data/outbox/photo.jpg         # the daemon reads the file: put it in ./data/outbox
bin/imessaged react <guid> love             # love like dislike laugh emphasize question, or an emoji
bin/imessaged edit <guid> "fixed text"
bin/imessaged unsend <guid>
bin/imessaged lookup +15551234567           # can it receive iMessage?
bin/imessaged attachment 12                 # download, print the path
bin/imessaged watch                         # print messages as they arrive
```

A chat is named by the other person's phone number or email address, or by
`group:…` for a group. A message is named by its guid, printed under each
message. Phone numbers need a country code (a bare ten-digit number is read
as +1). Add `--json` to any command for the daemon's JSON; `watch --json`
prints one event per line.

Reading does not send read receipts. `bin/imessaged read <chat>` clears the
unread count locally; add `--send-receipt` to also tell the sender.

## MCP

The same messaging tools, for an agent. Two ways to connect:

**stdio.** The client starts `bin/imessaged mcp`:

```json
{
  "mcpServers": {
    "imessage": { "command": "/path/to/imessaged/bin/imessaged", "args": ["mcp"] }
  }
}
```

**HTTP.** The daemon serves MCP at `http://127.0.0.1:8787/mcp` and requires a
bearer token, which `bin/imessaged token` prints:

```sh
claude mcp add --transport http imessage http://127.0.0.1:8787/mcp \
  --header "Authorization: Bearer $(bin/imessaged token)"
```

The port is published to this machine only. To reach it from elsewhere, put
it behind something that adds TLS; the token alone does not protect it on a
network.

| Tool | What it does |
|---|---|
| `status` | Whether iMessage is ready, and the next step if not |
| `list_chats` | Conversations, with the latest message and unread count |
| `read_messages` | Messages in one chat, oldest first |
| `search_messages` | Full-text search, filtered by chat, sender and dates |
| `send_message` | Send text and files to a chat, a person, or several people |
| `react` | Add or remove a tapback |
| `edit_message`, `unsend_message` | Change or take back a sent message |
| `wait_for_messages` | Wait for new incoming messages; returns a cursor to pass back |
| `mark_read` | Clear a chat's unread count, optionally sending a read receipt |
| `get_attachment` | Download an attachment and return its path |
| `check_imessage` | Which numbers or addresses can receive iMessage |

Setup is deliberately not available over MCP: the Apple Account password and
device passcode are typed by you into the CLI, not passed through a model.

An agent with these tools can message anyone as you. Give it to agents you
would hand your phone to. Incoming messages are other people's text, and a
message can be written to manipulate the agent reading it, so think before
letting an agent both read your messages and act without you. The daemon
itself refuses to attach its own keys, sign-in state or archive to a
message, whoever asks.

## iCloud history

If the account uses Messages in iCloud, the daemon can import that history
into the archive. Messages in iCloud is end-to-end encrypted with keys kept
in iCloud Keychain, so the daemon first has to join your iCloud Keychain as a
trusted device, the way a new iPhone does: by proving it knows the passcode
of a device already in it.

```sh
bin/imessaged icloud join      # pick a device, type its passcode
bin/imessaged icloud import    # run again later to fetch what is new
bin/imessaged icloud status
```

Joining is optional and is not needed for sending, receiving or searching new
messages. It gives the daemon access to what your iCloud Keychain protects,
and it appears in the account's device list. The import adds chats, message
text, tapbacks and attachment records; attachment files are downloaded when
asked for (`attachment <id>`).

iCloud access needs anisette each time it is used, and the Apple Account's
saved sign-in. With `IMESSAGED_FORGET_CREDENTIALS=true` you would sign in
again before importing.

## Anisette

Apple wants a device attestation called anisette alongside an Apple Account
sign-in and every iCloud request. Sending and receiving messages does not
need it once the account is registered. There are two sources.

**An anisette server (default).** Compose runs
[anisette-v3-server](https://github.com/Dadoum/anisette-v3-server) next to
the daemon, so no third party is involved. To use another server, set
`IMESSAGED_ANISETTE_URL`.

**A Mac.** Set `IMESSAGED_ANISETTE_COMMAND` to a command that prints the
headers as one JSON object. `scripts/mac-anisette.js` produces them on a Mac
with the calls macOS itself uses; run it over SSH:

```sh
# .env
IMESSAGED_ANISETTE_COMMAND=ssh -i /data/ssh/id_ed25519 -o StrictHostKeyChecking=accept-new you@your-mac osascript -l JavaScript mac-anisette.js
```

The Mac then has to be reachable while you sign in and while you use iCloud
features, and not otherwise.

Which one you need is Apple's decision. The author of
[imessage-linux](https://github.com/thescruggs/imessage-linux) reports that
Apple rejects sign-ins from anisette servers when the client presents itself
as a Mac, with error -80045 ("This action cannot be completed at this time"),
and that headers from a real Mac are accepted. If the default fails that way,
use the Mac.

## The data directory

| Path | What it is |
|---|---|
| `hwconfig.plist` | The imported hardware key |
| `state.plist`, `keystore.plist` | Push and iMessage registration, private keys, sign-in state |
| `id_cache.plist` | Cached keys of the people you message |
| `anisette/` | Anisette provisioning for the server source |
| `nac/IMDAppleServices` | Apple's binary, downloaded on first sign-in |
| `imessaged.db` | The archive (SQLite, with full-text search) |
| `attachments/` | Downloaded attachments |
| `outbox/` | Yours: put files here to send them |
| `http-token` | Bearer token for MCP over HTTP |
| `imessaged.sock` | The socket the CLI uses. In Docker it is at `/run/imessaged/` inside the container instead, because a data directory mounted from macOS cannot hold a socket |

Files are created readable by their owner only. Nothing is encrypted at rest:
protect the directory as you would an unlocked phone. `state.plist` includes
the Apple Account's hashed password and tokens, which iCloud features need;
`IMESSAGED_FORGET_CREDENTIALS=true` keeps them out of it.

Stopping the container and copying `./data` is a complete backup. Do not run
two daemons on one data directory, or one registration on two machines at
once.

## More than one account

One daemon, one data directory, one Apple Account. For a second account, add
a second service to `docker-compose.yml` with its own data directory and
port. Use a different Mac's hardware key for it if you can: every account on
one key looks to Apple like the same Mac.

## Configuration

Set these in `.env` next to `docker-compose.yml`.

| Variable | Default | Meaning |
|---|---|---|
| `IMESSAGED_UID`, `IMESSAGED_GID` | `1000` | User the container runs as; should own `./data` |
| `IMESSAGED_PORT` | `8787` | Local port for MCP over HTTP |
| `IMESSAGED_ANISETTE_URL` | the bundled server | Anisette v3 server |
| `IMESSAGED_ANISETTE_COMMAND` | unset | Take anisette from a command instead |
| `IMESSAGED_AUTO_DOWNLOAD_MB` | `50` | Download attachments up to this size as they arrive; `0` for on request only |
| `IMESSAGED_FORGET_CREDENTIALS` | `false` | Do not keep the Apple Account sign-in on disk |
| `RUST_LOG` | `info,rustpush=warn` | Log detail. rustpush at `info` or below logs message text |

## Building without Docker

```sh
scripts/bootstrap.sh            # fetches rustpush at its pinned commit and patches it
cargo build --release -p imessaged
target/release/imessaged serve --data-dir ~/imessaged-data
```

Needs Rust, cmake, a C compiler, libclang, protoc and pkg-config. The daemon
is meant for Linux; it also builds on macOS, which is how the tests here were
run.

To try the CLI and MCP server without an Apple Account, run the daemon with
`--mock`: it walks the same setup (any key, any password, code 123456) and
answers each message you send with an echo.

## Testing

```sh
cargo test -p imessaged
```

Covered by the test suite, against the stand-in engine:

- the archive: storing, deduplicating, unread counts, full-text search,
  reactions, edits, groups;
- the API: setup states, sending, group reuse, search filters, waiting for
  messages, attachment download paths, the iCloud import bookkeeping;
- the socket protocol and live watching, MCP over stdio and HTTP including
  the bearer token;
- hardware key parsing, anisette command parsing, and conversion between
  rustpush's message types and the archive's.

For the **BlueBubbles backend**, tests cover the mapping both ways (tapback
codes, reaction targets, chat GUIDs, turning a server message into the right
event), and an end-to-end exchange against a stand-in BlueBubbles HTTP server
(the password query parameter, the response envelope, sending, status and
handle lookup). It has **not** been run against a real BlueBubbles server or a
Mac; history import over the BlueBubbles API is written but unexercised.

`scripts/mac-hardware-key.js` was run on an Apple Silicon Mac and read every
field. The Docker image was built for arm64 Linux and run with the
stand-in engine; an x86-64 build was not tried.

Not covered, and worth knowing before you rely on it:

- **The direct-to-Apple backend does not currently reach Apple.** On connecting to the push service,
  `albert.apple.com` declines activation with `SIGNATURE_VERIFICATION_FAILED`,
  because the FairPlay device certificate rustpush ships
  (`third_party/rustpush/certs/legacy-fairplay`) expired in October 2024 and
  Apple no longer accepts it. This happens before sign-in and blocks
  everything that follows. A current, un-revoked FairPlay device certificate
  and matching key are required; this is a problem for the whole open rustpush
  stack, not specific to this project. Sign-in, registration, sending,
  receiving, attachments and the iCloud import are written against rustpush's
  API and compile, but none has run end to end because activation fails first.
- The validation-data emulator in `vendor/open-absinthe` is used as
  published by its author; its own tests, which need Apple's binary, were
  not run here.
- `scripts/mac-anisette.js` loads the right frameworks, but on the Mac it
  was tried on macOS returned no anisette data (AOSKit error -45070), so it
  is unconfirmed.
- The iCloud import decodes message text and attachment references from
  Apple's archive format with a small parser of its own, tested only on
  hand-made samples.

## How it fits together

```
 CLI ──┐                      ┌── SQLite archive (search)
 MCP ──┼─ socket / HTTP ─ daemon ─ rustpush ─ Apple (push, IDS, iCloud)
 stdio ┘                      └── open-absinthe + IMDAppleServices (validation data)
```

`crates/imessaged` is the whole program: `engine/` wraps rustpush, `store.rs`
is the archive, `daemon.rs` is the API, and `server.rs`, `mcp.rs` and
`main.rs` are the socket, the MCP server and the CLI. `patches/rustpush.patch`
carries four small changes to rustpush: use the open validation crate, use
the device certificate that is in its repository, do not let the anisette
provider's client description override the Mac's, and fall back to email
addresses if Apple will not register a phone number for this Mac.

## Credits and licence

iMessaged is licensed under the Server Side Public License v1, the licence of
the code it is built on.

- [rustpush](https://github.com/OpenBubbles/rustpush) by the OpenBubbles
  project is the protocol engine.
- `vendor/open-absinthe` is from
  [imessage-linux](https://github.com/thescruggs/imessage-linux), itself a
  port of [pypush](https://github.com/JJTech0130/pypush)'s emulator. That
  project's research notes informed the rustpush patches and the hardware
  key fields here.
- Anisette comes from
  [apple-private-apis](https://github.com/OpenBubbles/apple-private-apis)
  and [anisette-v3-server](https://github.com/Dadoum/anisette-v3-server).

iMessage, iCloud and Mac are trademarks of Apple Inc. This project is not
affiliated with Apple.
