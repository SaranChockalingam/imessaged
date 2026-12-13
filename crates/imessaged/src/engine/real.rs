//! The engine that talks to Apple, built on rustpush.
//!
//! Life cycle: hardware key -> push connection -> Apple Account sign-in (with
//! a 2FA code) -> IDS registration -> message client. Everything needed to
//! come back up without signing in again is in `state.plist` and
//! `keystore.plist` in the data directory.

use std::collections::{HashMap, VecDeque};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock, Weak};
use std::time::Duration;

use icloud_auth::{AppleAccount, LoginState, VerifyBody};
use keystore::software::{NoEncryptor, SoftwareKeystore, SoftwareKeystoreState};
use omnisette::{AnisetteClient, ArcAnisetteClient};
use rustpush::cloud_messages::{CloudMessageType, CloudMessagesClient, MessageFlags};
use rustpush::cloudkit::{CloudKitClient, CloudKitState};
use rustpush::keychain::{KeychainClient, KeychainClientState, KEYCHAIN_ZONES};
use rustpush::macos::MacOSConfig;
use rustpush::{
    authenticate_apple, login_apple_delegates, register, APSConnection, APSConnectionResource, APSState, Attachment, DebugMutex, DebugRwLock,
    IDSNGMIdentity, IDSUser, IMClient, IndexedMessagePart, LoginDelegate, MMCSFile, Message as Rp, MessageInst, MessagePart, OSConfig,
    PersistAccountData, ResourceState, TokenProvider, TokenProviderState, MADRID_SERVICE,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, Mutex};
use tokio::task::JoinHandle;

use super::anisette::{Anisette, Source};
use super::{convert, nac, *};

type Account = AppleAccount<Anisette>;
type SharedAccount = Arc<DebugMutex<Account>>;

const MADRID: &str = "com.apple.madrid";
/// How long one protocol call may take before it is given up on.
const CALL_TIMEOUT: Duration = Duration::from_secs(90);

pub struct Settings {
    pub data_dir: PathBuf,
    pub anisette: Source,
    /// Keep the Apple Account's hashed password and tokens on disk. Needed
    /// for iCloud access after a restart; not needed for messaging.
    pub store_credentials: bool,
    pub nac_url: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct CloudSaved {
    dsid: String,
    keychain: plist::Value,
    #[serde(default)]
    tokens: Option<plist::Value>,
    /// The passcode this device's own iCloud Keychain escrow record is
    /// sealed with. Random; never shown.
    device_password: String,
}

#[derive(Serialize, Deserialize, Default)]
struct Saved {
    #[serde(default)]
    push: Option<APSState>,
    #[serde(default)]
    users: Vec<IDSUser>,
    #[serde(default)]
    identity: Option<IDSNGMIdentity>,
    #[serde(default)]
    apple_id: Option<String>,
    #[serde(default)]
    account: Option<plist::Value>,
    #[serde(default)]
    cloud: Option<CloudSaved>,
}

enum CodeKind {
    Devices,
    Sms(VerifyBody),
}

struct Pending {
    account: Account,
    apple_id: String,
    hashed: Vec<u8>,
    kind: CodeKind,
}

struct Cloud {
    keychain: Arc<KeychainClient<Anisette>>,
    messages: CloudMessagesClient<Anisette>,
    device_password: String,
}

struct Inner {
    set: Settings,
    events: broadcast::Sender<Event>,
    saved: StdMutex<Saved>,
    os: StdMutex<Option<Arc<MacOSConfig>>>,
    aps: StdMutex<Option<APSConnection>>,
    aps_setup: Mutex<()>,
    client: StdMutex<Option<Arc<IMClient>>>,
    anisette: StdMutex<Option<ArcAnisetteClient<Anisette>>>,
    account: Mutex<Option<SharedAccount>>,
    pending: Mutex<Option<Pending>>,
    cloud: Mutex<Option<Arc<Cloud>>>,
    last_error: StdMutex<Option<String>>,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
    seen: StdMutex<VecDeque<String>>,
}

pub struct RealEngine {
    inner: Arc<Inner>,
}

fn lock<T>(m: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn failed(what: &str, e: impl std::fmt::Display) -> EngineError {
    EngineError::Failed(format!("{what}: {e}"))
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

fn to_plist_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, plist::Error> {
    let mut buf = Vec::new();
    plist::to_writer_xml(&mut buf, value)?;
    Ok(buf)
}

/// Run a piece of protocol work as its own task, so that a panic inside the
/// protocol library becomes an error here instead of taking the daemon down.
async fn guarded<T, F>(what: &'static str, fut: F) -> EngineResult<T>
where
    F: std::future::Future<Output = EngineResult<T>> + Send + 'static,
    T: Send + 'static,
{
    match tokio::spawn(fut).await {
        Ok(r) => r,
        Err(e) if e.is_panic() => {
            let payload = e.into_panic();
            let msg = payload.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| payload.downcast_ref::<String>().cloned()).unwrap_or_else(|| "no detail".into());
            Err(EngineError::Failed(format!("{what} failed inside the protocol library: {msg}")))
        }
        Err(e) => Err(failed(what, e)),
    }
}

fn login_error(e: icloud_auth::Error) -> EngineError {
    use icloud_auth::Error as E;
    match e {
        E::AuthSrp => EngineError::Invalid("Apple did not accept that Apple Account email or password".into()),
        E::AuthSrpWithMessage(code, msg) => EngineError::Failed(format!("Apple refused the sign-in: {msg} ({code})")),
        E::Bad2faCode => EngineError::Invalid("Apple did not accept that code".into()),
        E::ExtraStep(_) => EngineError::Failed("Apple wants this account attended to first: sign in at account.apple.com, then try again".into()),
        E::ErrorGettingAnisette(a) => EngineError::Failed(format!("could not get anisette data ({a}); check IMESSAGED_ANISETTE_URL or IMESSAGED_ANISETTE_COMMAND")),
        other => EngineError::Failed(format!("sign-in failed: {other}")),
    }
}

impl RealEngine {
    pub async fn start(set: Settings) -> anyhow::Result<RealEngine> {
        use anyhow::Context;
        std::fs::create_dir_all(&set.data_dir).with_context(|| format!("creating {}", set.data_dir.display()))?;

        // The keystore holds every private key behind the saved state. A
        // keystore that exists but cannot be read must stop the daemon: going
        // on with an empty one would orphan the registration.
        let keystore_path = set.data_dir.join("keystore.plist");
        let keystore_state: SoftwareKeystoreState = if keystore_path.exists() {
            plist::from_file(&keystore_path).with_context(|| format!("{} is unreadable; restore it or remove it to start over", keystore_path.display()))?
        } else {
            Default::default()
        };
        let ks_path = keystore_path.clone();
        keystore::init_keystore(SoftwareKeystore {
            state: StdRwLock::new(keystore_state),
            update_state: Box::new(move |state| match to_plist_bytes(state) {
                Ok(bytes) => {
                    if let Err(e) = write_private(&ks_path, &bytes) {
                        log::error!("could not save the keystore: {e}");
                    }
                }
                Err(e) => log::error!("could not serialise the keystore: {e}"),
            }),
            encryptor: NoEncryptor,
        });

        let state_path = set.data_dir.join("state.plist");
        let saved: Saved = if state_path.exists() {
            plist::from_file(&state_path).with_context(|| format!("{} is unreadable; restore it or remove it to sign in again", state_path.display()))?
        } else {
            Saved::default()
        };

        let hw_path = set.data_dir.join("hwconfig.plist");
        let os: Option<Arc<MacOSConfig>> = if hw_path.exists() {
            Some(Arc::new(plist::from_file(&hw_path).with_context(|| format!("{} is unreadable", hw_path.display()))?))
        } else {
            None
        };

        let (events, _) = broadcast::channel(1024);
        let inner = Arc::new(Inner {
            set,
            events,
            saved: StdMutex::new(saved),
            os: StdMutex::new(os),
            aps: StdMutex::new(None),
            aps_setup: Mutex::new(()),
            client: StdMutex::new(None),
            anisette: StdMutex::new(None),
            account: Mutex::new(None),
            pending: Mutex::new(None),
            cloud: Mutex::new(None),
            last_error: StdMutex::new(None),
            tasks: StdMutex::new(vec![]),
            seen: StdMutex::new(VecDeque::new()),
        });
        inner.clone().spawn_resume();
        Ok(RealEngine { inner })
    }
}

impl Inner {
    fn os(&self) -> EngineResult<Arc<MacOSConfig>> {
        lock(&self.os).clone().ok_or_else(|| EngineError::NotReady("no hardware key yet: run `imessaged hardware-key import`".into()))
    }

    fn client(&self) -> EngineResult<Arc<IMClient>> {
        lock(&self.client).clone().ok_or_else(|| {
            if lock(&self.saved).users.is_empty() {
                EngineError::NotReady("not signed in: run `imessaged login`".into())
            } else {
                EngineError::NotReady("still connecting to Apple; try again in a moment".into())
            }
        })
    }

    fn set_error(&self, e: Option<String>) {
        if let Some(e) = &e {
            log::warn!("{e}");
        }
        *lock(&self.last_error) = e;
    }

    fn save(&self) {
        let bytes = match to_plist_bytes(&*lock(&self.saved)) {
            Ok(b) => b,
            Err(e) => {
                log::error!("could not serialise the daemon state: {e}");
                return;
            }
        };
        if let Err(e) = write_private(&self.set.data_dir.join("state.plist"), &bytes) {
            log::error!("could not save the daemon state: {e}");
        }
    }

    fn spawn_resume(self: Arc<Self>) {
        if lock(&self.os).is_none() {
            return;
        }
        let me = self.clone();
        let task = tokio::spawn(async move {
            if let Err(e) = me.clone().resume().await {
                me.set_error(Some(format!("could not start: {e}")));
            }
        });
        lock(&self.tasks).push(task);
    }

    /// Connect, and if this data directory is already registered, start
    /// receiving.
    async fn resume(self: Arc<Self>) -> EngineResult<()> {
        let aps = self.clone().ensure_aps().await?;
        let (users, identity) = {
            let s = lock(&self.saved);
            (s.users.clone(), s.identity.clone())
        };
        if let (false, Some(identity)) = (users.is_empty(), identity) {
            self.start_client(aps, users, identity).await?;
        }
        Ok(())
    }

    async fn ensure_aps(self: Arc<Self>) -> EngineResult<APSConnection> {
        let _guard = self.aps_setup.lock().await;
        if let Some(aps) = lock(&self.aps).clone() {
            return Ok(aps);
        }
        let os = self.os()?;
        let saved_push = lock(&self.saved).push.clone();
        let (aps, error) = APSConnectionResource::new(os, saved_push).await;
        if let Some(e) = error {
            // The connection keeps retrying on its own; report and carry on.
            self.set_error(Some(format!("could not connect to Apple's push service yet: {e}")));
        }
        *lock(&self.aps) = Some(aps.clone());
        self.clone().save_push(&aps).await;

        // The push token and keys can change when the connection is rebuilt.
        let weak = Arc::downgrade(&self);
        let watched = Arc::downgrade(&aps);
        let mut signal = aps.generated_signal.subscribe();
        let task = tokio::spawn(async move {
            loop {
                match signal.recv().await {
                    Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                }
                let (Some(me), Some(aps)) = (weak.upgrade(), watched.upgrade()) else { break };
                me.set_error(None);
                me.save_push(&aps).await;
            }
        });
        lock(&self.tasks).push(task);
        Ok(aps)
    }

    async fn save_push(self: Arc<Self>, aps: &APSConnection) {
        let state = aps.state.read().await.clone();
        lock(&self.saved).push = Some(state);
        self.save();
    }

    /// Wait for the push connection to have a token: registration needs it.
    async fn wait_connected(&self, aps: &APSConnection) -> EngineResult<APSState> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        loop {
            let state = aps.state.read().await.clone();
            if state.token.is_some() {
                return Ok(state);
            }
            if tokio::time::Instant::now() > deadline {
                let why = lock(&self.last_error).clone().unwrap_or_else(|| "no answer from Apple's push service".into());
                return Err(EngineError::Failed(format!("not connected to Apple: {why}")));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    fn anisette(&self, os: &MacOSConfig, push: &APSState) -> ArcAnisetteClient<Anisette> {
        let mut slot = lock(&self.anisette);
        if let Some(a) = &*slot {
            return a.clone();
        }
        let provider = Anisette::new(&self.set.anisette, os.get_gsa_config(push, false), self.set.data_dir.join("anisette"));
        let client = Arc::new(Mutex::new(AnisetteClient::new(provider)));
        *slot = Some(client.clone());
        client
    }

    fn new_account(self: &Arc<Self>, os: &MacOSConfig, push: &APSState, persisted: Option<PersistAccountData>) -> EngineResult<Account> {
        let weak = Arc::downgrade(self);
        let keep = self.set.store_credentials;
        AppleAccount::new_with_anisette(
            os.get_gsa_config(push, false),
            self.anisette(os, push),
            persisted,
            Box::new(move |p: &PersistAccountData| {
                if !keep {
                    return;
                }
                if let Some(me) = weak.upgrade() {
                    lock(&me.saved).account = plist::to_value(p).ok();
                    me.save();
                }
            }),
        )
        .map_err(login_error)
    }

    async fn start_client(self: Arc<Self>, aps: APSConnection, users: Vec<IDSUser>, identity: IDSNGMIdentity) -> EngineResult<()> {
        let os = self.os()?;
        // Re-registration needs validation data, so have the emulator's
        // binary in place. Failing to fetch it is not fatal while the
        // current registration lasts.
        if let Err(e) = nac::ensure(&nac::binary_path(&self.set.data_dir), &self.set.nac_url).await {
            self.set_error(Some(e));
        }
        let sub = aps.messages_cont.subscribe();
        let weak = Arc::downgrade(&self);
        let client = IMClient::new(
            aps.clone(),
            users,
            identity,
            &[&MADRID_SERVICE],
            self.set.data_dir.join("id_cache.plist"),
            os,
            Box::new(move |users| {
                if let Some(me) = weak.upgrade() {
                    lock(&me.saved).users = users;
                    me.save();
                }
            }),
        )
        .await;
        let client = Arc::new(client);
        *lock(&self.client) = Some(client.clone());

        let handles = client.identity.get_handles().await;
        log::info!("ready as {}", handles.iter().map(|h| uri_to_handle(h)).collect::<Vec<_>>().join(", "));
        if let Some(handle) = handles.first() {
            let mut cache = client.identity.cache.lock().await;
            if let Err(e) = client.identity.ensure_private_self(&mut cache, handle, true).await {
                log::warn!("could not list this account's other devices: {e}");
            }
        }

        let task = tokio::spawn(receive_loop(Arc::downgrade(&self), client, sub));
        lock(&self.tasks).push(task);
        Ok(())
    }

    /// Walk Apple's sign-in states until signed in or a code is needed.
    async fn drive(self: Arc<Self>, mut account: Account, apple_id: String, hashed: Vec<u8>, mut state: LoginState) -> EngineResult<LoginStep> {
        let mut relogged = false;
        loop {
            match state {
                LoginState::LoggedIn => break,
                LoginState::NeedsExtraStep(step) => {
                    if account.get_pet().is_some() {
                        break;
                    }
                    return Err(EngineError::Failed(format!("Apple wants this account attended to first ({step}): sign in at account.apple.com, then try again")));
                }
                LoginState::NeedsDevice2FA => {
                    state = account.send_2fa_to_devices().await.map_err(login_error)?;
                }
                LoginState::NeedsSMS2FA => {
                    let extras = account.get_auth_extras().await.map_err(login_error)?;
                    let phone = extras.trusted_phone_numbers.first().ok_or_else(|| EngineError::Failed("the account has no trusted phone number to send a code to".into()))?;
                    state = account.send_sms_2fa_to_devices(phone.id).await.map_err(login_error)?;
                }
                LoginState::Needs2FAVerification => {
                    let phones = phones_of(&account).await;
                    *self.pending.lock().await = Some(Pending { account, apple_id, hashed, kind: CodeKind::Devices });
                    return Ok(LoginStep::NeedsCode { sent_to: "devices".into(), phones });
                }
                LoginState::NeedsSMS2FAVerification(body) => {
                    let phones = phones_of(&account).await;
                    *self.pending.lock().await = Some(Pending { account, apple_id, hashed, kind: CodeKind::Sms(body) });
                    return Ok(LoginStep::NeedsCode { sent_to: "sms".into(), phones });
                }
                LoginState::NeedsLogin => {
                    // After a code is accepted Apple wants the password exchange once more.
                    if relogged {
                        return Err(EngineError::Invalid("Apple did not accept that Apple Account email or password".into()));
                    }
                    relogged = true;
                    state = account.login_email_pass(&apple_id, &hashed).await.map_err(login_error)?;
                }
            }
        }
        self.finish(account, apple_id).await?;
        Ok(LoginStep::Done)
    }

    /// Signed-in Apple Account -> IDS identity -> registration -> client.
    async fn finish(self: Arc<Self>, account: Account, apple_id: String) -> EngineResult<()> {
        let os = self.os()?;
        if account.get_pet().is_none() {
            return Err(EngineError::Failed("Apple finished the sign-in without issuing a token; try again".into()));
        }
        nac::ensure(&nac::binary_path(&self.set.data_dir), &self.set.nac_url).await.map_err(EngineError::Failed)?;

        // iCloud alongside iMessage: its tokens are what the history import
        // uses. If Apple refuses it, sign in for messaging alone.
        let delegates = match login_apple_delegates(&account, None, os.as_ref(), &[LoginDelegate::IDS, LoginDelegate::MobileMe]).await {
            Ok(d) => d,
            Err(e) => {
                log::warn!("Apple refused the iCloud part of the sign-in ({e}); the iCloud history import will be unavailable");
                login_apple_delegates(&account, None, os.as_ref(), &[LoginDelegate::IDS]).await.map_err(|e| failed("signing in to iMessage", e))?
            }
        };
        let ids = delegates.ids.ok_or_else(|| EngineError::Failed("Apple returned no iMessage credentials for this account".into()))?;
        let user = authenticate_apple(ids, os.as_ref()).await.map_err(|e| failed("authenticating with iMessage", e))?;

        let aps = self.clone().ensure_aps().await?;
        let push = self.wait_connected(&aps).await?;
        let identity = match lock(&self.saved).identity.clone() {
            Some(i) => i,
            None => IDSNGMIdentity::new().map_err(|e| failed("creating this device's keys", e))?,
        };
        let mut users = vec![user];
        register(os.as_ref(), &push, &[&MADRID_SERVICE], &mut users, &identity).await.map_err(|e| {
            EngineError::Failed(format!(
                "Apple refused to register this device for iMessage: {e}. The hardware key may be incomplete, or its Mac may be blocked or already in heavy use"
            ))
        })?;

        let cloud = account.persisted.as_ref().zip(delegates.mobileme.as_ref()).and_then(|(p, mobileme)| {
            let dsid = p.dsid.to_string();
            let keychain = KeychainClientState::new(dsid.clone(), p.adsid.clone(), mobileme)?;
            let existing = lock(&self.saved).cloud.clone().filter(|c| c.dsid == dsid);
            Some(match existing {
                // Signing in again must not throw away keychain membership.
                Some(c) => c,
                None => CloudSaved {
                    dsid,
                    keychain: plist::to_value(&keychain).ok()?,
                    tokens: None,
                    device_password: {
                        use rand::Rng;
                        let bytes: [u8; 24] = rand::thread_rng().gen();
                        bytes.iter().map(|b| format!("{b:02x}")).collect()
                    },
                },
            })
        });
        {
            let mut s = lock(&self.saved);
            s.users = users.clone();
            s.identity = Some(identity.clone());
            s.apple_id = Some(apple_id);
            s.cloud = cloud;
            s.account = if self.set.store_credentials { account.persisted.as_ref().and_then(|p| plist::to_value(p).ok()) } else { None };
        }
        self.save();
        *self.account.lock().await = Some(Arc::new(DebugMutex::new(account)));
        *self.cloud.lock().await = None;
        self.set_error(None);
        self.stop_client();
        self.start_client(aps, users, identity).await
    }

    fn stop_client(&self) {
        *lock(&self.client) = None;
    }

    async fn shared_account(self: &Arc<Self>) -> EngineResult<SharedAccount> {
        let mut slot = self.account.lock().await;
        if let Some(a) = &*slot {
            return Ok(a.clone());
        }
        let persisted: PersistAccountData = lock(&self.saved)
            .account
            .as_ref()
            .and_then(|v| plist::from_value(v).ok())
            .ok_or_else(|| EngineError::NotReady("iCloud needs the Apple Account again: run `imessaged login` (messaging is unaffected)".into()))?;
        let os = self.os()?;
        let aps = self.clone().ensure_aps().await?;
        let push = aps.state.read().await.clone();
        let account = Arc::new(DebugMutex::new(self.new_account(&os, &push, Some(persisted))?));
        *slot = Some(account.clone());
        Ok(account)
    }

    async fn cloud(self: &Arc<Self>) -> EngineResult<Arc<Cloud>> {
        let mut slot = self.cloud.lock().await;
        if let Some(c) = &*slot {
            return Ok(c.clone());
        }
        let saved = lock(&self.saved)
            .cloud
            .clone()
            .ok_or_else(|| EngineError::NotReady("this sign-in has no iCloud access: run `imessaged login` again, and check that iCloud is on for the account".into()))?;
        let os = self.os()?;
        let account = self.shared_account().await?;
        let aps = self.clone().ensure_aps().await?;
        let push = aps.state.read().await.clone();
        let anisette = self.anisette(&os, &push);

        let token_state: TokenProviderState = saved.tokens.as_ref().and_then(|v| plist::from_value(v).ok()).unwrap_or_default();
        let weak = Arc::downgrade(self);
        let tokens = TokenProvider::new(
            account,
            os.clone(),
            token_state,
            Box::new(move |state| {
                if let Some(me) = weak.upgrade() {
                    if let Some(c) = lock(&me.saved).cloud.as_mut() {
                        c.tokens = plist::to_value(state).ok();
                    }
                    me.save();
                }
            }),
        );
        let cloudkit = Arc::new(CloudKitClient {
            state: DebugRwLock::new(CloudKitState::new(saved.dsid.clone()).ok_or_else(|| EngineError::Failed("could not set up iCloud access".into()))?),
            anisette: anisette.clone(),
            config: os.clone(),
            token_provider: tokens.clone(),
        });
        let keychain_state: KeychainClientState = plist::from_value(&saved.keychain).map_err(|e| failed("reading the saved iCloud Keychain state", e))?;
        let weak = Arc::downgrade(self);
        let keychain = Arc::new(KeychainClient {
            anisette,
            token_provider: tokens,
            state: DebugRwLock::new(keychain_state),
            config: os,
            update_state: Box::new(move |state| {
                if let Some(me) = weak.upgrade() {
                    if let (Some(c), Ok(v)) = (lock(&me.saved).cloud.as_mut(), plist::to_value(state)) {
                        c.keychain = v;
                    }
                    me.save();
                }
            }),
            container: Mutex::new(None),
            security_container: Mutex::new(None),
            client: cloudkit.clone(),
        });
        let cloud = Arc::new(Cloud { messages: CloudMessagesClient::new(cloudkit, keychain.clone()), keychain, device_password: saved.device_password });
        *slot = Some(cloud.clone());
        Ok(cloud)
    }

    /// The handle to send from: the one of mine already in the chat, else
    /// the first registered (email handles sort before phone numbers).
    fn sender_for(chat: &ChatRef, my_uris: &[String]) -> Option<String> {
        chat.participants.iter().map(|p| handle_to_uri(p)).find(|p| my_uris.contains(p)).or_else(|| my_uris.first().cloned())
    }

    async fn upload(&self, aps: &APSConnection, path: &Path) -> EngineResult<IndexedMessagePart> {
        let bytes = tokio::fs::read(path).await.map_err(|e| EngineError::Invalid(format!("cannot read {}: {e}", path.display())))?;
        if bytes.is_empty() {
            return Err(EngineError::Invalid(format!("{} is empty", path.display())));
        }
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "attachment".into());
        let mime = mime_guess::from_path(path).first_or_octet_stream().essence_str().to_string();
        let prepared = MMCSFile::prepare_put(Cursor::new(&bytes[..])).await.map_err(|e| failed("preparing the attachment", e))?;
        let attachment = Attachment::new_mmcs(aps, &prepared, Cursor::new(&bytes[..]), &mime, convert::uti_for_mime(&mime), &name, |_, _| {})
            .await
            .map_err(|e| failed("uploading the attachment", e))?;
        Ok(IndexedMessagePart { part: MessagePart::Attachment(attachment), idx: None, ext: None })
    }
}

async fn phones_of(account: &Account) -> Vec<TrustedPhone> {
    match account.get_auth_extras().await {
        Ok(extras) => extras.trusted_phone_numbers.iter().map(|p| TrustedPhone { id: p.id, number: p.number_with_dial_code.clone() }).collect(),
        Err(_) => vec![],
    }
}

/// Push messages -> rustpush -> events, plus the acknowledgements a sender's
/// "Delivered" depends on.
async fn receive_loop(weak: Weak<Inner>, client: Arc<IMClient>, mut sub: broadcast::Receiver<rustpush::APSMessage>) {
    loop {
        let msg = match sub.recv().await {
            Ok(m) => m,
            Err(broadcast::error::RecvError::Lagged(n)) => {
                log::warn!("fell behind Apple's push stream; {n} push messages were dropped");
                continue;
            }
            Err(broadcast::error::RecvError::Closed) => break,
        };
        let Some(inner) = weak.upgrade() else { break };
        // A replaced client (after signing in again) stops its own loop.
        if !lock(&inner.client).as_ref().is_some_and(|c| Arc::ptr_eq(c, &client)) {
            break;
        }
        let inst = match tokio::time::timeout(CALL_TIMEOUT, client.handle(msg)).await {
            Ok(Ok(Some(i))) => i,
            Ok(Ok(None)) => continue,
            Ok(Err(e)) => {
                log::warn!("could not read an incoming message: {e}");
                continue;
            }
            Err(_) => {
                log::warn!("gave up on an incoming message after {} seconds", CALL_TIMEOUT.as_secs());
                continue;
            }
        };

        let my_uris = client.identity.get_handles().await;
        let mine: Vec<String> = my_uris.iter().map(|h| uri_to_handle(h)).collect();
        let from_me = inst.sender.as_ref().is_some_and(|s| my_uris.contains(s));

        // Acknowledge even a redelivery, so the sender sees "Delivered".
        if let Some(ctx) = &inst.certified_context {
            if let Ok(Err(e)) = tokio::time::timeout(CALL_TIMEOUT, client.identity.certify_delivery(MADRID, ctx, false)).await {
                log::debug!("could not acknowledge a message: {e}");
            }
        } else if inst.send_delivered && !from_me && inst.has_payload() {
            if let (Some(conv), Some(me)) = (inst.conversation.clone(), my_uris.first().cloned()) {
                let me = conv.participants.iter().find(|p| my_uris.contains(p)).cloned().unwrap_or(me);
                let mut receipt = MessageInst::new(conv, &me, Rp::Delivered);
                receipt.id = inst.id.clone();
                receipt.target = inst.target.clone();
                if let Ok(Err(e)) = tokio::time::timeout(CALL_TIMEOUT, client.send(&mut receipt)).await {
                    log::debug!("could not send a delivery receipt: {e}");
                }
            }
        }

        if inst.has_payload() {
            let mut seen = lock(&inner.seen);
            if seen.contains(&inst.id) {
                continue;
            }
            seen.push_back(inst.id.clone());
            if seen.len() > 512 {
                seen.pop_front();
            }
        }
        if inst.verification_failed {
            log::warn!("message {} could not be verified as coming from its claimed sender", inst.id);
        }
        for event in convert::events(&inst, &mine) {
            let _ = inner.events.send(event);
        }
    }
}

fn digits_only(code: &str) -> EngineResult<String> {
    let code: String = code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return Err(EngineError::Invalid("the code is six digits".into()));
    }
    Ok(code)
}

#[async_trait::async_trait]
impl Engine for RealEngine {
    async fn status(&self) -> EngineStatus {
        let i = &self.inner;
        let os = lock(&i.os).clone();
        let client = lock(&i.client).clone();
        let (apple_id, registered, saved_handles) = {
            let s = lock(&i.saved);
            let handles: Vec<String> = s.users.iter().filter_map(|u| u.registration.get(MADRID)).flat_map(|r| r.handles.iter().map(|h| uri_to_handle(h))).collect();
            (s.apple_id.clone(), !s.users.is_empty(), handles)
        };
        let pending = i.pending.try_lock().map(|p| p.is_some()).unwrap_or(false);
        let state = if os.is_none() {
            State::NeedsHardwareKey
        } else if client.is_some() {
            State::Ready
        } else if pending {
            State::NeedsCode
        } else if registered {
            // Registered, and the message client is still coming up.
            State::Starting
        } else {
            State::NeedsLogin
        };
        let connected = lock(&i.aps).as_ref().is_some_and(|aps| matches!(*aps.resource_state.borrow(), ResourceState::Generated));
        let handles = match &client {
            Some(c) => c.identity.get_handles().await.iter().map(|h| uri_to_handle(h)).collect(),
            None => saved_handles,
        };
        EngineStatus { state, connected, apple_id, handles, device: os.map(|o| o.inner.product_name.clone()), error: lock(&i.last_error).clone() }
    }

    async fn import_hardware_key(&self, key: &str) -> EngineResult<()> {
        let i = &self.inner;
        let config = crate::hwkey::parse(key).map_err(EngineError::Invalid)?;
        if let Some(current) = lock(&i.os).as_ref() {
            if current.inner.platform_serial_number == config.inner.platform_serial_number {
                return Ok(());
            }
            return Err(EngineError::Invalid(
                "this data directory already has a different Mac's hardware key. A registration belongs to the Mac it was made with: use a fresh data directory for another key".into(),
            ));
        }
        let bytes = to_plist_bytes(&config).map_err(|e| failed("saving the hardware key", e))?;
        write_private(&i.set.data_dir.join("hwconfig.plist"), &bytes).map_err(|e| failed("saving the hardware key", e))?;
        *lock(&i.os) = Some(Arc::new(config));
        i.clone().spawn_resume();
        Ok(())
    }

    async fn login_start(&self, apple_id: &str, password: &str) -> EngineResult<LoginStep> {
        let inner = self.inner.clone();
        let apple_id = apple_id.trim().to_string();
        if apple_id.is_empty() || password.is_empty() {
            return Err(EngineError::Invalid("an Apple Account email and password are both needed".into()));
        }
        let hashed = Sha256::digest(password.as_bytes()).to_vec();
        guarded("signing in", async move {
            let os = inner.os()?;
            nac::ensure(&nac::binary_path(&inner.set.data_dir), &inner.set.nac_url).await.map_err(EngineError::Failed)?;
            let aps = inner.clone().ensure_aps().await?;
            let push = inner.wait_connected(&aps).await?;
            *inner.pending.lock().await = None;
            let mut account = inner.new_account(&os, &push, None)?;
            let state = account.login_email_pass(&apple_id, &hashed).await.map_err(login_error)?;
            inner.drive(account, apple_id, hashed, state).await
        })
        .await
    }

    async fn login_sms(&self, phone_id: Option<u32>) -> EngineResult<LoginStep> {
        let inner = self.inner.clone();
        guarded("requesting a text message code", async move {
            let mut slot = inner.pending.lock().await;
            let pending = slot.as_mut().ok_or_else(|| EngineError::NotReady("no sign-in is waiting for a code: start with `imessaged login`".into()))?;
            let phones = phones_of(&pending.account).await;
            let id = match phone_id {
                Some(id) if phones.iter().any(|p| p.id == id) => id,
                Some(id) => return Err(EngineError::Invalid(format!("the account has no trusted phone number with id {id}"))),
                None => phones.first().map(|p| p.id).ok_or_else(|| EngineError::Failed("the account has no trusted phone number to send a code to".into()))?,
            };
            match pending.account.send_sms_2fa_to_devices(id).await.map_err(login_error)? {
                LoginState::NeedsSMS2FAVerification(body) => {
                    pending.kind = CodeKind::Sms(body);
                    Ok(LoginStep::NeedsCode { sent_to: "sms".into(), phones })
                }
                other => Err(EngineError::Failed(format!("Apple answered the request for a text message unexpectedly ({other:?})"))),
            }
        })
        .await
    }

    async fn login_code(&self, code: &str) -> EngineResult<LoginStep> {
        let code = digits_only(code)?;
        let inner = self.inner.clone();
        guarded("checking the code", async move {
            let mut pending = inner.pending.lock().await.take().ok_or_else(|| EngineError::NotReady("no sign-in is waiting for a code: start with `imessaged login`".into()))?;
            let result = match &pending.kind {
                CodeKind::Devices => pending.account.verify_2fa(code).await,
                CodeKind::Sms(body) => pending.account.verify_sms_2fa(code, body.clone()).await,
            };
            match result {
                Ok(state) => inner.drive(pending.account, pending.apple_id, pending.hashed, state).await,
                Err(e) => {
                    // A wrong code leaves the sign-in open for another try.
                    let retry = matches!(e, icloud_auth::Error::Bad2faCode);
                    if retry {
                        *inner.pending.lock().await = Some(pending);
                    }
                    Err(login_error(e))
                }
            }
        })
        .await
    }

    async fn logout(&self) -> EngineResult<()> {
        let i = &self.inner;
        i.stop_client();
        *i.pending.lock().await = None;
        *i.account.lock().await = None;
        *i.cloud.lock().await = None;
        *lock(&i.anisette) = None;
        {
            let mut s = lock(&i.saved);
            s.users.clear();
            s.apple_id = None;
            s.account = None;
            s.cloud = None;
        }
        i.save();
        let _ = std::fs::remove_dir_all(i.set.data_dir.join("anisette"));
        let _ = std::fs::remove_file(i.set.data_dir.join("id_cache.plist"));
        i.set_error(None);
        Ok(())
    }

    async fn my_handles(&self) -> Vec<String> {
        self.status().await.handles
    }

    async fn send(&self, chat: &ChatRef, out: Outgoing) -> EngineResult<Sent> {
        let inner = self.inner.clone();
        let chat = chat.clone();
        guarded("sending", async move {
            let client = inner.client()?;
            let aps = lock(&inner.aps).clone().ok_or_else(|| EngineError::NotReady("not connected to Apple yet".into()))?;
            let my_uris = client.identity.get_handles().await;
            let sender = Inner::sender_for(&chat, &my_uris).ok_or_else(|| EngineError::NotReady("this account has no address registered with iMessage".into()))?;

            let mut parts = vec![];
            let mut sent_files = vec![];
            if let Outgoing::Text { files, .. } = &out {
                for path in files {
                    let part = inner.upload(&aps, path).await?;
                    if let MessagePart::Attachment(a) = &part.part {
                        sent_files.push(NewAttachment { name: a.name.clone(), mime: a.mime.clone(), size: a.get_size() as i64, locator: serde_json::to_string(a).ok(), path: Some(path.to_string_lossy().into_owned()) });
                    }
                    parts.push(part);
                }
            }
            let message = convert::outgoing(&out, parts)?;
            let mut inst = MessageInst::new(convert::conversation(&chat), &sender, message);
            if let Outgoing::Read { last_message } = &out {
                inst.id = last_message.clone();
            }
            let job = tokio::time::timeout(CALL_TIMEOUT, client.send(&mut inst))
                .await
                .map_err(|_| EngineError::Failed(format!("Apple did not answer within {} seconds", CALL_TIMEOUT.as_secs())))?
                .map_err(|e| match e {
                    rustpush::PushError::NoValidTargets => EngineError::Invalid("none of the recipients can receive iMessage".into()),
                    e => failed("sending", e),
                })?;
            // The send is accepted; a later per-device failure is reported as an event.
            if let Some(handle) = job.handle {
                let events = inner.events.clone();
                let guid = inst.id.clone();
                tokio::spawn(async move {
                    if let Ok(Err(e)) = handle.await {
                        let _ = events.send(Event::SendFailed { guid, reason: e.to_string() });
                    }
                });
            }
            Ok(Sent {
                guid: inst.id.clone(),
                sent_at: if inst.sent_timestamp > 0 { inst.sent_timestamp as Millis } else { now_ms() },
                sender: uri_to_handle(&sender),
                attachments: sent_files,
                chat: inst.conversation.as_ref().map(convert::chat_ref).unwrap_or(chat),
            })
        })
        .await
    }

    async fn lookup(&self, handles: &[String]) -> EngineResult<Vec<(String, bool)>> {
        let inner = self.inner.clone();
        let handles = handles.to_vec();
        guarded("looking up addresses", async move {
            let client = inner.client()?;
            let me = client.identity.get_handles().await.first().cloned().ok_or_else(|| EngineError::NotReady("this account has no address registered with iMessage".into()))?;
            let uris: Vec<String> = handles.iter().map(|h| handle_to_uri(h)).collect();
            let valid = client.identity.validate_targets(&uris, MADRID, &me).await.map_err(|e| failed("looking up addresses", e))?;
            Ok(handles.into_iter().zip(uris).map(|(h, uri)| (h, valid.contains(&uri))).collect())
        })
        .await
    }

    async fn download(&self, locator: &str, dest: &Path) -> EngineResult<()> {
        if let Some(record) = locator.strip_prefix("icloud:") {
            return self.cloud_download(record, dest).await;
        }
        let inner = self.inner.clone();
        let attachment: Attachment = serde_json::from_str(locator).map_err(|e| failed("reading the attachment's download details", e))?;
        let dest = dest.to_path_buf();
        guarded("downloading the attachment", async move {
            let aps = lock(&inner.aps).clone().ok_or_else(|| EngineError::NotReady("not connected to Apple yet".into()))?;
            let tmp = dest.with_extension("part");
            let file = std::fs::File::create(&tmp).map_err(|e| failed("creating the attachment file", e))?;
            let result = attachment.get_attachment(&aps, file, |_, _| {}).await;
            match result {
                Ok(()) => std::fs::rename(&tmp, &dest).map_err(|e| failed("saving the attachment", e)),
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    Err(failed("downloading the attachment (Apple keeps attachments for about 30 days)", e))
                }
            }
        })
        .await
    }

    fn events(&self) -> broadcast::Receiver<Event> {
        self.inner.events.subscribe()
    }

    async fn cloud_trusted(&self) -> EngineResult<bool> {
        let inner = self.inner.clone();
        guarded("checking iCloud Keychain", async move { Ok(inner.cloud().await?.keychain.is_in_clique().await) }).await
    }

    async fn cloud_devices(&self) -> EngineResult<Vec<TrustDevice>> {
        let inner = self.inner.clone();
        guarded("listing the account's devices", async move {
            let cloud = inner.cloud().await?;
            let bottles = cloud.keychain.get_viable_bottles().await.map_err(|e| failed("listing the account's devices", e))?;
            Ok(bottles
                .into_iter()
                .map(|(_, meta)| TrustDevice { id: meta.bottle_id, serial: meta.serial, build: meta.build, saved: meta.timestamp })
                .collect())
        })
        .await
    }

    async fn cloud_join(&self, device_id: &str, passcode: &str) -> EngineResult<()> {
        let inner = self.inner.clone();
        let device_id = device_id.to_string();
        let passcode = passcode.to_string();
        guarded("joining iCloud Keychain", async move {
            let cloud = inner.cloud().await?;
            let bottles = cloud.keychain.get_viable_bottles().await.map_err(|e| failed("listing the account's devices", e))?;
            let (bottle, _) = bottles
                .into_iter()
                .find(|(_, meta)| meta.bottle_id == device_id || meta.serial == device_id)
                .ok_or_else(|| EngineError::Invalid(format!("no device {device_id} on this account: list them with `imessaged icloud devices`")))?;
            cloud
                .keychain
                .join_clique_from_escrow(&bottle, passcode.as_bytes(), cloud.device_password.as_bytes())
                .await
                .map_err(|e| EngineError::Failed(format!("could not join iCloud Keychain: {e}. Check the passcode: it is the one that unlocks the chosen device")))?;
            if let Err(e) = cloud.keychain.sync_keychain(&KEYCHAIN_ZONES).await {
                log::warn!("joined iCloud Keychain, but the first key sync failed: {e}");
            }
            Ok(())
        })
        .await
    }

    async fn cloud_page(&self, zone: CloudZone, token: Option<Vec<u8>>) -> EngineResult<CloudPage> {
        let inner = self.inner.clone();
        guarded("reading Messages in iCloud", async move {
            let cloud = inner.cloud().await?;
            let read = |e: rustpush::PushError| failed("reading Messages in iCloud", e);
            let mut page = CloudPage::default();
            match zone {
                CloudZone::Chats => {
                    let (token, records, _) = cloud.messages.sync_chats(token).await.map_err(read)?;
                    page.token = token;
                    page.records = records.len();
                    for chat in records.into_values().flatten() {
                        let is_group = chat.style == 43;
                        let mut participants: Vec<String> = chat.participants.iter().map(|p| uri_to_handle(&p.uri)).collect();
                        if !chat.last_addressed_handle.is_empty() {
                            participants.push(uri_to_handle(&chat.last_addressed_handle));
                        }
                        page.chats.push(CloudChatRow {
                            identifier: chat.chat_identifier.clone(),
                            is_group,
                            chat: ChatRef {
                                participants,
                                group_id: Some(chat.group_id.clone()).filter(|g| is_group && !g.is_empty()),
                                name: chat.display_name.clone().filter(|n| !n.is_empty()),
                            },
                        });
                    }
                }
                CloudZone::Messages => {
                    let (token, records, _) = cloud.messages.sync_messages(token).await.map_err(read)?;
                    page.token = token;
                    page.records = records.len();
                    page.messages = records.into_values().flatten().filter_map(cloud_message).collect();
                }
                CloudZone::Attachments => {
                    let (token, records, _) = cloud.messages.sync_attachments(token).await.map_err(read)?;
                    page.token = token;
                    page.records = records.len();
                    for (record, attachment) in records {
                        let Some(attachment) = attachment else { continue };
                        let meta = &attachment.cm.0;
                        let name = meta
                            .transfer_name
                            .clone()
                            .or_else(|| meta.filename.as_ref().and_then(|f| f.rsplit('/').next().map(str::to_string)))
                            .unwrap_or_else(|| "attachment".into());
                        page.attachments.push(CloudAttachmentRow {
                            record,
                            guid: meta.guid.clone(),
                            mime: meta.mime_type.clone().unwrap_or_else(|| mime_guess::from_path(&name).first_or_octet_stream().essence_str().to_string()),
                            name,
                            size: meta.total_bytes.max(0),
                        });
                    }
                }
            }
            Ok(page)
        })
        .await
    }

    async fn cloud_download(&self, record: &str, dest: &Path) -> EngineResult<()> {
        let inner = self.inner.clone();
        let record = record.to_string();
        let dest = dest.to_path_buf();
        guarded("downloading from iCloud", async move {
            let cloud = inner.cloud().await?;
            let tmp = dest.with_extension("part");
            let file = std::fs::File::create(&tmp).map_err(|e| failed("creating the attachment file", e))?;
            match cloud.messages.download_attachment(HashMap::from([(record, file)])).await {
                Ok(()) => std::fs::rename(&tmp, &dest).map_err(|e| failed("saving the attachment", e)),
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    Err(failed("downloading from iCloud", e))
                }
            }
        })
        .await
    }

    async fn shutdown(&self) {
        let i = &self.inner;
        i.stop_client();
        for task in lock(&i.tasks).drain(..) {
            task.abort();
        }
        let aps = lock(&i.aps).clone();
        if let Some(aps) = aps {
            let state = aps.state.read().await.clone();
            lock(&i.saved).push = Some(state);
        }
        i.save();
    }
}

/// Apple's reference date (2001-01-01) in Unix milliseconds.
const APPLE_EPOCH_MS: i64 = 978_307_200_000;

fn cloud_message(m: rustpush::cloud_messages::CloudMessage) -> Option<CloudMessageRow> {
    let CloudMessageType::Message { reaction, proto, proto2, proto4, .. } = &m.message else { return None };
    let from_me = m.flags.contains(MessageFlags::IS_FROM_ME);
    // Timestamps are nanoseconds since 2001; very old rows are in seconds.
    let sent_at = if m.time > 100_000_000_000 { m.time / 1_000_000 + APPLE_EPOCH_MS } else { m.time * 1000 + APPLE_EPOCH_MS };
    let sender = uri_to_handle(if from_me { &m.destination_caller_id } else { &m.sender });
    let mut text = proto.text.clone().unwrap_or_default();
    if text.is_empty() {
        if let Some(body) = &proto.attributed_body {
            text = typedstream_text(body).unwrap_or_default();
        }
    }
    let text = text.replace(['\u{fffc}', '\u{fffd}'], "").trim().to_string();

    let mut tapback = None;
    if *reaction {
        let kind = proto.associated_message_type.unwrap_or(0);
        let target = proto.associated_message_guid.clone().unwrap_or_default();
        // "p:0/GUID" or "bp:GUID": the guid is what follows the last separator.
        let target = target.rsplit(['/', ':']).next().unwrap_or("").to_string();
        let (base, added) = if (3000..3100).contains(&kind) { (kind - 1000, false) } else { (kind, true) };
        let name = match base {
            2000 => Some("love".to_string()),
            2001 => Some("like".to_string()),
            2002 => Some("dislike".to_string()),
            2003 => Some("laugh".to_string()),
            2004 => Some("emphasize".to_string()),
            2005 => Some("question".to_string()),
            2006 => proto4.as_ref().and_then(|p| p.associated_message_emoji.clone()),
            _ => None,
        };
        match (name, target.is_empty()) {
            (Some(name), false) => tapback = Some((target, name, added)),
            // Stickers and the like: not text, not a tapback we keep.
            _ => return None,
        }
    } else if text.is_empty() && proto.subject.as_deref().unwrap_or("").is_empty() && !m.flags.contains(MessageFlags::IS_AUDIO_MESSAGE) {
        // Nothing to show and nothing to attach files to is not kept. A
        // message that is only attachments still has placeholder text
        // upstream, which the attributed-body branch above preserves as
        // empty text, so keep those: they carry attachment references.
        if proto.attributed_body.is_none() {
            return None;
        }
    }

    Some(CloudMessageRow {
        guid: m.guid.clone(),
        chat_identifier: m.chat_id.clone(),
        sender,
        from_me,
        text,
        subject: proto.subject.clone().filter(|s| !s.is_empty()),
        sent_at,
        service: if m.service.is_empty() { "iMessage".into() } else { m.service.clone() },
        reply_to: proto2.as_ref().and_then(|p| p.reply.clone()).map(|r| r.rsplit(':').next().unwrap_or("").to_string()).filter(|r| !r.is_empty()),
        reaction: tapback,
        read: m.flags.contains(MessageFlags::IS_READ),
        attachment_guids: proto.attributed_body.as_deref().map(attachment_guids).unwrap_or_default(),
    })
}

/// Pull the plain string out of a `typedstream`-archived NSAttributedString,
/// which is how Messages stores text that has formatting or attachments.
/// This reads the first NSString in the archive: a length (one byte, or
/// 0x81 and two bytes, or 0x82 and four) followed by UTF-8.
pub fn typedstream_text(body: &[u8]) -> Option<String> {
    let marker = b"NSString";
    let at = body.windows(marker.len()).position(|w| w == marker)? + marker.len();
    // After the class name: class version bytes, then '+' introducing the string.
    let plus = at + body.get(at..)?.iter().take(12).position(|b| *b == b'+')?;
    let mut p = plus + 1;
    let len = match *body.get(p)? {
        0x81 => {
            let n = u16::from_le_bytes([*body.get(p + 1)?, *body.get(p + 2)?]) as usize;
            p += 3;
            n
        }
        0x82 => {
            let n = u32::from_le_bytes([*body.get(p + 1)?, *body.get(p + 2)?, *body.get(p + 3)?, *body.get(p + 4)?]) as usize;
            p += 5;
            n
        }
        n => {
            p += 1;
            n as usize
        }
    };
    let bytes = body.get(p..p.checked_add(len)?)?;
    Some(String::from_utf8_lossy(bytes).into_owned())
}

/// Attachment guids an attributed body refers to, in order.
pub fn attachment_guids(body: &[u8]) -> Vec<String> {
    let marker = b"__kIMFileTransferGUIDAttributeName";
    if !body.windows(marker.len()).any(|w| w == marker) {
        return vec![];
    }
    let is_hex = |b: u8| b.is_ascii_digit() || (b'A'..=b'F').contains(&b);
    let mut out = vec![];
    let mut i = 0;
    while i + 36 <= body.len() {
        let w = &body[i..i + 36];
        let shaped = w.iter().enumerate().all(|(n, b)| if matches!(n, 8 | 13 | 18 | 23) { *b == b'-' } else { is_hex(*b) });
        if shaped {
            // Guids are sometimes written "at_0_<uuid>"; keep the prefix.
            let mut start = i;
            if i >= 5 && body[i - 5..i].starts_with(b"at_") && body[i - 1] == b'_' {
                start = i - 5;
            }
            let guid = String::from_utf8_lossy(&body[start..i + 36]).into_owned();
            if !out.contains(&guid) {
                out.push(guid);
            }
            i += 36;
        } else {
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typedstream_short_and_long() {
        let mut body = b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x12NSAttributedString\x00\x84\x84\x08NSObject\x00\x85\x92\x84\x84\x84\x08NSString\x01\x94\x84\x01+".to_vec();
        let mut short = body.clone();
        short.extend_from_slice(b"\x05hello\x86\x84");
        assert_eq!(typedstream_text(&short).as_deref(), Some("hello"));
        let long_text = "x".repeat(300);
        body.push(0x81);
        body.extend_from_slice(&300u16.to_le_bytes());
        body.extend_from_slice(long_text.as_bytes());
        assert_eq!(typedstream_text(&body).as_deref(), Some(long_text.as_str()));
        assert_eq!(typedstream_text(b"no string here"), None);
        assert_eq!(typedstream_text(b"NSString\x01+\x7fshort"), None, "a length past the end is not read");
    }

    #[test]
    fn finds_attachment_guids() {
        let body = b"..__kIMFileTransferGUIDAttributeName..\x29at_0_0A1B2C3D-0000-1111-2222-333344445555..0A1B2C3D-0000-1111-2222-333344445556..";
        assert_eq!(attachment_guids(body), ["at_0_0A1B2C3D-0000-1111-2222-333344445555", "0A1B2C3D-0000-1111-2222-333344445556"]);
        assert!(attachment_guids(b"0A1B2C3D-0000-1111-2222-333344445555").is_empty(), "only bodies that mention attachments");
    }

    /// Everything the engine does before it has a hardware key, which is
    /// everything that needs no network. One test: the keystore is a
    /// process-wide singleton, so the engine can start once per process.
    #[tokio::test]
    async fn starts_empty_and_says_what_it_needs() {
        let dir = tempfile::tempdir().unwrap();
        let settings = || Settings { data_dir: dir.path().to_path_buf(), anisette: Source::Server("http://127.0.0.1:1".into()), store_credentials: true, nac_url: "http://127.0.0.1:1/none".into() };
        let engine = RealEngine::start(settings()).await.unwrap();
        let status = engine.status().await;
        assert_eq!(status.state, State::NeedsHardwareKey);
        assert!(!status.connected && status.handles.is_empty() && status.device.is_none());

        let needs_key = |r: EngineResult<LoginStep>| matches!(r, Err(EngineError::NotReady(m)) if m.contains("hardware key"));
        assert!(needs_key(engine.login_start("a@b.com", "pw").await));
        assert!(matches!(engine.login_code("123456").await, Err(EngineError::NotReady(_))), "no sign-in is waiting");
        assert!(matches!(engine.login_code("12").await, Err(EngineError::Invalid(_))));
        assert!(matches!(engine.import_hardware_key("garbage").await, Err(EngineError::Invalid(_))));
        let chat = ChatRef { participants: vec!["a@b.com".into()], group_id: None, name: None };
        let out = Outgoing::Text { text: "x".into(), subject: None, reply_to: None, files: vec![], effect: None };
        assert!(matches!(engine.send(&chat, out).await, Err(EngineError::NotReady(_))));
        assert!(matches!(engine.cloud_trusted().await, Err(EngineError::NotReady(_))));

        // Shutting down writes the state file, private to its owner.
        engine.shutdown().await;
        let state = dir.path().join("state.plist");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&state).unwrap().permissions().mode() & 0o777, 0o600);
        let saved: Saved = plist::from_file(&state).unwrap();
        assert!(saved.users.is_empty() && saved.push.is_none() && saved.cloud.is_none());

        // A state file that cannot be read stops the daemon instead of
        // silently starting over.
        std::fs::write(&state, b"not a plist").unwrap();
        let err = match RealEngine::start(settings()).await {
            Ok(_) => panic!("started on a corrupt state file"),
            Err(e) => format!("{e:#}"),
        };
        assert!(err.contains("state.plist"), "{err}");
    }

    #[test]
    fn codes() {
        assert_eq!(digits_only("123 456").unwrap(), "123456");
        assert!(digits_only("12345").is_err());
        assert!(digits_only("12345a").is_err());
    }
}
