use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize};
use shomei_core::{
    CHALLENGE_TTL, DeviceKey, MAX_IDENTITIES_BYTES, YubikeyPolicy, build_webauthn, sha256,
    visit_identities,
};
use tokio::sync::watch;
use webauthn_rs::prelude::*;
use webauthn_rs_proto::UserVerificationPolicy;

use crate::config::Limits;

const MAX_REJECTED_LOGS: usize = 16;
const UNAUTHORIZED: ApiError = ApiError(StatusCode::UNAUTHORIZED, "YubiKey verification failed");
const NOT_ALLOWED: ApiError = ApiError(StatusCode::FORBIDDEN, "No YubiKey is enrolled");

#[derive(Debug)]
pub struct ApiError(pub StatusCode, pub &'static str);

impl ApiError {
    pub fn internal(error: impl std::fmt::Display) -> Self {
        eprintln!("Authentication service error: {error}");
        Self(
            StatusCode::INTERNAL_SERVER_ERROR,
            "authentication service error",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

pub struct Auth {
    origin: Url,
    webauthn: Webauthn,
    yubikeys: YubikeyPolicy,
    identities_file: PathBuf,
    counters_dir: PathBuf,
    devices: RwLock<HashMap<CredentialID, Arc<Device>>>,
    last_digest: Mutex<[u8; 32]>,
    generation: AtomicU64,
    changes: watch::Sender<u64>,
    challenges: Mutex<Challenges>,
    _lock: File,
}

/// The person an allowlist entry names as the holder of a key, if it names one.
pub type User = Option<Arc<str>>;

/// Who a sign-in says is asking, which decides the keys its challenge lists.
#[derive(Clone, Copy)]
pub enum Asking<'a> {
    /// The holder of this enrolled key: the key, and the others of its user.
    Key(&'a CredentialID),
    /// The user of this name, compared without regard to ASCII case.
    User(&'a str),
}

struct Device {
    key: DeviceKey,
    user: User,
    digest: [u8; 32],
    /// What a command line sends to show it holds this key's public record.
    proof: [u8; 32],
    counter_file: PathBuf,
    counter: Mutex<u32>,
}

struct VerifiedIdentity {
    key: DeviceKey,
    user: User,
    fingerprint: [u8; 32],
    proof: [u8; 32],
}

struct Pending {
    authentication: Login,
    grant: Grant,
    generation: u64,
}

enum Login {
    Fido2(AttestedPasskeyAuthentication),
    SecurityKeys(SecurityKeyAuthentication),
}

pub enum Grant {
    Http,
    HttpHost(crate::config::Endpoint),
    HttpRequest {
        host: crate::config::Endpoint,
        method: axum::http::Method,
        target: axum::http::uri::PathAndQuery,
    },
    BrowserLogin {
        host: crate::config::Endpoint,
        next: String,
        state: String,
    },
    BrowserApproval(crate::http::approval::Intent),
    /// A sign-in that a command line collects, by the code of its link.
    Remote(String),
    Tcp(crate::tls::ClientKey),
    Forward {
        key: crate::tls::ClientKey,
        scope: usize,
    },
    ForwardHttp {
        scope: usize,
    },
    Tailscale(crate::tailscale::Device),
}

#[derive(Serialize)]
pub struct Challenge<T> {
    challenge_id: Uuid,
    #[serde(flatten)]
    options: T,
    /// What a reusable browser approval covers, for the prompt to say.
    #[serde(skip_serializing_if = "Option::is_none")]
    reuse: Option<serde_json::Value>,
}

impl<T> Challenge<T> {
    pub fn with_reuse(mut self, reuse: Option<serde_json::Value>) -> Self {
        self.reuse = reuse;
        self
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedChallenge<T> {
    challenge_id: Uuid,
    credential: T,
}

impl Auth {
    pub fn new(
        origin: &Url,
        state_dir: &Path,
        identities_file: &Path,
        limits: &Limits,
        allow_yubikey_4: bool,
        allow_older_yubikey_5: bool,
    ) -> Result<Self> {
        Self::load(
            origin,
            state_dir,
            identities_file,
            limits,
            YubikeyPolicy::new(allow_yubikey_4, allow_older_yubikey_5)?,
        )
    }

    fn load(
        origin: &Url,
        state_dir: &Path,
        identities_file: &Path,
        limits: &Limits,
        yubikeys: YubikeyPolicy,
    ) -> Result<Self> {
        let webauthn = build_webauthn(origin)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(state_dir.join(".lock"))
            .context("open state lock")?;
        lock.try_lock().context("lock state directory")?;
        let counters_dir = state_dir.join("counters");
        fs::create_dir_all(&counters_dir).context("create counter directory")?;
        let (changes, _) = watch::channel(0);
        let mut auth = Self {
            origin: origin.clone(),
            webauthn,
            yubikeys,
            identities_file: identities_file.into(),
            counters_dir,
            devices: RwLock::new(HashMap::new()),
            last_digest: Mutex::new([0; 32]),
            generation: AtomicU64::new(0),
            changes,
            challenges: Mutex::new(Challenges::new(limits)),
            _lock: lock,
        };
        let bytes = read_identities(identities_file)?
            .with_context(|| format!("open identities file {}", identities_file.display()))?;
        let verified = auth.verify_identities(&bytes, Err)?;
        auth.devices = RwLock::new(auth.load_devices(verified, &HashMap::new())?);
        auth.last_digest = Mutex::new(sha256(&bytes));
        Ok(auth)
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn subscribe_generation(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Invalid records are skipped so they cannot hold back a removal elsewhere
    /// in the file. Only an unreadable or oversized file keeps the last list.
    pub fn reload(&self) -> Result<bool> {
        let (changed, rejected) = self.reload_identities()?;
        for error in rejected.iter().take(MAX_REJECTED_LOGS) {
            eprintln!("Identities file: {error:#}");
        }
        if rejected.len() > MAX_REJECTED_LOGS {
            eprintln!(
                "Ignored {} more invalid YubiKey identities",
                rejected.len() - MAX_REJECTED_LOGS
            );
        }
        Ok(changed)
    }

    fn reload_identities(&self) -> Result<(bool, Vec<anyhow::Error>)> {
        let mut last = self
            .last_digest
            .lock()
            .map_err(|_| anyhow::anyhow!("identity reload lock poisoned"))?;
        // An operator who deletes the allowlist means to revoke every key.
        let found = read_identities(&self.identities_file)?;
        let missing = found.is_none();
        let bytes = found.unwrap_or_default();
        let checksum = sha256(&bytes);
        if checksum == *last {
            return Ok((false, Vec::new()));
        }
        let mut rejected = Vec::new();
        if missing {
            rejected.push(anyhow::anyhow!(
                "{} is missing, so no key is enrolled",
                self.identities_file.display()
            ));
        }
        let verified = self
            .verify_identities(&bytes, |error| {
                rejected.push(error);
                Ok(())
            })
            .inspect_err(|_| *last = checksum)?;
        let previous = self
            .devices
            .read()
            .map_err(|_| anyhow::anyhow!("identity table poisoned"))?
            .clone();
        let next = self.load_devices(verified, &previous)?;
        let revoked = previous.iter().any(|(id, device)| {
            next.get(id)
                .is_none_or(|retained| !Arc::ptr_eq(device, retained))
        });
        let changed = revoked || previous.len() != next.len();
        if changed {
            let mut devices = self
                .devices
                .write()
                .map_err(|_| anyhow::anyhow!("identity table poisoned"))?;
            *devices = next;
            if revoked {
                let generation = self.generation.fetch_add(1, Ordering::Release) + 1;
                self.changes.send_replace(generation);
            }
        }
        *last = checksum;
        Ok((changed, rejected))
    }

    fn verify_identities(
        &self,
        contents: &[u8],
        reject: impl FnMut(anyhow::Error) -> Result<()>,
    ) -> Result<Vec<VerifiedIdentity>> {
        let mut credential_ids = HashSet::new();
        let mut verified = Vec::new();
        visit_identities(
            contents,
            |user, record| {
                let key = record
                    .verify_for(&self.origin, &self.webauthn, &self.yubikeys)
                    .context("verify YubiKey identity")?;
                ensure!(
                    credential_ids.insert(key.cred_id().clone()),
                    "duplicate YubiKey credential ID"
                );
                let public_key = key.credential().cred;
                let fingerprint = sha256(&serde_json::to_vec(&(key.cred_id(), public_key))?);
                verified.push(VerifiedIdentity {
                    key,
                    user: user.map(Arc::from),
                    fingerprint,
                    proof: record.identity_proof()?,
                });
                Ok(())
            },
            reject,
        )?;
        Ok(verified)
    }

    fn load_devices(
        &self,
        verified: Vec<VerifiedIdentity>,
        previous: &HashMap<CredentialID, Arc<Device>>,
    ) -> Result<HashMap<CredentialID, Arc<Device>>> {
        let mut devices = HashMap::with_capacity(verified.len());
        for VerifiedIdentity {
            key,
            user,
            fingerprint,
            proof,
        } in verified
        {
            let id = key.cred_id().clone();
            // A key that changes hands is a new device, so that sessions
            // issued under its old user end.
            let device = match previous.get(&id).filter(|device| {
                device.digest == fingerprint
                    && device.proof == proof
                    && device.user == user
                    && std::mem::discriminant(&device.key) == std::mem::discriminant(&key)
            }) {
                Some(device) => device.clone(),
                None => Arc::new(Device::load(
                    &self.counters_dir,
                    key,
                    user,
                    fingerprint,
                    proof,
                )?),
            };
            devices.insert(id, device);
        }
        Ok(devices)
    }

    pub fn check_challenge_capacity(&self, peer: IpAddr) -> Result<(), ApiError> {
        lock(&self.challenges)?.check_capacity(peer)
    }

    #[cfg(test)]
    pub fn start_login(
        &self,
        grant: Grant,
        peer: IpAddr,
    ) -> Result<Challenge<RequestChallengeResponse>, ApiError> {
        self.start_login_with(grant, peer, None)
    }

    /// Who holds the enrolled `key`: the user its entry names, or the key
    /// itself when it names no one. `proof` must be the key's
    /// [`StaticIdentity::identity_proof`](shomei_core::StaticIdentity::identity_proof).
    pub fn holder(&self, key: &CredentialID, proof: &[u8]) -> Option<String> {
        let devices = self.devices.read().ok()?;
        let device = devices.get(key).filter(|device| {
            aws_lc_rs::constant_time::verify_slices_are_equal(&device.proof, proof).is_ok()
        })?;
        Some(match &device.user {
            Some(user) => format!("user {user}"),
            None => format!("key {}", B64.encode(key)),
        })
    }

    /// Starts a challenge that only the `holder` of a key can answer: with
    /// that key, or with another key that names the same user.
    pub fn start_login_with(
        &self,
        grant: Grant,
        peer: IpAddr,
        holder: Option<&CredentialID>,
    ) -> Result<Challenge<RequestChallengeResponse>, ApiError> {
        self.start_login_for(grant, peer, holder.map(Asking::Key))
    }

    /// Starts a challenge that lists the keys of whoever is `asking`, or every
    /// enrolled key when the request does not say.
    pub fn start_login_for(
        &self,
        grant: Grant,
        peer: IpAddr,
        asking: Option<Asking<'_>>,
    ) -> Result<Challenge<RequestChallengeResponse>, ApiError> {
        let (options, authentication, generation) = {
            let table = self
                .devices
                .read()
                .map_err(|_| ApiError::internal("identity table poisoned"))?;
            let user = match asking {
                Some(Asking::Key(key)) => table.get(key).and_then(|device| device.user.as_deref()),
                Some(Asking::User(name)) => Some(name),
                None => None,
            };
            let same_user = |device: &Device| {
                user.is_some_and(|user| {
                    device
                        .user
                        .as_deref()
                        .is_some_and(|other| other.eq_ignore_ascii_case(user))
                })
            };
            let devices: HashMap<&CredentialID, &Arc<Device>> = table
                .iter()
                .filter(|(id, device)| match asking {
                    None => true,
                    Some(Asking::Key(key)) => key == *id || same_user(device),
                    Some(Asking::User(_)) => same_user(device),
                })
                .collect();
            if devices.is_empty() {
                return Err(NOT_ALLOWED);
            }
            let strict: Vec<_> = devices
                .values()
                .filter_map(|device| match &device.key {
                    DeviceKey::Fido2(key) => Some(key.clone()),
                    DeviceKey::U2f(_) => None,
                })
                .collect();
            let (options, authentication) = if strict.len() == devices.len() {
                self.webauthn
                    .start_attested_passkey_authentication(&strict)
                    .map(|(options, login)| (options, Login::Fido2(login)))
            } else {
                let keys: Vec<_> = devices
                    .values()
                    .map(|device| device.key.credential().into())
                    .collect();
                self.webauthn
                    .start_securitykey_authentication(&keys)
                    .map(|(mut options, login)| {
                        if !strict.is_empty() {
                            options.public_key.user_verification =
                                UserVerificationPolicy::Preferred;
                        }
                        (options, Login::SecurityKeys(login))
                    })
            }
            .map_err(ApiError::internal)?;
            (options, authentication, self.generation())
        };
        let challenge_id = lock(&self.challenges)?.insert(
            peer,
            Pending {
                authentication,
                grant,
                generation,
            },
        )?;
        Ok(Challenge {
            challenge_id,
            options,
            reuse: None,
        })
    }

    /// Verifies a signed challenge and returns what it approved, the allowlist
    /// generation it was verified under, and the user of the key that signed.
    pub fn finish_login(
        &self,
        signed: SignedChallenge<PublicKeyCredential>,
    ) -> Result<(Grant, u64, User), ApiError> {
        let Pending {
            authentication,
            grant,
            generation,
        } = lock(&self.challenges)?.take(signed.challenge_id)?;
        if self.generation() != generation {
            return Err(UNAUTHORIZED);
        }
        let context: ClientContext =
            serde_json::from_slice(&signed.credential.response.client_data_json)
                .map_err(|_| UNAUTHORIZED)?;
        if context.cross_origin || context.top_origin.is_some() {
            return Err(UNAUTHORIZED);
        }
        let result = match &authentication {
            Login::Fido2(login) => self
                .webauthn
                .finish_attested_passkey_authentication(&signed.credential, login),
            Login::SecurityKeys(login) => self
                .webauthn
                .finish_securitykey_authentication(&signed.credential, login),
        }
        .map_err(|_| UNAUTHORIZED)?;
        let flags = signed.credential.response.authenticator_data.get(32);
        if !flags.is_some_and(|flags| flags & 0x01 == 0x01)
            || result.backup_eligible()
            || result.backup_state()
        {
            return Err(UNAUTHORIZED);
        }
        let devices = self
            .devices
            .read()
            .map_err(|_| ApiError::internal("identity table poisoned"))?;
        if self.generation() != generation {
            return Err(UNAUTHORIZED);
        }
        let device = devices.get(result.cred_id()).ok_or(UNAUTHORIZED)?;
        if matches!(&device.key, DeviceKey::Fido2(_)) && !result.user_verified() {
            return Err(UNAUTHORIZED);
        }
        device.update_counter(result.counter())?;
        Ok((grant, generation, device.user.clone()))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientContext {
    #[serde(default)]
    cross_origin: bool,
    top_origin: Option<String>,
}

impl Device {
    fn load(
        directory: &Path,
        key: DeviceKey,
        user: User,
        digest: [u8; 32],
        proof: [u8; 32],
    ) -> Result<Self> {
        let counter_file = directory.join(B64.encode(digest));
        let initial = key.credential().counter;
        let counter = match fs::read_to_string(&counter_file) {
            Ok(stored) => stored
                .trim()
                .parse::<u32>()
                .context("parse YubiKey counter")?
                .max(initial),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => initial,
            Err(error) => return Err(error).context("read YubiKey counter"),
        };
        Ok(Self {
            key: key.without_attestation(),
            user,
            digest,
            proof,
            counter_file,
            counter: Mutex::new(counter),
        })
    }

    fn update_counter(&self, counter: u32) -> Result<(), ApiError> {
        let mut current = lock(&self.counter)?;
        if counter == 0 && *current == 0 {
            return Ok(());
        }
        if counter <= *current {
            return Err(UNAUTHORIZED);
        }
        let mut save = || -> Result<()> {
            let path = self
                .counter_file
                .parent()
                .context("missing counter directory")?;
            let dir = File::open(path)?;
            let mut file = tempfile::NamedTempFile::new_in(path)?;
            write!(file, "{counter}")?;
            file.as_file().sync_all()?;
            file.persist(&self.counter_file)?;
            *current = counter;
            dir.sync_all()?;
            Ok(())
        };
        save().map_err(ApiError::internal)
    }
}

fn read_identities(path: &Path) -> Result<Option<Vec<u8>>> {
    let mut data = Vec::new();
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("open identities file {}", path.display()));
        }
    };
    file.take(MAX_IDENTITIES_BYTES + 1)
        .read_to_end(&mut data)
        .context("read identities file")?;
    ensure!(
        data.len() as u64 <= MAX_IDENTITIES_BYTES,
        "identities file exceeds size limit"
    );
    Ok(Some(data))
}

struct Challenges<T = Pending> {
    values: HashMap<Uuid, (Instant, IpAddr, T)>,
    expirations: BTreeSet<(Instant, Uuid)>,
    peers: HashMap<IpAddr, BTreeSet<(Instant, Uuid)>>,
    limit: usize,
    per_ip: usize,
}

impl<T> Challenges<T> {
    fn new(limits: &Limits) -> Self {
        Self {
            values: HashMap::new(),
            expirations: BTreeSet::new(),
            peers: HashMap::new(),
            limit: limits.pending_challenges,
            per_ip: limits.pending_per_ip,
        }
    }

    fn check_capacity(&mut self, peer: IpAddr) -> Result<(), ApiError> {
        self.reserve(peer).map(drop)
    }

    /// Admits one more challenge for `peer`. When the store is full, returns
    /// the challenge to evict: the oldest one of the peer holding the most.
    /// A peer that already holds the most is refused, so filling the store
    /// only costs a client its own challenges.
    fn reserve(&mut self, peer: IpAddr) -> Result<Option<Uuid>, ApiError> {
        const BUSY: ApiError =
            ApiError(StatusCode::TOO_MANY_REQUESTS, "too many pending challenges");
        let now = Instant::now();
        while let Some(&(expires, id)) = self.expirations.first() {
            if expires > now {
                break;
            }
            self.remove(id);
        }
        let held = self.peers.get(&peer).map_or(0, BTreeSet::len);
        if held >= self.per_ip {
            return Err(BUSY);
        }
        if self.values.len() < self.limit {
            return Ok(None);
        }
        self.peers
            .values()
            .filter(|pending| pending.len() > held)
            .filter_map(|pending| Some((pending.len(), *pending.first()?)))
            .max_by_key(|&(count, (expires, _))| (count, std::cmp::Reverse(expires)))
            .map(|(_, (_, id))| Some(id))
            .ok_or(BUSY)
    }

    fn insert(&mut self, peer: IpAddr, pending: T) -> Result<Uuid, ApiError> {
        if let Some(evicted) = self.reserve(peer)? {
            self.remove(evicted);
        }
        let id = Uuid::new_v4();
        let expires = Instant::now() + CHALLENGE_TTL;
        self.values.insert(id, (expires, peer, pending));
        self.expirations.insert((expires, id));
        self.peers.entry(peer).or_default().insert((expires, id));
        Ok(id)
    }

    fn remove(&mut self, id: Uuid) -> Option<(Instant, T)> {
        let (expires, peer, pending) = self.values.remove(&id)?;
        self.expirations.remove(&(expires, id));
        if let Some(held) = self.peers.get_mut(&peer) {
            held.remove(&(expires, id));
            if held.is_empty() {
                self.peers.remove(&peer);
            }
        }
        Some((expires, pending))
    }

    fn take(&mut self, id: Uuid) -> Result<T, ApiError> {
        self.remove(id)
            .filter(|(expires, _)| *expires > Instant::now())
            .map(|(_, pending)| pending)
            .ok_or(ApiError(
                StatusCode::UNAUTHORIZED,
                "challenge expired or already used",
            ))
    }
}

fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, ApiError> {
    mutex
        .lock()
        .map_err(|_| ApiError::internal("state lock poisoned"))
}

#[cfg(test)]
pub(crate) mod tests;
