use std::{
    borrow::Cow,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

use anyhow::{Result, anyhow};
use axum::http::{HeaderMap, HeaderValue, header::COOKIE};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

use crate::{auth::User, tls::unix_seconds};

const COOKIE_NAME: &str = "__Host-shomei";
const DOMAIN: &[u8] = b"shomei-http-session-v2";
const NONCE_LEN: usize = 12;
/// Expiry and allowlist generation. The user's name, if any, follows them.
const CLAIMS_LEN: usize = 16;
const MAX_USER_LEN: usize = 64;
const MIN_RAW_LEN: usize = NONCE_LEN + CLAIMS_LEN + aead::MAX_TAG_LEN;
const MAX_TOKEN_LEN: usize = (MIN_RAW_LEN + MAX_USER_LEN).div_ceil(3) * 4;

pub struct Sessions {
    key: LessSafeKey,
    sequence: AtomicU64,
    started: Instant,
    epoch: u64,
    cookie_name: Cow<'static, str>,
}

impl Sessions {
    pub fn new() -> Result<Self> {
        let mut secret = Zeroizing::new([0; 32]);
        SystemRandom::new()
            .fill(secret.as_mut())
            .map_err(|_| anyhow!("session key generation failed"))?;
        let key = UnboundKey::new(&aead::CHACHA20_POLY1305, secret.as_ref())
            .map_err(|_| anyhow!("session key initialization failed"))?;
        Ok(Self {
            key: LessSafeKey::new(key),
            sequence: AtomicU64::new(0),
            started: Instant::now(),
            epoch: unix_seconds()?,
            cookie_name: Cow::Borrowed(COOKIE_NAME),
        })
    }

    pub fn for_port(mut self, port: u16) -> Self {
        self.cookie_name = Cow::Owned(format!("{COOKIE_NAME}-{port}"));
        self
    }

    pub fn issue(
        &self,
        generation: u64,
        user: Option<&str>,
        ttl: u64,
    ) -> Result<(HeaderValue, u64)> {
        let (token, expires) = self.issue_token(generation, user, ttl)?;
        let cookie = format!(
            "{}={token}; Path=/; Max-Age={ttl}; Secure; HttpOnly; SameSite=Lax",
            self.cookie_name
        );
        Ok((HeaderValue::from_str(&cookie)?, expires))
    }

    /// A session for `user`, the person whose key approved it, or for nobody
    /// when the key's allowlist entry names no one. It lasts `ttl` seconds.
    pub fn issue_token(
        &self,
        generation: u64,
        user: Option<&str>,
        ttl: u64,
    ) -> Result<(String, u64)> {
        let user = user.unwrap_or_default().as_bytes();
        anyhow::ensure!(user.len() <= MAX_USER_LEN, "session user name is too long");
        let expires = self.now() + ttl;
        let sequence = self
            .sequence
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |num| {
                num.checked_add(1)
            })
            .map_err(|_| anyhow!("session nonce range exhausted"))?;
        let mut nonce = [0; NONCE_LEN];
        nonce[4..].copy_from_slice(&sequence.to_be_bytes());
        let mut raw = Vec::with_capacity(MIN_RAW_LEN + user.len());
        raw.extend_from_slice(&nonce);
        raw.extend_from_slice(&expires.to_be_bytes());
        raw.extend_from_slice(&generation.to_be_bytes());
        raw.extend_from_slice(user);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(DOMAIN),
                &mut raw[NONCE_LEN..],
            )
            .map_err(|_| anyhow!("session encryption failed"))?;
        raw.extend_from_slice(tag.as_ref());
        Ok((URL_SAFE_NO_PAD.encode(raw), expires))
    }

    /// The user of the request's session, if it carries exactly one valid
    /// session cookie. `Some(None)` is a valid session for a key with no user.
    pub fn verify(&self, headers: &HeaderMap, generation: u64) -> Option<User> {
        let mut tokens = headers
            .get_all(COOKIE)
            .iter()
            .filter_map(|header| header.to_str().ok())
            .flat_map(|line| line.split(';'))
            .filter_map(|pair| {
                let (name, token) = pair.trim().split_once('=')?;
                (name.trim() == self.cookie_name).then_some(token)
            });
        let token = tokens.next()?;
        if tokens.next().is_some() {
            return None;
        }
        let (expires, issued_generation, user) = self.claims(token)?;
        (issued_generation == generation && expires > self.now()).then_some(user)
    }

    pub fn remaining(&self, token: &str, generation: u64) -> Option<u64> {
        let (expires, issued_generation, _) = self.claims(token)?;
        let remaining = expires.saturating_sub(self.now());
        (issued_generation == generation && remaining != 0).then_some(remaining)
    }

    fn claims(&self, token: &str) -> Option<(u64, u64, User)> {
        if token.len() > MAX_TOKEN_LEN {
            return None;
        }
        let mut bytes = URL_SAFE_NO_PAD.decode(token).ok()?;
        if bytes.len() < MIN_RAW_LEN {
            return None;
        }
        let (nonce, sealed) = bytes.split_at_mut(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let plaintext = self
            .key
            .open_in_place(nonce, Aad::from(DOMAIN), sealed)
            .ok()?;
        let (claims, user) = plaintext.split_at(CLAIMS_LEN);
        let (expires, generation) = claims.split_at(8);
        let user = std::str::from_utf8(user).ok()?;
        Some((
            u64::from_be_bytes(expires.try_into().ok()?),
            u64::from_be_bytes(generation.try_into().ok()?),
            (!user.is_empty()).then(|| user.into()),
        ))
    }

    fn now(&self) -> u64 {
        self.epoch + self.started.elapsed().as_secs()
    }
}

pub fn session_value(pair: &str) -> Option<&str> {
    let (name, value) = pair.trim().split_once('=')?;
    let name = name.trim();
    (name == COOKIE_NAME || name.starts_with("__Host-shomei-")).then_some(value)
}
