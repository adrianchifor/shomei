//! Sign-ins approved on another device. A command line asks for one and gets
//! a link, a person opens the link on a device that has their YubiKey and
//! approves it there, and the command line collects the session.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;

use super::{App, CLI_ONLY, PREFIX, Peer, RequestHost, approval, check_generation, from_browser};
use crate::{
    auth::{ApiError, User},
    config::Endpoint,
};

/// How long a link can be approved and its session collected.
const TTL: Duration = Duration::from_secs(300);
/// Letters and digits that are hard to confuse when read off a screen.
const CHECK_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const UNKNOWN: ApiError = ApiError(
    StatusCode::NOT_FOUND,
    "this approval link has expired or was already used",
);

struct Pending {
    /// Held by the command line that asked, and needed to collect the session.
    secret: String,
    host: Endpoint,
    peer: IpAddr,
    /// Shown by the command line and on the approval page, to compare.
    check: String,
    deadline: Instant,
    approved: Option<(u64, User)>,
}

pub(super) struct Remotes {
    pending: Mutex<HashMap<String, Pending>>,
    limit: usize,
    per_ip: usize,
}

fn random(bytes: &mut [u8]) -> Result<(), ApiError> {
    SystemRandom::new()
        .fill(bytes)
        .map_err(|_| ApiError::internal("random generation failed"))
}

impl Remotes {
    pub(super) fn new(limit: usize, per_ip: usize) -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            limit,
            per_ip,
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, HashMap<String, Pending>>, ApiError> {
        let mut pending = self.pending.lock().map_err(ApiError::internal)?;
        let now = Instant::now();
        pending.retain(|_, entry| entry.deadline > now);
        Ok(pending)
    }

    fn open(&self, host: Endpoint, peer: IpAddr) -> Result<(String, String, String), ApiError> {
        let mut seed = [0; 72];
        random(&mut seed)?;
        let code = URL_SAFE_NO_PAD.encode(&seed[..32]);
        let secret = URL_SAFE_NO_PAD.encode(&seed[32..64]);
        let letter = |byte: &u8| CHECK_ALPHABET[usize::from(byte % 32)] as char;
        let check = format!(
            "{}-{}",
            seed[64..68].iter().map(letter).collect::<String>(),
            seed[68..].iter().map(letter).collect::<String>()
        );
        let mut pending = self.lock()?;
        let held = pending.values().filter(|entry| entry.peer == peer).count();
        if pending.len() >= self.limit || held >= self.per_ip {
            return Err(ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "too many pending approvals",
            ));
        }
        pending.insert(
            code.clone(),
            Pending {
                secret: secret.clone(),
                host,
                peer,
                check: check.clone(),
                deadline: Instant::now() + TTL,
                approved: None,
            },
        );
        Ok((code, secret, check))
    }

    /// Whether `code` is a link that can still be approved.
    pub(super) fn awaiting(&self, code: &str) -> Result<bool, ApiError> {
        Ok(self
            .lock()?
            .get(code)
            .is_some_and(|entry| entry.approved.is_none()))
    }

    /// Records the approval of `code` by the holder of a key. A link is
    /// approved once.
    pub(super) fn approve(&self, code: &str, generation: u64, user: User) -> Result<(), ApiError> {
        let mut pending = self.lock()?;
        let entry = pending
            .get_mut(code)
            .filter(|entry| entry.approved.is_none())
            .ok_or(UNKNOWN)?;
        entry.approved = Some((generation, user));
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    site: Option<url::Url>,
}

/// Opens a link for a sign-in to `site`, or to the gateway's own site.
pub(super) async fn start(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    Json(body): Json<Start>,
) -> Result<Response, ApiError> {
    if from_browser(&headers) {
        return Err(CLI_ONLY);
    }
    let host = match &body.site {
        Some(url) => Endpoint::parse(
            &url[url::Position::BeforeHost..url::Position::AfterPort],
            url.port_or_known_default(),
        )
        .ok()
        .filter(|_| url.scheme() == "https")
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "invalid site"))?,
        None => app.canonical.clone(),
    };
    // A session only opens a site that asks for a sign-in. A site with
    // protected paths approves each request, which a link cannot stand for.
    if !app
        .upstreams
        .get(&host)
        .is_some_and(|site| site.protected_paths.is_none())
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "this site has no sign-in to approve",
        ));
    }
    let (code, secret, check) = app.remotes.open(host, peer.challenge_key())?;
    Ok(Json(serde_json::json!({
        "url": format!("{}{PREFIX}/approve/{code}", app.origin),
        "approval": code,
        "secret": secret,
        "check": check,
        "expires_in": TTL.as_secs(),
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Link {
    approval: String,
}

/// What the approval page shows before it asks for the key.
pub(super) async fn check(
    State(app): State<Arc<App>>,
    Json(body): Json<Link>,
) -> Result<Response, ApiError> {
    let pending = app.remotes.lock()?;
    let entry = pending.get(&body.approval).ok_or(UNKNOWN)?;
    Ok(Json(serde_json::json!({
        "site": approval::site_origin(&entry.host),
        "requested_from": entry.peer.to_canonical().to_string(),
        "check": entry.check,
        "approved": entry.approved.is_some(),
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Collect {
    approval: String,
    secret: String,
}

/// Hands the session to the command line that opened the link, once it has
/// been approved. Until then it answers that the approval is pending.
pub(super) async fn finish(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(body): Json<Collect>,
) -> Result<Response, ApiError> {
    if from_browser(&headers) {
        return Err(CLI_ONLY);
    }
    let (host, generation, user) = {
        let mut pending = app.remotes.lock()?;
        let entry = pending
            .get(&body.approval)
            .filter(|entry| {
                aws_lc_rs::constant_time::verify_slices_are_equal(
                    entry.secret.as_bytes(),
                    body.secret.as_bytes(),
                )
                .is_ok()
            })
            .ok_or(UNKNOWN)?;
        if entry.approved.is_none() {
            return Ok(Json(serde_json::json!({ "pending": true })).into_response());
        }
        let entry = pending.remove(&body.approval).ok_or(UNKNOWN)?;
        let (generation, user) = entry.approved.ok_or(UNKNOWN)?;
        (entry.host, generation, user)
    };
    check_generation(&app, generation)?;
    let site = app.upstreams.get(&host).ok_or(UNKNOWN)?;
    let (cookie, expires_at) = site
        .sessions
        .issue(generation, user.as_deref())
        .map_err(ApiError::internal)?;
    let cookie = cookie.to_str().map_err(ApiError::internal)?;
    let pair = cookie.split_once(';').map_or(cookie, |(pair, _)| pair);
    Ok(Json(serde_json::json!({
        "site": approval::site_origin(&host),
        "cookie": pair,
        "expires_at": expires_at,
    }))
    .into_response())
}

/// The page a person opens to approve a link. It lives on the gateway origin,
/// where the keys are enrolled.
pub(super) async fn page(
    State(app): State<Arc<App>>,
    Extension(RequestHost(host)): Extension<RequestHost>,
    uri: axum::http::Uri,
) -> Response {
    if host != app.canonical {
        return Redirect::to(&format!("{}{}", app.origin, uri.path())).into_response();
    }
    Html(app.ui.approve_html.clone()).into_response()
}

pub(super) async fn script(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    super::asset(
        &app.ui,
        &headers,
        "text/javascript; charset=utf-8",
        super::REVALIDATE,
        axum::body::Bytes::from_static(include_bytes!("../../../../assets/approve.js")),
    )
}
