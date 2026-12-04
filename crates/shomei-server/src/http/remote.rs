//! Approvals given on another device, which a command line then sends as it
//! would a signature.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard},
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
use webauthn_rs::prelude::CredentialID;

use super::{App, CLI_ONLY, PREFIX, Peer, RequestHost, approval, from_browser, reverse_grant};
use crate::auth::{ApiError, Grant, User};

const TTL: Duration = Duration::from_secs(300);
const CHECK_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const UNKNOWN: ApiError = ApiError(
    StatusCode::NOT_FOUND,
    "this approval link has expired or was already used",
);

struct Pending {
    secret: String,
    grant: Grant,
    /// The key of the command line that asked. No other key can approve.
    key: CredentialID,
    peer: IpAddr,
    check: String,
    deadline: Instant,
    approved: Option<(u64, User)>,
}

pub(super) struct Remotes {
    pending: Mutex<HashMap<String, Pending>>,
    limit: usize,
    per_ip: usize,
}

impl Remotes {
    pub(super) fn new(limit: usize, per_ip: usize) -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            limit,
            per_ip,
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, HashMap<String, Pending>>, ApiError> {
        let mut pending = self.pending.lock().map_err(ApiError::internal)?;
        let now = Instant::now();
        pending.retain(|_, entry| entry.deadline > now);
        Ok(pending)
    }

    fn open(
        &self,
        grant: Grant,
        key: CredentialID,
        peer: IpAddr,
    ) -> Result<(String, String, String), ApiError> {
        let mut seed = [0; 72];
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| ApiError::internal("random generation failed"))?;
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
                grant,
                key,
                peer,
                check: check.clone(),
                deadline: Instant::now() + TTL,
                approved: None,
            },
        );
        Ok((code, secret, check))
    }

    pub(super) fn awaiting(&self, code: &str) -> Result<CredentialID, ApiError> {
        self.lock()?
            .get(code)
            .filter(|entry| entry.approved.is_none())
            .map(|entry| entry.key.clone())
            .ok_or(UNKNOWN)
    }

    pub(super) fn approve(&self, code: &str, generation: u64, user: User) -> Result<(), ApiError> {
        let mut pending = self.lock()?;
        let entry = pending
            .get_mut(code)
            .filter(|entry| entry.approved.is_none())
            .ok_or(UNKNOWN)?;
        entry.approved = Some((generation, user));
        Ok(())
    }

    fn find<'a>(
        pending: &'a HashMap<String, Pending>,
        code: &str,
        secret: &str,
    ) -> Result<&'a Pending, ApiError> {
        pending
            .get(code)
            .filter(|entry| {
                aws_lc_rs::constant_time::verify_slices_are_equal(
                    entry.secret.as_bytes(),
                    secret.as_bytes(),
                )
                .is_ok()
            })
            .ok_or(UNKNOWN)
    }

    /// Spends the approval behind `token`, which is `code.secret`.
    pub(super) fn take(&self, token: &str) -> Result<(Grant, u64, User), ApiError> {
        const REFUSED: ApiError =
            ApiError(StatusCode::UNAUTHORIZED, "invalid Shomei authorization");
        let (code, secret) = token.split_once('.').ok_or(REFUSED)?;
        let mut pending = self.lock()?;
        let approved = Self::find(&pending, code, secret)
            .map_err(|_| REFUSED)?
            .approved
            .is_some();
        let entry = approved
            .then(|| pending.remove(code))
            .flatten()
            .ok_or(REFUSED)?;
        let (generation, user) = entry.approved.ok_or(REFUSED)?;
        Ok((entry.grant, generation, user))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    http_destination: Option<url::Url>,
    http_method: Option<String>,
    credential: String,
}

pub(super) async fn start(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    Json(body): Json<Start>,
) -> Result<Response, ApiError> {
    if from_browser(&headers) {
        return Err(CLI_ONLY);
    }
    let key = URL_SAFE_NO_PAD
        .decode(&body.credential)
        .ok()
        .filter(|key| app.auth.enrolled(key))
        .ok_or(ApiError(
            StatusCode::FORBIDDEN,
            "the YubiKey of this command line is not enrolled",
        ))?;
    let grant = match &body.http_destination {
        Some(url) => reverse_grant(&app, url, body.http_method)?.ok_or(ApiError(
            StatusCode::BAD_REQUEST,
            "a remote approval is for a site behind the gateway",
        ))?,
        None if body.http_method.is_some() => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "a method requires an HTTP destination",
            ));
        }
        None if !app.upstreams.contains_key(&app.canonical) => {
            return Err(ApiError(StatusCode::BAD_REQUEST, "HTTP relay is disabled"));
        }
        None => Grant::Http,
    };
    let (code, secret, check) = app.remotes.open(grant, key, peer.challenge_key())?;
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

pub(super) async fn check(
    State(app): State<Arc<App>>,
    Json(body): Json<Link>,
) -> Result<Response, ApiError> {
    let pending = app.remotes.lock()?;
    let entry = pending.get(&body.approval).ok_or(UNKNOWN)?;
    let (site, request) = match &entry.grant {
        Grant::HttpHost(host) => (approval::site_origin(host), None),
        Grant::HttpRequest {
            host,
            method,
            target,
        } => (
            approval::site_origin(host),
            Some(format!("{method} {target}")),
        ),
        _ => (app.origin.clone(), None),
    };
    Ok(Json(serde_json::json!({
        "site": site,
        "request": request,
        "requested_from": entry.peer.to_canonical().to_string(),
        "check": entry.check,
        "approved": entry.approved.is_some(),
    }))
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Poll {
    approval: String,
    secret: String,
}

pub(super) async fn status(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(body): Json<Poll>,
) -> Result<Response, ApiError> {
    if from_browser(&headers) {
        return Err(CLI_ONLY);
    }
    let pending = app.remotes.lock()?;
    let approved = Remotes::find(&pending, &body.approval, &body.secret)?
        .approved
        .is_some();
    Ok(Json(serde_json::json!({ "approved": approved })).into_response())
}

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
