//! Identity records, the YubiKey attestation policy and the input checks that
//! the Shomei gateway and its clients must agree on.
//!
//! This crate has no network or hardware code. Clients use it through
//! `shomei-client`, which re-exports what an integration needs.

mod identity;
mod identity_list;
mod u2f;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use identity::{IdentitySetup, StaticIdentity, prepare_identity};
pub use identity_list::{encode_identity, is_user_name, visit_identities};
pub use u2f::U2fPolicy;

use std::{
    net::IpAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use crypto_glue::traits::EncodeDer;
use hyper::http::uri::Authority;
use ring::digest::{SHA256, digest};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use serde_cbor_2::Value;
use webauthn_rs::prelude::*;
use x509_parser::{oid_registry::*, parse_x509_certificate};

/// How long the gateway keeps a WebAuthn challenge open.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(120);
/// The account every enrolled YubiKey authenticates as.
pub const ACCOUNT: &str = "shomei";
/// The largest allowlist the gateway reads, encoded or decoded.
pub const MAX_IDENTITIES_BYTES: u64 = 64 * 1024 * 1024;
/// Longest lifetime, in seconds, a gateway may give a session, an approval or
/// a client certificate, and the longest a client accepts. Five days.
pub const MAX_TTL_SECONDS: u64 = 5 * 24 * 60 * 60;
const ES256: i64 = -7;

/// An enrolled credential whose hardware attestation has been verified.
pub enum DeviceKey {
    Fido2(AttestedPasskey),
    U2f(SecurityKey),
}

impl DeviceKey {
    pub fn cred_id(&self) -> &CredentialID {
        match self {
            Self::Fido2(key) => key.cred_id(),
            Self::U2f(key) => key.cred_id(),
        }
    }

    pub fn credential(&self) -> Credential {
        match self {
            Self::Fido2(key) => key.clone().into(),
            Self::U2f(key) => key.clone().into(),
        }
    }

    /// Drops the attestation chain once the record is verified. Signing in
    /// never reads it, and every pending challenge holds a copy of each key.
    pub fn without_attestation(self) -> Self {
        let strip = |mut credential: Credential| {
            credential.attestation = ParsedAttestation::default();
            credential
        };
        match self {
            Self::Fido2(key) => Self::Fido2(strip(key.into()).into()),
            Self::U2f(key) => Self::U2f(strip(key.into()).into()),
        }
    }
}

/// The WebAuthn relying party for a gateway at `origin`.
pub fn build_webauthn(origin: &Url) -> Result<Webauthn> {
    validate_origin(origin)?;
    Ok(
        WebauthnBuilder::new(origin.domain().context("missing WebAuthn RP ID")?, origin)?
            .rp_name("Shomei")
            .timeout(CHALLENGE_TTL)
            .danger_set_user_presence_only_security_keys(true)
            .build()?,
    )
}

fn valid_attested_label(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

/// Whether `model` is the AAGUID of a supported YubiKey 5.
pub fn provisioning_model(model: Uuid) -> bool {
    YUBIKEY_5_MODELS.contains(&model.to_string().as_str())
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    digest(&SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 has 32 bytes")
}

/// Which authenticators may enroll: the Yubico attestation roots, the FIDO
/// issuers under them and, when allowed, the older YubiKey 5 and YubiKey 4 root.
pub struct YubikeyPolicy {
    pub(crate) roots: AttestationCaList,
    pub(crate) paths: Vec<AttestationPath>,
    /// The older root while it is not allowed, to name the setting on refusal.
    pub(crate) refused_root: Option<CertificateDer<'static>>,
    pub(crate) u2f: Option<U2fPolicy>,
}

pub(crate) struct AttestationPath {
    pub(crate) issuer: CertificateDer<'static>,
    pub(crate) intermediates: Vec<CertificateDer<'static>>,
}

impl YubikeyPolicy {
    /// The built-in Yubico policy for YubiKey 5 keys, with firmware 5.7.0 to
    /// 5.7.3 and YubiKey 4 U2F keys when their flags are set.
    pub fn new(allow_yubikey_4: bool, allow_older_yubikey_5: bool) -> Result<Self> {
        let pem = include_bytes!("../assets/yubico/root-1.pem");
        let root = CertificateDer::from_pem_slice(pem)?;
        let mut roots = AttestationCaListBuilder::new();
        for id in YUBIKEY_5_MODELS {
            roots
                .insert_device_der(
                    root.as_ref(),
                    Uuid::parse_str(id)?,
                    "YubiKey 5".into(),
                    Default::default(),
                )
                .map_err(|error| anyhow::anyhow!("invalid Yubico root: {error:?}"))?;
        }
        let parents = CertificateDer::pem_slice_iter(include_bytes!(
            "../assets/yubico/attestation-intermediates.pem"
        ))
        .collect::<Result<Vec<_>, _>>()?;
        let mut paths = Vec::new();
        for issuer in CertificateDer::pem_slice_iter(include_bytes!(
            "../assets/yubico/fido-intermediates.pem"
        )) {
            let issuer = issuer?;
            let parent = parents
                .iter()
                .find(|parent| issued_by(issuer.as_ref(), parent.as_ref()))
                .context("missing Yubico FIDO issuer parent")?;
            ensure!(
                issued_by(parent.as_ref(), root.as_ref()),
                "untrusted Yubico issuer parent"
            );
            paths.push(AttestationPath {
                issuer: issuer.clone(),
                intermediates: vec![issuer, parent.clone()],
            });
        }
        ensure!(!paths.is_empty(), "missing Yubico FIDO issuers");
        // The older root also attests weaker keys, so it is trusted for the
        // firmware 5.7 models alone.
        let legacy = older_root()?;
        let refused_root = if allow_older_yubikey_5 {
            for id in YUBIKEY_5_7_MODELS {
                roots
                    .insert_device_der(
                        legacy.as_ref(),
                        Uuid::parse_str(id)?,
                        "YubiKey 5".into(),
                        Default::default(),
                    )
                    .map_err(|error| anyhow::anyhow!("invalid Yubico U2F root: {error:?}"))?;
            }
            paths.push(AttestationPath {
                issuer: legacy,
                intermediates: Vec::new(),
            });
            None
        } else {
            Some(legacy)
        };
        Ok(Self {
            roots: roots.build(),
            paths,
            refused_root,
            u2f: allow_yubikey_4.then(U2fPolicy::new).transpose()?,
        })
    }

    pub(crate) fn complete_chain(
        &self,
        credential: &mut RegisterPublicKeyCredential,
    ) -> Result<()> {
        let mut object: Value = serde_cbor_2::from_slice(&credential.response.attestation_object)?;
        let Value::Map(fields) = &mut object else {
            anyhow::bail!("invalid attestation object")
        };
        ensure!(
            fields.get(&Value::Text("fmt".into())) == Some(&Value::Text("packed".into())),
            "packed attestation required"
        );
        let Some(Value::Map(statement)) = fields.get_mut(&Value::Text("attStmt".into())) else {
            anyhow::bail!("missing attestation statement");
        };
        ensure!(
            statement.get(&Value::Text("alg".into())) == Some(&Value::Integer(ES256.into())),
            "ES256 attestation required"
        );
        let Some(Value::Array(chain)) = statement.get_mut(&Value::Text("x5c".into())) else {
            anyhow::bail!("missing attestation chain");
        };
        let Some(Value::Bytes(leaf)) = chain.first() else {
            anyhow::bail!("missing attestation leaf")
        };
        let Some(path) = self.path_for(leaf) else {
            ensure!(
                !self
                    .refused_root
                    .as_ref()
                    .is_some_and(|root| issued_by(leaf, root.as_ref())),
                "this YubiKey 5 has firmware older than 5.7.4, which needs allow_older_yubikey_5"
            );
            anyhow::bail!("unrecognized Yubico FIDO issuer");
        };
        chain.truncate(1);
        chain.extend(
            path.intermediates
                .iter()
                .map(|cert| Value::Bytes(cert.to_vec())),
        );
        credential.response.attestation_object = serde_cbor_2::to_vec(&object)?;
        Ok(())
    }

    pub(crate) fn verify(&self, credential: &AttestedPasskey) -> Result<()> {
        ensure!(
            credential.cred_algorithm() == &COSEAlgorithm::ES256,
            "ES256 credential required"
        );
        let attestation = credential.attestation();
        let AttestationMetadata::Packed { aaguid } = attestation.metadata else {
            anyhow::bail!("packed FIDO attestation required");
        };
        let ParsedAttestationData::Basic(chain) = &attestation.data else {
            anyhow::bail!("manufacturer attestation required");
        };
        let root = credential.verify_attestation(&self.roots)?;
        ensure!(
            root.aaguids().contains_key(&aaguid),
            "unrecognized YubiKey model"
        );
        let leaf = chain
            .first()
            .context("missing attestation certificate")?
            .to_der()?;
        ensure!(
            self.path_for(&leaf).is_some(),
            "unrecognized Yubico FIDO issuer"
        );
        Ok(())
    }

    fn path_for(&self, leaf: &[u8]) -> Option<&AttestationPath> {
        self.paths
            .iter()
            .find(|path| issued_by(leaf, path.issuer.as_ref()))
    }
}

fn older_root() -> Result<CertificateDer<'static>> {
    Ok(CertificateDer::from_pem_slice(include_bytes!(
        "../assets/yubico/u2f-root.pem"
    ))?)
}

/// Whether the older root signed the attestation directly, as it does for
/// YubiKey 5 firmware before 5.7.4.
pub(crate) fn attested_by_older_root(credential: &RegisterPublicKeyCredential) -> bool {
    let leaf = || -> Option<Vec<u8>> {
        let object: Value =
            serde_cbor_2::from_slice(&credential.response.attestation_object).ok()?;
        let Value::Map(fields) = object else {
            return None;
        };
        let Value::Map(statement) = fields.get(&Value::Text("attStmt".into()))? else {
            return None;
        };
        let Value::Array(chain) = statement.get(&Value::Text("x5c".into()))? else {
            return None;
        };
        match chain.first()? {
            Value::Bytes(leaf) => Some(leaf.clone()),
            _ => None,
        }
    };
    match (leaf(), older_root()) {
        (Some(leaf), Ok(root)) => issued_by(&leaf, root.as_ref()),
        _ => false,
    }
}

fn issued_by(cert: &[u8], issuer: &[u8]) -> bool {
    let (Ok(([], cert)), Ok(([], issuer))) =
        (parse_x509_certificate(cert), parse_x509_certificate(issuer))
    else {
        return false;
    };
    let algorithm = cert.signature_algorithm.algorithm.clone();
    [
        OID_SIG_ECDSA_WITH_SHA256,
        OID_SIG_ECDSA_WITH_SHA384,
        OID_PKCS1_SHA256WITHRSA,
        OID_PKCS1_SHA384WITHRSA,
        OID_PKCS1_SHA512WITHRSA,
    ]
    .contains(&algorithm)
        && cert.issuer() == issuer.subject()
        && cert.verify_signature(Some(issuer.public_key())).is_ok()
}

/// The firmware 5.7 models of the YubiKey 5 Series, standard and enterprise
/// profile, by Yubico's table of hardware AAGUIDs. 5.7.0 fixed
/// the side-channel extraction of ECDSA keys, so nothing older is accepted.
pub(crate) const YUBIKEY_5_7_MODELS: &[&str] = &[
    "19083c3d-8383-4b18-bc03-8f1c9ab2fd1b",
    "1ac71f64-468d-4fe0-bef1-0e5f2f551f18",
    "20ac7a17-c814-4833-93fe-539f0d5e3389",
    "24673149-6c86-42e7-98d9-433fb5b73296",
    "3aa78eb1-ddd8-46a8-a821-8f8ec57a7bd5",
    "3b24bf49-1d45-4484-a917-13175df0867b",
    "4599062e-6926-4fe7-9566-9e8fb1aedaa0",
    "4fc84f16-2545-4e53-b8fc-7bf4d7282a10",
    "662ef48a-95e2-4aaa-a6c1-5b9c40375824",
    "6ab56fad-881f-4a43-acb2-0be065924522",
    "a02167b9-ae71-4ac7-9a07-06432ebb6f1c",
    "a25342c0-3cdc-4414-8e46-f4807fca511c",
    "b2c1a50b-dad8-4dc7-ba4d-0ce9597904bc",
    "b90e7dc1-316e-4fee-a25a-56a666a670fe",
    "d7781e5d-e353-46aa-afe2-3ca49f13332a",
    "ff4dac45-ede8-4ec2-aced-cf66103f4335",
];

/// Every YubiKey 5 Series model in that table, up to firmware 5.8. A new
/// firmware line gets new AAGUIDs, so it enrolls only once they are added here.
pub(crate) const YUBIKEY_5_MODELS: &[&str] = &[
    "03012cb7-4fb2-42e7-9e8d-a81f10e2a5e9",
    "0a357157-9b18-4c8a-920e-d156e972b2f8",
    "0ebd9f2c-f685-441c-8c3e-a02a234a840a",
    "19083c3d-8383-4b18-bc03-8f1c9ab2fd1b",
    "1ac71f64-468d-4fe0-bef1-0e5f2f551f18",
    "20ac7a17-c814-4833-93fe-539f0d5e3389",
    "24673149-6c86-42e7-98d9-433fb5b73296",
    "2fc0579f-8113-47ea-b116-bb5a8db9202a",
    "3aa78eb1-ddd8-46a8-a821-8f8ec57a7bd5",
    "3b24bf49-1d45-4484-a917-13175df0867b",
    "3ec9c8d3-a5a7-415b-a7b5-f1d606368d3f",
    "41e39911-c669-4811-b860-c6ad0b411b96",
    "4599062e-6926-4fe7-9566-9e8fb1aedaa0",
    "4fc84f16-2545-4e53-b8fc-7bf4d7282a10",
    "524de2de-982f-49b4-a769-2b5e3b73ad79",
    "662ef48a-95e2-4aaa-a6c1-5b9c40375824",
    "6ab56fad-881f-4a43-acb2-0be065924522",
    "9a3f2abd-a73d-439c-9ee7-1b53a857eaa7",
    "a02167b9-ae71-4ac7-9a07-06432ebb6f1c",
    "a25342c0-3cdc-4414-8e46-f4807fca511c",
    "b2c1a50b-dad8-4dc7-ba4d-0ce9597904bc",
    "b90e7dc1-316e-4fee-a25a-56a666a670fe",
    "c3479970-e58a-4f70-836f-853bf42fb063",
    "c5ef55ff-ad9a-4b9f-b580-adebafe026d0",
    "cb69481e-8ff7-4039-93ec-0a2729a154a8",
    "d7781e5d-e353-46aa-afe2-3ca49f13332a",
    "eb7ef748-cbe0-4b40-b8f6-07bd2d592d35",
    "ee882879-721c-4913-9775-3dfcce97072a",
    "f4ce5fc0-57d3-46f5-a736-efb7d5bc63b5",
    "fa2b99dc-9e39-4257-8f92-4a30d23c4118",
    "ff4dac45-ede8-4ec2-aced-cf66103f4335",
];

pub fn is_tailnet_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 0x40,
        IpAddr::V6(ip) => ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

/// Whether `host` is a full MagicDNS name under `ts.net`.
pub fn is_magic_dns_name(host: &str) -> bool {
    let Some(prefix) = host.strip_suffix(".ts.net") else {
        return false;
    };
    host.len() <= 253
        && prefix.contains('.')
        && prefix.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Whether `host` is a Tailscale IP, a MagicDNS name or a bare machine name.
pub fn is_tailscale_target(host: &str) -> bool {
    if let Ok(ip) = host.parse() {
        return is_tailnet_ip(ip);
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.contains('.') {
        return is_magic_dns_name(&name.to_ascii_lowercase());
    }
    (1..=63).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Requires a bare HTTPS origin with a DNS name.
pub fn validate_origin(origin: &Url) -> Result<()> {
    ensure!(
        origin.scheme() == "https"
            && origin.domain().is_some()
            && origin.username().is_empty()
            && origin.password().is_none()
            && origin.path() == "/"
            && origin.query().is_none()
            && origin.fragment().is_none(),
        "origin must be an HTTPS origin with a DNS name"
    );
    Ok(())
}

pub fn dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// The host and port of a `HOST:PORT` destination, or `None` when it is not
/// a valid IP address or DNS name with a nonzero port.
pub fn target(authority: &Authority, default_port: Option<u16>) -> Option<(&str, u16)> {
    let authority_host = authority.host();
    let host = authority_host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(authority_host);
    let port = if authority.as_str() == authority_host {
        default_port?
    } else {
        authority.port_u16()?
    };
    (!authority.as_str().contains('@')
        && port != 0
        && (host.parse::<IpAddr>().is_ok() || dns_name(host.strip_suffix('.').unwrap_or(host))))
    .then_some((host, port))
}

pub fn unix_seconds() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

#[cfg(test)]
mod tests;
