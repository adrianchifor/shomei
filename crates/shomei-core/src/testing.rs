//! Software authenticators and attestation chains for tests. A [`Fixture`]
//! stands in for Yubico: its policy trusts a generated root, so keys made
//! here can enroll with a gateway loaded under that policy.

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CustomExtension, DnType, IsCa, Issuer,
    KeyPair, KeyUsagePurpose, PublicKeyData, SigningKey,
};
use serde_cbor_2::Value::{self, Array, Bytes, Integer, Map, Text};
use serde_json::json;

use crate::*;

pub struct Fixture {
    pub root: Certificate,
    pub intermediate: Certificate,
    pub leaf: Certificate,
    pub attestation_key: KeyPair,
    /// An attestation certificate that the root signed with no issuer between.
    pub older_leaf: Certificate,
    pub older_key: KeyPair,
    pub model: Uuid,
}

impl Default for Fixture {
    fn default() -> Self {
        Self::new()
    }
}

impl Fixture {
    pub fn new() -> Self {
        let root_key = p256();
        let mut params = certificate("Fixture CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root = params.self_signed(&root_key).unwrap();
        let root_issuer = Issuer::new(params, root_key);
        let issuer_key = p256();
        let mut params = certificate("Fixture FIDO CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let intermediate = params.signed_by(&issuer_key, &root_issuer).unwrap();
        let older_key = p256();
        let older_leaf = certificate("Fixture, older firmware")
            .signed_by(&older_key, &root_issuer)
            .unwrap();
        let issuer = Issuer::new(params, issuer_key);
        let attestation_key = p256();
        let leaf = certificate("Fixture")
            .signed_by(&attestation_key, &issuer)
            .unwrap();
        let model = Uuid::parse_str(YUBIKEY_5_MODELS[0]).unwrap();
        Self {
            root,
            intermediate,
            leaf,
            attestation_key,
            older_leaf,
            older_key,
            model,
        }
    }
    pub fn policy(&self) -> YubikeyPolicy {
        let mut roots = AttestationCaListBuilder::new();
        roots
            .insert_device_der(
                self.root.der(),
                self.model,
                "Test key".into(),
                Default::default(),
            )
            .unwrap();
        YubikeyPolicy {
            roots: roots.build(),
            paths: vec![AttestationPath {
                issuer: self.intermediate.der().clone(),
                intermediates: vec![self.intermediate.der().clone()],
            }],
            refused_root: None,
            u2f: None,
        }
    }

    /// The policy of a gateway that also accepts `model` keys attested by
    /// the root directly, as YubiKey 5 firmware before 5.7.4 is.
    pub fn older_policy(&self, model: Uuid) -> YubikeyPolicy {
        let mut roots = AttestationCaListBuilder::new();
        roots
            .insert_device_der(
                self.root.der(),
                model,
                "Older test key".into(),
                Default::default(),
            )
            .unwrap();
        YubikeyPolicy {
            roots: roots.build(),
            paths: vec![AttestationPath {
                issuer: self.root.der().clone(),
                intermediates: Vec::new(),
            }],
            refused_root: None,
            u2f: None,
        }
    }

    /// The default policy, which knows the older root only to refuse it.
    pub fn refusing_policy(&self) -> YubikeyPolicy {
        let mut policy = self.policy();
        policy.refused_root = Some(self.root.der().clone());
        policy
    }

    pub fn registration(
        &self,
        origin: &Url,
        options: &CreationChallengeResponse,
        key: &KeyPair,
    ) -> RegisterPublicKeyCredential {
        registration(
            origin,
            options,
            key,
            self.model,
            Some((&self.leaf, &self.attestation_key)),
            false,
        )
    }

    pub fn provision(&self, origin: &Url, name: &str, key: &KeyPair) -> StaticIdentity {
        let (options, setup) = IdentitySetup::prepare(origin, name, self.policy()).unwrap();
        setup
            .finish(self.registration(origin, &options, key))
            .unwrap()
    }
}

pub fn registration(
    origin: &Url,
    challenge: &CreationChallengeResponse,
    key: &KeyPair,
    model: Uuid,
    attestation: Option<(&Certificate, &KeyPair)>,
    u2f: bool,
) -> RegisterPublicKeyCredential {
    let client = client_data(origin, &challenge.public_key.challenge, "webauthn.create");
    let public_key = key.der_bytes();
    let id = hash(public_key);
    let cose = Map([
        (Integer(1), Integer(2)),
        (Integer(3), Integer(ES256.into())),
        (Integer(-1), Integer(1)),
        (Integer(-2), Bytes(public_key[1..33].to_vec())),
        (Integer(-3), Bytes(public_key[33..].to_vec())),
    ]
    .into());
    let mut data = auth_data(origin.domain().unwrap(), if u2f { 0x41 } else { 0x45 }, 0);
    data.extend_from_slice(model.as_bytes());
    data.extend_from_slice(&(id.len() as u16).to_be_bytes());
    data.extend_from_slice(&id);
    data.extend(serde_cbor_2::to_vec(&cose).unwrap());
    let (format, statement) = if let Some((cert, attestation_key)) = attestation.filter(|_| u2f) {
        let message = [&[0], &data[..32], &hash(&client)[..], &id, public_key].concat();
        (
            "fido-u2f",
            object([
                ("sig", Bytes(attestation_key.sign(&message).unwrap())),
                ("x5c", Array(vec![Bytes(cert.der().to_vec())])),
            ]),
        )
    } else if let Some((cert, attestation_key)) = attestation {
        (
            "packed",
            object([
                ("alg", Integer(-7)),
                ("sig", Bytes(sign(attestation_key, &data, &client))),
                ("x5c", Array(vec![Bytes(cert.der().to_vec())])),
            ]),
        )
    } else {
        ("none", object([]))
    };
    let object = object([
        ("fmt", Text(format.into())),
        ("authData", Bytes(data)),
        ("attStmt", statement),
    ]);
    serde_json::from_value(json!({
        "id": B64.encode(id), "rawId": B64.encode(id), "type": "public-key",
        "response": {
            "clientDataJSON": B64.encode(client),
            "attestationObject": B64.encode(serde_cbor_2::to_vec(&object).unwrap()),
        },
    }))
    .unwrap()
}

pub fn u2f_fixture(yubikey_4: bool) -> (Certificate, Certificate, KeyPair) {
    let root_key = p256();
    let mut root = certificate("Fixture U2F CA");
    root.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let cert = root.self_signed(&root_key).unwrap();
    let issuer = Issuer::new(root, root_key);
    let signing_key = p256();
    let mut leaf = certificate("Fixture U2F key");
    if yubikey_4 {
        leaf.custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 41482, 2],
                b"1.3.6.1.4.1.41482.1.5".to_vec(),
            ));
    }
    (
        cert,
        leaf.signed_by(&signing_key, &issuer).unwrap(),
        signing_key,
    )
}

pub fn u2f_policy(fixture: &Fixture, root: &Certificate) -> YubikeyPolicy {
    let mut policy = fixture.policy();
    policy.u2f = Some(U2fPolicy::from_pem(root.pem().as_bytes()).unwrap());
    policy
}

pub fn assertion_at(
    origin: &Url,
    challenge: &[u8],
    key: &KeyPair,
    flags: u8,
    counter: u32,
) -> PublicKeyCredential {
    let client = client_data(origin, challenge, "webauthn.get");
    let data = auth_data(origin.domain().unwrap(), flags, counter);
    let id = hash(key.der_bytes());
    serde_json::from_value(json!({
        "id": B64.encode(id), "rawId": B64.encode(id), "type": "public-key",
        "response": {
            "clientDataJSON": B64.encode(&client),
            "authenticatorData": B64.encode(&data),
            "signature": B64.encode(sign(key, &data, &client)),
        },
    }))
    .unwrap()
}

pub fn object<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    Map(pairs
        .into_iter()
        .map(|(key, value)| (Text(key.into()), value))
        .collect())
}

pub fn client_data(origin: &Url, challenge: &[u8], kind: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"type": kind, "origin": origin.origin().ascii_serialization(), "challenge": B64.encode(challenge)}))
        .unwrap()
}

pub fn auth_data(rp: &str, flags: u8, counter: u32) -> Vec<u8> {
    [
        hash(rp.as_bytes()).as_slice(),
        &[flags],
        &counter.to_be_bytes(),
    ]
    .concat()
}

pub fn sign(key: &KeyPair, data: &[u8], client: &[u8]) -> Vec<u8> {
    key.sign(&[data, &hash(client)].concat()).unwrap()
}

pub fn hash(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data).as_ref().try_into().unwrap()
}

pub fn p256() -> KeyPair {
    KeyPair::generate().unwrap()
}

pub fn certificate(common_name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CountryName, "SE");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Test");
    params
        .distinguished_name
        .push(DnType::OrganizationalUnitName, "Authenticator Attestation");
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    params.is_ca = IsCa::ExplicitNoCa;
    params
}
