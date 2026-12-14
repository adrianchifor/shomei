use rcgen::{KeyPair, PublicKeyData};
use serde_json::json;
use shomei_core::{
    ACCOUNT, IdentitySetup, StaticIdentity, encode_identity,
    testing::{
        Fixture, assertion_at, auth_data, p256, registration, sign, u2f_fixture, u2f_policy,
    },
};

use super::*;

const ORIGIN: &str = "https://shomei.example:8443";
const RP: &str = "shomei.example";

#[test]
fn u2f_requires_localhost_a_trusted_yubikey_4_and_a_fresh_touch() {
    let fixture = Fixture::new();
    let (root, leaf, attestation_key) = u2f_fixture(true);
    let (other_root, other_leaf, other_key) = u2f_fixture(false);
    let origin = Url::parse("https://localhost:8443").unwrap();
    let remote = Url::parse(ORIGIN).unwrap();
    assert!(IdentitySetup::prepare(&remote, "operator", u2f_policy(&fixture, &root)).is_err());

    let key = p256();
    for policy in [
        u2f_policy(&fixture, &root),
        u2f_policy(&fixture, &other_root),
    ] {
        let (options, setup) = IdentitySetup::prepare(&origin, "operator", policy).unwrap();
        let response = registration(
            &origin,
            &options,
            &key,
            Uuid::nil(),
            Some((&other_leaf, &other_key)),
            true,
        );
        assert!(setup.finish(response).is_err());
    }
    let (options, setup) =
        IdentitySetup::prepare(&origin, "operator", u2f_policy(&fixture, &root)).unwrap();
    let response = registration(
        &origin,
        &options,
        &key,
        Uuid::nil(),
        Some((&leaf, &attestation_key)),
        true,
    );
    let record = setup.finish(response).unwrap();
    assert!(
        record
            .verify_for(
                &origin,
                &build_webauthn(&origin).unwrap(),
                &fixture.policy()
            )
            .is_err()
    );

    let dir = tempfile::tempdir().unwrap();
    let identities_file = dir.path().join("identities.json");
    write_records(&identities_file, &[&record]);
    let auth = Auth::load(
        &origin,
        dir.path(),
        &identities_file,
        &Limits::default(),
        u2f_policy(&fixture, &root),
    )
    .unwrap();
    let peer = "127.0.0.1".parse().unwrap();
    let challenge = auth.start_login(Grant::Http, peer).unwrap();
    let response = |flags| SignedChallenge {
        challenge_id: challenge.challenge_id,
        credential: assertion_at(
            &origin,
            &challenge.options.public_key.challenge,
            &key,
            flags,
            1,
        ),
    };
    assert!(auth.finish_login(response(0)).is_err());
    assert!(auth.finish_login(response(1)).is_err());

    let fido2 = p256();
    let fido2_record = fixture.provision(&origin, ACCOUNT, &fido2);
    write_records(&identities_file, &[&record, &fido2_record]);
    assert!(auth.reload().unwrap());
    let approve = |key, flags| {
        let challenge = auth.start_login(Grant::Http, peer).unwrap();
        assert_eq!(
            challenge.options.public_key.user_verification,
            UserVerificationPolicy::Preferred
        );
        assert_eq!(challenge.options.public_key.allow_credentials.len(), 2);
        auth.finish_login(SignedChallenge {
            challenge_id: challenge.challenge_id,
            credential: assertion_at(
                &origin,
                &challenge.options.public_key.challenge,
                key,
                flags,
                1,
            ),
        })
    };
    assert!(approve(&fido2, 0x01).is_err());
    assert!(approve(&fido2, 0x05).is_ok());
    assert!(approve(&key, 0x01).is_ok());
}

#[test]
fn reloads_identities_and_consumes_single_use_challenges() {
    let fixture = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let allowlist = dir.path().join("identities.json");
    fs::write(&allowlist, "").unwrap();
    let origin = Url::parse(ORIGIN).unwrap();
    let limits = Limits {
        pending_per_ip: 8,
        ..Limits::default()
    };
    let peer = "127.0.0.1".parse().unwrap();
    let auth = Auth::load(&origin, dir.path(), &allowlist, &limits, fixture.policy()).unwrap();
    let mut epoch = auth.subscribe_generation();
    assert!(!auth.reload().unwrap());
    assert!(auth.start_login(Grant::Http, peer).is_err());
    fs::write(&allowlist, "[]").unwrap();
    let (changed, rejected) = auth.reload_identities().unwrap();
    assert!(!changed);
    assert!(format!("{:#}", rejected[0]).contains("expected a shomei-id-v1 token"));

    let operator = p256();
    let alice = p256();
    let operator_record = fixture.provision(&origin, "operator", &operator);
    let alice_record = fixture.provision(&origin, ACCOUNT, &alice);
    write_records(&allowlist, &[&operator_record]);
    assert!(auth.reload().unwrap());
    assert_eq!(auth.generation(), 0);
    assert!(auth.devices.read().unwrap().values().all(|device| matches!(
        device.key.credential().attestation.data,
        ParsedAttestationData::None
    )));

    let operator_token = encode_identity(&operator_record).unwrap();
    let alice_token = encode_identity(&alice_record).unwrap();
    fs::write(
        &allowlist,
        format!("# Deployment keys\r\n\r\n{operator_token} # operator\r\n"),
    )
    .unwrap();
    assert!(!auth.reload().unwrap());
    assert_eq!(auth.generation(), 0);

    let challenge = auth.start_login(Grant::Http, peer).unwrap();
    assert!(
        auth.finish_login(assertion(&challenge, &operator, 0x01, 1))
            .is_err()
    );
    assert!(
        auth.finish_login(assertion(&challenge, &operator, 0x05, 1))
            .is_err()
    );
    let previous = auth.start_login(Grant::Http, peer).unwrap();
    let tcp_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let public_key = crate::tls::ClientKey::of(&tcp_key);
    let challenge = auth.start_login(Grant::Tcp(public_key), peer).unwrap();
    let (Grant::Tcp(granted), 0, None) = auth
        .finish_login(assertion(&challenge, &operator, 0x05, 2))
        .unwrap()
    else {
        panic!("expected TCP grant");
    };
    assert_eq!(granted.der_bytes(), tcp_key.der_bytes());
    assert!(
        auth.finish_login(assertion(&previous, &operator, 0x05, 1))
            .is_err()
    );

    let challenge = auth.start_login(Grant::Http, peer).unwrap();
    fs::write(&allowlist, format!("{operator_token}\n{alice_token}\n")).unwrap();
    assert!(auth.reload().unwrap());
    assert_eq!(auth.generation(), 0);
    assert!(matches!(
        auth.finish_login(assertion(&challenge, &operator, 0x05, 3)),
        Ok((Grant::Http, 0, None))
    ));
    assert!(!epoch.has_changed().unwrap());
    assert!(!auth.reload().unwrap());

    fs::write(
        &allowlist,
        format!("{operator_token}\n{alice_token}\n{operator_token}\n"),
    )
    .unwrap();
    let (changed, rejected) = auth.reload_identities().unwrap();
    assert!(!changed);
    assert_eq!(rejected.len(), 1);
    assert!(
        format!("{:#}", rejected[0])
            .contains("identity on line 3: duplicate YubiKey credential ID")
    );
    assert_eq!(auth.generation(), 0);

    fs::remove_file(&allowlist).unwrap();
    fs::create_dir(&allowlist).unwrap();
    assert!(auth.reload().is_err());
    assert!(auth.reload().is_err());
    assert_eq!(auth.generation(), 0);
    fs::remove_dir(&allowlist).unwrap();
    fs::write(
        &allowlist,
        [
            operator_token.as_bytes(),
            b"\n\xff\xfe\n",
            alice_token.as_bytes(),
        ]
        .concat(),
    )
    .unwrap();
    let (changed, rejected) = auth.reload_identities().unwrap();
    assert!(!changed);
    assert!(format!("{:#}", rejected[0]).contains("identity on line 2: identity is not UTF-8"));
    assert_eq!(auth.generation(), 0);
    let challenge = auth.start_login(Grant::Http, peer).unwrap();
    assert!(matches!(
        auth.finish_login(assertion(&challenge, &alice, 0x05, 1)),
        Ok((Grant::Http, 0, None))
    ));

    let hers = CredentialID::from(shomei_core::testing::hash(alice.der_bytes()).to_vec());
    let proof = alice_record.identity_proof().unwrap();
    assert!(auth.holder(&hers, &proof).is_some());
    let challenge = auth
        .start_login_with(Grant::Http, peer, Some(&hers))
        .unwrap();
    assert_eq!(challenge.options.public_key.allow_credentials.len(), 1);
    assert!(
        auth.finish_login(assertion(&challenge, &operator, 0x05, 9))
            .is_err()
    );
    let challenge = auth
        .start_login_with(Grant::Http, peer, Some(&hers))
        .unwrap();
    assert!(matches!(
        auth.finish_login(assertion(&challenge, &alice, 0x05, 2)),
        Ok((Grant::Http, 0, None))
    ));
    let nobody = CredentialID::from(vec![0; 32]);
    assert!(auth.holder(&nobody, &proof).is_none());
    assert!(
        auth.start_login_with(Grant::Http, peer, Some(&nobody))
            .is_err()
    );

    let challenge = auth.start_login(Grant::Http, peer).unwrap();
    let mut unsigned = serde_json::to_value(&alice_record).unwrap();
    unsigned["attested_label"] = json!("renamed");
    let unsigned: StaticIdentity = serde_json::from_value(unsigned).unwrap();
    let unsigned = encode_identity(&unsigned).unwrap();
    fs::write(&allowlist, format!("{alice_token}\n{unsigned}\n")).unwrap();
    let (changed, rejected) = auth.reload_identities().unwrap();
    assert!(changed);
    assert_eq!(rejected.len(), 1);
    assert!(format!("{:#}", rejected[0]).contains("identity on line 2"));
    assert_eq!(*epoch.borrow_and_update(), 1);
    assert!(
        auth.finish_login(assertion(&challenge, &operator, 0x05, 4))
            .is_err()
    );
    let challenge = auth.start_login(Grant::Http, peer).unwrap();
    assert_eq!(challenge.options.public_key.allow_credentials.len(), 1);
    assert!(
        auth.finish_login(assertion(&challenge, &operator, 0x05, 4))
            .is_err()
    );

    write_records(&allowlist, &[&alice_record, &operator_record]);
    assert!(auth.reload().unwrap());
    assert_eq!(auth.generation(), 1);
    let challenge = auth.start_login(Grant::Http, peer).unwrap();
    assert!(
        auth.finish_login(assertion(&challenge, &operator, 0x05, 3))
            .is_err()
    );

    let challenge = auth.start_login(Grant::Http, peer).unwrap();
    let mut response = assertion(&challenge, &operator, 0x05, 4);
    let client = json!({"type": "webauthn.get", "origin": ORIGIN, "crossOrigin": true,
        "challenge": B64.encode(&challenge.options.public_key.challenge)});
    let client = serde_json::to_vec(&client).unwrap();
    response.credential.response.signature = sign(&operator, &auth_data(RP, 0x05, 4), &client);
    response.credential.response.client_data_json = client;
    assert!(auth.finish_login(response).is_err());

    let challenge = auth.start_login(Grant::Http, peer).unwrap();
    assert!(
        auth.finish_login(assertion(&challenge, &operator, 0x15, 4))
            .is_err()
    );

    for _ in 0..limits.pending_per_ip {
        auth.start_login(Grant::Http, peer).unwrap();
    }
    assert_eq!(
        auth.check_challenge_capacity(peer).unwrap_err().0,
        StatusCode::TOO_MANY_REQUESTS
    );
    auth.check_challenge_capacity("127.0.0.2".parse().unwrap())
        .unwrap();

    let generation = auth.generation();
    fs::remove_file(&allowlist).unwrap();
    let (changed, rejected) = auth.reload_identities().unwrap();
    assert!(changed);
    assert!(format!("{:#}", rejected[0]).contains("is missing"));
    assert_eq!(auth.generation(), generation + 1);
    assert!(auth.devices.read().unwrap().is_empty());
    assert!(!auth.reload().unwrap());
}

#[test]
fn a_challenge_for_a_key_s_holder_takes_any_key_of_that_user() {
    let fixture = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let allowlist = dir.path().join("identities");
    let origin = Url::parse(ORIGIN).unwrap();
    let peer = "127.0.0.1".parse().unwrap();
    let keys = [p256(), p256(), p256(), p256()];
    let [desk, phone, other, unnamed] = &keys;
    let records = keys
        .each_ref()
        .map(|key| fixture.provision(&origin, ACCOUNT, key));
    let entries: Vec<String> = records
        .iter()
        .zip(["sam::", "sam::", "kim::", ""])
        .map(|(record, user)| format!("{user}{}", encode_identity(record).unwrap()))
        .collect();
    fs::write(&allowlist, entries.join("\n")).unwrap();
    let auth = Auth::load(
        &origin,
        dir.path(),
        &allowlist,
        &Limits::default(),
        fixture.policy(),
    )
    .unwrap();
    let id =
        |key: &KeyPair| CredentialID::from(shomei_core::testing::hash(key.der_bytes()).to_vec());
    let answers = |holder: &KeyPair, with: &KeyPair, counter: u32| {
        let challenge = auth
            .start_login_with(Grant::Http, peer, Some(&id(holder)))
            .unwrap();
        auth.finish_login(assertion(&challenge, with, 0x05, counter))
            .is_ok()
    };
    let allowed = |holder: &KeyPair| {
        let challenge = auth
            .start_login_with(Grant::Http, peer, Some(&id(holder)))
            .unwrap();
        challenge.options.public_key.allow_credentials.len()
    };

    // A key's holder is known only to whoever proves they hold its record.
    let [desk_proof, phone_proof, other_proof, unnamed_proof] = records
        .each_ref()
        .map(|record| record.identity_proof().unwrap());
    let holder = |key: &KeyPair, proof: &[u8; 32]| auth.holder(&id(key), proof);
    assert!(holder(desk, &desk_proof).is_some());
    assert_eq!(holder(desk, &desk_proof), holder(phone, &phone_proof));
    assert_ne!(holder(desk, &desk_proof), holder(other, &other_proof));
    assert_ne!(holder(unnamed, &unnamed_proof), holder(other, &other_proof));
    assert!(holder(desk, &phone_proof).is_none());
    assert_eq!(allowed(desk), 2);
    assert!(answers(desk, phone, 1));
    assert!(answers(phone, desk, 1));
    assert!(!answers(desk, other, 1));
    assert!(!answers(desk, unnamed, 1));
    // A key that names no one stands alone, even beside other unnamed keys.
    assert_eq!(allowed(unnamed), 1);
    assert!(answers(unnamed, unnamed, 1));
    assert!(!answers(unnamed, desk, 2));

    // A browser that cannot say which key it holds names the user. A name
    // with no key is refused, so it never falls back to every key.
    let named = |user| auth.start_login_for(Grant::Http, peer, Some(Asking::User(user)));
    let listed = |user| named(user).unwrap().options.public_key.allow_credentials;
    assert_eq!(listed("sam").len(), 2);
    assert_eq!(listed("SAM").len(), 2);
    assert_eq!(listed("kim").len(), 1);
    assert!(named("nobody").is_err());
    assert!(named("").is_err());
    let challenge = named("sam").unwrap();
    assert!(
        auth.finish_login(assertion(&challenge, other, 0x05, 2))
            .is_err()
    );
    let challenge = named("sam").unwrap();
    assert!(
        auth.finish_login(assertion(&challenge, phone, 0x05, 2))
            .is_ok()
    );
}

#[test]
fn a_full_challenge_store_evicts_from_the_peer_holding_the_most() {
    let limits = Limits {
        pending_challenges: 4,
        pending_per_ip: 3,
        ..Limits::default()
    };
    let mut challenges = Challenges::<()>::new(&limits);
    let [flood, operator, other]: [IpAddr; 3] =
        ["192.0.2.1", "192.0.2.2", "192.0.2.3"].map(|ip| ip.parse().unwrap());
    let oldest = challenges.insert(flood, ()).unwrap();
    let kept = [(); 2].map(|()| challenges.insert(flood, ()).unwrap());
    assert_eq!(
        challenges.check_capacity(flood).unwrap_err().0,
        StatusCode::TOO_MANY_REQUESTS
    );
    let pending = challenges.insert(operator, ()).unwrap();

    challenges.check_capacity(other).unwrap();
    assert_eq!(challenges.values.len(), 4);
    let admitted = challenges.insert(other, ()).unwrap();
    assert_eq!(challenges.values.len(), 4);
    assert!(challenges.take(oldest).is_err());

    assert_eq!(
        challenges.insert(flood, ()).unwrap_err().0,
        StatusCode::TOO_MANY_REQUESTS
    );
    for id in [pending, admitted, kept[0], kept[1]] {
        challenges.take(id).unwrap();
    }
    assert!(challenges.peers.is_empty() && challenges.expirations.is_empty());
}

/// Loads the gateway's authenticator with the fixture's attestation root in
/// place of Yubico's, so software keys provisioned there can enroll.
pub(crate) fn load_auth(
    fixture: &Fixture,
    origin: &Url,
    state_dir: &Path,
    identities_file: &Path,
    limits: &Limits,
) -> Result<Auth> {
    Auth::load(origin, state_dir, identities_file, limits, fixture.policy())
}

fn write_records(path: &Path, records: &[&StaticIdentity]) {
    let tokens: Vec<_> = records
        .iter()
        .map(|record| encode_identity(record).unwrap())
        .collect();
    fs::write(path, tokens.join("\n")).unwrap();
}

pub(crate) struct TestSigner {
    origin: Url,
    key: KeyPair,
    flags: u8,
    identity: String,
}

impl TestSigner {
    pub(crate) fn credential(&self) -> String {
        B64.encode(shomei_core::testing::hash(self.key.der_bytes()))
    }

    /// The key's identity proof, as a command line sends it.
    pub(crate) fn identity(&self) -> String {
        self.identity.clone()
    }

    pub(crate) fn sign(&self, challenge: &[u8], counter: u32) -> PublicKeyCredential {
        assertion_at(&self.origin, challenge, &self.key, self.flags, counter)
    }
}

pub(crate) fn test_auth(
    origin: &Url,
    state_dir: &Path,
    identities_file: &Path,
    limits: &Limits,
    u2f: bool,
) -> (Auth, TestSigner) {
    let fixture = Fixture::new();
    let key = p256();
    let (record, policy, flags) = if u2f {
        let (root, leaf, signing_key) = u2f_fixture(true);
        let (options, setup) =
            IdentitySetup::prepare(origin, "operator", u2f_policy(&fixture, &root)).unwrap();
        let record = setup
            .finish(registration(
                origin,
                &options,
                &key,
                Uuid::nil(),
                Some((&leaf, &signing_key)),
                true,
            ))
            .unwrap();
        (record, u2f_policy(&fixture, &root), 0x01)
    } else {
        (
            fixture.provision(origin, "operator", &key),
            fixture.policy(),
            0x05,
        )
    };
    write_records(identities_file, &[&record]);
    let auth = Auth::load(origin, state_dir, identities_file, limits, policy).unwrap();
    (
        auth,
        TestSigner {
            origin: origin.clone(),
            key,
            flags,
            identity: B64.encode(record.identity_proof().unwrap()),
        },
    )
}

fn assertion(
    challenge: &Challenge<RequestChallengeResponse>,
    key: &KeyPair,
    flags: u8,
    counter: u32,
) -> SignedChallenge<PublicKeyCredential> {
    SignedChallenge {
        challenge_id: challenge.challenge_id,
        credential: assertion_at(
            &Url::parse(ORIGIN).unwrap(),
            &challenge.options.public_key.challenge,
            key,
            flags,
            counter,
        ),
    }
}
