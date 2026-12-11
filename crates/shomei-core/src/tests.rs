use serde_json::json;

use crate::{testing::*, *};

const ORIGIN: &str = "https://shomei.example:8443";

#[test]
fn requires_genuine_attestation_and_binds_the_identity_to_account_and_origin() {
    let fixture = Fixture::new();
    let origin = Url::parse(ORIGIN).unwrap();
    let key = p256();
    let (options, setup) = IdentitySetup::prepare(
        &origin,
        "operator",
        YubikeyPolicy::new(false, false).unwrap(),
    )
    .unwrap();
    let untrusted = fixture.registration(&origin, &options, &key);
    assert!(setup.finish(untrusted).is_err());

    let (options, setup) = IdentitySetup::prepare(&origin, "operator", fixture.policy()).unwrap();
    assert!(
        setup
            .finish(registration(
                &origin,
                &options,
                &key,
                fixture.model,
                None,
                false
            ))
            .is_err()
    );

    let (options, setup) = IdentitySetup::prepare(&origin, "operator", fixture.policy()).unwrap();
    let wrong_model = registration(
        &origin,
        &options,
        &key,
        Uuid::nil(),
        Some((&fixture.leaf, &fixture.attestation_key)),
        false,
    );
    assert!(setup.finish(wrong_model).is_err());

    let record = fixture.provision(&origin, "operator", &key);
    let webauthn = build_webauthn(&origin).unwrap();
    let policy = fixture.policy();
    record.verify_for(&origin, &webauthn, &policy).unwrap();
    let mut old = serde_json::to_value(&record).unwrap();
    old["account"] = old
        .as_object_mut()
        .unwrap()
        .remove("attested_label")
        .unwrap();
    assert!(serde_json::from_value::<StaticIdentity>(old).is_err());
    let mut modified = serde_json::to_value(&record).unwrap();
    modified["attested_label"] = json!("other");
    let modified: StaticIdentity = serde_json::from_value(modified).unwrap();
    assert!(modified.verify_for(&origin, &webauthn, &policy).is_err());
    let alternate = Url::parse("https://shomei.example:9443").unwrap();
    let alternate_webauthn = build_webauthn(&alternate).unwrap();
    let mut modified = serde_json::to_value(&record).unwrap();
    modified["origin"] = json!(alternate);
    let modified: StaticIdentity = serde_json::from_value(modified).unwrap();
    assert!(
        modified
            .verify_for(&alternate, &alternate_webauthn, &policy)
            .is_err()
    );
}

#[test]
fn older_yubikey_5_keys_enroll_only_where_the_policy_allows_them() {
    let fixture = Fixture::new();
    let origin = Url::parse(ORIGIN).unwrap();
    let key = p256();
    let older = Uuid::parse_str(YUBIKEY_5_7_MODELS[0]).unwrap();
    let enroll = |policy: YubikeyPolicy, model: Uuid| {
        let (options, setup) = IdentitySetup::prepare(&origin, "operator", policy).unwrap();
        let attestation = Some((&fixture.older_leaf, &fixture.older_key));
        setup.finish(registration(
            &origin,
            &options,
            &key,
            model,
            attestation,
            false,
        ))
    };

    let record = enroll(fixture.older_policy(older), older).unwrap();
    let webauthn = build_webauthn(&origin).unwrap();
    record
        .verify_for(&origin, &webauthn, &fixture.older_policy(older))
        .unwrap();
    assert!(!record.needs_older_yubikey_5());

    assert!(enroll(fixture.older_policy(older), fixture.model).is_err());
    assert!(
        record
            .verify_for(&origin, &webauthn, &fixture.older_policy(fixture.model))
            .is_err()
    );

    let refused = |error: anyhow::Error| format!("{error:#}").contains("allow_older_yubikey_5");
    assert!(enroll(fixture.refusing_policy(), older).is_err_and(refused));
    assert!(
        record
            .verify_for(&origin, &webauthn, &fixture.refusing_policy())
            .is_err_and(refused)
    );
}

#[test]
fn the_built_in_policy_trusts_the_older_root_only_when_asked() {
    let default = YubikeyPolicy::new(false, false).unwrap();
    assert!(default.refused_root.is_some());
    assert!(
        default
            .paths
            .iter()
            .all(|path| !path.intermediates.is_empty())
    );

    let wider = YubikeyPolicy::new(false, true).unwrap();
    assert!(wider.refused_root.is_none());
    assert_eq!(wider.paths.len(), default.paths.len() + 1);
    let older = wider.paths.last().unwrap();
    assert!(older.intermediates.is_empty());
    assert_eq!(older.issuer, older_root().unwrap());
    assert!(
        YUBIKEY_5_7_MODELS
            .iter()
            .all(|model| YUBIKEY_5_MODELS.contains(model))
    );
}

#[test]
fn the_older_root_vouches_only_for_the_models_it_attests() {
    let older = older_root().unwrap();
    let models = |policy: YubikeyPolicy| {
        let ca = policy
            .roots
            .cas()
            .values()
            .find(|ca| ca.ca().to_der().unwrap() == older.as_ref())?;
        Some(ca.aaguids().keys().map(Uuid::to_string).collect::<Vec<_>>())
    };
    assert_eq!(models(YubikeyPolicy::new(false, false).unwrap()), None);
    // The firmware 5.7.1 standard profile models, by the FIDO metadata service.
    assert_eq!(
        models(YubikeyPolicy::new(false, true).unwrap()).unwrap(),
        [
            "19083c3d-8383-4b18-bc03-8f1c9ab2fd1b",
            "a02167b9-ae71-4ac7-9a07-06432ebb6f1c",
            "a25342c0-3cdc-4414-8e46-f4807fca511c",
        ]
    );
    // The firmware 5.7.4 and later models, and the 5.7.1 enterprise profile
    // ones, which chain to other Yubico roots. They still enroll under the
    // current root where it attests them.
    for model in [
        "24673149-6c86-42e7-98d9-433fb5b73296",
        "3aa78eb1-ddd8-46a8-a821-8f8ec57a7bd5",
        "3b24bf49-1d45-4484-a917-13175df0867b",
        "4599062e-6926-4fe7-9566-9e8fb1aedaa0",
        "4fc84f16-2545-4e53-b8fc-7bf4d7282a10",
        "662ef48a-95e2-4aaa-a6c1-5b9c40375824",
        "6ab56fad-881f-4a43-acb2-0be065924522",
        "b2c1a50b-dad8-4dc7-ba4d-0ce9597904bc",
        "d7781e5d-e353-46aa-afe2-3ca49f13332a",
        "ff4dac45-ede8-4ec2-aced-cf66103f4335",
        "1ac71f64-468d-4fe0-bef1-0e5f2f551f18",
        "20ac7a17-c814-4833-93fe-539f0d5e3389",
        "b90e7dc1-316e-4fee-a25a-56a666a670fe",
    ] {
        assert!(
            provisioning_model(Uuid::parse_str(model).unwrap()),
            "{model}"
        );
        assert!(!YUBIKEY_5_7_MODELS.contains(&model), "{model}");
    }
}

#[test]
fn firmware_5_8_models_can_enroll() {
    // The standard and enterprise profile AAGUIDs of the YubiKey 5 Series
    // with firmware 5.8, from Yubico's table.
    for model in [
        "03012cb7-4fb2-42e7-9e8d-a81f10e2a5e9",
        "0a357157-9b18-4c8a-920e-d156e972b2f8",
        "0ebd9f2c-f685-441c-8c3e-a02a234a840a",
        "eb7ef748-cbe0-4b40-b8f6-07bd2d592d35",
        "f4ce5fc0-57d3-46f5-a736-efb7d5bc63b5",
        "3ec9c8d3-a5a7-415b-a7b5-f1d606368d3f",
        "41e39911-c669-4811-b860-c6ad0b411b96",
        "524de2de-982f-49b4-a769-2b5e3b73ad79",
        "9a3f2abd-a73d-439c-9ee7-1b53a857eaa7",
        "c3479970-e58a-4f70-836f-853bf42fb063",
    ] {
        assert!(
            provisioning_model(Uuid::parse_str(model).unwrap()),
            "{model}"
        );
        // The older root never attests them, even when it is allowed.
        assert!(!YUBIKEY_5_7_MODELS.contains(&model), "{model}");
    }
}

#[test]
fn the_identity_proof_belongs_to_one_record_and_survives_the_allowlist_token() {
    let fixture = Fixture::new();
    let origin = Url::parse(ORIGIN).unwrap();
    let record = fixture.provision(&origin, "operator", &p256());
    let other = fixture.provision(&origin, "operator", &p256());
    let proof = record.identity_proof().unwrap();
    assert_ne!(proof, other.identity_proof().unwrap());
    // A record made for the same key under another nonce proves nothing
    // about this one.
    let mut reissued = serde_json::to_value(&record).unwrap();
    reissued["nonce"] = json!(B64.encode([0; 32]));
    let reissued: StaticIdentity = serde_json::from_value(reissued).unwrap();
    assert_ne!(proof, reissued.identity_proof().unwrap());

    let token = encode_identity(&record).unwrap();
    let mut decoded = Vec::new();
    visit_identities(
        token.as_bytes(),
        |_, record| {
            decoded.push(record.identity_proof().unwrap());
            Ok(())
        },
        Err,
    )
    .unwrap();
    assert_eq!(decoded, [proof]);
}
