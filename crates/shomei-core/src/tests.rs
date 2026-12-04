use serde_json::json;

use crate::{testing::*, *};

const ORIGIN: &str = "https://shomei.example:8443";

#[test]
fn requires_genuine_attestation_and_binds_the_identity_to_account_and_origin() {
    let fixture = Fixture::new();
    let origin = Url::parse(ORIGIN).unwrap();
    let key = p256();
    let (options, setup) =
        IdentitySetup::prepare(&origin, "operator", YubikeyPolicy::new(false).unwrap()).unwrap();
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
