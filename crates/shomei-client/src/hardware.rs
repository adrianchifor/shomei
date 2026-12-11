mod u2f;

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tokio::{task::block_in_place, time::timeout};
use url::Url;
use uuid::Uuid;
use webauthn_authenticator_rs::{
    WebauthnAuthenticator,
    ctap2::CtapAuthenticator,
    transport::Transport,
    types::{CableRequestType, CableState, EnrollSampleStatus},
    ui::UiCallback,
    usb::{USBToken, USBTransport},
};
use webauthn_rs::prelude::{
    CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse,
};
use webauthn_rs_proto::{AllowCredentials, UserVerificationPolicy};
use zeroize::Zeroizing;

use shomei_core::provisioning_model;

const CONNECT_FIDO2: &str =
    "connect a supported YubiKey 5 over USB with FIDO2 enabled and check USB device permissions";

/// The kind of key waiting for a touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyModel {
    /// A YubiKey 5 using FIDO2 with a PIN.
    YubiKey5,
    /// A YubiKey 4 using U2F, touch only.
    YubiKey4,
}

/// How the SDK reaches the person holding the YubiKey. The CLI implements it
/// on the terminal; a service can route the calls to its own interface.
///
/// The methods are called from blocking sections, so they may block.
pub trait Prompt: fmt::Debug + Send + Sync {
    /// Called before each approval with the gateway origin and a description
    /// of what the touch will authorize.
    fn approving(&self, origin: &str, purpose: &str) {
        let _ = (origin, purpose);
    }

    /// The key's FIDO2 PIN, or `None` to cancel.
    ///
    /// A wrong PIN fails the call, and the SDK does not ask again. Each wrong
    /// PIN spends one of the key's attempts: after three in a row the key
    /// refuses PINs until it is replugged, and after eight it accepts none
    /// until a reset that erases its FIDO2 credentials. Do not retry a failed
    /// call with the same stored PIN.
    fn pin(&self) -> Option<Zeroizing<String>>;

    /// A PIN for a key that has none yet. Only called when enrollment was
    /// asked to set one.
    fn new_pin(&self) -> Result<Zeroizing<String>>;

    /// The key is waiting for a touch. Called at most once per operation.
    fn touch(&self, model: KeyModel);
}

#[derive(Debug)]
struct Ui {
    prompt: Arc<dyn Prompt>,
    touch_prompted: AtomicBool,
}

impl Ui {
    fn new(prompt: &Arc<dyn Prompt>) -> Self {
        Self {
            prompt: prompt.clone(),
            touch_prompted: AtomicBool::new(false),
        }
    }
}

impl UiCallback for Ui {
    fn request_pin(&self) -> Option<String> {
        self.prompt
            .pin()
            .filter(|pin| !pin.is_empty())
            .map(|pin| pin.as_str().to_owned())
    }

    fn request_touch(&self) {
        if !self.touch_prompted.swap(true, Ordering::Relaxed) {
            self.prompt.touch(KeyModel::YubiKey5);
        }
    }

    fn processing(&self) {}
    fn fingerprint_enrollment_feedback(&self, _: u32, _: Option<EnrollSampleStatus>) {}
    fn cable_qr_code(&self, _: CableRequestType, _: String) {}
    fn dismiss_qr_code(&self) {}
    fn cable_status_update(&self, _: CableState) {}
}

/// The FIDO2 devices a search passed over, to say why it found no key.
#[derive(Debug, Default)]
struct Skipped {
    /// Devices that did not answer when opened.
    silent: usize,
    /// The first device that answered with a model outside the supported list.
    other_model: Option<Uuid>,
}

impl Skipped {
    /// What to tell the person when no supported key was found.
    fn advice(&self) -> String {
        if let Some(model) = self.other_model {
            format!(
                "the connected FIDO2 key (AAGUID {model}) is not a supported YubiKey 5 model. \
                 {CONNECT_FIDO2}"
            )
        } else if self.silent > 0 {
            "a FIDO2 key is connected but did not answer. Another application may be using it: \
             close any passkey or security key prompt in a browser or a password manager, \
             reconnect the key and try again"
                .to_owned()
        } else {
            CONNECT_FIDO2.to_owned()
        }
    }
}

async fn usb_key(ui: &Ui) -> Result<(Option<CtapAuthenticator<'_, USBToken, Ui>>, Skipped)> {
    let transport = USBTransport::new()
        .await
        .context("initialize USB FIDO2 transport")?;
    let tokens = transport
        .tokens()
        .await
        .context("enumerate USB FIDO2 devices")?;
    let mut key = None;
    let mut skipped = Skipped::default();
    for token in tokens {
        let Ok(Some(candidate)) =
            timeout(Duration::from_secs(3), CtapAuthenticator::new(token, ui)).await
        else {
            skipped.silent += 1;
            continue;
        };
        let model = candidate.get_info().aaguid;
        if model.is_some_and(provisioning_model) {
            ensure!(key.is_none(), "connect only one supported YubiKey");
            key = Some(candidate);
        } else {
            skipped.other_model = skipped.other_model.or(model);
        }
    }
    Ok((key, skipped))
}

pub(crate) async fn register(
    origin: Url,
    options: CreationChallengeResponse,
    set_pin: bool,
    u2f: bool,
    prompt: &Arc<dyn Prompt>,
) -> Result<RegisterPublicKeyCredential> {
    if u2f {
        return block_in_place(|| u2f::register(origin, options, prompt.as_ref()));
    }
    let ui = Ui::new(prompt);
    let (key, skipped) = usb_key(&ui).await?;
    let mut key = key.with_context(|| {
        let advice = skipped.advice();
        if origin.domain() == Some("localhost") {
            format!("{advice}. For a YubiKey 4 on localhost, run shomei init --u2f")
        } else {
            advice
        }
    })?;
    if key.get_info().get_option("clientPin") == Some(false) {
        ensure!(
            set_pin,
            "this YubiKey has no FIDO2 PIN. Run init with --set-pin to create one"
        );
        let pin = block_in_place(|| prompt.new_pin())?;
        key.set_new_pin(&pin)
            .await
            .context("set the YubiKey FIDO2 PIN")?;
    }
    let mut response = block_in_place(|| key.do_registration(origin, options))
        .context("create and attest the YubiKey credential")?;
    response.type_ = "public-key".into();
    Ok(response)
}

/// Fits the credentials a gateway lists to what the key takes in one request.
///
/// A gateway that was told which key asks lists that person's keys, and the
/// list goes to the key as it is. One that was not, or that predates being
/// told, lists every enrolled key, and a YubiKey refuses a list longer than
/// the limit it reports. Past that limit only `own`, this machine's
/// credential, is asked for: the gateway checks the answer against every
/// enrolled key either way.
fn narrow(
    listed: &mut Vec<AllowCredentials>,
    limit: Option<u32>,
    own: Option<&[u8]>,
) -> Result<()> {
    let Some(limit) = limit.map(|limit| limit as usize) else {
        return Ok(());
    };
    let count = listed.len();
    if count <= limit {
        return Ok(());
    }
    let Some(own) = own else {
        anyhow::bail!(
            "the gateway lists {count} enrolled keys and this YubiKey takes {limit} at a time. \
             Sign in where this key's identity file is, so that the gateway lists its holder's keys alone"
        );
    };
    listed.retain(|credential| credential.id == own);
    ensure!(
        !listed.is_empty(),
        "the YubiKey identity on this machine is not among the {count} keys the gateway lists"
    );
    Ok(())
}

pub(crate) async fn authenticate(
    origin: Url,
    mut options: RequestChallengeResponse,
    own: Option<&[u8]>,
    prompt: &Arc<dyn Prompt>,
) -> Result<PublicKeyCredential> {
    if options.public_key.user_verification == UserVerificationPolicy::Discouraged_DO_NOT_USE {
        ensure!(
            origin.domain() == Some("localhost"),
            "YubiKey 4 support requires localhost HTTPS"
        );
        return block_in_place(|| u2f::authenticate(origin, options, prompt.as_ref()));
    }
    ensure!(
        matches!(
            options.public_key.user_verification,
            UserVerificationPolicy::Required | UserVerificationPolicy::Preferred
        ),
        "unexpected WebAuthn user verification policy"
    );
    let ui = Ui::new(prompt);
    let (key, skipped) = usb_key(&ui).await?;
    if key.is_none() && options.public_key.user_verification == UserVerificationPolicy::Preferred {
        ensure!(
            origin.domain() == Some("localhost"),
            "YubiKey 4 support requires localhost HTTPS"
        );
        return block_in_place(|| u2f::authenticate(origin, options, prompt.as_ref()));
    }
    let mut key = key.with_context(|| skipped.advice())?;
    narrow(
        &mut options.public_key.allow_credentials,
        key.get_info().max_cred_count_in_list,
        own,
    )?;
    options.public_key.user_verification = UserVerificationPolicy::Required;
    let response = block_in_place(|| key.do_authentication(origin, options))
        .context("sign the gateway challenge with your YubiKey")?;
    let flags = response
        .response
        .authenticator_data
        .get(32)
        .context("incomplete YubiKey response")?;
    ensure!(
        flags & 0x05 == 0x05,
        "the YubiKey response requires presence and user verification"
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(count: u8) -> Vec<AllowCredentials> {
        (0..count)
            .map(|id| AllowCredentials {
                type_: "public-key".into(),
                id: vec![id; 16],
                transports: None,
            })
            .collect()
    }

    #[test]
    fn a_list_longer_than_the_key_takes_is_narrowed_to_this_machines_key() {
        let own = vec![5; 16];
        // A list the key takes goes to it whole, so that any key of the
        // person can answer; so does any list for a key that reports no limit.
        for (count, limit) in [(8, Some(8)), (3, Some(8)), (30, None)] {
            for own in [Some(own.as_slice()), None] {
                let mut list = listed(count);
                narrow(&mut list, limit, own).unwrap();
                assert_eq!(list.len(), usize::from(count));
            }
        }
        let mut list = listed(30);
        narrow(&mut list, Some(8), Some(&own)).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, own);

        let unknown = narrow(&mut listed(9), Some(8), None).unwrap_err();
        assert!(
            unknown.to_string().contains("takes 8 at a time"),
            "{unknown}"
        );
        let absent = narrow(&mut listed(9), Some(8), Some(&[99; 16])).unwrap_err();
        assert!(
            absent.to_string().contains("not among the 9 keys"),
            "{absent}"
        );
    }

    #[test]
    fn a_missing_key_is_explained_by_what_was_connected() {
        assert_eq!(Skipped::default().advice(), CONNECT_FIDO2);
        let busy = Skipped {
            silent: 1,
            other_model: None,
        };
        assert!(
            busy.advice()
                .contains("Another application may be using it")
        );
        // A key that answered says more than one that did not.
        let model = Uuid::from_u128(7);
        let other = Skipped {
            silent: 1,
            other_model: Some(model),
        };
        assert!(other.advice().contains(&model.to_string()));
        assert!(other.advice().contains("not a supported YubiKey 5 model"));
    }
}
