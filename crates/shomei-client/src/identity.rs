//! The local public identity: the record `shomei init` saves and
//! `shomei get-id` exports for the gateway's allowlist.

use std::{
    env, fs,
    io::{BufReader, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use shomei_core::{StaticIdentity, prepare_identity};
use url::Url;

use crate::{Prompt, hardware};

/// Options for [`enroll`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Enroll {
    /// Set a FIDO2 PIN on a YubiKey that has never had one.
    pub set_pin: bool,
    /// Create an attested YubiKey 4 credential. Localhost origins only.
    pub u2f: bool,
}

pub(crate) fn home_directory() -> Option<PathBuf> {
    env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn path_in(home: Option<&Path>) -> Result<PathBuf> {
    home.map(|home| home.join(".shomei/identity.json"))
        .context("pass an identity file (--identity-file) when the home directory is unavailable")
}

/// `~/.shomei/identity.json`.
pub fn default_path() -> Result<PathBuf> {
    path_in(home_directory().as_deref())
}

/// Creates a credential on the connected YubiKey for the gateway at `origin`
/// and returns its verified public identity. Nothing is written to disk.
pub async fn enroll(
    origin: &Url,
    options: Enroll,
    prompt: &Arc<dyn Prompt>,
) -> Result<StaticIdentity> {
    let (challenge, setup) = prepare_identity(origin, options.u2f)?;
    let registration = hardware::register(
        origin.clone(),
        challenge,
        options.set_pin,
        options.u2f,
        prompt,
    )
    .await?;
    setup.finish(registration)
}

/// Writes `identity` to `path`, creating its directory. An existing file is
/// never replaced.
pub fn save(path: &Path, identity: &StaticIdentity) -> Result<()> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(dir).context("create the local identity directory")?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(file.as_file_mut(), identity)?;
    writeln!(file)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)
        .with_context(|| format!("save identity to {}", path.display()))?;
    Ok(())
}

/// Reads the identity at `path` and verifies its attestation.
pub fn load(path: &Path) -> Result<StaticIdentity> {
    let file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let identity: StaticIdentity =
        serde_json::from_reader(BufReader::new(file)).context("read public identity")?;
    identity.verify()?;
    Ok(identity)
}

/// The gateway origin to use. An explicit `proxy` wins when no identity file
/// is named. Otherwise the origin comes from the identity at `identity_file`,
/// or from the default identity, and must match `proxy` if both are given.
pub fn resolve_origin(proxy: Option<Url>, identity_file: Option<&Path>) -> Result<Url> {
    if identity_file.is_none()
        && let Some(proxy) = proxy
    {
        return Ok(proxy);
    }
    let path = match identity_file {
        Some(path) => path.to_owned(),
        None => default_path()?,
    };
    let identity = load(&path)
        .context("load the local identity to select a proxy. Run shomei init or pass --proxy")?;
    ensure!(
        proxy.is_none_or(|proxy| proxy == identity.origin),
        "proxy URL does not match the selected identity"
    );
    Ok(identity.origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_identity_lives_in_the_home_store() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(
            path_in(Some(home.path())).unwrap(),
            home.path().join(".shomei/identity.json")
        );
        assert!(path_in(None).is_err());
    }

    #[test]
    fn an_explicit_proxy_can_sign_without_a_local_identity() {
        let proxy = crate::https_origin("https://gateway.example.com").unwrap();
        assert_eq!(resolve_origin(Some(proxy.clone()), None).unwrap(), proxy);
    }
}
