//! Release information, checked before anything is downloaded or installed.
//!
//! A release publishes `release-meta.json` signed offline. The signature alone does not stop an
//! attacker from serving a genuine but old file, so the file also carries when it was issued, when
//! it expires and what it lists. The app refuses information older than it has already seen,
//! refuses to install from expired information, never goes back a version, and only installs
//! downloads whose hash the file names.

pub const RELEASES: &str = "https://github.com/fleetwoodjohnr/simple-vault/releases";

/// The active release key and a spare, so that the active one can be replaced.
pub const KEYS: [&str; 2] =
    [include_str!("../../../src-tauri/update-keys/active.pub"), include_str!("../../../src-tauri/update-keys/spare.pub")];

/// Where a channel's signed release information lives. 0.x releases are on `beta`.
pub fn feed(channel: &str) -> String {
    if channel == "beta" { format!("{RELEASES}/download/channel-beta") } else { format!("{RELEASES}/latest/download") }
}

use std::collections::BTreeMap;

use data_encoding::BASE64;
use minisign_verify::{PublicKey, Signature};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseMeta {
    pub version: String,
    /// `stable` or `beta`.
    pub channel: String,
    /// Unix seconds.
    pub issued: i64,
    pub expires: i64,
    /// Copies older than this cannot update themselves to this release.
    pub min_version: String,
    /// File name to SHA-256 in hex.
    pub artifacts: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Offer {
    /// A newer version, if the information names one.
    pub version: Option<String>,
    /// The information has expired: an attacker could be hiding newer releases.
    pub stale: bool,
    /// Why the app must not install it by itself.
    pub blocked: Option<&'static str>,
}

/// A `tauri signer` key or signature is the base64 of the minisign text file.
fn text(encoded: &str) -> Result<String> {
    BASE64
        .decode(encoded.trim().as_bytes())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| Error::invalid("the update signature is not readable"))
}

/// Verifies the signature against any of the built-in keys and parses the information. Returns the
/// index of the key that signed it, so that downloads are checked against the same one.
pub fn verify(meta: &[u8], signature: &str, keys: &[&str]) -> Result<(ReleaseMeta, usize)> {
    let signature = Signature::decode(&text(signature)?).map_err(|_| Error::invalid("the update signature is not readable"))?;
    let signer = keys
        .iter()
        .position(|key| text(key).ok().and_then(|k| PublicKey::decode(&k).ok()).is_some_and(|k| k.verify(meta, &signature, false).is_ok()))
        .ok_or_else(|| Error::invalid("the release information is not signed by Simple Vault"))?;
    let meta = serde_json::from_slice(meta).map_err(|_| Error::invalid("the release information is not readable"))?;
    Ok((meta, signer))
}

fn version(text: &str) -> Result<Version> {
    Version::parse(text).map_err(|_| Error::invalid("the release information has a bad version number"))
}

/// What verified information means for this copy. `last_issued` is the newest `issued` seen
/// before on this computer.
pub fn evaluate(meta: &ReleaseMeta, current: &str, channel: &str, last_issued: i64, now_secs: i64) -> Result<Offer> {
    if meta.channel != "stable" && (meta.channel != "beta" || channel != "beta") {
        return Err(Error::invalid("the release information is for another update channel"));
    }
    if meta.issued < last_issued {
        return Err(Error::invalid("the release information is older than one already seen"));
    }
    let (new, old, floor) = (version(&meta.version)?, version(current)?, version(&meta.min_version)?);
    let stale = now_secs > meta.expires;
    let newer = new > old;
    let blocked = if !newer {
        None
    } else if stale {
        Some("The release information has expired, so it cannot be confirmed as current. Check the releases page.")
    } else if old < floor {
        Some("This copy is too old to update itself. Download the new version from the releases page.")
    } else {
        None
    };
    Ok(Offer { version: newer.then(|| meta.version.clone()), stale, blocked })
}

/// The download must be one the signed information lists, byte for byte.
pub fn check_artifact(meta: &ReleaseMeta, name: &str, bytes: &[u8]) -> Result<()> {
    let expected = meta.artifacts.get(name).ok_or_else(|| Error::invalid("the release information does not list this download"))?;
    if !hex::encode(Sha256::digest(bytes)).eq_ignore_ascii_case(expected) {
        return Err(Error::invalid("the download does not match the signed release information"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Signed with a throwaway key by `tauri signer`; the release key is never in the repository.
    const META: &[u8] = include_bytes!("../tests/fixtures/update/meta.json");
    const SIG: &str = include_str!("../tests/fixtures/update/meta.json.sig");
    const KEY: &str = include_str!("../tests/fixtures/update/pubkey.txt");
    const OTHER: &str = include_str!("../tests/fixtures/update/other-pubkey.txt");
    const NOW: i64 = 1_801_000_000;

    fn meta() -> ReleaseMeta {
        verify(META, SIG, &[KEY]).unwrap().0
    }

    #[test]
    fn only_a_signature_from_a_built_in_key_is_accepted() {
        assert_eq!(meta().version, "1.2.0");
        // Either of the two built-in keys may sign, which is how a key is replaced.
        assert_eq!(verify(META, SIG, &[OTHER, KEY]).unwrap().1, 1);
        assert!(verify(META, SIG, &[OTHER]).is_err());
        assert!(verify(META, "not a signature", &[KEY]).is_err());
        let mut tampered = META.to_vec();
        let at = tampered.windows(5).position(|w| w == b"1.2.0").unwrap();
        tampered[at] = b'9';
        assert!(verify(&tampered, SIG, &[KEY]).is_err());
    }

    #[test]
    fn replayed_expired_and_older_information_is_not_installed() {
        let m = meta();
        let offer = evaluate(&m, "1.1.0", "stable", 0, NOW).unwrap();
        assert_eq!((offer.version.as_deref(), offer.stale, offer.blocked), (Some("1.2.0"), false, None));
        // No downgrade, no reinstall.
        assert!(evaluate(&m, "1.2.0", "stable", 0, NOW).unwrap().version.is_none());
        assert!(evaluate(&m, "2.0.0", "stable", 0, NOW).unwrap().version.is_none());
        let expired = evaluate(&m, "1.1.0", "stable", 0, m.expires + 1).unwrap();
        assert!(expired.stale && expired.blocked.is_some());
        assert!(evaluate(&m, "0.9.0", "stable", 0, NOW).unwrap().blocked.is_some());
        assert!(evaluate(&m, "1.1.0", "stable", m.issued + 1, NOW).is_err());
        let beta = ReleaseMeta { channel: "beta".into(), ..m };
        assert!(evaluate(&beta, "1.1.0", "stable", 0, NOW).is_err());
        assert!(evaluate(&beta, "1.1.0", "beta", 0, NOW).is_ok());
    }

    #[test]
    fn downloads_must_match_the_listed_hash() {
        let m = meta();
        // The fixture lists the SHA-256 of "test".
        assert!(check_artifact(&m, "SimpleVault.AppImage", b"test").is_ok());
        assert!(check_artifact(&m, "SimpleVault.AppImage", b"tesu").is_err());
        assert!(check_artifact(&m, "other.AppImage", b"test").is_err());
    }
}
