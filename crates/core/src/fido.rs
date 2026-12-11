//! Unlock with a FIDO2 security key (the `hmac-secret` extension) or a Windows Hello key, which
//! plays the same part. It is an additional way in, never a requirement: the password keeps working, so the worst a faulty key can do is not open
//! the vault this way.
//!
//! A security key's PIN is always used. Without it, holding the key would be enough, and keys answer
//! differently with and without it.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{Key, SlotKind, random};
use crate::vault::{Header, Vault};
use crate::{Error, Result};

/// The two things asked of a security key. Both wait for a touch.
pub trait SecurityKey {
    /// Makes a credential on the key and returns its ID.
    fn register(&mut self, pin: &str) -> Result<Vec<u8>>;
    /// The key's secret for this credential and salt: always the same for the same pair.
    fn secret(&mut self, credential: &[u8], salt: &[u8; 32], pin: &str) -> Result<Zeroizing<[u8; 32]>>;
}

/// Adds the plugged-in key as a way to open the vault. The salt and credential ID go into the
/// slot, so the same key works wherever the vault is.
pub fn enroll(vault: &mut Vault, key: &mut dyn SecurityKey, pin: &str) -> Result<()> {
    if pin.is_empty() {
        return Err(Error::invalid("enter the security key's PIN; set one first if it has none"));
    }
    add(vault, key, pin, SlotKind::Fido2, "Security key")
}

/// A deterministic signature over the salt, as Windows Hello gives, made into a secret.
pub fn secret_from_signature(signature: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(Sha256::digest(signature).into())
}

/// [`enroll`] for any [`SecurityKey`]; nothing is written unless it repeats its answer.
pub fn add(vault: &mut Vault, key: &mut dyn SecurityKey, pin: &str, kind: SlotKind, label: &str) -> Result<()> {
    let credential = key.register(pin)?;
    let salt = random::<32>();
    // Ask twice: only an answer the key can repeat is worth relying on.
    let first = key.secret(&credential, &salt, pin)?;
    if *first != *key.secret(&credential, &salt, pin)? {
        return Err(Error::invalid("this key gave two different answers, so it cannot be used; nothing was changed"));
    }
    vault.add_secret_slot(kind, label, &Key::from_bytes(&first), [&salt[..], &credential].concat())?;
    Ok(())
}

/// The secret of the first slot of this kind that the key can answer.
pub fn secret_for(header: &Header, kind: SlotKind, key: &mut dyn SecurityKey, pin: &str) -> Result<Key> {
    let mut last = Error::NotFound("a key for this vault");
    for slot in header.slots.iter().filter(|s| s.kind == kind) {
        let Some((salt, credential)) = slot.extra.split_first_chunk::<32>() else { continue };
        match key.secret(credential, salt, pin) {
            Ok(secret) => return Ok(Key::from_bytes(&secret)),
            // Trying the next slot would spend another of the key's few PIN attempts, or ask
            // again after the person said no.
            Err(e) if e.to_string().contains("PIN") || e.to_string().contains("cancelled") => return Err(e),
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::crypto::{Cipher, Factors, Profile};
    use crate::vault::{CreateOptions, read_header};

    /// A security key in software: a private value per credential.
    #[derive(Default)]
    struct Fake {
        credentials: HashMap<Vec<u8>, [u8; 32]>,
        /// A broken key whose answers change.
        forgetful: bool,
        asked: u32,
    }

    impl SecurityKey for Fake {
        fn register(&mut self, pin: &str) -> Result<Vec<u8>> {
            if pin != "1234" {
                return Err(Error::invalid("wrong PIN"));
            }
            let id = random::<16>().to_vec();
            self.credentials.insert(id.clone(), random());
            Ok(id)
        }

        fn secret(&mut self, credential: &[u8], salt: &[u8; 32], pin: &str) -> Result<Zeroizing<[u8; 32]>> {
            self.asked += 1;
            if pin != "1234" {
                return Err(Error::invalid("wrong PIN"));
            }
            let own = self.credentials.get(credential).ok_or_else(|| Error::invalid("not this key's credential"))?;
            let turn = if self.forgetful { self.asked } else { 0 };
            Ok(Zeroizing::new(Sha256::digest([&own[..], salt, &turn.to_le_bytes()].concat()).into()))
        }
    }

    #[test]
    fn an_extra_way_in_that_never_replaces_the_password() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("v");
        let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
        let (mut vault, _) = Vault::create(&dir, b"password", &options, "aaaaaaaa").unwrap();
        let slots = vault.header().slots.len();

        let mut broken = Fake { forgetful: true, ..Default::default() };
        assert!(enroll(&mut vault, &mut broken, "1234").is_err());
        assert!(enroll(&mut vault, &mut Fake::default(), "").is_err());
        assert!(enroll(&mut vault, &mut Fake::default(), "0000").is_err());
        assert_eq!(vault.header().slots.len(), slots, "a failed enrolment writes nothing");

        let (mut first, mut second) = (Fake::default(), Fake::default());
        enroll(&mut vault, &mut first, "1234").unwrap();
        enroll(&mut vault, &mut second, "1234").unwrap();
        drop(vault);
        let header = read_header(&dir).unwrap();
        for key in [&mut first, &mut second] {
            let secret = secret_for(&header, SlotKind::Fido2, key, "1234").unwrap();
            drop(Vault::unlock(&dir, SlotKind::Fido2, &Factors::secret(&secret), "aaaaaaaa").unwrap());
        }
        assert!(secret_for(&header, SlotKind::Fido2, &mut Fake::default(), "1234").is_err(), "a stranger's key");
        second.asked = 0;
        assert!(secret_for(&header, SlotKind::Fido2, &mut second, "0000").is_err());
        assert_eq!(second.asked, 1, "one wrong PIN costs one attempt");

        let mut vault = Vault::unlock(&dir, SlotKind::Password, &Factors::password(b"password"), "aaaaaaaa").unwrap();
        let ids: Vec<_> = vault.header().slots.iter().filter(|s| s.kind == SlotKind::Fido2).map(|s| s.id).collect();
        for id in ids {
            vault.remove_slot(&id).unwrap();
        }
        drop(vault);
        assert!(secret_for(&read_header(&dir).unwrap(), SlotKind::Fido2, &mut first, "1234").is_err());
        Vault::unlock(&dir, SlotKind::Password, &Factors::password(b"password"), "aaaaaaaa").unwrap();
    }

    /// Windows Hello's part: a signature that is the same every time for the same input.
    struct Signer;

    impl SecurityKey for Signer {
        fn register(&mut self, _: &str) -> Result<Vec<u8>> {
            Ok(b"credential".to_vec())
        }
        fn secret(&mut self, credential: &[u8], salt: &[u8; 32], _: &str) -> Result<Zeroizing<[u8; 32]>> {
            Ok(secret_from_signature(&[credential, salt].concat()))
        }
    }

    #[test]
    fn a_signing_key_gets_its_own_kind_of_slot() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("v");
        let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
        let (mut vault, _) = Vault::create(&dir, b"password", &options, "aaaaaaaa").unwrap();
        add(&mut vault, &mut Signer, "", SlotKind::Hello, "Windows Hello").unwrap();
        drop(vault);
        let header = read_header(&dir).unwrap();
        assert!(secret_for(&header, SlotKind::Fido2, &mut Signer, "").is_err());
        let secret = secret_for(&header, SlotKind::Hello, &mut Signer, "").unwrap();
        Vault::unlock(&dir, SlotKind::Hello, &Factors::secret(&secret), "aaaaaaaa").unwrap();
    }
}
