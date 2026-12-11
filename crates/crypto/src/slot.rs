//! Keyslots: independent ways of unwrapping one random master key. Also keyfiles and
//! recovery codes.

use std::io::Read;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Cipher, Error, Kdf, Key, Result, fill, open, random, seal};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SlotKind {
    Password,
    Recovery,
    /// A random key kept in the operating system's credential store.
    Device,
    Hello,
    Fido2,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Slot {
    #[serde(with = "hex::serde")]
    pub id: [u8; 16],
    pub kind: SlotKind,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub kdf: Option<Kdf>,
    #[serde(with = "hex::serde")]
    pub salt: [u8; 32],
    /// A keyfile is required in addition.
    pub keyfile: bool,
    /// Method-specific public data. On a password slot, a non-empty value is the credential ID
    /// of a security key that is also required.
    #[serde(with = "hex::serde", default)]
    pub extra: Vec<u8>,
    #[serde(with = "hex::serde")]
    pub wrapped: Vec<u8>,
    pub created: i64,
}

/// The first factor of a slot.
pub enum Primary<'a> {
    Password(&'a [u8]),
    /// A high-entropy secret (recovery, device, Hello or security-key output).
    Secret(&'a Key),
}

pub struct Factors<'a> {
    pub primary: Primary<'a>,
    pub keyfile: Option<&'a Key>,
    /// Security-key output required alongside a password.
    pub hardware: Option<&'a Key>,
}

impl<'a> Factors<'a> {
    pub fn password(password: &'a [u8]) -> Self {
        Factors { primary: Primary::Password(password), keyfile: None, hardware: None }
    }

    pub fn secret(secret: &'a Key) -> Self {
        Factors { primary: Primary::Secret(secret), keyfile: None, hardware: None }
    }

    pub fn with_keyfile(mut self, keyfile: Option<&'a Key>) -> Self {
        self.keyfile = keyfile;
        self
    }
}

impl Slot {
    /// Wraps `master` so that `factors` can recover it.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        kind: SlotKind,
        label: impl Into<String>,
        kdf: Option<Kdf>,
        cipher: Cipher,
        factors: &Factors,
        extra: Vec<u8>,
        master: &Key,
        created: i64,
    ) -> Result<Slot> {
        let mut slot = Slot {
            id: random(),
            kind,
            label: label.into(),
            kdf,
            salt: random(),
            keyfile: factors.keyfile.is_some(),
            extra,
            wrapped: Vec::new(),
            created,
        };
        let kek = slot.kek(factors)?;
        slot.wrapped = seal(cipher, &kek, b"keyslot", master.bytes())?;
        Ok(slot)
    }

    /// Whether this slot also needs a security key next to the password.
    pub fn needs_hardware(&self) -> bool {
        self.kind == SlotKind::Password && !self.extra.is_empty()
    }

    /// Whether this slot can work on the computer `device`. A keyring slot records which computer
    /// holds its key (empty in vaults from 0.1.1, which did not).
    pub fn usable_on(&self, device: &str) -> bool {
        self.kind != SlotKind::Device || self.extra.is_empty() || self.extra == device.as_bytes()
    }

    fn kek(&self, factors: &Factors) -> Result<Key> {
        let mut ikm = Zeroizing::new(Vec::with_capacity(96));
        match (&factors.primary, self.kind) {
            (Primary::Password(pw), SlotKind::Password) => {
                let kdf = self.kdf.ok_or(Error::Format("password slot without key derivation"))?;
                ikm.extend_from_slice(kdf.derive(pw, &self.salt)?.bytes());
            }
            (Primary::Secret(s), k) if k != SlotKind::Password => ikm.extend_from_slice(s.bytes()),
            _ => return Err(Error::Auth),
        }
        if self.keyfile {
            ikm.extend_from_slice(factors.keyfile.ok_or(Error::Auth)?.bytes());
        }
        if self.needs_hardware() {
            ikm.extend_from_slice(factors.hardware.ok_or(Error::Auth)?.bytes());
        }
        // Binding the slot's public fields means they cannot be edited without breaking it.
        let binding = serde_json::to_vec(&(
            hex::encode(self.id),
            self.kind,
            self.kdf,
            hex::encode(self.salt),
            self.keyfile,
            hex::encode(&self.extra),
        ))
        .map_err(|_| Error::Format("keyslot"))?;
        let mut kek = Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<Sha256>::new(Some(&self.salt), &ikm)
            .expand(&[b"simple-vault/kek/v1".as_slice(), &binding].concat(), kek.as_mut())
            .map_err(|_| Error::Params)?;
        Ok(Key::from_bytes(&kek))
    }

    /// Returns the master key, or [`Error::Auth`] if any factor is wrong.
    pub fn unwrap(&self, factors: &Factors) -> Result<Key> {
        let kek = self.kek(factors)?;
        Key::from_slice(&open(&kek, b"keyslot", &self.wrapped)?)
    }
}

const KEYFILE_MAGIC: &str = "SIMPLE-VAULT-KEY-1\n";
const KEYFILE_LIMIT: u64 = 64 << 20;

/// Contents of a new `.svkey` file.
pub fn new_keyfile() -> Zeroizing<String> {
    let bytes = Zeroizing::new(random::<32>());
    let hexed = Zeroizing::new(hex::encode(*bytes));
    Zeroizing::new(format!("{KEYFILE_MAGIC}{}\n", *hexed))
}

/// The factor derived from a keyfile: the SHA-256 of the whole file.
pub fn read_keyfile(r: impl Read) -> Result<Key> {
    let mut r = r.take(KEYFILE_LIMIT + 1);
    let mut hash = Sha256::new();
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hash.update(&buf[..n]);
    }
    if total == 0 {
        return Err(Error::Format("the keyfile is empty"));
    }
    if total > KEYFILE_LIMIT {
        return Err(Error::Format("the keyfile is larger than 64 MiB"));
    }
    Ok(Key::from_bytes(&hash.finalize().into()))
}

/// Crockford base-32: no I, L, O or U, so a hand-copied code is unambiguous.
const B32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_BYTES: usize = 20; // 160 bits, 32 characters

/// A new recovery code (`XXXX-XXXX-…`, 8 groups) and the secret it stands for.
pub fn new_recovery_code() -> (Zeroizing<String>, Key) {
    let mut bytes = Zeroizing::new([0u8; CODE_BYTES]);
    fill(bytes.as_mut());
    let mut code = Zeroizing::new(String::with_capacity(39));
    let (mut bits, mut n, mut count) = (0u32, 0, 0);
    for &b in bytes.iter() {
        bits = (bits << 8) | u32::from(b);
        n += 8;
        while n >= 5 {
            n -= 5;
            if count > 0 && count % 4 == 0 {
                code.push('-');
            }
            code.push(B32[((bits >> n) & 31) as usize] as char);
            count += 1;
        }
    }
    let key = recovery_secret(bytes.as_ref());
    (code, key)
}

fn recovery_secret(bytes: &[u8]) -> Key {
    let mut h = Sha256::new();
    h.update(b"simple-vault/recovery/v1");
    h.update(bytes);
    Key::from_bytes(&h.finalize().into())
}

/// Reads a typed recovery code, forgiving case, separators and O/I/L.
pub fn parse_recovery_code(text: &str) -> Result<Key> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(CODE_BYTES));
    let (mut bits, mut n) = (0u32, 0);
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let v = B32.iter().position(|&x| x as char == c).ok_or(Error::Auth)?;
        bits = (bits << 5) | v as u32;
        n += 5;
        if n >= 8 {
            n -= 8;
            if bytes.len() == CODE_BYTES {
                return Err(Error::Auth);
            }
            bytes.push((bits >> n) as u8);
        }
    }
    if bytes.len() != CODE_BYTES || n != 0 {
        return Err(Error::Auth);
    }
    Ok(recovery_secret(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KDF: Kdf = Kdf::Argon2id { m_kib: 19 * 1024, t: 2, p: 1 };

    fn slot(factors: &Factors, master: &Key) -> Slot {
        Slot::new(SlotKind::Password, "Password", Some(KDF), Cipher::Aes256Gcm, factors, Vec::new(), master, 0).unwrap()
    }

    #[test]
    fn password_and_keyfile_are_both_required() {
        let master = Key::random();
        let kf = read_keyfile(new_keyfile().as_bytes()).unwrap();
        let s = slot(&Factors::password(b"pw").with_keyfile(Some(&kf)), &master);
        assert!(s.unwrap(&Factors::password(b"pw").with_keyfile(Some(&kf))).unwrap() == master);
        assert!(matches!(s.unwrap(&Factors::password(b"pw")), Err(Error::Auth)));
        assert!(matches!(s.unwrap(&Factors::password(b"no").with_keyfile(Some(&kf))), Err(Error::Auth)));
        assert!(matches!(s.unwrap(&Factors::password(b"pw").with_keyfile(Some(&Key::random()))), Err(Error::Auth)));
        // Removing the requirement from the file does not remove it from the key.
        let mut stripped = s.clone();
        stripped.keyfile = false;
        assert!(stripped.unwrap(&Factors::password(b"pw")).is_err());
    }

    #[test]
    fn edited_slot_fields_break_the_slot() {
        let master = Key::random();
        let s = slot(&Factors::password(b"pw"), &master);
        let json = serde_json::to_string(&s).unwrap();
        let back: Slot = serde_json::from_str(&json).unwrap();
        assert!(back.unwrap(&Factors::password(b"pw")).unwrap() == master);
        let mut bad = s.clone();
        bad.kdf = Some(Kdf::Argon2id { m_kib: 19 * 1024, t: 3, p: 1 });
        assert!(bad.unwrap(&Factors::password(b"pw")).is_err());
        let mut bad = s.clone();
        bad.id[0] ^= 1;
        assert!(bad.unwrap(&Factors::password(b"pw")).is_err());
    }

    #[test]
    fn recovery_code_round_trip() {
        let (code, secret) = new_recovery_code();
        assert_eq!(code.len(), 39);
        assert!(parse_recovery_code(&code).unwrap() == secret);
        assert!(parse_recovery_code(&code.to_lowercase().replace('-', " ")).unwrap() == secret);
        assert!(parse_recovery_code(&code[..30]).is_err());
        assert!(parse_recovery_code(&format!("{}A", *code)).is_err());
    }

    #[test]
    fn empty_keyfile_is_refused() {
        assert!(read_keyfile(&b""[..]).is_err());
    }
}
