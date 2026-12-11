//! Simple Vault's cryptographic engine. No primitive is implemented here: this crate composes
//! RustCrypto AEADs, STREAM, HKDF, HMAC and password KDFs as described in CRYPTOGRAPHY.md.
//! The byte layouts are specified in FILE_FORMAT.md.

mod kdf;
mod slot;
mod stream;

pub use kdf::{Kdf, Profile};
pub use slot::{Factors, Primary, Slot, SlotKind, new_keyfile, new_recovery_code, parse_recovery_code, read_keyfile};
pub use stream::{CHUNK, STREAM_HEADER, SealedReader, decrypt, encrypt, open, seal, sealed_len};

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The data is not in a supported format.
    #[error("unsupported or damaged data: {0}")]
    Format(&'static str),
    /// Authentication failed: wrong password or key, or the data was altered.
    #[error("wrong password or key, or the data has been altered")]
    Auth,
    #[error("key derivation settings are outside the supported limits")]
    Params,
}

pub type Result<T> = std::result::Result<T, Error>;

/// The supported authenticated ciphers. The number is the on-disk identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub enum Cipher {
    Aes256Gcm = 1,
    Aes128Gcm = 2,
    XChaCha20Poly1305 = 3,
    ChaCha20Poly1305 = 4,
}

impl Cipher {
    pub const ALL: [Cipher; 4] = [Cipher::Aes256Gcm, Cipher::Aes128Gcm, Cipher::XChaCha20Poly1305, Cipher::ChaCha20Poly1305];

    pub fn name(self) -> &'static str {
        match self {
            Cipher::Aes256Gcm => "AES-256-GCM",
            Cipher::Aes128Gcm => "AES-128-GCM",
            Cipher::XChaCha20Poly1305 => "XChaCha20-Poly1305",
            Cipher::ChaCha20Poly1305 => "ChaCha20-Poly1305",
        }
    }

    pub fn key_bits(self) -> u16 {
        if self == Cipher::Aes128Gcm { 128 } else { 256 }
    }
}

impl TryFrom<u8> for Cipher {
    type Error = &'static str;
    fn try_from(v: u8) -> std::result::Result<Self, Self::Error> {
        Cipher::ALL.into_iter().find(|c| *c as u8 == v).ok_or("unsupported encryption algorithm")
    }
}

impl From<Cipher> for u8 {
    fn from(c: Cipher) -> u8 {
        c as u8
    }
}

/// A 256-bit secret key, wiped from memory when dropped. Serialises as hex: only ever
/// serialise it into data that is itself encrypted.
#[derive(Clone)]
pub struct Key(Zeroizing<[u8; 32]>);

impl Key {
    pub fn random() -> Self {
        let mut k = Zeroizing::new([0u8; 32]);
        fill(k.as_mut());
        Key(k)
    }

    pub fn from_bytes(b: &[u8; 32]) -> Self {
        Key(Zeroizing::new(*b))
    }

    pub fn from_slice(b: &[u8]) -> Result<Self> {
        Ok(Key(Zeroizing::new(b.try_into().map_err(|_| Error::Format("key length"))?)))
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// An independent key for another purpose.
    pub fn subkey(&self, salt: &[u8], info: &[u8]) -> Key {
        let mut out = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(salt), self.bytes()).expand(info, out.as_mut()).expect("32 bytes is a valid HKDF length");
        Key(out)
    }

    pub fn mac(&self) -> Mac {
        Mac(Hmac::<Sha256>::new_from_slice(self.bytes()).expect("HMAC accepts any key length"))
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(…)")
    }
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        // Constant time.
        self.bytes().iter().zip(other.bytes()).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0
    }
}

impl Serialize for Key {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let text = Zeroizing::new(hex::encode(self.bytes()));
        s.serialize_str(&text)
    }
}

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(d)?);
        let mut k = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(text.as_bytes(), k.as_mut()).map_err(serde::de::Error::custom)?;
        Ok(Key(k))
    }
}

/// Incremental HMAC-SHA256.
pub struct Mac(Hmac<Sha256>);

impl Mac {
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finish(self) -> [u8; 32] {
        self.0.finalize().into_bytes().into()
    }

    /// Constant-time comparison.
    pub fn verify(self, tag: &[u8]) -> Result<()> {
        self.0.verify_slice(tag).map_err(|_| Error::Auth)
    }
}

/// Fills `buf` from the operating system's random number generator.
pub fn fill(buf: &mut [u8]) {
    // Without a working CSPRNG nothing this program does is safe, so stop.
    getrandom::fill(buf).expect("operating system random number generator unavailable");
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    fill(&mut b);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_cipher_is_rejected() {
        for v in [0u8, 5, 255] {
            assert!(Cipher::try_from(v).is_err());
        }
        assert!(serde_json::from_str::<Cipher>("9").is_err());
    }

    #[test]
    fn keys_do_not_print_and_subkeys_differ() {
        let k = Key::random();
        assert_eq!(format!("{k:?}"), "Key(…)");
        assert!(k.subkey(b"s", b"a") != k.subkey(b"s", b"b"));
        assert!(k.subkey(b"s", b"a") == k.subkey(b"s", b"a"));
    }
}
