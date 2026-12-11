//! Password-based key derivation with enforced limits, and the security profiles.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Cipher, Error, Key, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "name")]
pub enum Kdf {
    #[serde(rename = "argon2id")]
    Argon2id { m_kib: u32, t: u32, p: u32 },
    #[serde(rename = "scrypt")]
    Scrypt { log_n: u8, r: u32, p: u32 },
    #[serde(rename = "pbkdf2-sha256")]
    Pbkdf2Sha256 { iterations: u32 },
}

const MIB: u32 = 1024; // in KiB

impl Kdf {
    /// Rejects parameters that are too weak, or that would let a hostile file exhaust the machine.
    pub fn validate(&self) -> Result<()> {
        let ok = match *self {
            Kdf::Argon2id { m_kib, t, p } => {
                (19 * MIB..=4096 * MIB).contains(&m_kib)
                    && (2..=64).contains(&t)
                    && (1..=16).contains(&p)
                    && u64::from(m_kib) * u64::from(t) <= u64::from(16 * 1024 * MIB)
            }
            Kdf::Scrypt { log_n, r, p } => {
                (15..=21).contains(&log_n) && (8..=16).contains(&r) && (1..=8).contains(&p) && (128u64 * u64::from(r)) << log_n <= 2 << 30
            }
            Kdf::Pbkdf2Sha256 { iterations } => (600_000..=50_000_000).contains(&iterations),
        };
        if ok { Ok(()) } else { Err(Error::Params) }
    }

    /// Memory one derivation needs, in KiB.
    pub fn memory_kib(&self) -> u64 {
        match *self {
            Kdf::Argon2id { m_kib, .. } => m_kib.into(),
            Kdf::Scrypt { log_n, r, .. } => (u64::from(r) << log_n) / 8,
            Kdf::Pbkdf2Sha256 { .. } => 0,
        }
    }

    pub fn derive(&self, password: &[u8], salt: &[u8]) -> Result<Key> {
        self.validate()?;
        let mut out = Zeroizing::new([0u8; 32]);
        match *self {
            Kdf::Argon2id { m_kib, t, p } => {
                let params = argon2::Params::new(m_kib, t, p, Some(32)).map_err(|_| Error::Params)?;
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                    .hash_password_into(password, salt, out.as_mut())
                    .map_err(|_| Error::Params)?;
            }
            Kdf::Scrypt { log_n, r, p } => {
                let params = scrypt::Params::new(log_n, r, p).map_err(|_| Error::Params)?;
                scrypt::scrypt(password, salt, &params, out.as_mut()).map_err(|_| Error::Params)?;
            }
            Kdf::Pbkdf2Sha256 { iterations } => {
                pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password, salt, iterations, out.as_mut());
            }
        }
        Ok(Key::from_bytes(&out))
    }
}

/// Presets. All four ciphers are strong; profiles mostly set the cost of each password guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Performance,
    Balanced,
    Strong,
    Maximum,
}

impl Profile {
    pub const ALL: [Profile; 4] = [Profile::Performance, Profile::Balanced, Profile::Strong, Profile::Maximum];

    pub fn cipher(self) -> Cipher {
        match self {
            Profile::Performance => Cipher::Aes128Gcm,
            Profile::Balanced | Profile::Strong => Cipher::Aes256Gcm,
            Profile::Maximum => Cipher::XChaCha20Poly1305,
        }
    }

    pub fn kdf(self) -> Kdf {
        let (m, t) = match self {
            Profile::Performance => (64, 3),
            Profile::Balanced => (128, 3),
            Profile::Strong => (256, 4),
            Profile::Maximum => (1024, 4),
        };
        Kdf::Argon2id { m_kib: m * MIB, t, p: 4 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_are_within_limits_and_never_weaken() {
        let mut last = 0;
        for p in Profile::ALL {
            p.kdf().validate().unwrap();
            assert!(p.kdf().memory_kib() > last);
            last = p.kdf().memory_kib();
        }
    }

    #[test]
    fn weak_and_abusive_parameters_are_refused() {
        for bad in [
            Kdf::Argon2id { m_kib: 8 * MIB, t: 3, p: 4 },
            Kdf::Argon2id { m_kib: 64 * MIB, t: 1, p: 4 },
            Kdf::Argon2id { m_kib: u32::MAX, t: 3, p: 4 },
            Kdf::Argon2id { m_kib: 4096 * MIB, t: 64, p: 4 },
            Kdf::Scrypt { log_n: 10, r: 8, p: 1 },
            Kdf::Scrypt { log_n: 63, r: 8, p: 1 },
            Kdf::Scrypt { log_n: 21, r: 16, p: 1 },
            Kdf::Pbkdf2Sha256 { iterations: 1000 },
            Kdf::Pbkdf2Sha256 { iterations: u32::MAX },
        ] {
            assert!(matches!(bad.derive(b"x", &[0; 32]), Err(Error::Params)), "{bad:?}");
        }
    }

    #[test]
    fn derivations_are_deterministic_and_salted() {
        for kdf in [
            Kdf::Argon2id { m_kib: 19 * MIB, t: 2, p: 1 },
            Kdf::Scrypt { log_n: 15, r: 8, p: 1 },
            Kdf::Pbkdf2Sha256 { iterations: 600_000 },
        ] {
            let a = kdf.derive(b"pw", &[1; 32]).unwrap();
            assert!(a == kdf.derive(b"pw", &[1; 32]).unwrap());
            assert!(a != kdf.derive(b"pw", &[2; 32]).unwrap());
            assert!(a != kdf.derive(b"pW", &[1; 32]).unwrap());
        }
    }
}
