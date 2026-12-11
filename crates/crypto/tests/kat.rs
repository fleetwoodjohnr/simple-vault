//! Known-answer tests: the primitives against published vectors, and the stream format against
//! a by-hand reconstruction from FILE_FORMAT.md.

#![allow(clippy::unwrap_used)]

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use simple_vault_crypto::{Cipher, Kdf, Key, open, seal};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.replace(char::is_whitespace, "")).unwrap()
}

#[test]
fn aes_gcm_nist_vectors() {
    // McGrew & Viega GCM test cases 2 (AES-128) and 14 (AES-256): zero key, IV and block.
    let nonce = [0u8; 12];
    let got = Aes128Gcm::new(&[0u8; 16].into()).encrypt(&nonce.into(), &[0u8; 16][..]).unwrap();
    assert_eq!(got, h("0388dace60b6a392f328c2b971b2fe78 ab6e47d42cec13bdf53a67b21257bddf"));
    let got = Aes256Gcm::new(&[0u8; 32].into()).encrypt(&nonce.into(), &[0u8; 16][..]).unwrap();
    assert_eq!(got, h("cea7403d4d606b6e074ec5d3baf39d18 d0d1c8a799996bf0265b98b5d48ab919"));
}

const SUNSCREEN: &[u8] =
    b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

#[test]
fn chacha20_poly1305_rfc8439() {
    use aes_gcm::aead::Payload;
    let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
    let aad = h("50515253c0c1c2c3c4c5c6c7");
    let nonce: [u8; 12] = h("070000004041424344454647").try_into().unwrap();
    let got = ChaCha20Poly1305::new(&key.into()).encrypt(&nonce.into(), Payload { msg: SUNSCREEN, aad: &aad }).unwrap();
    assert_eq!(&got[..16], h("d31a8d34648e60db7b86afbc53ef7ec2"));
    assert_eq!(&got[got.len() - 16..], h("1ae10b594f09e26a7e902ecbd0600691"));
    // draft-irtf-cfrg-xchacha A.3.1
    let nonce: [u8; 24] = h("404142434445464748494a4b4c4d4e4f5051525354555657").try_into().unwrap();
    let got = XChaCha20Poly1305::new(&key.into()).encrypt(&nonce.into(), Payload { msg: SUNSCREEN, aad: &aad }).unwrap();
    assert_eq!(&got[..16], h("bd6d179d3e83d43b9576579493c0e939"));
    assert_eq!(&got[got.len() - 16..], h("c0875924c1c7987947deafd8780acf49"));
}

#[test]
fn hkdf_rfc5869_case_1() {
    let mut okm = [0u8; 42];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(&h("000102030405060708090a0b0c")), &[0x0b; 22])
        .expand(&h("f0f1f2f3f4f5f6f7f8f9"), &mut okm)
        .unwrap();
    assert_eq!(okm.to_vec(), h("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
}

#[test]
fn password_kdf_vectors() {
    // Argon2 reference implementation: argon2id, t=2, m=64 MiB, p=1.
    let got = Kdf::Argon2id { m_kib: 65536, t: 2, p: 1 }.derive(b"password", b"somesalt").unwrap();
    assert_eq!(got.bytes().to_vec(), h("09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7"));
    // PBKDF2-HMAC-SHA256, 600 000 iterations (computed with Python's hashlib).
    let got = Kdf::Pbkdf2Sha256 { iterations: 600_000 }.derive(b"password", b"salt").unwrap();
    assert_eq!(got.bytes().to_vec(), h("669cfe52482116fda1aa2cbe409b2f56c8e4563752b7a28f6eaab614ee005178"));
    // scrypt N=2^15 r=8 p=1 (computed with Python's hashlib).
    let got = Kdf::Scrypt { log_n: 15, r: 8, p: 1 }.derive(b"password", b"salt").unwrap();
    assert_eq!(got.bytes().to_vec(), h("4bc0fd507e93a600768021341ec726c57c00cb55a4702a1650131365500cf471"));
}

#[test]
fn sealed_stream_matches_the_written_specification() {
    let parent = Key::from_bytes(&[7; 32]);
    let plain: Vec<u8> = (0..70_000u32).map(|i| i as u8).collect();
    let sealed = seal(Cipher::Aes256Gcm, &parent, b"ctx", &plain).unwrap();
    assert_eq!(&sealed[..8], b"SVS1\x01\x01\x10\x00");

    let mut key = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(&sealed[8..40]), parent.bytes())
        .expand(&[b"simple-vault/stream/v1".as_slice(), &sealed[..8], b"ctx"].concat(), &mut key)
        .unwrap();
    let aead = Aes256Gcm::new(&key.into());
    let mut expected = sealed[..40].to_vec();
    for (i, chunk) in plain.chunks(65536).enumerate() {
        let mut nonce = [0u8; 12];
        nonce[7..11].copy_from_slice(&(i as u32).to_be_bytes());
        nonce[11] = u8::from(i == 1);
        expected.extend(aead.encrypt(&nonce.into(), chunk).unwrap());
    }
    assert_eq!(sealed, expected);
    assert_eq!(*open(&parent, b"ctx", &sealed).unwrap(), plain);
}
