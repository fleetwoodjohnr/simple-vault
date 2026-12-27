//! Parsers must answer damaged input with an error, never a panic: release builds abort on panic.
//! A seeded mutation run over each format; set `DAMAGED_ROUNDS` for a longer one.
// ponytail: random mutation, not coverage-guided fuzzing; add cargo-fuzz targets if a nightly
// toolchain is ever part of CI.

use std::fs;
use std::io::{Cursor, Write};

use crate::crypto::{Cipher, Kdf, Profile};
use crate::import::{self, Options};
use crate::otp::Otp;
use crate::package::{self, Package};
use crate::vault::{CreateOptions, HEADER_FILE, Header, Vault};

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        // xorshift64
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n.max(1) as u64) as usize
    }

    /// Damages `seed` somewhere at or after `from`.
    fn damage(&mut self, seed: &[u8], from: usize) -> Vec<u8> {
        let mut out = seed.to_vec();
        for _ in 0..=self.below(3) {
            if out.len() <= from {
                break;
            }
            let at = from + self.below(out.len() - from);
            let len = 1 + self.below((out.len() - at).min(64));
            match self.below(6) {
                0 => out[at] ^= 1 << self.below(8),
                1 => out.truncate(at),
                2 => drop(out.drain(at..at + len)),
                3 => {
                    let copy = out[at..at + len].to_vec();
                    out.splice(at..at, copy);
                }
                4 => out[at..at + len].fill([0x00, 0xff, b'9', b'"'][self.below(4)]),
                _ => {
                    let noise: Vec<u8> = (0..len).map(|_| self.below(256) as u8).collect();
                    out.splice(at..at, noise);
                }
            }
        }
        out
    }
}

fn rounds(default: usize) -> usize {
    std::env::var("DAMAGED_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

#[test]
fn headers_and_text_formats() {
    let tmp = tempfile::tempdir().unwrap();
    let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: true };
    let (vault, _) = Vault::create(&tmp.path().join("v"), b"password", &options, "aaaaaaaa").unwrap();
    let header = fs::read(vault.dir().join(HEADER_FILE)).unwrap();

    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file("export.data", zip::write::SimpleFileOptions::default()).unwrap();
    zip.write_all(br#"{"accounts":[{"vaults":[{"items":[{"overview":{"title":"t","url":"u"},"details":{"loginFields":[{"designation":"password","value":"p"}]}}]}]}]}"#)
        .unwrap();
    let exports: [&[u8]; 3] = [
        b"name,url,username,password,notes,totp,extra\nSite,https://e.example,me,\"p\"\"w\",\"two\nlines\",JBSWY3DPEHPK3PXP,x\n",
        br#"{"items":[{"type":1,"name":"a","login":{"username":"u","password":"p","uris":[{"uri":"x"}]},"fields":[{"name":"f","value":"v","type":0}],"creationDate":"2024-01-02T03:04:05.000Z"}]}"#,
        &zip.finish().unwrap().into_inner(),
    ];
    let uri = b"otpauth://totp/Example:me?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=6&period=30&algorithm=SHA1";

    let mut rng = Rng(0x5107_a817);
    for _ in 0..rounds(3000) {
        let _ = Header::parse(&rng.damage(&header, 0));
        for seed in &exports {
            let _ = import::parse(&rng.damage(seed, 0), &Options::default());
        }
        if let Ok(text) = std::str::from_utf8(&rng.damage(uri, 0)) {
            let _ = Otp::parse(text).map(|o| o.code(1_700_000_000));
        }
    }
}

#[test]
fn packages() {
    let tmp = tempfile::tempdir().unwrap();
    let good = tmp.path().join("good.svpack");
    let options = package::Options {
        password: b"password",
        keyfile: None,
        cipher: Cipher::Aes256Gcm,
        kdf: Kdf::Argon2id { m_kib: 19 * 1024, t: 2, p: 1 },
        compression: package::Compression::Zstd,
        kind: package::Kind::File,
        volume_size: None,
    };
    let source = package::Source {
        path: "a.txt".into(),
        mtime: 0,
        mode: 0,
        open: Some(Box::new(|| Ok(Box::new(&b"some contents, some contents"[..]) as Box<dyn std::io::Read>))),
    };
    package::create(&good, &[source], &options, &mut |_| true).unwrap();
    let bytes = fs::read(&good).unwrap();
    let header_end = 12 + u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let bad = tmp.path().join("bad.svpack");
    let mut rng = Rng(0xb0a7_10ad);

    // The header, parsed alone: opening would derive a key with whatever cost damage asks for.
    for _ in 0..rounds(1000) {
        fs::write(&bad, rng.damage(&bytes[..header_end], 0)).unwrap();
        let _ = package::probe_header(&bad);
    }
    // Everything after it, through a full open and read.
    for _ in 0..rounds(200) {
        fs::write(&bad, rng.damage(&bytes, header_end)).unwrap();
        if let Ok(mut opened) = Package::open(&bad, b"password", None) {
            let mut out = Vec::new();
            if opened.read(0, &mut out, &mut |_| true).is_ok() {
                assert_eq!(out, b"some contents, some contents", "damage went unnoticed");
            }
        }
    }
}

/// The KeePass reader is not ours: a header must be refused before it gets there if it would make
/// it panic, or work with more memory or for longer than a person would wait.
#[test]
fn keepass_headers() {
    let tmp = tempfile::tempdir().unwrap();
    let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
    let (mut vault, _) = Vault::create(&tmp.path().join("v"), b"password", &options, "aaaaaaaa").unwrap();
    crate::items::save(&mut vault, crate::items::ItemInput { title: "One".into(), ..Default::default() }).unwrap();
    let good = crate::export::kdbx(&vault, None, "password").unwrap();
    let open = |bytes: &[u8]| import::parse(bytes, &Options { password: Some("password"), ..Default::default() });
    assert!(open(&good).is_ok());

    let start = |major: u8| [&good[..8], &[0, 0, major, 0]].concat();
    // Fields too short for the number the reader takes from them.
    assert!(open(&[start(4), vec![3, 0, 0, 0, 0]].concat()).is_err());
    for id in [3, 6, 10] {
        assert!(open(&[start(3), vec![id, 1, 0, 0]].concat()).is_err());
    }

    // Settings beyond what is sensible, in otherwise intact files.
    let entry = |kind: u8, key: &[u8], value: &[u8]| {
        [&[kind], &(key.len() as u32).to_le_bytes()[..], key, &(value.len() as u32).to_le_bytes(), value].concat()
    };
    let with = |settings: &[(&str, u64)]| {
        let mut dictionary = vec![0, 1];
        for (key, value) in settings {
            dictionary.extend(match *key {
                "P" => entry(4, b"P", &(*value as u32).to_le_bytes()),
                key => entry(5, key.as_bytes(), &value.to_le_bytes()),
            });
        }
        dictionary.push(0);
        [start(4), vec![11], (dictionary.len() as u32).to_le_bytes().to_vec(), dictionary, vec![0; 5]].concat()
    };
    let check = import::check_kdbx;
    assert!(check(&good).is_some());
    assert!(check(&with(&[("M", 1 << 30), ("I", 40), ("P", 8)])).is_some());
    assert!(check(&with(&[("R", 1_000_000_000)])).is_some());
    for bad in
        [&[("M", 5 << 30), ("I", 2)][..], &[("M", 4 << 30), ("I", 65)], &[("M", 1 << 20), ("I", 200_000)], &[("P", 65)], &[("R", 1 << 40)]]
    {
        assert!(check(&with(bad)).is_none(), "{bad:?}");
        assert!(open(&with(bad)).is_err());
    }
    let rounds_3 = |n: u64| [start(3), vec![6, 8, 0], n.to_le_bytes().to_vec(), vec![0; 3]].concat();
    assert!(check(&rounds_3(60_000_000)).is_some());
    assert!(check(&rounds_3(1 << 40)).is_none());

    // Only the header and its hash: what follows is not reached without deriving a key, which is slow.
    let mut end = 12;
    while good[end] != 0 {
        end += 5 + u32::from_le_bytes(good[end + 1..end + 5].try_into().unwrap()) as usize;
    }
    end += 5 + u32::from_le_bytes(good[end + 1..end + 5].try_into().unwrap()) as usize + 32;
    let mut rng = Rng(0x6b64_6278);
    for _ in 0..rounds(3000) {
        let _ = open(&rng.damage(&good[..end], 12));
    }
}
