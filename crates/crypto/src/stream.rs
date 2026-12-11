//! The sealed stream: the only way Simple Vault encrypts anything. Each stream gets a one-use
//! key (HKDF over a random salt and a context string), then chunked STREAM encryption.

use std::io::{self, Read, Seek, SeekFrom, Write};

use aead_stream::{NewStream, StreamBE32, StreamPrimitive};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Cipher, Error, Key, Result};

/// Plaintext bytes per chunk.
pub const CHUNK: usize = 1 << CHUNK_LOG2;
const CHUNK_LOG2: u8 = 16;
const TAG: usize = 16;
const CT_CHUNK: usize = CHUNK + TAG;
const MAGIC: &[u8; 4] = b"SVS1";
/// Bytes before the first chunk.
pub const STREAM_HEADER: usize = 40;

/// Size of the sealed form of `plain_len` bytes.
pub fn sealed_len(plain_len: u64) -> u64 {
    let chunks = plain_len.div_ceil(CHUNK as u64).max(1);
    STREAM_HEADER as u64 + plain_len + chunks * TAG as u64
}

enum Stream {
    A256(Box<StreamBE32<Aes256Gcm>>),
    A128(Box<StreamBE32<Aes128Gcm>>),
    XChaCha(Box<StreamBE32<XChaCha20Poly1305>>),
    ChaCha(Box<StreamBE32<ChaCha20Poly1305>>),
}

impl Stream {
    fn new(cipher: Cipher, parent: &Key, header: &[u8; STREAM_HEADER], context: &[u8]) -> Self {
        let info = [b"simple-vault/stream/v1".as_slice(), &header[..8], context].concat();
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(&header[8..]), parent.bytes()).expand(&info, key.as_mut()).expect("32 bytes is a valid HKDF length");
        // The key is used for this one stream, so an all-zero nonce prefix is safe.
        macro_rules! make {
            ($variant:ident, $len:expr) => {
                Stream::$variant(Box::new(StreamBE32::new(
                    key[..$len].try_into().expect("key length matches the cipher"),
                    &Default::default(),
                )))
            };
        }
        match cipher {
            Cipher::Aes256Gcm => make!(A256, 32),
            Cipher::Aes128Gcm => make!(A128, 16),
            Cipher::XChaCha20Poly1305 => make!(XChaCha, 32),
            Cipher::ChaCha20Poly1305 => make!(ChaCha, 32),
        }
    }

    fn encrypt(&self, index: u32, last: bool, buf: &mut Vec<u8>) -> Result<()> {
        match self {
            Stream::A256(s) => s.encrypt_in_place(index, last, b"", buf),
            Stream::A128(s) => s.encrypt_in_place(index, last, b"", buf),
            Stream::XChaCha(s) => s.encrypt_in_place(index, last, b"", buf),
            Stream::ChaCha(s) => s.encrypt_in_place(index, last, b"", buf),
        }
        .map_err(|_| Error::Format("encryption failed"))
    }

    fn decrypt(&self, index: u32, last: bool, buf: &mut Vec<u8>) -> Result<()> {
        match self {
            Stream::A256(s) => s.decrypt_in_place(index, last, b"", buf),
            Stream::A128(s) => s.decrypt_in_place(index, last, b"", buf),
            Stream::XChaCha(s) => s.decrypt_in_place(index, last, b"", buf),
            Stream::ChaCha(s) => s.decrypt_in_place(index, last, b"", buf),
        }
        .map_err(|_| Error::Auth)
    }
}

/// Replaces the contents of `buf` with the next `n` bytes of `r` (fewer only at the end).
fn read_chunk(r: &mut impl Read, buf: &mut Vec<u8>, n: usize) -> io::Result<()> {
    buf.clear();
    buf.resize(n, 0);
    let mut got = 0;
    while got < n {
        match r.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(k) => got += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(got);
    Ok(())
}

fn parse_header(header: &[u8; STREAM_HEADER]) -> Result<Cipher> {
    if &header[..4] != MAGIC {
        return Err(Error::Format("not an encrypted stream"));
    }
    if header[4] != 1 || header[6] != CHUNK_LOG2 || header[7] != 0 {
        return Err(Error::Format("unsupported stream version"));
    }
    Cipher::try_from(header[5]).map_err(Error::Format)
}

/// Encrypts everything `r` yields into `w` in constant memory. Returns the plaintext length.
pub fn encrypt(cipher: Cipher, parent: &Key, context: &[u8], mut r: impl Read, mut w: impl Write) -> Result<u64> {
    let mut header = [0u8; STREAM_HEADER];
    header[..4].copy_from_slice(MAGIC);
    header[4..8].copy_from_slice(&[1, cipher as u8, CHUNK_LOG2, 0]);
    crate::fill(&mut header[8..]);
    let stream = Stream::new(cipher, parent, &header, context);
    w.write_all(&header)?;

    // One chunk of read-ahead decides which chunk is the last. Capacity includes the tag so
    // in-place encryption never reallocates and leaves a plaintext copy behind.
    let mut cur = Zeroizing::new(Vec::with_capacity(CT_CHUNK));
    let mut next = Zeroizing::new(Vec::with_capacity(CT_CHUNK));
    read_chunk(&mut r, &mut cur, CHUNK)?;
    let mut total = 0u64;
    let mut index = 0u32;
    loop {
        if cur.len() == CHUNK {
            read_chunk(&mut r, &mut next, CHUNK)?;
        } else {
            next.clear();
        }
        let last = next.is_empty();
        total += cur.len() as u64;
        stream.encrypt(index, last, &mut cur)?;
        w.write_all(&cur)?;
        if last {
            return Ok(total);
        }
        index = index.checked_add(1).ok_or(Error::Format("file too large"))?;
        std::mem::swap(&mut cur, &mut next);
    }
}

/// Decrypts a whole stream. Plaintext of earlier chunks is written before later ones are
/// checked: write to a temporary location and keep it only if this returns `Ok`.
pub fn decrypt(parent: &Key, context: &[u8], mut r: impl Read, mut w: impl Write) -> Result<u64> {
    let mut header = [0u8; STREAM_HEADER];
    r.read_exact(&mut header).map_err(truncated)?;
    let stream = Stream::new(parse_header(&header)?, parent, &header, context);

    let mut cur = Zeroizing::new(Vec::with_capacity(CT_CHUNK));
    let mut next = Zeroizing::new(Vec::with_capacity(CT_CHUNK));
    read_chunk(&mut r, &mut cur, CT_CHUNK)?;
    let mut total = 0u64;
    let mut index = 0u32;
    loop {
        if cur.len() == CT_CHUNK {
            read_chunk(&mut r, &mut next, CT_CHUNK)?;
        } else {
            next.clear();
        }
        let last = next.is_empty();
        if cur.len() < TAG {
            return Err(Error::Auth);
        }
        stream.decrypt(index, last, &mut cur)?;
        total += cur.len() as u64;
        w.write_all(&cur)?;
        if last {
            w.flush()?;
            return Ok(total);
        }
        index = index.checked_add(1).ok_or(Error::Format("file too large"))?;
        std::mem::swap(&mut cur, &mut next);
    }
}

fn truncated(e: io::Error) -> Error {
    if e.kind() == io::ErrorKind::UnexpectedEof { Error::Auth } else { e.into() }
}

/// [`encrypt`] for a value held in memory.
pub fn seal(cipher: Cipher, parent: &Key, context: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(sealed_len(plain.len() as u64) as usize);
    encrypt(cipher, parent, context, plain, &mut out)?;
    Ok(out)
}

/// [`decrypt`] for a value held in memory.
pub fn open(parent: &Key, context: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    // Sized up front so the plaintext is never left behind by a reallocation.
    let mut out = Zeroizing::new(Vec::with_capacity(sealed.len()));
    decrypt(parent, context, sealed, &mut *out)?;
    Ok(out)
}

/// Random access to a sealed stream of known length, decrypting only the chunks read.
pub struct SealedReader<R> {
    inner: R,
    stream: Stream,
    /// Offset of the stream within `inner`.
    base: u64,
    chunks: u64,
    sealed: u64,
    len: u64,
    pos: u64,
    cached: Option<u64>,
    buf: Zeroizing<Vec<u8>>,
}

impl<R: Read + Seek> SealedReader<R> {
    /// `base..base + sealed` within `inner` must be exactly one sealed stream.
    pub fn new(mut inner: R, base: u64, sealed: u64, parent: &Key, context: &[u8]) -> Result<Self> {
        let body = sealed.checked_sub(STREAM_HEADER as u64).ok_or(Error::Auth)?;
        let chunks = body.div_ceil(CT_CHUNK as u64).max(1);
        let len = body.checked_sub(chunks * TAG as u64).ok_or(Error::Auth)?;
        if sealed_len(len) != sealed {
            return Err(Error::Auth);
        }
        let mut header = [0u8; STREAM_HEADER];
        inner.seek(SeekFrom::Start(base))?;
        inner.read_exact(&mut header).map_err(truncated)?;
        let stream = Stream::new(parse_header(&header)?, parent, &header, context);
        let mut reader = SealedReader { inner, stream, base, chunks, sealed, len, pos: 0, cached: None, buf: Zeroizing::new(Vec::new()) };
        // Authenticating the final chunk proves the claimed length is the real one.
        reader.load(chunks - 1)?;
        Ok(reader)
    }

    /// Plaintext length.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn load(&mut self, index: u64) -> Result<()> {
        if self.cached == Some(index) {
            return Ok(());
        }
        self.cached = None;
        let start = STREAM_HEADER as u64 + index * CT_CHUNK as u64;
        let want = (self.sealed - start).min(CT_CHUNK as u64) as usize;
        self.inner.seek(SeekFrom::Start(self.base + start))?;
        self.buf.clear();
        self.buf.resize(want, 0);
        self.inner.read_exact(&mut self.buf).map_err(truncated)?;
        let counter = u32::try_from(index).map_err(|_| Error::Format("file too large"))?;
        self.stream.decrypt(counter, index + 1 == self.chunks, &mut self.buf)?;
        self.cached = Some(index);
        Ok(())
    }
}

impl<R: Read + Seek> Read for SealedReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || out.is_empty() {
            return Ok(0);
        }
        self.load(self.pos / CHUNK as u64).map_err(|e| match e {
            Error::Io(e) => e,
            e => io::Error::new(io::ErrorKind::InvalidData, e),
        })?;
        let offset = (self.pos % CHUNK as u64) as usize;
        let n = out.len().min(self.buf.len() - offset);
        out[..n].copy_from_slice(&self.buf[offset..offset + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for SealedReader<R> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let target = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = target.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 + i / 251) as u8).collect()
    }

    const SIZES: [usize; 7] = [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 17];

    #[test]
    fn round_trips_every_cipher_and_boundary_size() {
        let key = Key::random();
        for cipher in Cipher::ALL {
            for n in SIZES {
                let plain = data(n);
                let sealed = seal(cipher, &key, b"ctx", &plain).unwrap();
                assert_eq!(sealed.len() as u64, sealed_len(n as u64), "{cipher:?} {n}");
                assert_eq!(*open(&key, b"ctx", &sealed).unwrap(), plain);
            }
        }
    }

    #[test]
    fn wrong_key_or_context_fails() {
        let key = Key::random();
        let sealed = seal(Cipher::Aes256Gcm, &key, b"ctx", b"secret").unwrap();
        assert!(matches!(open(&Key::random(), b"ctx", &sealed), Err(Error::Auth)));
        assert!(matches!(open(&key, b"other", &sealed), Err(Error::Auth)));
    }

    #[test]
    fn every_flipped_byte_is_rejected() {
        let key = Key::random();
        for cipher in Cipher::ALL {
            let sealed = seal(cipher, &key, b"", &data(100)).unwrap();
            for i in 0..sealed.len() {
                let mut bad = sealed.clone();
                bad[i] ^= 1;
                assert!(open(&key, b"", &bad).is_err(), "{cipher:?} byte {i}");
            }
        }
    }

    #[test]
    fn truncated_extended_reordered_and_missing_chunks_are_rejected() {
        let key = Key::random();
        let sealed = seal(Cipher::XChaCha20Poly1305, &key, b"", &data(3 * CHUNK + 10)).unwrap();
        let h = STREAM_HEADER;
        let c = CT_CHUNK;
        // Cut at every interesting place, including exactly on chunk boundaries.
        for len in [0, 1, h - 1, h, h + c - 1, h + c, h + 2 * c, h + 3 * c, sealed.len() - 1] {
            assert!(open(&key, b"", &sealed[..len]).is_err(), "truncated to {len}");
        }
        let mut longer = sealed.clone();
        longer.push(0);
        assert!(open(&key, b"", &longer).is_err());
        let mut swapped = sealed.clone();
        swapped[h..h + c].copy_from_slice(&sealed[h + c..h + 2 * c]);
        swapped[h + c..h + 2 * c].copy_from_slice(&sealed[h..h + c]);
        assert!(open(&key, b"", &swapped).is_err());
        let mut gap = sealed.clone();
        gap.drain(h + c..h + 2 * c);
        assert!(open(&key, b"", &gap).is_err());
    }

    #[test]
    fn two_encryptions_never_share_salt_or_ciphertext() {
        let key = Key::random();
        let seen: std::collections::HashSet<Vec<u8>> =
            (0..500).map(|_| seal(Cipher::Aes256Gcm, &key, b"", b"same").unwrap()[8..].to_vec()).collect();
        assert_eq!(seen.len(), 500);
    }

    #[test]
    fn random_access_matches_the_plaintext() {
        let key = Key::random();
        for n in SIZES {
            let plain = data(n);
            let mut file = vec![9u8; 11];
            file.extend(seal(Cipher::ChaCha20Poly1305, &key, b"r", &plain).unwrap());
            let sealed = file.len() as u64 - 11;
            file.extend([9u8; 7]);
            let mut r = SealedReader::new(Cursor::new(&file), 11, sealed, &key, b"r").unwrap();
            assert_eq!(r.len(), n as u64);
            for start in [0, n / 3, n.saturating_sub(5), CHUNK.min(n)] {
                r.seek(SeekFrom::Start(start as u64)).unwrap();
                let mut got = Vec::new();
                r.read_to_end(&mut got).unwrap();
                assert_eq!(got, plain[start..], "{n} from {start}");
            }
        }
    }

    #[test]
    fn random_access_rejects_a_shortened_stream() {
        let key = Key::random();
        let sealed = seal(Cipher::Aes256Gcm, &key, b"", &data(3 * CHUNK)).unwrap();
        let short = (STREAM_HEADER + 2 * CT_CHUNK) as u64;
        assert!(SealedReader::new(Cursor::new(&sealed), 0, short, &key, b"").is_err());
    }
}
