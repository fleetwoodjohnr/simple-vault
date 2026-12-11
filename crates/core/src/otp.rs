//! One-time passwords: TOTP (RFC 6238), HOTP (RFC 4226), `otpauth://` URIs and QR images.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use zeroize::Zeroizing;

use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moving {
    Time { period: u64 },
    Counter(u64),
}

#[derive(Clone)]
pub struct Otp {
    secret: Zeroizing<Vec<u8>>,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub moving: Moving,
}

fn bad() -> Error {
    Error::invalid("this is not a valid one-time password secret or otpauth:// link")
}

fn decode_secret(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let clean: Zeroizing<String> =
        Zeroizing::new(text.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '=').map(|c| c.to_ascii_uppercase()).collect());
    // Some services give lengths that leave stray bits; accept them as authenticator apps do.
    let mut usable = clean.len();
    while matches!(usable % 8, 1 | 3 | 6) {
        usable -= 1;
    }
    let mut spec = data_encoding::BASE32_NOPAD.specification();
    spec.check_trailing_bits = false;
    let lenient = spec.encoding().unwrap_or(BASE32_NOPAD);
    let bytes = Zeroizing::new(lenient.decode(&clean.as_bytes()[..usable]).map_err(|_| bad())?);
    if bytes.len() < 5 {
        return Err(bad());
    }
    Ok(bytes)
}

fn hmac_of<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = <M as KeyInit>::new_from_slice(key).map_err(|_| bad())?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

impl Otp {
    /// Accepts an `otpauth://` URI or a bare base32 secret (TOTP with the usual defaults).
    pub fn parse(value: &str) -> Result<Otp> {
        let value = value.trim();
        let mut otp =
            Otp { secret: Zeroizing::new(Vec::new()), algorithm: Algorithm::Sha1, digits: 6, moving: Moving::Time { period: 30 } };
        if !value.to_ascii_lowercase().starts_with("otpauth://") {
            otp.secret = decode_secret(value)?;
            return Ok(otp);
        }
        let url = url::Url::parse(value).map_err(|_| bad())?;
        let hotp = match url.host_str().map(str::to_ascii_lowercase).as_deref() {
            Some("totp") => false,
            Some("hotp") => true,
            _ => return Err(bad()),
        };
        let mut counter = 0;
        let mut period = 30;
        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "secret" => otp.secret = decode_secret(&v)?,
                "algorithm" => {
                    otp.algorithm = match v.to_ascii_uppercase().as_str() {
                        "SHA1" => Algorithm::Sha1,
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => return Err(bad()),
                    }
                }
                "digits" => otp.digits = v.parse().map_err(|_| bad())?,
                "period" => period = v.parse().map_err(|_| bad())?,
                "counter" => counter = v.parse().map_err(|_| bad())?,
                _ => {}
            }
        }
        if otp.secret.is_empty() || !(6..=8).contains(&otp.digits) || !(5..=600).contains(&period) {
            return Err(bad());
        }
        otp.moving = if hotp { Moving::Counter(counter) } else { Moving::Time { period } };
        Ok(otp)
    }

    /// The HOTP value for one counter.
    pub fn at_counter(&self, counter: u64) -> Result<String> {
        let data = counter.to_be_bytes();
        let mac = match self.algorithm {
            Algorithm::Sha1 => hmac_of::<Hmac<sha1::Sha1>>(&self.secret, &data)?,
            Algorithm::Sha256 => hmac_of::<Hmac<sha2::Sha256>>(&self.secret, &data)?,
            Algorithm::Sha512 => hmac_of::<Hmac<sha2::Sha512>>(&self.secret, &data)?,
        };
        let offset = usize::from(mac[mac.len() - 1] & 0x0f);
        let word = u32::from_be_bytes(mac[offset..offset + 4].try_into().map_err(|_| bad())?) & 0x7fff_ffff;
        Ok(format!("{:0width$}", word % 10u32.pow(self.digits), width = self.digits as usize))
    }

    /// The current code and, for TOTP, how many seconds it stays valid.
    pub fn code(&self, unix_seconds: u64) -> Result<(String, Option<u64>)> {
        match self.moving {
            Moving::Time { period } => Ok((self.at_counter(unix_seconds / period)?, Some(period - unix_seconds % period))),
            Moving::Counter(c) => Ok((self.at_counter(c)?, None)),
        }
    }
}

/// For HOTP: the stored value with its counter advanced by one.
pub fn advance_counter(value: &str) -> Result<Zeroizing<String>> {
    let mut url = url::Url::parse(value.trim()).map_err(|_| bad())?;
    let Moving::Counter(c) = Otp::parse(value)?.moving else { return Err(bad()) };
    let pairs: Vec<(String, String)> =
        url.query_pairs().filter(|(k, _)| k != "counter").map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    url.query_pairs_mut().clear().extend_pairs(pairs).append_pair("counter", &(c + 1).to_string());
    Ok(Zeroizing::new(url.into()))
}

/// Reads the text of a QR code from a PNG or JPEG image.
pub fn read_qr(image_bytes: &[u8]) -> Result<Zeroizing<String>> {
    let mut reader =
        image::ImageReader::new(std::io::Cursor::new(image_bytes)).with_guessed_format().map_err(|_| Error::invalid("unreadable image"))?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8000);
    limits.max_image_height = Some(8000);
    reader.limits(limits);
    let gray = reader.decode().map_err(|_| Error::invalid("use a PNG or JPEG image"))?.to_luma8();
    let (w, h) = gray.dimensions();
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| gray.get_pixel(x as u32, y as u32)[0]);
    for grid in prepared.detect_grids() {
        if let Ok((_, text)) = grid.decode() {
            return Ok(Zeroizing::new(text));
        }
    }
    Err(Error::invalid("no QR code was found in the image"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn otp(secret: &[u8], algorithm: Algorithm) -> Otp {
        Otp { secret: Zeroizing::new(secret.to_vec()), algorithm, digits: 8, moving: Moving::Time { period: 30 } }
    }

    #[test]
    fn rfc4226_hotp_vectors() {
        let mut o = otp(b"12345678901234567890", Algorithm::Sha1);
        o.digits = 6;
        for (i, want) in
            ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"].iter().enumerate()
        {
            assert_eq!(&o.at_counter(i as u64).unwrap(), want);
        }
    }

    #[test]
    fn rfc6238_totp_vectors() {
        let cases: [(&[u8], Algorithm, [&str; 3]); 3] = [
            (b"12345678901234567890", Algorithm::Sha1, ["94287082", "07081804", "65353130"]),
            (b"12345678901234567890123456789012", Algorithm::Sha256, ["46119246", "68084774", "77737706"]),
            (b"1234567890123456789012345678901234567890123456789012345678901234", Algorithm::Sha512, ["90693936", "25091201", "47863826"]),
        ];
        for (secret, alg, want) in cases {
            for (t, w) in [59u64, 1_111_111_109, 20_000_000_000].into_iter().zip(want) {
                assert_eq!(otp(secret, alg).code(t).unwrap().0, w, "{alg:?} {t}");
            }
        }
    }

    #[test]
    fn parses_uris_and_bare_secrets() {
        let o = Otp::parse("otpauth://totp/Acme:sam?secret=JBSWY3DPEHPK3PXP&issuer=Acme&digits=7&period=60&algorithm=SHA256").unwrap();
        assert_eq!((o.digits, o.moving, o.algorithm), (7, Moving::Time { period: 60 }, Algorithm::Sha256));
        assert_eq!(Otp::parse("jbsw y3dp ehpk 3pxp").unwrap().code(59).unwrap().1, Some(1));
        let next = advance_counter("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=4").unwrap();
        assert_eq!(Otp::parse(&next).unwrap().moving, Moving::Counter(5));
        for bad in [
            "",
            "not base32!",
            "otpauth://totp/x",
            "otpauth://other/x?secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=20",
        ] {
            assert!(Otp::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_a_generated_qr_code() {
        let text = "otpauth://totp/Acme:sam?secret=JBSWY3DPEHPK3PXP";
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let img = code.render::<image::Luma<u8>>().module_dimensions(6, 6).build();
        let mut png = std::io::Cursor::new(Vec::new());
        img.write_to(&mut png, image::ImageFormat::Png).unwrap();
        assert_eq!(read_qr(png.get_ref()).unwrap().as_str(), text);
        assert!(read_qr(b"garbage").is_err());
    }
}
