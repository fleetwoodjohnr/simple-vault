//! S3-compatible storage, path style (`https://endpoint/bucket/prefix`), signed with AWS
//! Signature Version 4.
// ponytail: single-request uploads only, which S3 limits to 5 GiB per file; add multipart if a
// vault ever holds files that large.

use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use simple_vault_core::model::RemoteConfig;
use simple_vault_core::sync::{Remote, copy_limited};
use simple_vault_core::{Error, Result, Zeroizing};
use ureq::http::{Request, request::Builder};
use ureq::{Agent, SendBody};

use crate::xml::{Part, walk};
use crate::{Address, encode, send, text, unexpected};

pub struct S3 {
    agent: Agent,
    address: Address,
    bucket: String,
    prefix: String,
    region: String,
    key_id: String,
    secret: Zeroizing<String>,
    pub(crate) page: u32,
}

/// What a request is signed over. Headers must be lower case and sorted by name.
pub(crate) struct Signed<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub payload: &'a str,
}

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    // HMAC accepts a key of any length.
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else { return Vec::new() };
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

pub(crate) fn signature(request: &Signed, secret: &str, region: &str, time: &str) -> String {
    let date = &time[..8];
    let names = request.headers.iter().map(|h| h.0).collect::<Vec<_>>().join(";");
    let headers: String = request.headers.iter().map(|(name, value)| format!("{name}:{}\n", value.trim())).collect();
    let canonical = format!("{}\n{}\n{}\n{headers}\n{names}\n{}", request.method, request.path, request.query, request.payload);
    let scope = format!("{date}/{region}/s3/aws4_request");
    let to_sign = format!("AWS4-HMAC-SHA256\n{time}\n{scope}\n{}", hex::encode(Sha256::digest(canonical)));
    let key = [date, region, "s3", "aws4_request"].iter().fold(format!("AWS4{secret}").into_bytes(), |key, part| hmac(&key, part));
    hex::encode(hmac(&key, &to_sign))
}

/// `YYYYMMDDTHHMMSSZ` (UTC) for a Unix time.
fn timestamp(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Howard Hinnant's civil-from-days, for dates after 1970.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!("{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z", rest / 3600, rest / 60 % 60, rest % 60)
}

impl S3 {
    pub fn new(agent: Agent, address: Address, config: &RemoteConfig) -> Result<Self> {
        let (bucket, prefix) = address.path.split_once('/').unwrap_or((&address.path, ""));
        if bucket.is_empty() || config.username.is_empty() || config.secret.is_empty() {
            return Err(Error::invalid("S3 needs https://endpoint/bucket, an access key ID and a secret key"));
        }
        Ok(S3 {
            bucket: bucket.to_string(),
            prefix: prefix.to_string(),
            region: if config.region.trim().is_empty() { "us-east-1".into() } else { config.region.trim().to_string() },
            key_id: config.username.clone(),
            secret: Zeroizing::new(config.secret.clone()),
            page: 1000,
            agent,
            address,
        })
    }

    fn key(&self, name: &str) -> String {
        [self.prefix.as_str(), name].iter().filter(|p| !p.is_empty()).copied().collect::<Vec<_>>().join("/")
    }

    /// A signed request for a path below the endpoint; `query` pairs must be sorted by name.
    fn request(&self, method: &str, key: &str, query: &[(&str, String)]) -> Builder {
        let path = format!("/{}{}{}", encode(&self.bucket, false), if key.is_empty() { "" } else { "/" }, encode(key, true));
        let query = query.iter().map(|(name, value)| format!("{name}={}", encode(value, false))).collect::<Vec<_>>().join("&");
        let time = timestamp(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()));
        const PAYLOAD: &str = "UNSIGNED-PAYLOAD";
        let headers = [("host", self.address.host.as_str()), ("x-amz-content-sha256", PAYLOAD), ("x-amz-date", &time)];
        let signed = Signed { method, path: &path, query: &query, headers: &headers, payload: PAYLOAD };
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}/{}/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature={}",
            self.key_id,
            &time[..8],
            self.region,
            signature(&signed, &self.secret, &self.region, &time)
        );
        let url = format!("{}{path}{}{query}", self.address.origin, if query.is_empty() { "" } else { "?" });
        Request::builder()
            .method(method)
            .uri(url)
            .header("host", &self.address.host)
            .header("x-amz-content-sha256", PAYLOAD)
            .header("x-amz-date", &time)
            .header("authorization", authorization)
    }
}

impl Remote for S3 {
    fn list(&mut self, folder: &str) -> Result<Vec<(String, u64)>> {
        let prefix = format!("{}/", self.key(folder));
        let mut files = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = Vec::new();
            if let Some(token) = &token {
                query.push(("continuation-token", token.clone()));
            }
            query.extend([
                ("delimiter", "/".to_string()),
                ("list-type", "2".to_string()),
                ("max-keys", self.page.to_string()),
                ("prefix", prefix.clone()),
            ]);
            let response = send(&self.agent, self.request("GET", "", &query).body(()))?;
            if response.status != 200 {
                return Err(unexpected(response.status));
            }
            let (mut key, mut size, mut next, mut truncated) = (String::new(), 0, None, false);
            walk(&text(response.body)?, |part| match part {
                Part::Close("Key", value) => key = value.to_string(),
                Part::Close("Size", value) => size = value.parse().unwrap_or(0),
                Part::Close("Contents", _) => {
                    if let Some(name) = key.strip_prefix(&prefix).filter(|n| !n.is_empty() && !n.contains('/')) {
                        files.push((name.to_string(), size));
                    }
                }
                Part::Close("IsTruncated", value) => truncated = value == "true",
                Part::Close("NextContinuationToken", value) => next = Some(value.to_string()),
                _ => {}
            })?;
            if !truncated {
                return Ok(files);
            }
            if next.is_none() || next == token {
                return Err(Error::Remote("the server's listing never ends".into()));
            }
            token = next;
        }
    }

    fn get(&mut self, name: &str, into: &mut dyn Write, limit: u64) -> Result<bool> {
        let response = send(&self.agent, self.request("GET", &self.key(name), &[]).body(()))?;
        match response.status {
            404 => Ok(false),
            200 => copy_limited(response.body.into_reader(), into, limit).map(|()| true),
            other => Err(unexpected(other)),
        }
    }

    fn put(&mut self, name: &str, from: &mut dyn Read, size: u64) -> Result<()> {
        let response =
            send(&self.agent, self.request("PUT", &self.key(name), &[]).header("content-length", size).body(SendBody::from_reader(from)))?;
        match response.status {
            200 => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    fn delete(&mut self, name: &str) -> Result<()> {
        let response = send(&self.agent, self.request("DELETE", &self.key(name), &[]).body(()))?;
        match response.status {
            200 | 204 | 404 => Ok(()),
            other => Err(unexpected(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two worked examples in Amazon's "Signature Calculations for the Authorization Header".
    #[test]
    fn signs_as_amazon_documents() {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let time = "20130524T000000Z";
        let get = Signed {
            method: "GET",
            path: "/test.txt",
            query: "",
            headers: &[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("range", "bytes=0-9"),
                ("x-amz-content-sha256", empty),
                ("x-amz-date", time),
            ],
            payload: empty,
        };
        assert_eq!(signature(&get, secret, "us-east-1", time), "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");
        let list = Signed {
            method: "GET",
            path: "/",
            query: "max-keys=2&prefix=J",
            headers: &[("host", "examplebucket.s3.amazonaws.com"), ("x-amz-content-sha256", empty), ("x-amz-date", time)],
            payload: empty,
        };
        assert_eq!(signature(&list, secret, "us-east-1", time), "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7");
        assert_eq!(timestamp(1_369_353_600), time);
        assert_eq!(timestamp(1_709_251_199), "20240229T235959Z");
    }
}
