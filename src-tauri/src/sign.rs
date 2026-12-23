//! Signing your own copy of the Firefox extension. Firefox only keeps an extension Mozilla has
//! signed, so this sends the built-in one to addons.mozilla.org under the person's own key,
//! unlisted (not shown in their store), and brings back the signed file. Only when asked to.

use std::cell::Cell;
use std::io::{Cursor, Write};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use simple_vault_core::{Zeroizing, crypto};
use simple_vault_shell::{CmdError, CmdResult};
use ureq::config::IpFamily;

pub const AMO: &str = "https://addons.mozilla.org/api/v5/";
/// The signed extension is a few dozen kilobytes; answers are smaller still.
const MAX_REPLY: u64 = 8 * 1024 * 1024;

/// An API key from the person's Mozilla account.
pub struct Key {
    pub issuer: String,
    pub secret: Zeroizing<String>,
}

/// The ID of a person's own copy, as Mozilla lets only one account own an ID. It depends on the
/// account alone, so it stays the same on their other computers and with a new key.
pub fn extension_id(issuer: &str) -> String {
    // `user:<account>:<which key>`
    let account = issuer.rsplit_once(':').map_or(issuer, |(account, _)| account);
    format!("sv-{}@simplevault.dev", &hex::encode(Sha256::digest(account.as_bytes()))[..32])
}

/// The extension as it is sent to be signed: under `id`, and without the address the ready-made
/// copy looks for updates at, which would offer it somebody else's.
pub fn package(files: &[(&str, &[u8])], id: &str) -> CmdResult<Vec<u8>> {
    let failed = |e: String| CmdError::invalid(format!("could not pack the extension: {e}"));
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in files {
        let mut bytes = bytes.to_vec();
        if *name == "manifest.json" {
            let mut manifest: Value = serde_json::from_slice(&bytes).map_err(|e| failed(e.to_string()))?;
            let gecko = manifest["browser_specific_settings"]["gecko"].as_object_mut().ok_or_else(|| failed("no Firefox ID".into()))?;
            gecko.insert("id".into(), json!(id));
            gecko.remove("update_url");
            bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| failed(e.to_string()))?;
        }
        zip.start_file(*name, zip::write::SimpleFileOptions::default()).map_err(|e| failed(e.to_string()))?;
        zip.write_all(&bytes).map_err(|e| failed(e.to_string()))?;
    }
    Ok(zip.finish().map_err(|e| failed(e.to_string()))?.into_inner())
}

/// A token good for one minute, which is what the API takes in place of the key.
fn token(key: &Key) -> CmdResult<String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let part = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let claims = json!({ "iss": key.issuer, "jti": hex::encode(crypto::random::<16>()), "iat": now, "exp": now + 60 });
    let signed = format!("{}.{}", part(json!({ "alg": "HS256", "typ": "JWT" })), part(claims));
    let mut mac = Hmac::<Sha256>::new_from_slice(key.secret.as_bytes()).map_err(|_| CmdError::invalid("that secret cannot be used"))?;
    mac.update(signed.as_bytes());
    Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())))
}

fn refused(what: &str) -> CmdError {
    CmdError::new("amo", what)
}

struct Client<'a> {
    /// One takes either address family, the other IPv4 only: some networks reset Mozilla's IPv6
    /// connections, and the first then never goes on to try the other.
    agents: [ureq::Agent; 2],
    /// Which of them last got through.
    way: Cell<usize>,
    base: &'a str,
    key: &'a Key,
    /// Between one try and the next.
    pause: Duration,
}

impl Client<'_> {
    fn send(&self, method: &str, url: &str, content: &str, body: &[u8]) -> CmdResult<(u16, Vec<u8>)> {
        // The token goes to Mozilla and nowhere else, whatever an answer points at.
        let origin = self.base.split_inclusive('/').take(3).collect::<String>();
        if !url.starts_with(&origin) {
            return Err(refused("Mozilla's answer pointed somewhere else."));
        }
        // Its connections are now and then reset. All but the PUT, which makes the version, can
        // simply be asked again.
        let mut tries = if method == "PUT" { 1 } else { 5 };
        loop {
            let request = ureq::http::Request::builder()
                .method(method)
                .uri(url)
                // A new token each time: Mozilla takes one only once.
                .header("Authorization", format!("JWT {}", token(self.key)?))
                .header("Content-Type", content)
                .body(body)
                .map_err(|e| CmdError::invalid(e.to_string()))?;
            let answer = self.agents[self.way.get()].run(request).and_then(|mut reply| {
                let status = reply.status().as_u16();
                Ok((status, reply.body_mut().with_config().limit(MAX_REPLY).read_to_vec()?))
            });
            tries -= 1;
            match answer {
                Ok(answer) => return Ok(answer),
                Err(e) if tries == 0 => return Err(CmdError::new("network", format!("Could not reach Mozilla: {e}"))),
                Err(_) => {
                    self.way.set(1 - self.way.get());
                    std::thread::sleep(self.pause);
                }
            }
        }
    }

    /// A request that must succeed and answers in JSON.
    fn json(&self, method: &str, url: &str, content: &str, body: &[u8]) -> CmdResult<Value> {
        let (status, reply) = self.send(method, url, content, body)?;
        match status {
            200..=299 => serde_json::from_slice(&reply).map_err(|_| refused("Mozilla's answer could not be read.")),
            401 => Err(refused("Mozilla did not accept the key. Check the issuer and the secret.")),
            429 => Err(refused("Mozilla asks to wait: too many requests. Try again later.")),
            _ => Err(refused(&format!(
                "Mozilla refused ({status}): {}",
                String::from_utf8_lossy(&reply).chars().take(400).collect::<String>()
            ))),
        }
    }
}

/// Asks every `pause` until there is an answer, for at most `patience`.
fn wait<T>(patience: Duration, pause: Duration, mut ask: impl FnMut() -> CmdResult<Option<T>>) -> CmdResult<T> {
    let start = Instant::now();
    loop {
        if let Some(answer) = ask()? {
            return Ok(answer);
        }
        if start.elapsed() > patience {
            return Err(refused("Mozilla has not finished yet. Press Sign again in a while: it picks up where it left off."));
        }
        std::thread::sleep(pause);
    }
}

/// Has Mozilla sign `package` as `version` of the add-on `id`, and returns the signed file.
pub fn sign(base: &str, key: &Key, id: &str, version: &str, package: &[u8], patience: Duration, pause: Duration) -> CmdResult<Vec<u8>> {
    let agent = |family| -> ureq::Agent {
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(60)))
            // Plain HTTP only for the tests' stand-in.
            .https_only(!(cfg!(test) && base.starts_with("http://127.0.0.1:")))
            .http_status_as_error(false)
            .user_agent("simple-vault")
            .ip_family(family)
            .build()
            .into()
    };
    let client = Client { agents: [agent(IpFamily::Any), agent(IpFamily::Ipv4Only)], way: Cell::new(0), base, key, pause };
    let addon = format!("{base}addons/addon/{id}/");
    let get = |url: &str| client.json("GET", url, "application/json", b"");

    // Sent before, perhaps from another computer or before a long wait: Mozilla takes each
    // version only once.
    let named = format!("{addon}versions/v{version}/");
    let existing = match client.send("GET", &named, "application/json", b"")? {
        (404, _) => None,
        _ => get(&named)?["id"].as_u64(),
    };
    let number = match existing {
        Some(number) => number,
        None => {
            let boundary = hex::encode(crypto::random::<16>());
            let mut form = format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"channel\"\r\n\r\nunlisted\r\n\
                 --{boundary}\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"extension.zip\"\r\n\
                 Content-Type: application/zip\r\n\r\n"
            )
            .into_bytes();
            form.extend_from_slice(package);
            form.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
            let content = format!("multipart/form-data; boundary={boundary}");
            let upload = client.json("POST", &format!("{base}addons/upload/"), &content, &form)?;
            let upload = upload["uuid"].as_str().ok_or_else(|| refused("Mozilla did not take the upload."))?.to_string();
            let checked = wait(patience, pause, || {
                let state = get(&format!("{base}addons/upload/{upload}/"))?;
                Ok((state["processed"] == true).then_some(state))
            })?;
            if checked["valid"] != true {
                let why: Vec<_> = checked["validation"]["messages"]
                    .as_array()
                    .map(|m| m.iter().filter(|m| m["type"] == "error").filter_map(|m| m["message"].as_str()).take(3).collect())
                    .unwrap_or_default();
                return Err(refused(&format!("Mozilla found a problem in the extension: {}", why.join("; "))));
            }
            let body = json!({ "version": { "upload": upload } }).to_string();
            let made = client.json("PUT", &addon, "application/json", body.as_bytes())?;
            made["version"]["id"]
                .as_u64()
                .or_else(|| made["latest_unlisted_version"]["id"].as_u64())
                .ok_or_else(|| refused("Mozilla did not say which version it made. Press Sign again."))?
        }
    };

    let url = wait(patience, pause, || {
        let state = get(&format!("{addon}versions/{number}/"))?;
        match state["file"]["status"].as_str() {
            Some("public") => Ok(state["file"]["url"].as_str().map(str::to_string)),
            Some("disabled") => Err(refused("Mozilla rejected this version. Their message is in your add-on developer account.")),
            _ => Ok(None),
        }
    })?;
    match client.send("GET", &url, "application/octet-stream", b"")? {
        (200, file) => Ok(file),
        (status, _) => Err(refused(&format!("The signed file could not be downloaded ({status})."))),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// Each request's first line, and its body.
    type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

    /// Answers like the parts of addons.mozilla.org used here. Keeps what it was asked.
    fn mozilla() -> (String, Seen) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}/api/v5/", listener.local_addr().unwrap().port());
        let (seen, file) = (Arc::new(Mutex::new(Vec::new())), format!("{base}file.xpi"));
        let asked = seen.clone();
        std::thread::spawn(move || {
            let mut sent = false;
            // The first connection is dropped, as the real one now and then is.
            drop(listener.accept());
            for stream in listener.incoming() {
                let mut stream = BufReader::new(stream.unwrap());
                let (mut first, mut length, mut authorization) = (String::new(), 0, String::new());
                stream.read_line(&mut first).unwrap();
                loop {
                    let mut line = String::new();
                    stream.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    let (name, value) = line.split_once(':').unwrap();
                    match name.to_ascii_lowercase().as_str() {
                        "content-length" => length = value.trim().parse().unwrap(),
                        "authorization" => authorization = value.trim().to_string(),
                        _ => {}
                    }
                }
                let mut body = vec![0; length];
                stream.read_exact(&mut body).unwrap();
                let request = first.rsplit_once(' ').unwrap().0.to_string();
                // The token is signed with the secret, which itself never travels.
                let signed = authorization.strip_prefix("JWT ").unwrap();
                let (claims, mark) = signed.rsplit_once('.').unwrap();
                let mut mac = Hmac::<Sha256>::new_from_slice(b"s3cret").unwrap();
                mac.update(claims.as_bytes());
                assert_eq!(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()), mark);
                let (status, reply) = if request.contains("/versions/v1.0.0/") {
                    (if sent { 200 } else { 404 }, json!({ "id": 7 }).to_string())
                } else if request.starts_with("POST") {
                    (201, json!({ "uuid": "u1" }).to_string())
                } else if request.contains("/upload/u1/") {
                    (200, json!({ "processed": true, "valid": true }).to_string())
                } else if request.starts_with("PUT") {
                    sent = true;
                    (201, json!({ "version": { "id": 7 } }).to_string())
                } else if request.contains("/versions/7/") {
                    (200, json!({ "file": { "status": "public", "url": file } }).to_string())
                } else {
                    (200, "signed file".to_string())
                };
                asked.lock().unwrap().push((request, body));
                let head = format!("HTTP/1.1 {status} x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len());
                stream.get_mut().write_all((head + &reply).as_bytes()).unwrap();
            }
        });
        (base, seen)
    }

    #[test]
    fn a_version_is_sent_once_and_its_signed_file_brought_back() {
        let (base, seen) = mozilla();
        let key = Key { issuer: "user:1:2".into(), secret: Zeroizing::new("s3cret".into()) };
        let id = extension_id(&key.issuer);
        let sign = || sign(&base, &key, &id, "1.0.0", b"ZIP", Duration::from_secs(5), Duration::from_millis(10)).unwrap();
        assert_eq!(sign(), b"signed file");
        let first: Vec<_> = seen.lock().unwrap().drain(..).collect();
        let upload = first.iter().find(|(r, _)| r.starts_with("POST /api/v5/addons/upload/")).unwrap();
        let form = String::from_utf8_lossy(&upload.1);
        assert!(form.contains("\r\nunlisted\r\n") && form.contains("\r\nZIP\r\n"), "{form}");
        assert!(first.iter().any(|(r, b)| r == &format!("PUT /api/v5/addons/addon/{id}/") && b == br#"{"version":{"upload":"u1"}}"#));
        assert!(!first.iter().any(|(_, b)| b.windows(6).any(|w| w == b"s3cret")));
        // Again: nothing is uploaded a second time.
        assert_eq!(sign(), b"signed file");
        assert!(seen.lock().unwrap().iter().all(|(r, _)| r.starts_with("GET")));
    }

    #[test]
    fn a_persons_copy_has_their_own_id_and_no_shared_updates() {
        assert_eq!(extension_id("user:1:2"), extension_id("user:1:99"), "a new key, the same add-on");
        assert_ne!(extension_id("user:1:2"), extension_id("user:3:2"));
        assert!(extension_id("user:1:2").len() <= 64);
        let manifest = include_bytes!("../../extension/manifest.json");
        let packed = package(&[("manifest.json", manifest), ("a.js", b"x")], "me@simplevault.dev").unwrap();
        let mut zip = zip::ZipArchive::new(Cursor::new(packed)).unwrap();
        let written: Value = serde_json::from_reader(zip.by_name("manifest.json").unwrap()).unwrap();
        let gecko = &written["browser_specific_settings"]["gecko"];
        assert_eq!(gecko["id"], "me@simplevault.dev");
        assert!(gecko.get("update_url").is_none() && gecko["data_collection_permissions"].is_object());
        assert!(zip.by_name("a.js").is_ok());
    }
}
