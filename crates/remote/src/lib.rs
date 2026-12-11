//! The network side of synchronisation: WebDAV and S3-compatible storage, over HTTPS.
//! What passes through here is already encrypted; see `simple_vault_core::sync`.

use std::path::Path;
use std::time::Duration;

use simple_vault_core::model::{RemoteConfig, RemoteKind};
use simple_vault_core::sync::Remote;
use simple_vault_core::{Error, Result};
use ureq::http::Request;
use ureq::{Agent, AsSendBody};

mod s3;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod standin;
mod webdav;
mod xml;

/// A connection to the configured storage. Nothing is contacted until it is used.
pub fn connect(config: &RemoteConfig) -> Result<Box<dyn Remote>> {
    let address = Address::parse(&config.url)?;
    let agent = agent(&address);
    Ok(match config.kind {
        RemoteKind::Webdav => Box::new(webdav::Webdav::new(agent, address, config)),
        RemoteKind::S3 => Box::new(s3::S3::new(agent, address, config)?),
    })
}

/// `scheme://host[:port]` and the folder path, without slashes at either end.
pub(crate) struct Address {
    pub origin: String,
    pub host: String,
    pub path: String,
}

impl Address {
    fn parse(url: &str) -> Result<Address> {
        let url = url.trim();
        let (scheme, rest) = url.split_once("://").ok_or_else(|| Error::invalid("give an address starting with https://"))?;
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        if host.is_empty() || host.contains('@') {
            return Err(Error::invalid("give the user name and password in their own fields, not in the address"));
        }
        if path.contains(['?', '#']) || path.split('/').any(|p| p == "..") {
            return Err(Error::invalid("that is not a folder address"));
        }
        // Plain HTTP only reaches this computer, and only in test builds.
        let local = cfg!(debug_assertions) && host.split(':').next() == Some("127.0.0.1");
        if scheme != "https" && !(scheme == "http" && local) {
            return Err(Error::invalid("only https:// addresses are used"));
        }
        Ok(Address { origin: format!("{scheme}://{host}"), host: host.to_string(), path: path.trim_matches('/').to_string() })
    }
}

fn agent(address: &Address) -> Agent {
    Agent::config_builder()
        .https_only(address.origin.starts_with("https"))
        .http_status_as_error(false)
        .allow_non_standard_methods(true)
        // A redirect would carry the request somewhere that was not configured.
        .max_redirects(0)
        .max_redirects_will_error(false)
        .timeout_connect(Some(Duration::from_secs(20)))
        .timeout_recv_response(Some(Duration::from_secs(120)))
        .timeout_recv_body(Some(Duration::from_secs(1800)))
        .timeout_send_body(Some(Duration::from_secs(1800)))
        .user_agent("simple-vault")
        .build()
        .into()
}

pub(crate) struct Response {
    pub status: u16,
    pub body: ureq::Body,
}

pub(crate) fn send(agent: &Agent, request: std::result::Result<Request<impl AsSendBody>, ureq::http::Error>) -> Result<Response> {
    let request = request.map_err(|_| Error::invalid("that address or those credentials contain characters HTTP cannot send"))?;
    let response = agent.run(request).map_err(|e| Error::Remote(e.to_string()))?;
    let status = response.status().as_u16();
    if matches!(status, 401 | 403) {
        return Err(Error::Remote("the server refused the user name or password".into()));
    }
    Ok(Response { status, body: response.into_body() })
}

pub(crate) fn unexpected(status: u16) -> Error {
    Error::Remote(format!("unexpected answer from the server (HTTP {status})"))
}

/// A listing is small; this stops a server from filling memory with one.
pub(crate) fn text(mut body: ureq::Body) -> Result<String> {
    body.with_config().limit(32 << 20).read_to_string().map_err(|e| Error::Remote(e.to_string()))
}

pub(crate) fn open(from: &Path) -> Result<std::fs::File> {
    Ok(std::fs::File::open(from)?)
}

/// Percent-encodes everything except unreserved characters and, if asked, `/`.
pub(crate) fn encode(text: &str, keep_slash: bool) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            b'/' if keep_slash => "/".into(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub(crate) fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escaped = (bytes[i] == b'%').then(|| text.get(i + 1..i + 3)).flatten().and_then(|h| u8::from_str_radix(h, 16).ok());
        match escaped {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_safe_addresses() {
        let ok = Address::parse("https://host.example:8443/dav/My Vault/").expect("valid");
        assert_eq!((ok.origin.as_str(), ok.path.as_str()), ("https://host.example:8443", "dav/My Vault"));
        for bad in ["http://host.example/x", "ftp://host/x", "https://me:pw@host/x", "https://host/a/../b", "host/x"] {
            assert!(Address::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(decode(&encode("a b/ü%", false)), "a b/ü%");
    }
}
