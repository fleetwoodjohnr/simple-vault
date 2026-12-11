//! WebDAV (RFC 4918) with Basic authentication over HTTPS.

use std::collections::HashSet;
use std::io::Write;
use std::path::Path;

use data_encoding::BASE64;
use simple_vault_core::model::RemoteConfig;
use simple_vault_core::sync::{Remote, copy_limited};
use simple_vault_core::{Result, Zeroizing};
use ureq::Agent;
use ureq::http::{Request, request::Builder};

use crate::xml::{Part, walk};
use crate::{Address, decode, encode, open, send, text, unexpected};

pub struct Webdav {
    agent: Agent,
    address: Address,
    authorization: Option<Zeroizing<String>>,
    made: HashSet<String>,
}

impl Webdav {
    pub fn new(agent: Agent, address: Address, config: &RemoteConfig) -> Self {
        let authorization = (!config.username.is_empty())
            .then(|| Zeroizing::new(format!("Basic {}", BASE64.encode(format!("{}:{}", config.username, config.secret).as_bytes()))));
        Webdav { agent, address, authorization, made: HashSet::new() }
    }

    fn url(&self, name: &str) -> String {
        let path = [self.address.path.as_str(), name].iter().filter(|p| !p.is_empty()).copied().collect::<Vec<_>>().join("/");
        format!("{}/{}", self.address.origin, encode(&path, true))
    }

    fn request(&self, method: &str, url: &str) -> Builder {
        let builder = Request::builder().method(method).uri(url);
        match &self.authorization {
            Some(value) => builder.header("authorization", value.as_str()),
            None => builder,
        }
    }

    /// Creates the folder `name` and those above it, from the configured folder's first part down.
    fn make_folders(&mut self, name: &str) -> Result<()> {
        let full = format!("{}/{name}", self.address.path);
        let mut so_far = String::new();
        for part in full.split('/').filter(|p| !p.is_empty()) {
            so_far = format!("{so_far}{part}/");
            if self.made.contains(&so_far) {
                continue;
            }
            let url = format!("{}/{}", self.address.origin, encode(&so_far, true));
            let response = send(&self.agent, self.request("MKCOL", &url).body(&b""[..]))?;
            // 405: it exists. 409/403 higher up (the server's own folders) are not ours to make.
            if !matches!(response.status, 201 | 405 | 301 | 409 | 200) {
                return Err(unexpected(response.status));
            }
            self.made.insert(so_far.clone());
        }
        Ok(())
    }
}

impl Remote for Webdav {
    fn list(&mut self, folder: &str) -> Result<Vec<(String, u64)>> {
        let url = format!("{}/", self.url(folder));
        let body = br#"<?xml version="1.0"?><propfind xmlns="DAV:"><prop><getcontentlength/><resourcetype/></prop></propfind>"#;
        let response = send(
            &self.agent,
            self.request("PROPFIND", &url).header("depth", "1").header("content-type", "application/xml").body(&body[..]),
        )?;
        match response.status {
            404 => return Ok(Vec::new()),
            207 => {}
            other => return Err(unexpected(other)),
        }
        let mut files = Vec::new();
        let (mut href, mut size, mut collection) = (String::new(), 0, false);
        walk(&text(response.body)?, |part| match part {
            Part::Open("response") => (href, size, collection) = (String::new(), 0, false),
            Part::Open("collection") => collection = true,
            Part::Close("href", value) => href = value.to_string(),
            Part::Close("getcontentlength", value) => size = value.parse().unwrap_or(0),
            Part::Close("response", _) if !collection => {
                if let Some(name) = href.trim_end_matches('/').rsplit('/').next() {
                    files.push((decode(name), size));
                }
            }
            _ => {}
        })?;
        Ok(files)
    }

    fn get(&mut self, name: &str, into: &mut dyn Write, limit: u64) -> Result<bool> {
        let response = send(&self.agent, self.request("GET", &self.url(name)).body(()))?;
        match response.status {
            404 => Ok(false),
            200 => copy_limited(response.body.into_reader(), into, limit).map(|()| true),
            other => Err(unexpected(other)),
        }
    }

    fn put(&mut self, name: &str, from: &Path) -> Result<()> {
        self.make_folders(name.rsplit_once('/').map_or("", |(folder, _)| folder))?;
        let response = send(&self.agent, self.request("PUT", &self.url(name)).body(open(from)?))?;
        match response.status {
            200 | 201 | 204 => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    fn delete(&mut self, name: &str) -> Result<()> {
        let response = send(&self.agent, self.request("DELETE", &self.url(name)).body(()))?;
        match response.status {
            200 | 202 | 204 | 404 => Ok(()),
            other => Err(unexpected(other)),
        }
    }
}
