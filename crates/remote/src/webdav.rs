//! WebDAV (RFC 4918) with Basic authentication over HTTPS.

use std::collections::HashSet;
use std::io::{Read, Write};

use data_encoding::BASE64;
use simple_vault_core::model::RemoteConfig;
use simple_vault_core::sync::{Remote, copy_limited};
use simple_vault_core::{Result, Zeroizing};
use ureq::http::{Request, request::Builder};
use ureq::{Agent, SendBody};

use crate::xml::{Part, walk};
use crate::{Address, decode, encode, send, text, unexpected};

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

    /// Creates the folder at `path` and any missing ones above it. Starting from the bottom
    /// means folders the server owns, which refuse MKCOL, are left alone.
    fn make_folder(&mut self, path: &str) -> Result<()> {
        if path.is_empty() || self.made.contains(path) {
            return Ok(());
        }
        let url = format!("{}/{}/", self.address.origin, encode(path, true));
        let mut parent_made = false;
        loop {
            match send(&self.agent, self.request("MKCOL", &url).body(&b""[..]))?.status {
                // 405 and 301: it exists.
                200 | 201 | 301 | 405 => break,
                409 if !parent_made => {
                    self.make_folder(path.rsplit_once('/').map_or("", |(parent, _)| parent))?;
                    parent_made = true;
                }
                other => return Err(unexpected(other)),
            }
        }
        self.made.insert(path.to_string());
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

    fn put(&mut self, name: &str, from: &mut dyn Read, size: u64) -> Result<()> {
        let full = [self.address.path.as_str(), name].iter().filter(|p| !p.is_empty()).copied().collect::<Vec<_>>().join("/");
        self.make_folder(full.rsplit_once('/').map_or("", |(folder, _)| folder))?;
        let response =
            send(&self.agent, self.request("PUT", &self.url(name)).header("content-length", size).body(SendBody::from_reader(from)))?;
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
