//! The transports against a small stand-in for a WebDAV and an S3 server, inside the test
//! process. It checks that requests are well formed and listings are read; it is not evidence
//! that any real server behaves the same way.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use simple_vault_core::crypto::{Cipher, Factors, Profile};
use simple_vault_core::files::{self, OnConflict};
use simple_vault_core::items::{self, ItemInput};
use simple_vault_core::sync::{download, sync};
use simple_vault_core::vault::{CreateOptions, Vault};

use super::*;

#[derive(Default)]
struct Store {
    files: BTreeMap<String, Vec<u8>>,
    folders: BTreeSet<String>,
}

type Shared = Arc<Mutex<Store>>;
/// Method, decoded path, query and body in; status and body out.
type Answer = fn(&mut Store, &str, &str, &str, Vec<u8>) -> (u16, Vec<u8>);

/// Returns the address of a stand-in server that runs until the test process ends.
fn serve(answer: Answer, credential: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let store = Shared::default();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let store = store.clone();
            std::thread::spawn(move || connection(stream, &store, answer, credential));
        }
    });
    address
}

fn connection(stream: TcpStream, store: &Shared, answer: Answer, credential: &str) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = line.split_whitespace();
        let (method, target) = (parts.next().unwrap_or_default().to_string(), parts.next().unwrap_or_default().to_string());
        let (mut length, mut authorized) = (0, false);
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).unwrap();
            let header = header.trim_end();
            if header.is_empty() {
                break;
            }
            let (name, value) = header.split_once(':').unwrap();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => length = value.trim().parse().unwrap(),
                "authorization" => authorized = value.trim().starts_with(credential),
                "transfer-encoding" => panic!("uploads must state their length: S3 requires it"),
                _ => {}
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        let (status, reply) =
            if authorized { answer(&mut store.lock().unwrap(), &method, &decode(path), query, body) } else { (401, Vec::new()) };
        let head = format!("HTTP/1.1 {status} Answer\r\nContent-Length: {}\r\n\r\n", reply.len());
        if writer.write_all(head.as_bytes()).and_then(|()| writer.write_all(&reply)).is_err() {
            return;
        }
    }
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

fn webdav(store: &mut Store, method: &str, path: &str, _query: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
    let name = path.trim_matches('/').to_string();
    let exists = |store: &Store, folder: &str| folder.is_empty() || store.folders.contains(folder);
    match method {
        "MKCOL" if store.folders.contains(&name) => (405, Vec::new()),
        "MKCOL" if !exists(store, parent(&name)) => (409, Vec::new()),
        "MKCOL" => {
            store.folders.insert(name);
            (201, Vec::new())
        }
        "PUT" if !exists(store, parent(&name)) => (409, Vec::new()),
        "PUT" => {
            store.files.insert(name, body);
            (201, Vec::new())
        }
        "GET" => store.files.get(&name).map_or((404, Vec::new()), |f| (200, f.clone())),
        "DELETE" => (if store.files.remove(&name).is_some() { 204 } else { 404 }, Vec::new()),
        "PROPFIND" if !exists(store, &name) => (404, Vec::new()),
        "PROPFIND" => {
            let mut xml = format!(
                r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/{}/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response>"#,
                encode(&name, true)
            );
            for (file, data) in store.files.iter().filter(|(f, _)| parent(f) == name) {
                xml += &format!(
                    "<d:response><d:href>/{}</d:href><d:propstat><d:prop><d:getcontentlength>{}</d:getcontentlength><d:resourcetype/></d:prop></d:propstat></d:response>",
                    encode(file, true),
                    data.len()
                );
            }
            (207, (xml + "</d:multistatus>").into_bytes())
        }
        _ => (400, Vec::new()),
    }
}

fn s3(store: &mut Store, method: &str, path: &str, query: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
    let name = path.trim_start_matches('/').to_string();
    if method == "GET" && name == "vaults" {
        let parameter =
            |wanted: &str| query.split('&').filter_map(|p| p.split_once('=')).find(|(k, _)| *k == wanted).map(|(_, v)| decode(v));
        let prefix = format!("vaults/{}", parameter("prefix").unwrap_or_default());
        let after = parameter("continuation-token").unwrap_or_default();
        let page: usize = parameter("max-keys").and_then(|v| v.parse().ok()).unwrap();
        let mut matching = store.files.iter().filter(|(k, _)| k.starts_with(&prefix) && !k[prefix.len()..].contains('/') && **k > after);
        let mut xml = String::from("<ListBucketResult>");
        let mut last = "";
        for (key, data) in matching.by_ref().take(page) {
            let key_in_bucket = key.trim_start_matches("vaults/").replace('&', "&amp;");
            xml += &format!("<Contents><Key>{key_in_bucket}</Key><Size>{}</Size></Contents>", data.len());
            last = key;
        }
        if matching.next().is_some() {
            xml += &format!("<IsTruncated>true</IsTruncated><NextContinuationToken>{}</NextContinuationToken>", last.replace('&', "&amp;"));
        }
        return (200, (xml + "</ListBucketResult>").into_bytes());
    }
    match method {
        "PUT" => {
            store.files.insert(name, body);
            (200, Vec::new())
        }
        "GET" => store.files.get(&name).map_or((404, Vec::new()), |f| (200, f.clone())),
        "DELETE" => {
            store.files.remove(&name);
            (204, Vec::new())
        }
        _ => (400, Vec::new()),
    }
}

fn two_computers(mut config: RemoteConfig, connect: impl Fn(&RemoteConfig) -> Box<dyn Remote>) {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    // A space, an ampersand and a non-ASCII letter must survive the address and the listing.
    config.url = format!("{}/my files & é/vault", config.url);
    let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
    let (mut on_a, _) = Vault::create(&a, b"password", &options, "aaaaaaaa").unwrap();
    items::save(&mut on_a, ItemInput { title: "from a".into(), ..Default::default() }).unwrap();
    let add = |vault: &mut Vault, name: String| {
        let source = tmp.path().join(&name);
        std::fs::write(&source, vec![7u8; 200_000]).unwrap();
        files::import(vault, &[source], None, OnConflict::KeepBoth, &mut |_| true).unwrap();
    };
    for n in 0..3 {
        add(&mut on_a, format!("a{n}"));
    }
    let run = |vault: &mut Vault, config: &RemoteConfig| sync(vault, &mut *connect(config), &mut |_| true);
    assert_eq!(run(&mut on_a, &config).unwrap().uploaded, 5, "three files, the state and the header");
    let again = run(&mut on_a, &config).unwrap();
    assert_eq!((again.uploaded, again.downloaded), (0, 0));

    let factors = Factors::password(b"password");
    let mut on_b = download(&mut *connect(&config), &b, &factors, "bbbbbbbb", &mut |_| true).unwrap();
    items::save(&mut on_b, ItemInput { title: "from b".into(), ..Default::default() }).unwrap();
    add(&mut on_b, "from-b".into());
    run(&mut on_b, &config).unwrap();
    run(&mut on_a, &config).unwrap();
    let mut titles: Vec<_> = on_a.catalog.items.values().map(|i| i.title.clone()).collect();
    titles.sort();
    assert_eq!(titles, ["from a", "from b"]);
    assert_eq!(on_a.catalog.nodes.len(), 4);
    assert!(on_a.check(&mut |_| true).unwrap().is_healthy());
    assert_eq!(connect(&config).list("catalog").unwrap().len(), 1, "superseded states are cleared away");

    config.username = "someone else".into();
    assert!(matches!(run(&mut on_a, &config), Err(Error::Remote(_))));
}

#[test]
fn webdav_transport() {
    // "tester:test-secret"
    let url = serve(webdav, "Basic dGVzdGVyOnRlc3Qtc2VjcmV0");
    let config =
        RemoteConfig { kind: RemoteKind::Webdav, url, username: "tester".into(), secret: "test-secret".into(), ..Default::default() };
    two_computers(config, |c| connect(c).unwrap());
}

#[test]
fn s3_transport() {
    let url = format!("{}/vaults", serve(s3, "AWS4-HMAC-SHA256 Credential=tester/"));
    let config = RemoteConfig { kind: RemoteKind::S3, url, username: "tester".into(), secret: "test-secret".into(), ..Default::default() };
    // Two names per page, so listings have to be continued.
    two_computers(config, |c| {
        let address = Address::parse(&c.url).unwrap();
        let mut storage = s3::S3::new(agent(&address), address, c).unwrap();
        storage.page = 2;
        Box::new(storage)
    });
}
