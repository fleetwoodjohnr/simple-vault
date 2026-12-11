//! The desktop end of the browser extension. The browser starts this program as a "native
//! messaging host" ([`host`]), which relays to the running app over a socket only this user can
//! reach. The app answers a short list of requests, each from a paired extension, and gives out
//! a secret only for the web address it was saved for.
//!
//! Off until turned on in Settings. Linux only.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use simple_vault_core::config::Pairing;
use simple_vault_core::generate::{Recipe, generate};
use simple_vault_core::paths::AppPaths;
use simple_vault_core::{Uuid, Zeroizing, crypto, now, web};
use simple_vault_shell::{CmdError, CmdResult};

use crate::state::AppState;

/// Fixed by the public key in `extension/manifest.json`.
pub const CHROMIUM_ORIGIN: &str = "chrome-extension://bhcifkmpemflglmjcbkecnppbigipgda/";
pub const FIREFOX_ID: &str = "browser@simplevault.dev";
const HOST_NAME: &str = "dev.simplevault.browser";
/// Requests are an address and a password at most.
const MAX_REQUEST: usize = 64 * 1024;
/// Browsers refuse larger answers from a host.
const MAX_ANSWER: usize = 1024 * 1024;

#[derive(Deserialize)]
struct Message {
    /// Which extension is asking, as the browser told the host.
    origin: String,
    #[serde(default)]
    token: Zeroizing<String>,
    #[serde(flatten)]
    request: Request,
}

/// Everything an extension can ask. Nothing else reaches the vaults.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Request {
    /// `code` is shown in the browser and in the app so the person can tell they match.
    Pair {
        name: String,
        code: String,
    },
    Matches {
        url: String,
    },
    Fill {
        url: String,
        vault: String,
        id: Uuid,
    },
    Code {
        url: String,
        vault: String,
        id: Uuid,
    },
    Save {
        url: String,
        vault: String,
        username: String,
        password: Zeroizing<String>,
        id: Option<Uuid>,
    },
    Generate,
    Unpair,
}

pub fn fingerprint(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn secrets_allowed(vault: &simple_vault_core::vault::Vault) -> CmdResult<()> {
    if vault.catalog.settings.reauth_reveal {
        return Err(CmdError::new("reauth", "This vault asks for the password before showing secrets. Copy it from Simple Vault."));
    }
    Ok(())
}

fn respond(state: &AppState, message: Message, approve: &dyn Fn(&str, &str) -> bool, changed: &dyn Fn()) -> CmdResult<Value> {
    let config = state.config();
    if !config.browser.enabled {
        return Err(CmdError::new("disabled", "Browser integration is turned off in Simple Vault."));
    }
    if message.origin != CHROMIUM_ORIGIN && message.origin != FIREFOX_ID {
        return Err(CmdError::new("unpaired", "this extension is not Simple Vault's"));
    }
    if let Request::Pair { name, code } = &message.request {
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CmdError::invalid("bad pairing code"));
        }
        let name: String = name.chars().filter(|c| !c.is_control()).take(40).collect();
        if !approve(&name, code) {
            return Err(CmdError::new("refused", "The connection was not allowed in Simple Vault."));
        }
        let token = Zeroizing::new(hex::encode(crypto::random::<32>()));
        let pairing = Pairing { name, origin: message.origin, token: fingerprint(&token), added: now() };
        state.update_config(|c| {
            c.browser.pairings.push(pairing);
            Ok(())
        })?;
        changed();
        return Ok(json!({ "token": *token }));
    }
    let token = fingerprint(&message.token);
    if !config.browser.pairings.iter().any(|p| p.token == token && p.origin == message.origin) {
        return Err(CmdError::new("unpaired", "Connect this browser to Simple Vault first."));
    }

    // Only things the person asked for count as use, or an open browser would stop idle locking.
    if matches!(message.request, Request::Fill { .. } | Request::Code { .. } | Request::Save { .. }) {
        state.active();
    }
    match message.request {
        Request::Pair { .. } => Err(CmdError::invalid("already handled")),
        Request::Unpair => {
            state.update_config(|c| {
                c.browser.pairings.retain(|p| p.token != token);
                Ok(())
            })?;
            Ok(json!({}))
        }
        Request::Generate => Ok(json!({ "password": *generate(&Recipe::default())?.value })),
        Request::Matches { url } => {
            let (mut vaults, mut logins, mut warning, mut busy) = (Vec::new(), Vec::new(), None, false);
            let mut open: Vec<_> = config.vaults.iter().filter(|v| state.is_open(&v.id)).collect();
            // New logins are offered to the first vault: make that the default one.
            open.sort_by_key(|v| config.prefs.default_vault.as_deref() != Some(&v.id));
            for entry in open {
                vaults.push(json!({ "id": entry.id, "name": entry.name() }));
                let looked = state.try_with(&entry.id, |v| Ok((web::suggestions(v, &url), web::warning(v, &url))));
                let Ok((found, warned)) = looked else {
                    busy = true;
                    continue;
                };
                warning = warning.or(warned);
                for suggestion in found.into_iter().take(50) {
                    let mut login = serde_json::to_value(suggestion).unwrap_or_default();
                    login["vault"] = json!(entry.id);
                    logins.push(login);
                }
            }
            // A match in one vault settles that the site is genuine.
            let warning = warning.filter(|_| logins.is_empty());
            Ok(json!({ "vaults": vaults, "logins": logins, "warning": warning, "busy": busy }))
        }
        Request::Fill { url, vault, id } => state.try_with(&vault, |v| {
            secrets_allowed(v)?;
            let (username, password) = web::login(v, &id, &url)?;
            v.log("browser", "a login was filled in");
            state.touch(&vault);
            Ok(json!({ "username": username, "password": *password }))
        }),
        Request::Code { url, vault, id } => state.try_with(&vault, |v| {
            secrets_allowed(v)?;
            let code = web::code(v, &id, &url)?;
            v.log("browser", "a one-time code was filled in");
            state.touch(&vault);
            Ok(json!({ "code": code }))
        }),
        Request::Save { url, vault, username, password, id } => {
            let saved = state.try_with(&vault, |v| Ok(web::capture(v, &url, &username, password, id)?))?;
            changed();
            Ok(json!({ "id": saved }))
        }
    }
}

/// One request in, one answer out. `approve` asks the person about a new connection.
fn answer(state: &AppState, request: &[u8], approve: &dyn Fn(&str, &str) -> bool, changed: &dyn Fn()) -> Vec<u8> {
    let result = serde_json::from_slice::<Message>(request)
        .map_err(|_| CmdError::invalid("that is not a request"))
        .and_then(|message| respond(state, message, approve, changed));
    let value = result.unwrap_or_else(|e| json!({ "error": e.code, "message": e.message }));
    serde_json::to_vec(&value).unwrap_or_default()
}

// ---------- framing (the browsers' native messaging format) ----------

fn read_frame(from: &mut impl Read, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut length = [0; 4];
    from.read_exact(&mut length)?;
    let length = u32::from_ne_bytes(length) as usize;
    // Checked before allocating.
    if length > limit {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too long"));
    }
    let mut body = Zeroizing::new(vec![0; length]);
    from.read_exact(&mut body)?;
    Ok(body)
}

fn write_frame(to: &mut impl Write, body: &[u8]) -> io::Result<()> {
    let length = u32::try_from(body.len()).map_err(|_| io::Error::other("message too long"))?;
    to.write_all(&length.to_ne_bytes())?;
    to.write_all(body)?;
    to.flush()
}

pub fn socket_path(paths: &AppPaths) -> PathBuf {
    let isolated = paths.portable || std::env::var_os("SIMPLE_VAULT_HOME").is_some();
    match std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !isolated && Path::new(d).is_absolute()) {
        Some(runtime) => Path::new(&runtime).join("simple-vault").join("browser.sock"),
        None => paths.data.join("browser").join("browser.sock"),
    }
}

// ---------- host mode ----------

/// The extension that started this program, if a browser did: Chromium-family browsers pass
/// its origin first, Firefox the host manifest's path and then its ID.
pub fn caller(args: &[String]) -> Option<&str> {
    match args {
        [origin, ..] if origin.starts_with("chrome-extension://") => Some(origin),
        [manifest, id, ..] if manifest.ends_with(&format!("{HOST_NAME}.json")) => Some(id),
        _ => None,
    }
}

/// Relays between the browser on stdin/stdout and the running app. Holds nothing.
#[cfg(unix)]
pub fn host(paths: &AppPaths, origin: &str) {
    use std::os::unix::net::UnixStream;
    let (mut input, mut output) = (io::stdin().lock(), io::stdout().lock());
    while let Ok(request) = read_frame(&mut input, MAX_REQUEST) {
        let forward = || -> io::Result<Zeroizing<Vec<u8>>> {
            let mut message: Value = serde_json::from_slice(&request)?;
            // Whatever the extension says about itself, the browser's word is what counts.
            message.as_object_mut().ok_or_else(|| io::Error::other("not an object"))?.insert("origin".into(), json!(origin));
            let mut app = UnixStream::connect(socket_path(paths))?;
            write_frame(&mut app, &serde_json::to_vec(&message)?)?;
            read_frame(&mut app, MAX_ANSWER)
        };
        let reply = forward().unwrap_or_else(|_| {
            Zeroizing::new(br#"{"error":"not-running","message":"Start Simple Vault and turn on browser integration."}"#.to_vec())
        });
        if write_frame(&mut output, &reply).is_err() {
            return;
        }
    }
}

#[cfg(not(unix))]
pub fn host(_: &AppPaths, _: &str) {}

// ---------- the app's side of the socket ----------

#[cfg(target_os = "linux")]
mod server {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    use simple_vault_core::paths::private_dir;
    use simple_vault_shell::locked;
    use tauri::{AppHandle, Emitter, Manager};

    use super::*;

    #[derive(Default)]
    pub struct Server {
        running: Mutex<Option<Arc<AtomicBool>>>,
        /// The connection request waiting for the person's answer.
        asking: Mutex<Option<mpsc::Sender<bool>>>,
    }

    impl Server {
        pub fn answer_pairing(&self, allow: bool) {
            if let Some(waiting) = locked(&self.asking).take() {
                let _ = waiting.send(allow);
            }
        }
    }

    fn ask(app: &AppHandle, name: &str, code: &str) -> bool {
        let server = app.state::<Server>();
        let (send, receive) = mpsc::channel();
        {
            let mut asking = locked(&server.asking);
            // One question at a time.
            if asking.is_some() {
                return false;
            }
            *asking = Some(send);
        }
        let _ = app.emit("pair-request", (name, code));
        crate::show(app);
        let allowed = receive.recv_timeout(Duration::from_secs(120)).unwrap_or(false);
        locked(&server.asking).take();
        allowed
    }

    fn serve(app: &AppHandle, mut stream: UnixStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let Ok(request) = read_frame(&mut stream, MAX_REQUEST) else { return };
        let changed = || {
            let _ = app.emit("changed", ());
        };
        let reply = Zeroizing::new(answer(&app.state::<AppState>(), &request, &|n, c| ask(app, n, c), &changed));
        let _ = write_frame(&mut stream, &reply);
    }

    pub fn start(app: &AppHandle) -> io::Result<()> {
        let server = app.state::<Server>();
        let mut running = locked(&server.running);
        if running.is_some() {
            return Ok(());
        }
        let path = socket_path(&app.state::<AppState>().paths);
        // Owner-only, and refused if someone else made it: that is what keeps others out.
        private_dir(path.parent().ok_or_else(|| io::Error::other("no folder for the socket"))?)?;
        // Left over from a crash; only one copy of the app runs.
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let stop = Arc::new(AtomicBool::new(false));
        *running = Some(stop.clone());
        let app = app.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let app = app.clone();
                std::thread::spawn(move || serve(&app, stream));
            }
        });
        Ok(())
    }

    pub fn stop(app: &AppHandle) {
        let server = app.state::<Server>();
        server.answer_pairing(false);
        let Some(stop) = locked(&server.running).take() else { return };
        stop.store(true, Ordering::SeqCst);
        let path = socket_path(&app.state::<AppState>().paths);
        // Wakes the accept loop so that it ends.
        let _ = UnixStream::connect(&path);
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(target_os = "linux")]
pub use server::{Server, start, stop};

// ---------- telling browsers where the host is ----------

/// Name, whether it is Firefox, the folder that shows the browser is there, and where its host
/// manifests go.
fn browsers(config: &Path, home: &Path) -> [(&'static str, bool, PathBuf, PathBuf); 5] {
    let chromium = |name, folder: &str| (name, false, config.join(folder), config.join(folder).join("NativeMessagingHosts"));
    [
        chromium("Chromium", "chromium"),
        chromium("Chrome", "google-chrome"),
        chromium("Brave", "BraveSoftware/Brave-Browser"),
        chromium("Edge", "microsoft-edge"),
        ("Firefox", true, home.join(".mozilla"), home.join(".mozilla/native-messaging-hosts")),
    ]
}

/// Writes the host manifest for every installed browser and returns their names.
pub fn register(config: &Path, home: &Path, program: &Path) -> io::Result<Vec<&'static str>> {
    let mut done = Vec::new();
    for (name, firefox, present, folder) in browsers(config, home) {
        if !present.is_dir() {
            continue;
        }
        let mut manifest = json!({ "name": HOST_NAME, "description": "Simple Vault", "path": program, "type": "stdio" });
        if firefox {
            manifest["allowed_extensions"] = json!([FIREFOX_ID]);
        } else {
            manifest["allowed_origins"] = json!([CHROMIUM_ORIGIN]);
        }
        std::fs::create_dir_all(&folder)?;
        std::fs::write(folder.join(format!("{HOST_NAME}.json")), serde_json::to_vec_pretty(&manifest)?)?;
        done.push(name);
    }
    Ok(done)
}

pub fn unregister(config: &Path, home: &Path) {
    for (.., folder) in browsers(config, home) {
        let _ = std::fs::remove_file(folder.join(format!("{HOST_NAME}.json")));
    }
}

/// What the settings page shows. The token fingerprint only names a pairing for removal.
#[derive(Serialize)]
pub struct Status {
    pub available: bool,
    pub enabled: bool,
    pub browsers: Vec<&'static str>,
    pub pairings: Vec<Pairing>,
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use simple_vault_core::crypto::{Cipher, Profile};
    use simple_vault_core::vault::{CreateOptions, Vault};

    fn ask(state: &AppState, origin: &str, token: &str, mut request: Value, allow: bool) -> Value {
        request["origin"] = json!(origin);
        request["token"] = json!(token);
        serde_json::from_slice(&answer(state, &serde_json::to_vec(&request).unwrap(), &|_, _| allow, &|| {})).unwrap()
    }

    #[test]
    fn only_a_paired_extension_gets_only_what_belongs_to_the_page() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths::under(tmp.path());
        paths.ensure().unwrap();
        let state = AppState::new(paths);
        let options = CreateOptions { cipher: Cipher::Aes256Gcm, kdf: Profile::Performance.kdf(), keyfile: None, recovery: false };
        let (mut vault, _) = Vault::create(&tmp.path().join("v"), b"password", &options, "aaaaaaaa").unwrap();
        let page = "https://example.com/";
        let id = web::capture(&mut vault, page, "me", Zeroizing::new("s3cret".into()), None).unwrap();
        let vault_id = state.update_config(|c| Ok(c.add(&tmp.path().join("v"))?)).unwrap();
        state.insert(&vault_id, vault);

        let ours = CHROMIUM_ORIGIN;
        let matches = json!({ "type": "matches", "url": page });
        assert_eq!(ask(&state, ours, "", matches.clone(), true)["error"], "disabled");
        state
            .update_config(|c| {
                c.browser.enabled = true;
                Ok(())
            })
            .unwrap();
        assert_eq!(ask(&state, ours, "", matches.clone(), true)["error"], "unpaired");
        let pair = json!({ "type": "pair", "name": "Chromium", "code": "123456" });
        assert_eq!(ask(&state, ours, "", pair.clone(), false)["error"], "refused");
        assert_eq!(ask(&state, "chrome-extension://somebodyelse/", "", pair.clone(), true)["error"], "unpaired");
        let token = ask(&state, ours, "", pair, true)["token"].as_str().unwrap().to_string();
        assert!(!std::fs::read_to_string(state.paths.config.join("app.json")).unwrap().contains(&token), "only its hash is kept");

        let found = ask(&state, ours, &token, matches.clone(), true);
        assert_eq!(found["logins"][0]["username"], "me");
        assert!(!found.to_string().contains("s3cret"));
        assert_eq!(ask(&state, FIREFOX_ID, &token, matches.clone(), true)["error"], "unpaired", "bound to its extension");
        let fill = |url: &str| json!({ "type": "fill", "url": url, "vault": vault_id, "id": id });
        assert_eq!(ask(&state, ours, &token, fill(page), true)["password"], "s3cret");
        assert!(ask(&state, ours, &token, fill("https://evil.net/"), true)["password"].is_null());
        assert_eq!(ask(&state, ours, &token, json!({ "type": "items_list" }), true)["error"], "invalid");
        state
            .with(&vault_id, |v| {
                v.catalog.settings.reauth_reveal = true;
                Ok(())
            })
            .unwrap();
        assert_eq!(ask(&state, ours, &token, fill(page), true)["error"], "reauth");
        ask(&state, ours, &token, json!({ "type": "unpair" }), true);
        assert_eq!(ask(&state, ours, &token, matches, true)["error"], "unpaired");
    }

    #[test]
    fn long_messages_are_refused_before_they_are_read() {
        let huge = u32::MAX.to_ne_bytes();
        assert!(read_frame(&mut &huge[..], MAX_REQUEST).is_err());
        let mut framed = Vec::new();
        write_frame(&mut framed, b"{}").unwrap();
        assert_eq!(read_frame(&mut &framed[..], MAX_REQUEST).unwrap().as_slice(), b"{}");
    }

    #[test]
    fn manifests_go_only_where_a_browser_is() {
        let tmp = tempfile::tempdir().unwrap();
        let (config, home) = (tmp.path().join("config"), tmp.path().join("home"));
        std::fs::create_dir_all(config.join("chromium")).unwrap();
        std::fs::create_dir_all(home.join(".mozilla")).unwrap();
        assert_eq!(register(&config, &home, Path::new("/opt/sv")).unwrap(), ["Chromium", "Firefox"]);
        let written = config.join("chromium/NativeMessagingHosts/dev.simplevault.browser.json");
        assert!(std::fs::read_to_string(&written).unwrap().contains(CHROMIUM_ORIGIN));
        assert!(!config.join("google-chrome").exists());
        unregister(&config, &home);
        assert!(!written.exists());
        let args = |a: &[&str]| a.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(caller(&args(&[CHROMIUM_ORIGIN])), Some(CHROMIUM_ORIGIN));
        assert_eq!(caller(&args(&["/x/dev.simplevault.browser.json", FIREFOX_ID])), Some(FIREFOX_ID));
        assert_eq!(caller(&args(&["--lock-all"])), None);
        assert_eq!(caller(&args(&["/home/me/file.svpack"])), None);
    }
}
