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
use simple_vault_core::config::{Config, Pairing, VaultRef};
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
/// An origin is a short address.
const MAX_ORIGIN: usize = 256;
/// The program a browser in a Flatpak sandbox starts instead of this one: it cannot run this
/// program (its libraries are not in the sandbox) or see the app's socket. See `relay.rs`.
const RELAY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/relay"));
/// The extension, written where each browser can load it unpacked, so it needs no download and
/// stays in step with the app.
const EXTENSION: [(&str, &[u8]); 9] = [
    ("manifest.json", include_bytes!("../../extension/manifest.json")),
    ("background.js", include_bytes!("../../extension/background.js")),
    ("content.js", include_bytes!("../../extension/content.js")),
    ("fill.js", include_bytes!("../../extension/fill.js")),
    ("popup.html", include_bytes!("../../extension/popup.html")),
    ("popup.js", include_bytes!("../../extension/popup.js")),
    ("popup.css", include_bytes!("../../extension/popup.css")),
    ("32x32.png", include_bytes!("../../extension/32x32.png")),
    ("128x128.png", include_bytes!("../../extension/128x128.png")),
];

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
    /// Whether a login typed into the page is already saved, so that only a new or changed one
    /// is offered for saving.
    Known {
        url: String,
        username: String,
        password: Zeroizing<String>,
    },
    /// Brings up the app, where the person unlocks a vault.
    Unlock,
    Generate,
    Unpair,
}

/// What the app does for a request besides answering it.
pub struct Hooks<'a> {
    /// Asks the person about a new connection: its name and code.
    pub approve: &'a dyn Fn(&str, &str) -> bool,
    /// The vaults or settings changed.
    pub changed: &'a dyn Fn(),
    /// Shows the window, for unlocking.
    pub unlock: &'a dyn Fn(),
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

/// The unlocked vaults, the default one first: new logins are offered to it.
fn open_vaults<'a>(state: &AppState, config: &'a Config) -> Vec<&'a VaultRef> {
    let mut open: Vec<_> = config.vaults.iter().filter(|v| state.is_open(&v.id)).collect();
    open.sort_by_key(|v| config.prefs.default_vault.as_deref() != Some(&v.id));
    open
}

fn respond(state: &AppState, message: Message, hooks: &Hooks) -> CmdResult<Value> {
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
        if !(hooks.approve)(&name, code) {
            return Err(CmdError::new("refused", "The connection was not allowed in Simple Vault."));
        }
        let token = Zeroizing::new(hex::encode(crypto::random::<32>()));
        let pairing = Pairing { name, origin: message.origin, token: fingerprint(&token), added: now() };
        state.update_config(|c| {
            c.browser.pairings.push(pairing);
            Ok(())
        })?;
        (hooks.changed)();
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
        Request::Unlock => {
            (hooks.unlock)();
            Ok(json!({}))
        }
        Request::Known { url, username, password } => {
            let open = open_vaults(state, &config);
            if open.is_empty() {
                return Ok(json!({ "status": "locked" }));
            }
            for entry in &open {
                // A busy vault is passed over: at worst a login is offered as new.
                if let Ok(Some((id, title, same))) = state.try_with(&entry.id, |v| Ok(web::known(v, &url, &username, &password))) {
                    return Ok(if same {
                        json!({ "status": "same" })
                    } else {
                        json!({ "status": "update", "vault": entry.id, "id": id, "title": title })
                    });
                }
            }
            let vaults: Vec<_> = open.iter().map(|v| json!({ "id": v.id, "name": v.name() })).collect();
            Ok(json!({ "status": "new", "vaults": vaults }))
        }
        Request::Matches { url } => {
            let (mut vaults, mut logins, mut warning, mut busy) = (Vec::new(), Vec::new(), None, false);
            for entry in open_vaults(state, &config) {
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
            (hooks.changed)();
            Ok(json!({ "id": saved }))
        }
    }
}

/// One request in, one answer out.
fn answer(state: &AppState, request: &[u8], hooks: &Hooks) -> Vec<u8> {
    let result = serde_json::from_slice::<Message>(request)
        .map_err(|_| CmdError::invalid("that is not a request"))
        .and_then(|message| respond(state, message, hooks));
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

/// Whatever the extension says about itself, the browser's word on who is asking is what counts.
fn with_origin(request: &[u8], origin: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut message: Value = serde_json::from_slice(request)?;
    message.as_object_mut().ok_or_else(|| io::Error::other("not an object"))?.insert("origin".into(), json!(origin));
    Ok(Zeroizing::new(serde_json::to_vec(&message)?))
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
            let mut app = UnixStream::connect(socket_path(paths))?;
            write_frame(&mut app, &with_origin(&request, origin)?)?;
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
    use std::time::{Duration, Instant};

    use simple_vault_core::paths::private_dir;
    use simple_vault_shell::locked;
    use tauri::{AppHandle, Emitter, Manager};

    use super::*;

    #[derive(Default)]
    pub struct Server {
        running: Mutex<Option<Running>>,
        /// The connection request waiting for the person's answer.
        asking: Mutex<Option<mpsc::Sender<bool>>>,
        /// When the extension brought up a hidden window for unlocking.
        unlock_asked: Mutex<Option<Instant>>,
    }

    struct Running {
        stop: Arc<AtomicBool>,
        /// Every socket being listened on.
        sockets: Vec<PathBuf>,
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

    /// Shows the window for unlocking, to hide it again afterwards if it was hidden.
    fn unlock(app: &AppHandle) {
        let hidden = app.get_webview_window("main").is_some_and(|w| !w.is_visible().unwrap_or(true));
        *locked(&app.state::<Server>().unlock_asked) = hidden.then(Instant::now);
        crate::show(app);
    }

    /// After an unlock: a window that came up only for the browser goes away again, which hands
    /// the person back to the page. Not if they have been at it for a while.
    pub fn unlocked(app: &AppHandle) {
        let asked = app.try_state::<Server>().and_then(|s| locked(&s.unlock_asked).take());
        if asked.is_some_and(|at| at.elapsed() < Duration::from_secs(120))
            && let Some(window) = app.get_webview_window("main")
        {
            let _ = window.hide();
        }
    }

    fn relayed_request(stream: &mut UnixStream) -> Option<Zeroizing<Vec<u8>>> {
        let origin = read_frame(stream, MAX_ORIGIN).ok()?;
        let request = read_frame(stream, MAX_REQUEST).ok()?;
        with_origin(&request, std::str::from_utf8(&origin).ok()?).ok()
    }

    /// `relayed`: the caller is a sandbox relay, which sends the browser's origin as a frame of
    /// its own, ahead of the request, instead of putting it inside.
    fn serve(app: &AppHandle, mut stream: UnixStream, relayed: bool) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let Some(request) = (if relayed { relayed_request(&mut stream) } else { read_frame(&mut stream, MAX_REQUEST).ok() }) else {
            return;
        };
        let changed = || {
            let _ = app.emit("changed", ());
        };
        let hooks = Hooks { approve: &|n, c| ask(app, n, c), changed: &changed, unlock: &|| unlock(app) };
        let reply = Zeroizing::new(answer(&app.state::<AppState>(), &request, &hooks));
        let _ = write_frame(&mut stream, &reply);
    }

    fn listen(app: &AppHandle, path: &Path, relayed: bool, stop: &Arc<AtomicBool>) -> io::Result<()> {
        // Owner-only, and refused if someone else made it: that is what keeps others out.
        private_dir(path.parent().ok_or_else(|| io::Error::other("no folder for the socket"))?)?;
        // Left over from a crash; only one copy of the app runs.
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let (app, stop) = (app.clone(), stop.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let app = app.clone();
                std::thread::spawn(move || serve(&app, stream, relayed));
            }
        });
        Ok(())
    }

    /// Starts listening, and again picks up any sandboxed browser installed since.
    pub fn start(app: &AppHandle, home: &Path) -> io::Result<()> {
        let server = app.state::<Server>();
        let mut running = locked(&server.running);
        if running.is_none() {
            let stop = Arc::new(AtomicBool::new(false));
            let path = socket_path(&app.state::<AppState>().paths);
            listen(app, &path, false, &stop)?;
            *running = Some(Running { stop, sockets: vec![path] });
        }
        let Some(running) = running.as_mut() else { return Ok(()) };
        for sandbox in sandboxes(home) {
            let path = sandbox.join("browser.sock");
            // A failure here (a home folder so long that the path cannot be a socket's, say)
            // costs only that browser; the others still work.
            if !running.sockets.contains(&path) && listen(app, &path, true, &running.stop).is_ok() {
                running.sockets.push(path);
            }
        }
        Ok(())
    }

    pub fn stop(app: &AppHandle) {
        let server = app.state::<Server>();
        server.answer_pairing(false);
        let Some(running) = locked(&server.running).take() else { return };
        running.stop.store(true, Ordering::SeqCst);
        for path in running.sockets {
            // Wakes the accept loop so that it ends.
            let _ = UnixStream::connect(&path);
            let _ = std::fs::remove_file(&path);
        }
    }
}

#[cfg(target_os = "linux")]
pub use server::{Server, start, stop, unlocked};

// ---------- telling browsers where the host is ----------

struct Target {
    name: &'static str,
    firefox: bool,
    /// The browser's extensions page.
    page: &'static str,
    /// Where the extension is put for it to load.
    extension: PathBuf,
    /// Exists when the browser is installed.
    present: PathBuf,
    /// Where its host manifests go.
    manifests: PathBuf,
    /// For a browser in a Flatpak sandbox: the one folder of ours that it can see. It holds the
    /// relay and the socket.
    sandbox: Option<PathBuf>,
}

const CHROME: &str = "chrome://extensions";
const BRAVE: &str = "brave://extensions";
const EDGE: &str = "edge://extensions";

/// Name, application ID, the browser's folder under `config` and its extensions page.
const FLATPAKS: [(&str, &str, &str, &str); 4] = [
    ("Chromium (Flatpak)", "org.chromium.Chromium", "chromium", CHROME),
    ("Chrome (Flatpak)", "com.google.Chrome", "google-chrome", CHROME),
    ("Brave (Flatpak)", "com.brave.Browser", "BraveSoftware/Brave-Browser", BRAVE),
    ("Edge (Flatpak)", "com.microsoft.Edge", "microsoft-edge", EDGE),
];

/// `data` is the app's own data folder: browsers outside a sandbox load the extension from there.
fn browsers(config: &Path, home: &Path, data: &Path) -> Vec<Target> {
    let native = |name, folder: &str, page| Target {
        name,
        firefox: false,
        page,
        extension: data.join("extension"),
        present: config.join(folder),
        manifests: config.join(folder).join("NativeMessagingHosts"),
        sandbox: None,
    };
    let flatpak = |(name, id, folder, page): (&'static str, &str, &str, &'static str)| {
        let app = home.join(".var/app").join(id);
        let config = app.join("config").join(folder);
        let sandbox = app.join("data/simple-vault");
        Target {
            name,
            firefox: false,
            page,
            extension: sandbox.join("extension"),
            present: config.clone(),
            manifests: config.join("NativeMessagingHosts"),
            sandbox: Some(sandbox),
        }
    };
    let mut all = vec![
        native("Chromium", "chromium", CHROME),
        native("Chrome", "google-chrome", CHROME),
        native("Brave", "BraveSoftware/Brave-Browser", BRAVE),
        native("Brave Beta", "BraveSoftware/Brave-Browser-Beta", BRAVE),
        native("Brave Nightly", "BraveSoftware/Brave-Browser-Nightly", BRAVE),
        native("Edge", "microsoft-edge", EDGE),
        Target {
            name: "Firefox",
            firefox: true,
            page: "about:debugging#/runtime/this-firefox",
            extension: data.join("extension"),
            present: home.join(".mozilla"),
            manifests: home.join(".mozilla/native-messaging-hosts"),
            sandbox: None,
        },
    ];
    all.extend(FLATPAKS.map(flatpak));
    all
}

/// The folders of sandboxed browsers that are installed.
fn sandboxes(home: &Path) -> Vec<PathBuf> {
    browsers(Path::new(""), home, Path::new("")).into_iter().filter(|b| b.present.is_dir()).filter_map(|b| b.sandbox).collect()
}

/// Puts the relay where a sandboxed browser can run it, and returns where. Replaced by renaming,
/// because a browser may be running the old one.
#[cfg(unix)]
fn install_relay(sandbox: &Path) -> io::Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let relay = sandbox.join("relay");
    if std::fs::read(&relay).is_ok_and(|current| current == RELAY) {
        return Ok(relay);
    }
    simple_vault_core::paths::private_dir(sandbox)?;
    let temporary = sandbox.join("relay.new");
    std::fs::write(&temporary, RELAY)?;
    std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o700))?;
    std::fs::rename(&temporary, &relay)?;
    Ok(relay)
}

#[cfg(not(unix))]
fn install_relay(_: &Path) -> io::Result<PathBuf> {
    Err(io::Error::other("not available here"))
}

/// Writes the extension's files, leaving those that are already current alone: a browser may
/// have it loaded.
fn install_extension(dir: &Path) -> io::Result<()> {
    simple_vault_core::paths::private_dir(dir)?;
    for (name, bytes) in EXTENSION {
        let path = dir.join(name);
        if !std::fs::read(&path).is_ok_and(|current| current == bytes) {
            std::fs::write(path, bytes)?;
        }
    }
    Ok(())
}

/// How to add the extension to one browser that was found.
#[derive(Serialize, Debug, PartialEq)]
pub struct Setup {
    pub name: &'static str,
    pub firefox: bool,
    pub page: &'static str,
    pub folder: PathBuf,
}

/// Writes the host manifest and the extension for every installed browser.
pub fn register(config: &Path, home: &Path, data: &Path, program: &Path) -> io::Result<Vec<Setup>> {
    let mut done = Vec::new();
    for browser in browsers(config, home, data) {
        if !browser.present.is_dir() {
            continue;
        }
        install_extension(&browser.extension)?;
        let path = match &browser.sandbox {
            Some(sandbox) => install_relay(sandbox)?,
            None => program.to_path_buf(),
        };
        let mut manifest = json!({ "name": HOST_NAME, "description": "Simple Vault", "path": path, "type": "stdio" });
        if browser.firefox {
            manifest["allowed_extensions"] = json!([FIREFOX_ID]);
        } else {
            manifest["allowed_origins"] = json!([CHROMIUM_ORIGIN]);
        }
        std::fs::create_dir_all(&browser.manifests)?;
        std::fs::write(browser.manifests.join(format!("{HOST_NAME}.json")), serde_json::to_vec_pretty(&manifest)?)?;
        done.push(Setup { name: browser.name, firefox: browser.firefox, page: browser.page, folder: browser.extension });
    }
    Ok(done)
}

pub fn unregister(config: &Path, home: &Path, data: &Path) {
    for browser in browsers(config, home, data) {
        let _ = std::fs::remove_file(browser.manifests.join(format!("{HOST_NAME}.json")));
        let _ = std::fs::remove_dir_all(&browser.extension);
        if let Some(sandbox) = browser.sandbox {
            let _ = std::fs::remove_file(sandbox.join("relay"));
            // Only if nothing else is in it.
            let _ = std::fs::remove_dir(sandbox);
        }
    }
}

/// What the settings page shows. The token fingerprint only names a pairing for removal.
#[derive(Serialize)]
pub struct Status {
    pub available: bool,
    pub enabled: bool,
    pub browsers: Vec<Setup>,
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
        let hooks = Hooks { approve: &|_, _| allow, changed: &|| {}, unlock: &|| {} };
        serde_json::from_slice(&answer(state, &serde_json::to_vec(&request).unwrap(), &hooks)).unwrap()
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

        let known = |user: &str, password: &str| json!({ "type": "known", "url": page, "username": user, "password": password });
        assert_eq!(ask(&state, ours, &token, known("me", "s3cret"), true), json!({ "status": "same" }));
        let changed = ask(&state, ours, &token, known("me", "new one"), true);
        assert_eq!((&changed["status"], &changed["id"], &changed["vault"]), (&json!("update"), &json!(id), &json!(vault_id)));
        let new = ask(&state, ours, &token, known("someone else", "x"), true);
        assert_eq!((&new["status"], &new["vaults"][0]["id"]), (&json!("new"), &json!(vault_id)));
        assert_eq!(ask(&state, ours, "", known("me", "s3cret"), true)["error"], "unpaired");
        let shown = std::cell::Cell::new(false);
        let hooks = Hooks { approve: &|_, _| false, changed: &|| {}, unlock: &|| shown.set(true) };
        let unlock = |token: &str| json!({ "type": "unlock", "origin": ours, "token": token }).to_string();
        answer(&state, unlock("").as_bytes(), &hooks);
        assert!(!shown.get(), "only a connected browser brings up the app");
        answer(&state, unlock(&token).as_bytes(), &hooks);
        assert!(shown.get());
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
    fn the_whole_extension_is_built_in() {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../extension");
        let mut on_disk: Vec<_> = std::fs::read_dir(folder).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        let mut built_in: Vec<_> = EXTENSION.iter().map(|(name, _)| name.to_string()).collect();
        on_disk.sort();
        built_in.sort();
        assert_eq!(on_disk, built_in);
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
        let data = tmp.path().join("data");
        let found = register(&config, &home, &data, Path::new("/opt/sv")).unwrap();
        assert_eq!(
            found.iter().map(|b| (b.name, b.page)).collect::<Vec<_>>(),
            [("Chromium", "chrome://extensions"), ("Firefox", "about:debugging#/runtime/this-firefox")]
        );
        assert_eq!(found[0].folder, data.join("extension"));
        let manifest = std::fs::read(data.join("extension/manifest.json")).unwrap();
        assert_eq!(manifest, EXTENSION[0].1, "the extension is there to load");
        let written = config.join("chromium/NativeMessagingHosts/dev.simplevault.browser.json");
        assert!(std::fs::read_to_string(&written).unwrap().contains(CHROMIUM_ORIGIN));
        assert!(!config.join("google-chrome").exists());
        unregister(&config, &home, &data);
        assert!(!written.exists());
        assert!(!data.join("extension").exists());
        let args = |a: &[&str]| a.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(caller(&args(&[CHROMIUM_ORIGIN])), Some(CHROMIUM_ORIGIN));
        assert_eq!(caller(&args(&["/x/dev.simplevault.browser.json", FIREFOX_ID])), Some(FIREFOX_ID));
        assert_eq!(caller(&args(&["--lock-all"])), None);
        assert_eq!(caller(&args(&["/home/me/file.svpack"])), None);
    }

    #[test]
    fn a_browser_in_a_flatpak_gets_the_relay_and_its_own_socket_folder() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let (config, home) = (tmp.path().join("config"), tmp.path().join("home"));
        let app = home.join(".var/app/com.brave.Browser");
        std::fs::create_dir_all(app.join("config/BraveSoftware/Brave-Browser")).unwrap();
        assert_eq!(sandboxes(&home), [app.join("data/simple-vault")]);
        let data = tmp.path().join("data");
        let found = register(&config, &home, &data, Path::new("/usr/bin/simple-vault")).unwrap();
        assert_eq!((found[0].name, found[0].page), ("Brave (Flatpak)", "brave://extensions"));
        assert_eq!(found[0].folder, app.join("data/simple-vault/extension"), "a folder the sandbox can read");
        assert!(found[0].folder.join("popup.js").is_file());
        assert!(!data.exists());
        let relay = app.join("data/simple-vault/relay");
        let manifest =
            std::fs::read_to_string(app.join("config/BraveSoftware/Brave-Browser/NativeMessagingHosts/dev.simplevault.browser.json"))
                .unwrap();
        assert!(manifest.contains(relay.to_str().unwrap()), "the sandbox cannot run the app itself");
        assert_eq!(std::fs::read(&relay).unwrap(), RELAY);
        assert_eq!(std::fs::metadata(&relay).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(!config.exists(), "nothing for browsers that are not there");
        unregister(&config, &home, &data);
        assert!(!relay.exists());
        assert!(!app.join("data/simple-vault").exists());
    }

    #[test]
    fn the_relay_speaks_the_apps_framing_over_the_socket_beside_it() {
        use std::os::unix::net::UnixListener;
        use std::process::{Command, Stdio};
        let tmp = tempfile::tempdir().unwrap();
        let relay = install_relay(tmp.path()).unwrap();
        let listener = UnixListener::bind(tmp.path().join("browser.sock")).unwrap();
        let app = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let origin = read_frame(&mut stream, MAX_ORIGIN).unwrap();
            let request = read_frame(&mut stream, MAX_REQUEST).unwrap();
            write_frame(&mut stream, br#"{"ok":true}"#).unwrap();
            (origin.to_vec(), request.to_vec())
        });
        let mut child = Command::new(relay).arg(CHROMIUM_ORIGIN).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        write_frame(&mut child.stdin.take().unwrap(), b"{}").unwrap();
        let mut output = child.stdout.take().unwrap();
        assert_eq!(read_frame(&mut output, MAX_ANSWER).unwrap().as_slice(), br#"{"ok":true}"#);
        assert_eq!(app.join().unwrap(), (CHROMIUM_ORIGIN.as_bytes().to_vec(), b"{}".to_vec()));
        // With no app listening it answers for it, as the browser would otherwise see nothing.
        drop(output);
        let _ = child.wait();
        std::fs::remove_file(tmp.path().join("browser.sock")).unwrap();
        let mut child = Command::new(tmp.path().join("relay")).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        write_frame(&mut child.stdin.take().unwrap(), b"{}").unwrap();
        let answer = read_frame(&mut child.stdout.take().unwrap(), MAX_ANSWER).unwrap();
        assert!(String::from_utf8_lossy(&answer).contains("not-running"));
        let _ = child.wait();
    }

    #[test]
    fn the_relay_hands_the_origin_over_as_a_frame_of_its_own() {
        let mut framed = Vec::new();
        write_frame(&mut framed, br#"{"type":"matches","url":"https://a/","origin":"chrome-extension://liar/"}"#).unwrap();
        let body = read_frame(&mut &framed[..], MAX_REQUEST).unwrap();
        let said: Value = serde_json::from_slice(&with_origin(&body, CHROMIUM_ORIGIN).unwrap()).unwrap();
        assert_eq!(said["origin"], CHROMIUM_ORIGIN, "the browser's word wins over the extension's");
        assert_eq!(said["type"], "matches");
        assert!(with_origin(b"[]", CHROMIUM_ORIGIN).is_err());
    }
}
