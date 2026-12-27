//! The desktop end of the browser extension. The browser starts this program as a "native
//! messaging host" ([`host`]), which relays to the running app over a socket only this user can
//! reach. The app answers a short list of requests, each from a paired extension, and gives out
//! a secret only for the web address it was saved for.
//!
//! Off until turned on in Settings.

use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use simple_vault_core::config::{Config, Pairing, VaultRef};
use simple_vault_core::generate::{Recipe, generate};
use simple_vault_core::paths::AppPaths;
use simple_vault_core::{Uuid, Zeroizing, crypto, now, web};
use simple_vault_shell::{CmdError, CmdResult};
// The same sockets on Windows. One is a file, so the folder it is in decides who can reach it.
#[cfg(windows)]
use uds_windows::{UnixListener, UnixStream};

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
#[cfg(unix)]
const RELAY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/relay"));
/// The extension, written where each browser can load it unpacked, so it needs no download and
/// stays in step with the app.
pub const EXTENSION: [(&str, &[u8]); 9] = [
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
    let own = config.browser.firefox_id.as_deref();
    if message.origin != CHROMIUM_ORIGIN && message.origin != FIREFOX_ID && own != Some(&message.origin) {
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
    // Linux only: elsewhere a browser and the app need not agree on such a variable.
    let shared = cfg!(target_os = "linux") && !isolated;
    match std::env::var_os("XDG_RUNTIME_DIR").filter(|d| shared && Path::new(d).is_absolute()) {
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
pub fn host(paths: &AppPaths, origin: &str) {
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

// ---------- the app's side of the socket ----------

mod server {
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
        #[cfg(unix)]
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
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
            let ours = sandbox.join(OURS);
            let path = ours.join("browser.sock");
            // A failure here (a home folder so long that the path cannot be a socket's, say)
            // costs only that browser; the others still work.
            // ponytail: `listen` goes by path, so a browser that swaps the folder at the right moment can
            // get another one made owner-only, or a `browser.sock` in it replaced; no more than that.
            if !running.sockets.contains(&path) && folder(Some(&sandbox), &ours).is_ok() && listen(app, &path, true, &running.stop).is_ok()
            {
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
    /// Where its host manifest goes.
    manifests: PathBuf,
    /// On Windows, the registry keys under which it looks for the manifest. Elsewhere none: it
    /// reads the folder itself.
    keys: &'static [&'static str],
    /// For a browser in a Flatpak sandbox: its own folder, which it can change as it likes.
    sandbox: Option<PathBuf>,
}

/// In a sandboxed browser's folder, the one that is ours. It holds the relay, the socket and the
/// extension.
const OURS: &str = "data/simple-vault";

/// The folders browsers are looked for in.
pub struct Folders {
    /// `~/.config`, `~/Library/Application Support` or `%APPDATA%`.
    pub config: PathBuf,
    /// `%LOCALAPPDATA%`, where Chromium-family browsers keep their profiles on Windows.
    pub local: PathBuf,
    pub home: PathBuf,
    /// The app's own data folder: browsers outside a sandbox load the extension from there.
    pub data: PathBuf,
}

const CHROME: &str = "chrome://extensions";
const BRAVE: &str = "brave://extensions";
const EDGE: &str = "edge://extensions";
const FIREFOX: &str = "about:addons";

const CHROME_KEY: &str = r"HKCU\Software\Google\Chrome\NativeMessagingHosts";
const CHROMIUM_KEY: &str = r"HKCU\Software\Chromium\NativeMessagingHosts";
/// Brave has been known to read Chrome's key instead of its own, so it gets both.
const BRAVE_KEYS: &[&str] = &[r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts", CHROME_KEY];
const EDGE_KEY: &str = r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts";
const MOZILLA_KEY: &str = r"HKCU\Software\Mozilla\NativeMessagingHosts";

/// Name, extensions page, registry keys, and the browser's folder on Linux, macOS and Windows.
type Chromium = (&'static str, &'static str, &'static [&'static str], &'static str, &'static str, &'static str);

#[rustfmt::skip]
const CHROMIUMS: [Chromium; 6] = [
    ("Chromium", CHROME, &[CHROMIUM_KEY], "chromium", "Chromium", "Chromium"),
    ("Chrome", CHROME, &[CHROME_KEY], "google-chrome", "Google/Chrome", "Google/Chrome"),
    ("Brave", BRAVE, BRAVE_KEYS, "BraveSoftware/Brave-Browser", "BraveSoftware/Brave-Browser", "BraveSoftware/Brave-Browser"),
    ("Brave Beta", BRAVE, BRAVE_KEYS, "BraveSoftware/Brave-Browser-Beta", "BraveSoftware/Brave-Browser-Beta", "BraveSoftware/Brave-Browser-Beta"),
    ("Brave Nightly", BRAVE, BRAVE_KEYS, "BraveSoftware/Brave-Browser-Nightly", "BraveSoftware/Brave-Browser-Nightly", "BraveSoftware/Brave-Browser-Nightly"),
    ("Edge", EDGE, &[EDGE_KEY], "microsoft-edge", "Microsoft Edge", "Microsoft/Edge"),
];

/// Name, application ID, the browser's folder under `config` and its extensions page.
const FLATPAKS: [(&str, &str, &str, &str); 4] = [
    ("Chromium (Flatpak)", "org.chromium.Chromium", "chromium", CHROME),
    ("Chrome (Flatpak)", "com.google.Chrome", "google-chrome", CHROME),
    ("Brave (Flatpak)", "com.brave.Browser", "BraveSoftware/Brave-Browser", BRAVE),
    ("Edge (Flatpak)", "com.microsoft.Edge", "microsoft-edge", EDGE),
];

/// Every place a browser can be on `os`, installed or not.
fn browsers(os: &str, folders: &Folders) -> Vec<Target> {
    let Folders { config, local, home, data } = folders;
    let native = |name, firefox, page, present: PathBuf, manifests, keys| Target {
        name,
        firefox,
        page,
        extension: data.join("extension"),
        present,
        manifests,
        keys,
        sandbox: None,
    };
    // Windows finds manifests through the registry, so they can stay in our own folder.
    let ours = |family: &str| data.join("hosts").join(family);
    let mut all: Vec<Target> = CHROMIUMS
        .into_iter()
        .map(|(name, page, keys, linux, macos, windows)| {
            if os == "windows" {
                native(name, false, page, local.join(windows).join("User Data"), ours("chromium"), keys)
            } else {
                let folder = config.join(if os == "macos" { macos } else { linux });
                native(name, false, page, folder.clone(), folder.join("NativeMessagingHosts"), &[])
            }
        })
        .collect();
    all.push(match os {
        "windows" => native("Firefox", true, FIREFOX, config.join("Mozilla/Firefox"), ours("firefox"), &[MOZILLA_KEY]),
        "macos" => native("Firefox", true, FIREFOX, config.join("Firefox"), config.join("Mozilla/NativeMessagingHosts"), &[]),
        _ => {
            // Newer versions keep profiles under `~/.config`, and Snap in its own folder, but all
            // of them find hosts under `~/.mozilla`.
            let present = [home.join(".mozilla"), config.join("mozilla/firefox"), home.join("snap/firefox")];
            let present = present.iter().find(|p| p.is_dir()).unwrap_or(&present[0]).clone();
            native("Firefox", true, FIREFOX, present, home.join(".mozilla/native-messaging-hosts"), &[])
        }
    });
    if os != "linux" {
        return all;
    }
    let sandboxed = |name, firefox, page, app: &str, present: &str, manifests: &str| {
        let app = home.join(".var/app").join(app);
        Target {
            name,
            firefox,
            page,
            extension: app.join(OURS).join("extension"),
            present: app.join(present),
            manifests: app.join(manifests),
            keys: &[],
            sandbox: Some(app),
        }
    };
    all.extend(FLATPAKS.map(|(name, id, folder, page)| {
        let config = format!("config/{folder}");
        sandboxed(name, false, page, id, &config, &format!("{config}/NativeMessagingHosts"))
    }));
    all.push(sandboxed("Firefox (Flatpak)", true, FIREFOX, "org.mozilla.firefox", "", ".mozilla/native-messaging-hosts"));
    all
}

/// The folders of sandboxed browsers that are installed.
fn sandboxes(home: &Path) -> Vec<PathBuf> {
    let folders = Folders { config: PathBuf::new(), local: PathBuf::new(), home: home.to_path_buf(), data: PathBuf::new() };
    let all = browsers(std::env::consts::OS, &folders);
    all.into_iter().filter(|b| b.sandbox.is_some() && b.present.is_dir()).filter_map(|b| b.sandbox).collect()
}

/// Opens the folder `path`, made if need be. A sandboxed browser can put links anywhere in its own
/// folder (`sandbox`), and one that leads out of it is refused: writing through it would let the
/// browser change files the sandbox keeps from it, such as another browser's host manifest.
fn folder(sandbox: Option<&Path>, path: &Path) -> io::Result<Dir> {
    let Some(sandbox) = sandbox else {
        std::fs::create_dir_all(path)?;
        return Dir::open_ambient_dir(path, ambient_authority());
    };
    let inside = path.strip_prefix(sandbox).map_err(io::Error::other)?;
    let sandbox = Dir::open_ambient_dir(sandbox, ambient_authority())?;
    sandbox.create_dir_all(inside)?;
    sandbox.open_dir(inside)
}

/// Puts a file in `dir`. One that is already current is left alone, because a browser may have it
/// loaded; another is replaced by renaming, because a browser may be running it. Never writes to
/// what is there: that may be a link.
fn put(dir: &Dir, name: &str, bytes: &[u8], program: bool) -> io::Result<()> {
    // The size first: in a sandboxed browser's folder it can be anything.
    let like = dir.symlink_metadata(name).is_ok_and(|m| m.is_file() && m.len() == bytes.len() as u64);
    if like && dir.read(name)? == bytes {
        return Ok(());
    }
    let temporary = format!("{name}.new");
    let _ = dir.remove_file(&temporary);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if program {
        cap_std::fs::OpenOptionsExt::mode(&mut options, 0o700);
    }
    #[cfg(not(unix))]
    let _ = program;
    dir.open_with(&temporary, &options)?.write_all(bytes)?;
    dir.rename(&temporary, dir, name)
}

/// Puts the relay where a sandboxed browser can run it, and returns where.
#[cfg(unix)]
fn install_relay(sandbox: &Path) -> io::Result<PathBuf> {
    use cap_std::fs::PermissionsExt;
    let ours = sandbox.join(OURS);
    let dir = folder(Some(sandbox), &ours)?;
    dir.set_permissions(".", cap_std::fs::Permissions::from_mode(0o700))?;
    put(&dir, "relay", RELAY, true)?;
    Ok(ours.join("relay"))
}

#[cfg(not(unix))]
fn install_relay(_: &Path) -> io::Result<PathBuf> {
    Err(io::Error::other("not available here"))
}

/// Writes the extension, the relay if one is needed, and the host manifest for one browser.
fn install(browser: &Target, program: &Path, own: Option<&str>) -> io::Result<()> {
    let sandbox = browser.sandbox.as_deref();
    let path = match sandbox {
        Some(sandbox) => install_relay(sandbox)?,
        None => {
            simple_vault_core::paths::private_dir(&browser.extension)?;
            program.to_path_buf()
        }
    };
    let extension = folder(sandbox, &browser.extension)?;
    for (name, bytes) in EXTENSION {
        put(&extension, name, bytes, false)?;
    }
    let mut manifest = json!({ "name": HOST_NAME, "description": "Simple Vault", "path": path, "type": "stdio" });
    if browser.firefox {
        manifest["allowed_extensions"] = json!(std::iter::once(FIREFOX_ID).chain(own).collect::<Vec<_>>());
    } else {
        manifest["allowed_origins"] = json!([CHROMIUM_ORIGIN]);
    }
    put(&folder(sandbox, &browser.manifests)?, &format!("{HOST_NAME}.json"), &serde_json::to_vec_pretty(&manifest)?, false)
}

/// How to add the extension to one browser that was found.
#[derive(Serialize, Debug, PartialEq)]
pub struct Setup {
    pub name: &'static str,
    pub firefox: bool,
    pub page: &'static str,
    pub folder: PathBuf,
}

/// Points a registry key at a host manifest. Only Windows has browsers that need one.
#[cfg(windows)]
pub fn set_key(key: &str, manifest: &Path) -> io::Result<()> {
    let manifest = manifest.to_str().ok_or_else(|| io::Error::other("the folder's path is not valid text"))?;
    if !crate::integrate::reg(&["add", key, "/ve", "/d", manifest, "/f"])? {
        return Err(io::Error::other("the registry could not be changed"));
    }
    Ok(())
}

#[cfg(windows)]
pub fn delete_key(key: &str) {
    // It may well not be there.
    let _ = crate::integrate::reg(&["delete", key, "/f"]);
}

#[cfg(not(windows))]
pub fn set_key(_: &str, _: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(not(windows))]
pub fn delete_key(_: &str) {}

/// Writes the host manifest and the extension for every installed browser.
/// `own`: the ID of the person's own signed copy for Firefox, if they made one.
pub fn register(
    os: &str,
    folders: &Folders,
    program: &Path,
    own: Option<&str>,
    set_key: &dyn Fn(&str, &Path) -> io::Result<()>,
) -> io::Result<Vec<Setup>> {
    let mut done = Vec::new();
    for browser in browsers(os, folders) {
        if !browser.present.is_dir() {
            continue;
        }
        match install(&browser, program, own) {
            Ok(()) => {}
            // Whatever a sandboxed browser has done to its folder costs only that browser.
            Err(_) if browser.sandbox.is_some() => continue,
            Err(e) => return Err(e),
        }
        let written = browser.manifests.join(format!("{HOST_NAME}.json"));
        for key in browser.keys {
            set_key(&format!(r"{key}\{HOST_NAME}"), &written)?;
        }
        done.push(Setup { name: browser.name, firefox: browser.firefox, page: browser.page, folder: browser.extension });
    }
    Ok(done)
}

pub fn unregister(os: &str, folders: &Folders, delete_key: &dyn Fn(&str)) {
    for browser in browsers(os, folders) {
        for key in browser.keys {
            delete_key(&format!(r"{key}\{HOST_NAME}"));
        }
        let manifest = browser.manifests.join(format!("{HOST_NAME}.json"));
        let Some(sandbox) = &browser.sandbox else {
            let _ = std::fs::remove_file(manifest);
            let _ = std::fs::remove_dir_all(&browser.extension);
            continue;
        };
        // As in `folder`: nothing outside the sandbox is removed through a link.
        let Ok(dir) = Dir::open_ambient_dir(sandbox, ambient_authority()) else { continue };
        let inside = |path: &Path| path.strip_prefix(sandbox).map(Path::to_path_buf).unwrap_or_default();
        let _ = dir.remove_file(inside(&manifest));
        let _ = dir.remove_dir_all(inside(&browser.extension));
        let ours = Path::new(OURS);
        let _ = dir.remove_file(ours.join("relay"));
        // Only if nothing else is in it.
        let _ = dir.remove_dir(ours);
    }
}

/// What the settings page shows. The token fingerprint only names a pairing for removal.
#[derive(Serialize)]
pub struct Status {
    /// `linux`, `macos` or `windows`, for the setup steps.
    pub os: &'static str,
    pub available: bool,
    pub enabled: bool,
    pub browsers: Vec<Setup>,
    pub pairings: Vec<Pairing>,
}

#[cfg(test)]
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

        // A copy the person signed themselves is let in, once the app has had it signed.
        let mine = json!({ "type": "pair", "name": "Firefox", "code": "654321" });
        assert_eq!(ask(&state, "sv-me@simplevault.dev", "", mine.clone(), true)["error"], "unpaired");
        state
            .update_config(|c| {
                c.browser.firefox_id = Some("sv-me@simplevault.dev".into());
                Ok(())
            })
            .unwrap();
        assert!(ask(&state, "sv-me@simplevault.dev", "", mine, true)["token"].is_string());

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

    fn folders(root: &Path) -> Folders {
        Folders { config: root.join("config"), local: root.join("local"), home: root.join("home"), data: root.join("data") }
    }

    /// The registry is never touched here.
    fn no_keys(_: &str, _: &Path) -> io::Result<()> {
        Ok(())
    }

    #[test]
    fn manifests_go_only_where_a_browser_is() {
        let tmp = tempfile::tempdir().unwrap();
        let at = folders(tmp.path());
        let (config, data) = (at.config.clone(), at.data.clone());
        std::fs::create_dir_all(config.join("chromium")).unwrap();
        // A newer Firefox, which keeps its profiles there.
        std::fs::create_dir_all(config.join("mozilla/firefox")).unwrap();
        let found = register("linux", &at, Path::new("/opt/sv"), None, &no_keys).unwrap();
        assert_eq!(
            found.iter().map(|b| (b.name, b.page)).collect::<Vec<_>>(),
            [("Chromium", "chrome://extensions"), ("Firefox", "about:addons")]
        );
        assert!(at.home.join(".mozilla/native-messaging-hosts/dev.simplevault.browser.json").is_file());
        assert_eq!(found[0].folder, data.join("extension"));
        let manifest = std::fs::read(data.join("extension/manifest.json")).unwrap();
        assert_eq!(manifest, EXTENSION[0].1, "the extension is there to load");
        let written = config.join("chromium/NativeMessagingHosts/dev.simplevault.browser.json");
        assert!(std::fs::read_to_string(&written).unwrap().contains(CHROMIUM_ORIGIN));
        assert!(!config.join("google-chrome").exists());
        unregister("linux", &at, &|_| {});
        assert!(!written.exists());
        assert!(!data.join("extension").exists());
        let args = |a: &[&str]| a.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(caller(&args(&[CHROMIUM_ORIGIN])), Some(CHROMIUM_ORIGIN));
        assert_eq!(caller(&args(&["/x/dev.simplevault.browser.json", FIREFOX_ID])), Some(FIREFOX_ID));
        assert_eq!(caller(&args(&["--lock-all"])), None);
        assert_eq!(caller(&args(&["/home/me/file.svpack"])), None);
    }

    #[test]
    fn macos_browsers_read_their_folders_under_application_support() {
        let tmp = tempfile::tempdir().unwrap();
        let at = folders(tmp.path());
        for folder in ["Google/Chrome", "BraveSoftware/Brave-Browser", "Microsoft Edge", "Firefox"] {
            std::fs::create_dir_all(at.config.join(folder)).unwrap();
        }
        let found =
            register("macos", &at, Path::new("/Applications/Simple Vault.app/Contents/MacOS/simple-vault"), None, &no_keys).unwrap();
        assert_eq!(found.iter().map(|b| b.name).collect::<Vec<_>>(), ["Chrome", "Brave", "Edge", "Firefox"]);
        for folder in ["Google/Chrome", "BraveSoftware/Brave-Browser", "Microsoft Edge", "Mozilla"] {
            assert!(at.config.join(folder).join("NativeMessagingHosts/dev.simplevault.browser.json").is_file(), "{folder}");
        }
    }

    #[test]
    fn windows_browsers_are_pointed_at_manifests_by_the_registry() {
        let tmp = tempfile::tempdir().unwrap();
        let at = folders(tmp.path());
        std::fs::create_dir_all(at.local.join("BraveSoftware/Brave-Browser/User Data")).unwrap();
        std::fs::create_dir_all(at.config.join("Mozilla/Firefox")).unwrap();
        let keys = std::cell::RefCell::new(Vec::new());
        let set = |key: &str, manifest: &Path| {
            keys.borrow_mut().push((key.to_string(), std::fs::read_to_string(manifest)?));
            Ok(())
        };
        let found = register("windows", &at, Path::new(r"C:\Program Files\Simple Vault\simple-vault.exe"), None, &set).unwrap();
        assert_eq!(found.iter().map(|b| b.name).collect::<Vec<_>>(), ["Brave", "Firefox"]);
        let keys = keys.into_inner();
        let names: Vec<_> = keys.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(
            names,
            [
                r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\dev.simplevault.browser",
                r"HKCU\Software\Google\Chrome\NativeMessagingHosts\dev.simplevault.browser",
                r"HKCU\Software\Mozilla\NativeMessagingHosts\dev.simplevault.browser",
            ]
        );
        assert!(keys[0].1.contains(CHROMIUM_ORIGIN) && keys[2].1.contains(FIREFOX_ID));
        let removed = std::cell::RefCell::new(Vec::new());
        unregister("windows", &at, &|key| removed.borrow_mut().push(key.to_string()));
        assert!(names.iter().all(|key| removed.borrow().iter().any(|r| r == key)));
        assert!(!at.data.join("hosts/firefox/dev.simplevault.browser.json").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_browser_in_a_flatpak_gets_the_relay_and_its_own_socket_folder() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let at = folders(tmp.path());
        let (config, home, data) = (at.config.clone(), at.home.clone(), at.data.clone());
        let app = home.join(".var/app/com.brave.Browser");
        std::fs::create_dir_all(app.join("config/BraveSoftware/Brave-Browser")).unwrap();
        assert_eq!(sandboxes(&home), [app.as_path()]);
        let found = register("linux", &at, Path::new("/usr/bin/simple-vault"), None, &no_keys).unwrap();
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
        unregister("linux", &at, &|_| {});
        assert!(!relay.exists());
        assert!(!app.join("data/simple-vault").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_sandboxed_browser_cannot_send_our_files_elsewhere() {
        use std::os::unix::fs::symlink;
        let name = "dev.simplevault.browser.json";
        // What the browser puts a link in place of, and where the link leads.
        for (planted, target) in [
            (".mozilla/native-messaging-hosts", "home/.mozilla/native-messaging-hosts"),
            (".mozilla/native-messaging-hosts/dev.simplevault.browser.json", "home/precious"),
            ("data", "home/Documents"),
            ("data/simple-vault", "home/Documents/simple-vault"),
            ("data/simple-vault/extension", "home/Documents/simple-vault/extension"),
            ("data/simple-vault/extension/popup.js", "home/precious"),
            ("data/simple-vault/relay.new", "home/precious"),
            ("data/simple-vault/relay", "home/precious"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let at = folders(tmp.path());
            std::fs::create_dir_all(at.home.join(".mozilla")).unwrap();
            let kept = at.home.join("Documents/simple-vault/extension/mine");
            std::fs::create_dir_all(kept.parent().unwrap()).unwrap();
            std::fs::write(&kept, "mine").unwrap();
            std::fs::write(at.home.join("precious"), "mine").unwrap();
            let native = at.home.join(".mozilla/native-messaging-hosts").join(name);
            std::fs::create_dir_all(native.parent().unwrap()).unwrap();

            let link = at.home.join(".var/app/org.mozilla.firefox").join(planted);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            symlink(tmp.path().join(target), &link).unwrap();

            let found = register("linux", &at, Path::new("/usr/bin/simple-vault"), None, &no_keys).unwrap();
            assert_eq!(found[0].name, "Firefox", "{planted}: the other browsers still work");
            // A link in place of a file is replaced; one in place of a folder costs that browser its place.
            assert_eq!(found.len(), if target == "home/precious" { 2 } else { 1 }, "{planted}");
            let manifest = std::fs::read_to_string(&native).unwrap();
            assert!(manifest.contains("/usr/bin/simple-vault") && !manifest.contains("relay"), "{planted}: {manifest}");
            unregister("linux", &at, &|_| {});
            assert_eq!(std::fs::read_to_string(&kept).unwrap(), "mine", "{planted}");
            assert_eq!(std::fs::read_dir(kept.parent().unwrap()).unwrap().count(), 1, "{planted}");
            assert_eq!(std::fs::read_dir(at.home.join("Documents/simple-vault")).unwrap().count(), 1, "{planted}");
            assert_eq!(std::fs::read_to_string(at.home.join("precious")).unwrap(), "mine", "{planted}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_relay_speaks_the_apps_framing_over_the_socket_beside_it() {
        use std::process::{Command, Stdio};
        let tmp = tempfile::tempdir().unwrap();
        let relay = install_relay(tmp.path()).unwrap();
        let socket = tmp.path().join(OURS).join("browser.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let app = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let origin = read_frame(&mut stream, MAX_ORIGIN).unwrap();
            let request = read_frame(&mut stream, MAX_REQUEST).unwrap();
            write_frame(&mut stream, br#"{"ok":true}"#).unwrap();
            (origin.to_vec(), request.to_vec())
        });
        let mut child = Command::new(&relay).arg(CHROMIUM_ORIGIN).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        write_frame(&mut child.stdin.take().unwrap(), b"{}").unwrap();
        let mut output = child.stdout.take().unwrap();
        assert_eq!(read_frame(&mut output, MAX_ANSWER).unwrap().as_slice(), br#"{"ok":true}"#);
        assert_eq!(app.join().unwrap(), (CHROMIUM_ORIGIN.as_bytes().to_vec(), b"{}".to_vec()));
        drop(output);
        let _ = child.wait();
        // Firefox names the manifest first and the extension second.
        std::fs::remove_file(&socket).unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        let app = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let origin = read_frame(&mut stream, MAX_ORIGIN).unwrap();
            read_frame(&mut stream, MAX_REQUEST).unwrap();
            write_frame(&mut stream, b"{}").unwrap();
            origin.to_vec()
        });
        let mut child = Command::new(&relay)
            .args(["/x/dev.simplevault.browser.json", FIREFOX_ID])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        write_frame(&mut child.stdin.take().unwrap(), b"{}").unwrap();
        let mut output = child.stdout.take().unwrap();
        read_frame(&mut output, MAX_ANSWER).unwrap();
        assert_eq!(app.join().unwrap(), FIREFOX_ID.as_bytes());
        // With no app listening it answers for it, as the browser would otherwise see nothing.
        drop(output);
        let _ = child.wait();
        std::fs::remove_file(&socket).unwrap();
        let mut child = Command::new(&relay).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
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
