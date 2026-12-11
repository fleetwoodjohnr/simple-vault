//! `simple-vault-cli`. Passwords are read from a hidden prompt, or from standard input when
//! `--password-stdin` is given: never from arguments or the environment.

mod session;

use std::io::{BufRead, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::json;
use simple_vault_core::config::Config;
use simple_vault_core::crypto::{Factors, Key, Profile, SlotKind, read_keyfile};
use simple_vault_core::generate::{Recipe, generate};
use simple_vault_core::package::{self, Compression, Kind, Package};
use simple_vault_core::paths::AppPaths;
use simple_vault_core::vault::{CreateOptions, Vault, no_progress};
use simple_vault_core::{Error, Result, Zeroizing, backup, now, update};

#[derive(Parser)]
#[command(name = "simple-vault-cli", version, about = "Simple Vault from the command line")]
struct Cli {
    /// Read passwords from standard input, one per line, instead of prompting.
    #[arg(long, global = true)]
    password_stdin: bool,
    /// Machine-readable output, where a command reports information.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Do,
}

#[derive(Clone, Copy, ValueEnum)]
enum Level {
    Performance,
    Balanced,
    Strong,
    Maximum,
}

impl Level {
    fn profile(self) -> Profile {
        match self {
            Level::Performance => Profile::Performance,
            Level::Balanced => Profile::Balanced,
            Level::Strong => Profile::Strong,
            Level::Maximum => Profile::Maximum,
        }
    }
}

#[derive(Args)]
struct Keyfile {
    /// Keyfile needed together with the password.
    #[arg(long, value_name = "FILE")]
    keyfile: Option<PathBuf>,
}

impl Keyfile {
    fn read(&self) -> Result<Option<Key>> {
        self.keyfile.as_ref().map(|p| Ok(read_keyfile(std::fs::File::open(p)?)?)).transpose()
    }
}

#[derive(Args)]
struct Pack {
    /// Files and folders to encrypt.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Package to write (default: named after the first input).
    #[arg(short, long)]
    output: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "strong")]
    profile: Level,
    /// Compress before encrypting (reveals a little about the contents through the size).
    #[arg(long)]
    compress: bool,
    /// Split into volumes of this many MiB.
    #[arg(long, value_name = "MIB")]
    volume: Option<u64>,
    #[command(flatten)]
    keyfile: Keyfile,
}

#[derive(Subcommand)]
enum Do {
    /// List the vaults this computer knows.
    ListVaults,
    /// Create a vault in a new or empty folder.
    Create {
        folder: PathBuf,
        #[arg(long, value_enum, default_value = "strong")]
        profile: Level,
        #[command(flatten)]
        keyfile: Keyfile,
    },
    /// Open a vault in an interactive session; keys are dropped when it ends.
    Unlock {
        /// Vault name, ID or folder.
        vault: String,
        #[command(flatten)]
        keyfile: Keyfile,
    },
    /// Lock a vault in the running desktop app.
    Lock { vault: String },
    /// Lock every vault in the running desktop app.
    LockAll,
    /// Encrypt one file into a `.svfile`.
    Encrypt(Pack),
    /// Encrypt files and folders into a `.svpack`.
    Package(Pack),
    /// Decrypt a package into a folder.
    Decrypt {
        package: PathBuf,
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
        #[command(flatten)]
        keyfile: Keyfile,
    },
    /// Check a package or backup by decrypting all of it, without writing anything.
    Verify {
        path: PathBuf,
        #[command(flatten)]
        keyfile: Keyfile,
    },
    /// Write a full encrypted backup of a vault.
    Backup {
        vault: String,
        #[arg(short, long)]
        output: PathBuf,
        #[command(flatten)]
        keyfile: Keyfile,
    },
    /// Restore a backup into a new folder.
    Restore {
        backup: PathBuf,
        folder: PathBuf,
        #[command(flatten)]
        keyfile: Keyfile,
    },
    /// Make a random password or passphrase.
    GeneratePassword {
        #[arg(short, long, default_value_t = 20)]
        length: usize,
        /// Make a passphrase of this many words instead.
        #[arg(short, long)]
        words: Option<usize>,
        #[arg(long)]
        no_symbols: bool,
    },
    /// Ask GitHub whether a newer signed release exists.
    CheckUpdates,
}

struct Passwords {
    stdin: bool,
}

impl Passwords {
    fn read(&self, prompt: &str) -> Result<Zeroizing<String>> {
        let text = if self.stdin {
            let mut line = Zeroizing::new(String::new());
            if std::io::stdin().lock().read_line(&mut line)? == 0 {
                return Err(Error::invalid("no password on standard input"));
            }
            Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string())
        } else {
            if !std::io::stdin().is_terminal() {
                return Err(Error::invalid("there is no terminal to ask for the password; use --password-stdin"));
            }
            Zeroizing::new(rpassword::prompt_password(format!("{prompt}: "))?)
        };
        if text.is_empty() {
            return Err(Error::invalid("the password is empty"));
        }
        Ok(text)
    }

    fn new_password(&self) -> Result<Zeroizing<String>> {
        let first = self.read("New password")?;
        if first.chars().count() < 8 {
            return Err(Error::invalid("use at least 8 characters"));
        }
        if !self.stdin && *self.read("Repeat it")? != *first {
            return Err(Error::invalid("the passwords do not match"));
        }
        Ok(first)
    }
}

struct App {
    paths: AppPaths,
    config: Config,
}

impl App {
    fn load() -> Result<App> {
        let paths = AppPaths::from_env()?;
        let config = Config::load(&paths)?;
        Ok(App { paths, config })
    }

    /// A vault by ID, unique name or folder: its folder and, when listed, its ID.
    fn find(&self, which: &str) -> Result<(PathBuf, Option<String>)> {
        let by_name: Vec<_> = self.config.vaults.iter().filter(|v| v.id == which || v.name().eq_ignore_ascii_case(which)).collect();
        match by_name.as_slice() {
            [one] => Ok((one.path.clone(), Some(one.id.clone()))),
            [] if Path::new(which).is_dir() => {
                let path = std::fs::canonicalize(which)?;
                let id = self.config.vaults.iter().find(|v| v.path == path).map(|v| v.id.clone());
                Ok((path, id))
            }
            [] => Err(Error::NotFound("that vault")),
            _ => Err(Error::invalid("several vaults have that name; use the ID from list-vaults")),
        }
    }

    /// Opens a vault, slowing repeated wrong passwords the same way the desktop app does.
    fn open(&mut self, which: &str, keyfile: &Keyfile, passwords: &Passwords) -> Result<(Vault, Zeroizing<String>)> {
        let (path, id) = self.find(which)?;
        let id = id.unwrap_or_else(|| path.display().to_string());
        let wait = self.config.throttle_seconds(&id, now());
        if wait > 0 {
            return Err(Error::invalid(format!("too many attempts: wait {wait} seconds")));
        }
        let key = keyfile.read()?;
        let password = passwords.read("Master password")?;
        let factors = Factors::password(password.as_bytes()).with_keyfile(key.as_ref());
        match Vault::unlock(&path, SlotKind::Password, &factors, &self.config.device) {
            Ok(vault) => Ok((vault, password)),
            Err(e) => {
                if e.code() == "auth" {
                    self.config.record_failure(&id);
                    self.config.save(&self.paths)?;
                }
                Err(e)
            }
        }
    }
}

/// Tells the running desktop app to lock. It does nothing if the app is not running.
fn signal_lock(argument: &str) -> Result<()> {
    let name = format!("simple-vault{}", std::env::consts::EXE_SUFFIX);
    let beside = std::env::current_exe()?.with_file_name(&name);
    let program = if beside.is_file() { beside } else { PathBuf::from(name) };
    let status = Command::new(&program)
        .arg(argument)
        .status()
        .map_err(|_| Error::invalid("the Simple Vault desktop app was not found next to this program or on PATH"))?;
    if status.success() { Ok(()) } else { Err(Error::invalid("the desktop app could not be asked to lock")) }
}

fn make_package(pack: Pack, single: bool, passwords: &Passwords) -> Result<()> {
    if single && (pack.paths.len() != 1 || !pack.paths[0].is_file()) {
        return Err(Error::invalid("encrypt takes one file; use package for folders or several files"));
    }
    let extension = if single { "svfile" } else { "svpack" };
    let mut output = match pack.output {
        Some(o) => o,
        None => PathBuf::from(pack.paths[0].file_name().ok_or_else(|| Error::invalid("name the output with -o"))?),
    };
    if output.extension().is_none_or(|e| e != extension) {
        let mut name = output.into_os_string();
        name.push(format!(".{extension}"));
        output = name.into();
    }
    if output.exists() {
        return Err(Error::invalid(format!("{} already exists", output.display())));
    }
    let key = pack.keyfile.read()?;
    let password = passwords.new_password()?;
    let (sources, skipped) = package::sources_from_disk(&pack.paths)?;
    let profile = pack.profile.profile();
    let options = package::Options {
        password: password.as_bytes(),
        keyfile: key.as_ref(),
        cipher: profile.cipher(),
        kdf: profile.kdf(),
        compression: if pack.compress { Compression::Zstd } else { Compression::None },
        kind: if single { Kind::File } else { Kind::Pack },
        volume_size: pack.volume.filter(|m| *m > 0).map(|m| m.saturating_mul(1 << 20)),
    };
    package::create(&output, &sources, &options, &mut no_progress())?;
    for path in skipped {
        eprintln!("skipped (link or special file): {path}");
    }
    println!("{}", output.display());
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    let passwords = Passwords { stdin: cli.password_stdin };
    match cli.command {
        Do::ListVaults => {
            let app = App::load()?;
            if cli.json {
                let list: Vec<_> = app
                    .config
                    .vaults
                    .iter()
                    .map(|v| json!({"id": v.id, "name": v.name(), "path": v.path, "available": v.available()}))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                for v in &app.config.vaults {
                    println!("{}  {}  {}{}", v.id, v.name(), v.path.display(), if v.available() { "" } else { "  (not found)" });
                }
            }
        }
        Do::Create { folder, profile, keyfile } => {
            let mut app = App::load()?;
            let key = keyfile.read()?;
            let password = passwords.new_password()?;
            let profile = profile.profile();
            let options = CreateOptions { cipher: profile.cipher(), kdf: profile.kdf(), keyfile: key.as_ref(), recovery: true };
            let (vault, recovery) = Vault::create(&folder, password.as_bytes(), &options, &app.config.device)?;
            drop(vault);
            app.config.add(&folder)?;
            app.config.save(&app.paths)?;
            println!("Created {}", folder.display());
            if let Some(code) = recovery {
                println!("\nRecovery key (write it down; it is not shown again):\n\n    {}\n", code.as_str());
            }
            eprintln!("If the desktop app is open, add the vault there with Vaults, Open a vault.");
        }
        Do::Unlock { vault, keyfile } => {
            let mut app = App::load()?;
            let (vault, password) = app.open(&vault, &keyfile, &passwords)?;
            session::run(vault, &keyfile.read()?, password, &passwords)?;
        }
        Do::Lock { vault } => {
            let app = App::load()?;
            let id = app.find(&vault)?.1.ok_or(Error::NotFound("that vault in the desktop app's list"))?;
            signal_lock(&format!("--lock={id}"))?;
        }
        Do::LockAll => signal_lock("--lock-all")?,
        Do::Encrypt(pack) => make_package(pack, true, &passwords)?,
        Do::Package(pack) => make_package(pack, false, &passwords)?,
        Do::Decrypt { package, output, keyfile } => {
            let key = keyfile.read()?;
            let password = passwords.read("Package password")?;
            let mut package = Package::open(&package, password.as_bytes(), key.as_ref())?;
            std::fs::create_dir_all(&output)?;
            let count = package.extract(None, &output, &mut no_progress())?;
            println!("Extracted {count} files into {}", output.display());
        }
        Do::Verify { path, keyfile } => {
            let key = keyfile.read()?;
            let password = passwords.read("Password")?;
            let (what, detail) = if backup::peek(&path).is_ok() {
                let factors = Factors::password(password.as_bytes()).with_keyfile(key.as_ref());
                backup::inspect(&path, SlotKind::Password, &factors, true, &mut no_progress())?;
                ("backup", None)
            } else {
                let mut package = Package::open(&path, password.as_bytes(), key.as_ref())?;
                ("package", Some(package.verify(&mut no_progress())?))
            };
            if cli.json {
                println!("{}", json!({"kind": what, "intact": true, "bytes": detail}));
            } else {
                println!("The {what} is intact.");
            }
        }
        Do::Backup { vault, output, keyfile } => {
            if output.exists() {
                return Err(Error::invalid(format!("{} already exists", output.display())));
            }
            let mut app = App::load()?;
            let (mut vault, _) = app.open(&vault, &keyfile, &passwords)?;
            backup::full(&mut vault, &output, &mut no_progress())?;
            println!("{}", output.display());
        }
        Do::Restore { backup: source, folder, keyfile } => {
            let key = keyfile.read()?;
            let password = passwords.read("Backup password")?;
            let factors = Factors::password(password.as_bytes()).with_keyfile(key.as_ref());
            backup::restore(&source, SlotKind::Password, &factors, &folder, &mut no_progress())?;
            println!("Restored into {}", folder.display());
        }
        Do::GeneratePassword { length, words, no_symbols } => {
            let recipe = match words {
                Some(words) => Recipe::Passphrase { words, separator: "-".into(), capitalize: false, number: false },
                None => Recipe::Password {
                    length,
                    lower: true,
                    upper: true,
                    digits: true,
                    symbols: !no_symbols,
                    custom: String::new(),
                    exclude: String::new(),
                    avoid_ambiguous: false,
                },
            };
            let made = generate(&recipe)?;
            if cli.json {
                println!("{}", json!({"password": made.value.as_str(), "bits": made.bits}));
            } else {
                println!("{}", made.value.as_str());
            }
        }
        Do::CheckUpdates => check_updates(cli.json)?,
    }
    Ok(())
}

fn check_updates(as_json: bool) -> Result<()> {
    let app = App::load()?;
    let channel = app.config.prefs.update_channel.clone();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .https_only(true)
        .user_agent("simple-vault")
        .build()
        .into();
    let base = update::feed(&channel);
    let get = |name: &str, limit: u64| -> Result<Vec<u8>> {
        let failed = |e: ureq::Error| Error::invalid(format!("could not reach the release server: {e}"));
        agent.get(format!("{base}/{name}")).call().map_err(failed)?.body_mut().with_config().limit(limit).read_to_vec().map_err(failed)
    };
    let meta = get("release-meta.json", 64 << 10)?;
    let signature = get("release-meta.json.sig", 4 << 10)?;
    let signature = String::from_utf8_lossy(&signature);
    let (meta, _) = update::verify(&meta, signature.trim(), &update::KEYS)?;
    let seen = app.config.update_seen.get(&channel).copied().unwrap_or(0);
    let offer = update::evaluate(&meta, env!("CARGO_PKG_VERSION"), &channel, seen, now() / 1000)?;
    if as_json {
        println!("{}", json!({"current": env!("CARGO_PKG_VERSION"), "newer": offer.version, "stale": offer.stale}));
    } else if let Some(version) = offer.version {
        println!("Version {version} is available. Update from the desktop app or the releases page.");
    } else if offer.stale {
        println!("The release information has expired, so it cannot be confirmed that this is the newest version.");
    } else {
        println!("Simple Vault {} is up to date.", env!("CARGO_PKG_VERSION"));
    }
    Ok(())
}

fn main() -> ExitCode {
    #[cfg(not(debug_assertions))]
    simple_vault_platform::harden_process();
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("simple-vault-cli: {e}");
            ExitCode::FAILURE
        }
    }
}
