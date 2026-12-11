//! The only outbound requests the app itself makes, all from the backend: update information
//! (and later, only when switched on, breach checks and sync). The window has no network access.

use std::time::Duration;

use simple_vault_shell::{CmdError, CmdResult};

/// Fetches a small document over HTTPS.
pub fn get(url: &str, limit: u64) -> CmdResult<Vec<u8>> {
    // Plain HTTP is accepted only for the update rehearsal's local server.
    let local = cfg!(debug_assertions) || option_env!("SIMPLE_VAULT_UPDATE_BASE").is_some();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .https_only(!(local && url.starts_with("http://127.0.0.1:")))
        .user_agent("simple-vault")
        .build()
        .into();
    let failed = |e: ureq::Error| CmdError::new("network", e.to_string());
    agent.get(url).call().map_err(failed)?.body_mut().with_config().limit(limit).read_to_vec().map_err(failed)
}
