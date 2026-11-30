//! Where keys come from: `KLUE_TOKEN` first, then the OS keychain (macOS
//! Keychain, Windows Credential Manager, the Secret Service on Linux), then
//! `credentials.toml`, which is only written with `--insecure-storage`.

use std::{collections::BTreeMap, env, fmt, path::PathBuf};

use serde::{Deserialize, Serialize};

use super::{Host, config_dir, read_toml, remove_file, write_toml};
use crate::error::{Error, Result};

const KEYCHAIN_SERVICE: &str = "klue-cli";
pub const TOKEN_ENV: &str = "KLUE_TOKEN";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Env,
    Keychain,
    File,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Source::Env => "the KLUE_TOKEN environment variable",
            Source::Keychain => "the OS keychain",
            Source::File => "credentials.toml (--insecure-storage)",
        })
    }
}

pub struct Credential {
    pub key: String,
    pub source: Source,
}

/// `KLUE_TOKEN`, when it is set.
pub fn env_token() -> Option<String> {
    env::var(TOKEN_ENV)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// The key to use for `host`: `KLUE_TOKEN`, else the saved one.
pub fn load(host: &Host) -> Result<Option<Credential>> {
    if let Some(key) = env_token() {
        return Ok(Some(Credential {
            key,
            source: Source::Env,
        }));
    }
    load_saved(host)
}

/// The key `klue auth login` saved for `host`, whatever `KLUE_TOKEN` says.
pub fn load_saved(host: &Host) -> Result<Option<Credential>> {
    if let Some(key) = keychain_get(host) {
        return Ok(Some(Credential {
            key,
            source: Source::Keychain,
        }));
    }
    Ok(file_get(host)?.map(|key| Credential {
        key,
        source: Source::File,
    }))
}

/// Save the key for `host`: in the OS keychain, or with `insecure` in
/// credentials.toml. Clears the other place so only one copy exists.
pub fn save(host: &Host, key: &str, insecure: bool) -> Result<Source> {
    if insecure {
        file_set(host, Some(key))?;
        keychain_delete(host);
        return Ok(Source::File);
    }
    keychain_set(host, key).map_err(|err| {
        Error::msg(format!(
            "couldn't save the key in the OS keychain ({err}). Run `klue auth login --insecure-storage` to keep it in a private file instead, or use KLUE_TOKEN."
        ))
    })?;
    file_set(host, None)?;
    Ok(Source::Keychain)
}

/// Remove the saved key for `host` from both places.
pub fn forget(host: &Host) -> Result<()> {
    keychain_delete(host);
    file_set(host, None)
}

fn entry(host: &Host) -> keyring_core::Result<keyring::v1::Entry> {
    keyring::v1::Entry::new(KEYCHAIN_SERVICE, host.origin())
}

/// A missing entry and an unavailable keychain (a server without a Secret
/// Service, for example) both mean "nothing saved there".
fn keychain_get(host: &Host) -> Option<String> {
    entry(host).ok()?.get_password().ok()
}

fn keychain_set(host: &Host, key: &str) -> keyring_core::Result<()> {
    entry(host)?.set_password(key)
}

fn keychain_delete(host: &Host) {
    if let Ok(entry) = entry(host) {
        let _ = entry.delete_credential();
    }
}

#[derive(Default, Serialize, Deserialize)]
struct CredentialsFile {
    #[serde(default)]
    hosts: BTreeMap<String, SavedKey>,
}

#[derive(Serialize, Deserialize)]
struct SavedKey {
    key: String,
}

fn file_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("credentials.toml"))
}

fn file_get(host: &Host) -> Result<Option<String>> {
    let file: CredentialsFile = read_toml(&file_path()?)?;
    Ok(file.hosts.get(host.origin()).map(|saved| saved.key.clone()))
}

fn file_set(host: &Host, key: Option<&str>) -> Result<()> {
    let path = file_path()?;
    let mut file: CredentialsFile = read_toml(&path)?;
    match key {
        Some(key) => {
            file.hosts.insert(
                host.origin().to_owned(),
                SavedKey {
                    key: key.to_owned(),
                },
            );
        }
        None => {
            if file.hosts.remove(host.origin()).is_none() {
                return Ok(());
            }
        }
    }
    if file.hosts.is_empty() {
        remove_file(&path)
    } else {
        write_toml(&path, &file, true)
    }
}
