//! Settings, which KLUE to talk to, and where keys are kept.
//!
//! Files live in the config folder: `KLUE_CONFIG_DIR`, else
//! `$XDG_CONFIG_HOME/klue` or `~/.config/klue` on Linux and macOS, and
//! `%APPDATA%\klue` on Windows.
//! - `config.toml`: settings (`host`).
//! - `hosts.toml`: who you signed in as on each host. No secrets.
//! - `credentials.toml`: keys saved with `--insecure-storage` (mode 0600).
//!
//! Keys normally live in the OS keychain instead (`credentials`).

pub mod credentials;
mod hosts;

use std::{
    env, fmt, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use reqwest::Url;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub use hosts::{HostInfo, Hosts};

use crate::error::{Error, Result};

pub const DEFAULT_HOST: &str = "https://klue.shellvoide.com";

/// A KLUE address, normalised to its origin: `https://klue.example.com`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    origin: String,
}

impl Host {
    /// Accepts `klue.example.com` or a full URL; only https, except for
    /// localhost, which may use http.
    pub fn parse(input: &str) -> Result<Self> {
        let raw = input.trim();
        let invalid = || {
            Error::Usage(format!(
                "`{input}` is not a KLUE address. Use one like {DEFAULT_HOST}."
            ))
        };
        if raw.is_empty() {
            return Err(invalid());
        }
        let with_scheme = if raw.contains("://") {
            raw.to_owned()
        } else {
            format!("https://{raw}")
        };
        let url = Url::parse(&with_scheme).map_err(|_| invalid())?;
        let name = url.host_str().ok_or_else(invalid)?;
        let local = matches!(name, "localhost" | "127.0.0.1" | "[::1]");
        match url.scheme() {
            "https" => {}
            "http" if local => {}
            _ => {
                return Err(Error::Usage(format!(
                    "`{input}` must use https:// (http:// only works for localhost)."
                )));
            }
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(invalid());
        }
        Ok(Host {
            origin: url.origin().ascii_serialization(),
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.origin)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

impl Config {
    pub fn path() -> Result<PathBuf> {
        Ok(config_dir()?.join("config.toml"))
    }

    pub fn load() -> Result<Self> {
        read_toml(&Self::path()?)
    }

    pub fn save(&self) -> Result<()> {
        write_toml(&Self::path()?, self, false)
    }
}

/// The host to talk to: `--host` (or `KLUE_HOST`), else `host` from
/// config.toml, else the default.
pub fn resolve_host(flag: Option<&str>) -> Result<Host> {
    if let Some(host) = flag.filter(|h| !h.trim().is_empty()) {
        return Host::parse(host);
    }
    match Config::load()?.host {
        Some(host) => Host::parse(&host),
        None => Host::parse(DEFAULT_HOST),
    }
}

pub fn config_dir() -> Result<PathBuf> {
    if let Some(dir) = env::var_os("KLUE_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    #[cfg(windows)]
    let base = dirs::config_dir();
    #[cfg(not(windows))]
    let base = env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|home| home.join(".config")));
    base.map(|dir| dir.join("klue")).ok_or_else(|| {
        Error::msg(
            "couldn't find your home folder. Set KLUE_CONFIG_DIR to a folder for klue's settings.",
        )
    })
}

/// A TOML file, or the default when it doesn't exist yet.
fn read_toml<T: DeserializeOwned + Default>(path: &Path) -> Result<T> {
    match fs::read_to_string(path) {
        Ok(text) => toml::from_str(&text)
            .map_err(|err| Error::msg(format!("{} is not valid TOML: {err}", path.display()))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(T::default()),
        Err(err) => Err(Error::io(path, err)),
    }
}

/// Write a TOML file atomically (temporary file, then rename). `private`
/// files are readable by their owner only (Unix).
fn write_toml<T: Serialize>(path: &Path, value: &T, private: bool) -> Result<()> {
    if let Some(dir) = path.parent() {
        create_dir(dir)?;
    }
    let text = toml::to_string_pretty(value)
        .map_err(|err| Error::msg(format!("couldn't save {}: {err}", path.display())))?;
    let temporary = path.with_extension("toml.tmp");
    // A leftover from an interrupted write may have looser permissions: never reuse it.
    remove_file(&temporary)?;
    let mut file =
        open_for_writing(&temporary, private).map_err(|err| Error::io(&temporary, err))?;
    file.write_all(text.as_bytes())
        .map_err(|err| Error::io(&temporary, err))?;
    drop(file);
    fs::rename(&temporary, path).map_err(|err| Error::io(path, err))
}

fn remove_file(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(Error::io(path, err)),
    }
}

fn create_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    let result = {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    };
    #[cfg(not(unix))]
    let result = fs::create_dir_all(dir);
    result.map_err(|err| Error::io(dir, err))
}

/// A new file (never an existing one), owner-only when `private` (Unix).
fn open_for_writing(path: &Path, private: bool) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_are_https_origins() {
        let origin = |input: &str| Host::parse(input).map(|host| host.origin().to_owned());
        assert_eq!(
            origin("klue.example.com").unwrap(),
            "https://klue.example.com"
        );
        assert_eq!(
            origin("https://Klue.Example.com:443/dashboard?x=1").unwrap(),
            "https://klue.example.com"
        );
        assert_eq!(
            origin("http://localhost:3000").unwrap(),
            "http://localhost:3000"
        );
        assert_eq!(
            origin("http://127.0.0.1:3000").unwrap(),
            "http://127.0.0.1:3000"
        );
        for bad in [
            "http://klue.example.com",
            "http://localhost.evil.example",
            "ftp://klue.example.com",
            "https://user:secret@klue.example.com",
            "https://",
            "",
        ] {
            assert!(origin(bad).is_err(), "{bad:?} should be refused");
        }
    }
}
