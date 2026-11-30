//! `hosts.toml`: who you signed in as on each host. No secrets live here.

use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};

use super::{Host, config_dir, read_toml, write_toml};
use crate::error::Result;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Hosts {
    #[serde(default)]
    hosts: BTreeMap<String, HostInfo>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HostInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl Hosts {
    fn path() -> Result<PathBuf> {
        Ok(config_dir()?.join("hosts.toml"))
    }

    pub fn load() -> Result<Self> {
        read_toml(&Self::path()?)
    }

    /// Owner-only: it names the account (name and email).
    pub fn save(&self) -> Result<()> {
        write_toml(&Self::path()?, self, true)
    }

    pub fn get(&self, host: &Host) -> Option<&HostInfo> {
        self.hosts.get(host.origin())
    }

    pub fn set(&mut self, host: &Host, info: HostInfo) {
        self.hosts.insert(host.origin().to_owned(), info);
    }

    pub fn remove(&mut self, host: &Host) {
        self.hosts.remove(host.origin());
    }

    /// Every host signed in to from this machine.
    pub fn origins(&self) -> impl Iterator<Item = &str> {
        self.hosts.keys().map(String::as_str)
    }
}
