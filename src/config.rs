//! Runtime configuration for the LocalSend MCP server.
//!
//! Configuration is layered: built-in defaults, then an optional JSON file at
//! the platform config directory, then CLI flags (handled in `main.rs`).

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

/// Transport advertised to other LocalSend peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Https,
    Http,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Https => "https",
            Protocol::Http => "http",
        }
    }

    /// The other protocol, used when probing a peer that we have not seen yet.
    pub fn alternate(self) -> Self {
        match self {
            Protocol::Https => Protocol::Http,
            Protocol::Http => Protocol::Https,
        }
    }
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Protocol {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "https" => Ok(Protocol::Https),
            "http" => Ok(Protocol::Http),
            other => bail!("unsupported protocol `{other}` (expected `https` or `http`)"),
        }
    }
}

/// Default LocalSend port for both UDP multicast and the HTTP(S) receiver.
pub const DEFAULT_PORT: u16 = 53317;

/// Default LocalSend multicast group.
pub const MULTICAST_GROUP: [u8; 4] = [224, 0, 0, 167];

/// LocalSend protocol version implemented by this server.
pub const PROTOCOL_VERSION: &str = "2.0";

fn default_alias() -> String {
    "LocalSend MCP".to_string()
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

fn default_protocol() -> Protocol {
    Protocol::Https
}

fn default_device_model() -> String {
    "Rust MCP".to_string()
}

fn default_device_type() -> String {
    "headless".to_string()
}

fn default_announce_interval_secs() -> u64 {
    30
}

fn default_download_dir() -> PathBuf {
    dirs::download_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("LocalSendMCP")
}

/// Persistent, user-editable server configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Human-readable name announced to other devices.
    pub alias: String,
    /// TCP port for the inbound LocalSend receiver and UDP multicast port.
    pub port: u16,
    /// Whether the receiver speaks HTTPS (default) or plain HTTP.
    pub protocol: Protocol,
    /// Directory incoming files are written to.
    pub download_dir: PathBuf,
    /// Accept incoming transfers without an explicit `respond_transfer` call.
    pub auto_accept: bool,
    /// Optional PIN required by inbound `prepare-upload` requests.
    pub pin: Option<String>,
    /// `deviceModel` advertised to peers.
    pub device_model: String,
    /// `deviceType` advertised to peers.
    pub device_type: String,
    /// How often to re-announce over UDP multicast.
    pub announce_interval_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            alias: default_alias(),
            port: default_port(),
            protocol: default_protocol(),
            download_dir: default_download_dir(),
            auto_accept: false,
            pin: None,
            device_model: default_device_model(),
            device_type: default_device_type(),
            announce_interval_secs: default_announce_interval_secs(),
        }
    }
}

impl Config {
    /// Path of the persisted config file.
    pub fn default_path() -> PathBuf {
        dirs::config_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("localsend-mcp")
            .join("config.json")
    }

    /// Load config from `path`, returning `None` when the file does not exist.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        match fs::read_to_string(path) {
            Ok(contents) => {
                let config: Config = serde_json::from_str(&contents)
                    .with_context(|| format!("invalid config JSON at {}", path.display()))?;
                Ok(Some(config))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => {
                Err(error).with_context(|| format!("failed to read config at {}", path.display()))
            }
        }
    }

    /// Persist the config as pretty JSON, creating parent directories.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        let json = serde_json::to_string_pretty(self)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json).with_context(|| format!("failed to write {}", tmp.display()))?;
        fs::rename(&tmp, path).with_context(|| format!("failed to replace {}", path.display()))?;
        Ok(())
    }

    /// Validate and normalize the configuration. Creates the download directory.
    pub fn validate(&mut self) -> Result<()> {
        self.alias = self.alias.trim().to_string();
        if self.alias.is_empty() {
            bail!("alias must not be empty");
        }
        if self.alias.len() > 64 {
            bail!("alias must be 64 characters or fewer");
        }
        if self.port == 0 {
            bail!("port must be greater than zero");
        }
        if let Some(pin) = &self.pin {
            if pin.is_empty() {
                self.pin = None;
            } else if !(4..=16).contains(&pin.len()) || !pin.chars().all(|c| c.is_ascii_digit()) {
                bail!("pin must be 4-16 ASCII digits");
            }
        }
        if self.announce_interval_secs < 5 {
            self.announce_interval_secs = 5;
        }
        self.download_dir = expand_tilde(&self.download_dir);
        fs::create_dir_all(&self.download_dir).with_context(|| {
            format!(
                "failed to create download directory {}",
                self.download_dir.display()
            )
        })?;
        let probe = self.download_dir.join(".localsend-mcp-write-test");
        fs::write(&probe, b"ok").with_context(|| {
            format!(
                "download directory {} is not writable",
                self.download_dir.display()
            )
        })?;
        let _ = fs::remove_file(probe);
        self.download_dir = self
            .download_dir
            .canonicalize()
            .unwrap_or_else(|_| self.download_dir.clone());
        Ok(())
    }

    /// Effective PIN, treating an empty string as disabled.
    pub fn effective_pin(&self) -> Option<&str> {
        self.pin.as_deref().filter(|pin| !pin.is_empty())
    }
}

/// Expand a leading `~` to the user's home directory.
pub fn expand_tilde(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw == "~" {
        return dirs::home_dir().unwrap_or_else(|| path.to_path_buf());
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_round_trips_lowercase() {
        assert_eq!(
            serde_json::to_string(&Protocol::Https).unwrap(),
            "\"https\""
        );
        assert_eq!(serde_json::to_string(&Protocol::Http).unwrap(), "\"http\"");
        let parsed: Protocol = serde_json::from_str("\"https\"").unwrap();
        assert_eq!(parsed, Protocol::Https);
    }

    #[test]
    fn empty_pin_is_disabled() {
        let mut config = Config {
            pin: Some(String::new()),
            ..Config::default()
        };
        config.validate().unwrap();
        assert_eq!(config.effective_pin(), None);
    }

    #[test]
    fn rejects_non_numeric_pin() {
        let mut config = Config {
            pin: Some("12ab".to_string()),
            ..Config::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn expands_tilde() {
        let home = dirs::home_dir().unwrap();
        assert_eq!(expand_tilde(Path::new("~/docs")), home.join("docs"));
    }
}
