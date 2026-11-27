//! Shared state for the three concurrent subsystems (MCP, discovery, receiver).

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use serde::Serialize;
use tokio::sync::{oneshot, RwLock};
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::crypto::DeviceIdentity;
use crate::protocol::types::{DeviceInfo, FileMetadata};

/// A peer discovered via multicast or HTTP registration.
#[derive(Debug, Clone)]
pub struct PeerRecord {
    pub info: DeviceInfo,
    pub ip: IpAddr,
    pub last_seen: Instant,
}

impl PeerRecord {
    pub fn view(&self) -> PeerView {
        PeerView {
            alias: self.info.alias.clone(),
            ip: self.ip.to_string(),
            port: self.info.port,
            protocol: self.info.protocol.clone(),
            fingerprint: self.info.fingerprint.clone(),
            device_model: self.info.device_model.clone(),
            device_type: self.info.device_type.clone(),
            last_seen_secs_ago: self.last_seen.elapsed().as_secs(),
        }
    }
}

fn peer_key(info: &DeviceInfo, ip: IpAddr) -> String {
    if info.fingerprint.is_empty() {
        format!("{ip}:{}", info.port)
    } else {
        info.fingerprint.clone()
    }
}

/// JSON-friendly peer representation returned by MCP tools.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerView {
    pub alias: String,
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    pub fingerprint: String,
    pub device_model: String,
    pub device_type: String,
    pub last_seen_secs_ago: u64,
}

/// Decision delivered by the `respond_transfer` MCP tool.
#[derive(Debug)]
pub enum ApprovalDecision {
    /// Accept all files, or only the listed file ids.
    Accept(Vec<String>),
    Reject,
}

/// A `prepare-upload` request waiting for `respond_transfer`.
#[derive(Debug)]
pub struct PendingTransfer {
    pub session_id: String,
    pub peer_alias: String,
    pub peer_ip: IpAddr,
    pub files: Vec<FileMetadata>,
    pub created_at: Instant,
    pub decision: oneshot::Sender<ApprovalDecision>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingFileView {
    pub file_id: String,
    pub file_name: String,
    pub size: u64,
    pub file_type: String,
    pub is_text: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingTransferView {
    pub session_id: String,
    pub peer_alias: String,
    pub peer_ip: String,
    pub files: Vec<PendingFileView>,
    pub age_secs: u64,
}

impl PendingTransfer {
    pub fn view(&self) -> PendingTransferView {
        PendingTransferView {
            session_id: self.session_id.clone(),
            peer_alias: self.peer_alias.clone(),
            peer_ip: self.peer_ip.to_string(),
            files: self
                .files
                .iter()
                .map(|file| PendingFileView {
                    file_id: file.id.clone(),
                    file_name: file.file_name.clone(),
                    size: file.size,
                    file_type: file.file_type.clone(),
                    is_text: file.is_text(),
                    preview: file.preview.clone(),
                })
                .collect(),
            age_secs: self.created_at.elapsed().as_secs(),
        }
    }
}

/// State of a single inbound file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileState {
    Pending,
    Uploading,
    Done,
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct IncomingFile {
    pub file_name: String,
    pub size: u64,
    pub file_type: String,
    pub sha256: Option<String>,
    pub token: String,
    pub received: u64,
    pub state: FileState,
}

/// An accepted inbound transfer.
#[derive(Debug)]
pub struct ActiveSession {
    pub peer_ip: IpAddr,
    pub peer_alias: String,
    pub files: HashMap<String, IncomingFile>,
    pub download_dir: PathBuf,
    pub created_at: Instant,
}

impl ActiveSession {
    pub fn is_finished(&self) -> bool {
        self.files
            .values()
            .all(|file| matches!(file.state, FileState::Done | FileState::Failed(_)))
    }
}

/// Completed inbound file, kept for diagnostics.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IncomingRecord {
    pub file_name: String,
    pub path: String,
    pub size: u64,
    pub file_type: String,
    pub peer_alias: String,
    pub peer_ip: String,
    pub sha256: String,
}

/// Shared application state.
pub struct AppState {
    pub config: RwLock<Config>,
    pub identity: DeviceIdentity,
    pub peers: RwLock<HashMap<String, PeerRecord>>,
    pub pending_approvals: RwLock<HashMap<String, PendingTransfer>>,
    pub active_sessions: RwLock<HashMap<String, ActiveSession>>,
    pub incoming_history: RwLock<Vec<IncomingRecord>>,
    pub http_client: reqwest::Client,
    pub cancel: CancellationToken,
    pub config_path: PathBuf,
    pub started_at: Instant,
}

impl AppState {
    pub fn new(config: Config, identity: DeviceIdentity, config_path: PathBuf) -> Arc<Self> {
        let http_client = crate::protocol::client::build_client(&identity);
        Arc::new(Self {
            config: RwLock::new(config),
            identity,
            peers: RwLock::new(HashMap::new()),
            pending_approvals: RwLock::new(HashMap::new()),
            active_sessions: RwLock::new(HashMap::new()),
            incoming_history: RwLock::new(Vec::new()),
            http_client,
            cancel: CancellationToken::new(),
            config_path,
            started_at: Instant::now(),
        })
    }

    /// Device info advertised to peers, reflecting live config changes.
    pub async fn self_info(&self) -> DeviceInfo {
        let config = self.config.read().await;
        DeviceInfo::from_config(&config, &self.identity.fingerprint)
    }

    /// Insert or refresh a peer. Returns `true` when it was newly added.
    pub async fn upsert_peer(&self, info: DeviceInfo, ip: IpAddr) -> bool {
        if !info.fingerprint.is_empty() && info.fingerprint == self.identity.fingerprint {
            return false;
        }
        let key = peer_key(&info, ip);
        let mut peers = self.peers.write().await;
        let is_new = !peers.contains_key(&key);
        peers.insert(
            key,
            PeerRecord {
                info,
                ip,
                last_seen: Instant::now(),
            },
        );
        is_new
    }

    pub async fn peer_views(&self) -> Vec<PeerView> {
        let peers = self.peers.read().await;
        let mut views: Vec<_> = peers.values().map(PeerRecord::view).collect();
        views.sort_by(|a, b| {
            a.alias
                .to_ascii_lowercase()
                .cmp(&b.alias.to_ascii_lowercase())
                .then_with(|| a.ip.cmp(&b.ip))
        });
        views
    }

    /// Resolve a peer by fingerprint, alias (case-insensitive), or `ip[:port]`.
    pub async fn find_peer(&self, target: &str) -> Option<PeerRecord> {
        let target = target.trim();
        let peers = self.peers.read().await;
        if let Some(peer) = peers.get(target) {
            return Some(peer.clone());
        }
        let lower = target.to_ascii_lowercase();
        peers
            .values()
            .find(|peer| peer.info.alias.to_ascii_lowercase() == lower)
            .or_else(|| {
                peers.values().find(|peer| {
                    peer.ip.to_string() == target
                        || format!("{}:{}", peer.ip, peer.info.port) == target
                })
            })
            .or_else(|| {
                peers.values().find(|peer| {
                    peer.info.alias.to_ascii_lowercase().contains(&lower)
                        || peer
                            .info
                            .fingerprint
                            .to_ascii_lowercase()
                            .starts_with(&lower)
                })
            })
            .cloned()
    }

    pub async fn pending_views(&self) -> Vec<PendingTransferView> {
        let pending = self.pending_approvals.read().await;
        let mut views: Vec<_> = pending.values().map(PendingTransfer::view).collect();
        views.sort_by_key(|view| view.session_id.clone());
        views
    }

    /// Remove sessions that have been idle for more than an hour.
    pub async fn prune_sessions(&self) {
        let mut sessions = self.active_sessions.write().await;
        sessions.retain(|_, session| {
            session.created_at.elapsed() < std::time::Duration::from_secs(3600)
                || !session.is_finished()
        });
        let mut pending = self.pending_approvals.write().await;
        pending.retain(|_, transfer| {
            transfer.created_at.elapsed() < std::time::Duration::from_secs(300)
        });
    }

    pub async fn record_incoming(&self, record: IncomingRecord) {
        let mut history = self.incoming_history.write().await;
        history.push(record);
        if history.len() > 200 {
            let excess = history.len() - 200;
            history.drain(0..excess);
        }
    }
}
