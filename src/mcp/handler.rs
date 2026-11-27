//! `rmcp` server handler and MCP tool implementations.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{self, StreamExt};
use rmcp::handler::server::{router::tool::ToolRouter, wrapper::Parameters};
use rmcp::model::{
    CallToolResult, ContentBlock, Implementation, ProgressNotificationParam, ServerCapabilities,
    ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::{tool, tool_handler, tool_router, RoleServer, ServerHandler};
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use walkdir::WalkDir;

use crate::config::{expand_tilde, Protocol, DEFAULT_PORT};
use crate::crypto::sha256_hex;
use crate::mcp::params::*;
use crate::protocol::client::{self, ClientError, PrepareOutcome};
use crate::protocol::discovery;
use crate::protocol::types::{FileMetadata, TEXT_FILE_NAME, TEXT_MIME};
use crate::state::AppState;

const MAX_FILES_PER_TRANSFER: usize = 1000;
const UPLOAD_CONCURRENCY: usize = 4;

#[derive(Clone)]
pub struct LocalSendMcp {
    state: Arc<AppState>,
    tool_router: ToolRouter<Self>,
}

fn tool_error(message: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(message.into())])
}

fn success_json(value: Value) -> CallToolResult {
    CallToolResult::structured(value)
}

fn failure_json(value: Value) -> CallToolResult {
    CallToolResult::structured_error(value)
}

fn client_error_message(error: ClientError) -> String {
    match error {
        ClientError::PinRequired => {
            "the receiver requires a PIN (or the supplied PIN was wrong)".to_string()
        }
        ClientError::Rejected(message) => format!("the receiver rejected the transfer: {message}"),
        ClientError::Busy => {
            "the receiver is busy with another transfer; retry shortly".to_string()
        }
        ClientError::RateLimited => {
            "the receiver rate-limited this request; retry later".to_string()
        }
        ClientError::ChecksumMismatch => {
            "the receiver reported a SHA-256 mismatch while saving the file".to_string()
        }
        other => other.to_string(),
    }
}

#[derive(Debug, Clone)]
struct ResolvedPeer {
    ip: IpAddr,
    port: u16,
    protocol: Protocol,
    alias: String,
    fingerprint: String,
}

#[derive(Debug, Clone)]
struct LocalFile {
    path: PathBuf,
    file_name: String,
    size: u64,
    mime: String,
    sha256: String,
}

#[tool_router]
impl LocalSendMcp {
    pub fn new(state: Arc<AppState>) -> Self {
        Self {
            state,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        description = "Discover nearby LocalSend devices on the local network via UDP multicast and an optional HTTP subnet scan."
    )]
    async fn discover_devices(
        &self,
        Parameters(params): Parameters<DiscoverParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let timeout_ms = params.timeout_ms.unwrap_or(2000).clamp(200, 30_000);
        let devices = discovery::discover(
            &self.state,
            Duration::from_millis(timeout_ms),
            params.subnet_scan.unwrap_or(false),
        )
        .await;
        Ok(success_json(json!({
            "devices": devices,
            "count": devices.len(),
            "timeoutMs": timeout_ms,
            "subnetScan": params.subnet_scan.unwrap_or(false),
        })))
    }

    #[tool(
        description = "List LocalSend peers already cached in memory without running a new scan."
    )]
    async fn list_devices(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        let devices = self.state.peer_views().await;
        Ok(success_json(json!({
            "devices": devices,
            "count": devices.len(),
        })))
    }

    #[tool(description = "Send one or more local files or directories to a LocalSend device.")]
    async fn send_files(
        &self,
        Parameters(params): Parameters<SendFilesParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if params.file_paths.is_empty() {
            return Ok(tool_error(
                "file_paths must contain at least one file or directory",
            ));
        }

        let peer = match resolve_target(&self.state, &params.target).await {
            Ok(peer) => peer,
            Err(message) => return Ok(tool_error(message)),
        };

        let files = match prepare_local_files(&params.file_paths).await {
            Ok(files) => files,
            Err(message) => return Ok(tool_error(message)),
        };
        if files.is_empty() {
            return Ok(tool_error(
                "no regular files were found at the supplied paths",
            ));
        }

        let total_files = files.len() as f64;
        notify(&context, 0.0, total_files, "prepared files").await;

        let own = self.state.self_info().await;
        let mut metadata: HashMap<String, FileMetadata> = HashMap::new();
        let mut by_id: HashMap<String, LocalFile> = HashMap::new();
        for file in &files {
            let id = uuid::Uuid::new_v4().to_string();
            metadata.insert(
                id.clone(),
                FileMetadata {
                    id: id.clone(),
                    file_name: file.file_name.clone(),
                    size: file.size,
                    file_type: file.mime.clone(),
                    sha256: Some(file.sha256.clone()),
                    preview: None,
                    metadata: None,
                },
            );
            by_id.insert(id, file.clone());
        }

        let outcome = match client::prepare_upload(
            &self.state.http_client,
            peer.protocol,
            peer.ip,
            peer.port,
            &own,
            &metadata,
            params.pin.as_deref(),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                return Ok(failure_json(json!({
                    "target": peer_json(&peer),
                    "error": client_error_message(error),
                })))
            }
        };

        let prepared = match outcome {
            PrepareOutcome::NoTransferNeeded => {
                return Ok(success_json(json!({
                    "target": peer_json(&peer),
                    "status": "handled_without_upload",
                    "message": "the receiver handled the payload without requiring an upload",
                    "files": files.len(),
                })))
            }
            PrepareOutcome::Ready(prepared) => prepared,
        };

        let mut skipped: Vec<String> = Vec::new();
        let mut accepted: Vec<(String, String, LocalFile)> = Vec::new();
        for (id, token) in prepared.tokens {
            match by_id.get(&id) {
                Some(file) => accepted.push((id, token, file.clone())),
                None => skipped.push(id),
            }
        }
        for id in by_id.keys() {
            if !accepted.iter().any(|(accepted_id, _, _)| accepted_id == id)
                && !skipped.contains(id)
            {
                skipped.push(id.clone());
            }
        }

        if accepted.is_empty() {
            return Ok(failure_json(json!({
                "target": peer_json(&peer),
                "sessionId": prepared.session_id,
                "status": "rejected",
                "message": "the receiver accepted none of the supplied files",
                "skippedFileIds": skipped,
            })));
        }

        let total = accepted.len() as f64;
        let semaphore = Arc::new(Semaphore::new(UPLOAD_CONCURRENCY));
        let mut tasks = JoinSet::new();
        for (file_id, token, file) in accepted {
            let client = self.state.http_client.clone();
            let semaphore = semaphore.clone();
            let session_id = prepared.session_id.clone();
            let protocol = peer.protocol;
            let ip = peer.ip;
            let port = peer.port;
            tasks.spawn(async move {
                let _permit = semaphore.acquire_owned().await;
                let result = client::upload_file(
                    &client,
                    protocol,
                    ip,
                    port,
                    &session_id,
                    &file_id,
                    &token,
                    &file.path,
                    file.size,
                )
                .await;
                (file, result)
            });
        }

        let mut uploaded: Vec<Value> = Vec::new();
        let mut failed: Vec<Value> = Vec::new();
        let mut completed = 0.0f64;
        let mut bytes_sent: u64 = 0;
        while let Some(result) = tasks.join_next().await {
            let Ok((file, upload_result)) = result else {
                failed.push(json!({"error": "upload task panicked"}));
                continue;
            };
            completed += 1.0;
            match upload_result {
                Ok(()) => {
                    bytes_sent += file.size;
                    uploaded.push(json!({
                        "fileName": file.file_name,
                        "size": file.size,
                        "sha256": file.sha256,
                        "status": "uploaded",
                    }));
                    notify(
                        &context,
                        completed,
                        total,
                        &format!("uploaded {}", file.file_name),
                    )
                    .await;
                }
                Err(error) => {
                    failed.push(json!({
                        "fileName": file.file_name,
                        "size": file.size,
                        "status": "failed",
                        "error": client_error_message(error),
                    }));
                    notify(
                        &context,
                        completed,
                        total,
                        &format!("failed {}", file.file_name),
                    )
                    .await;
                }
            }
        }

        if !failed.is_empty() {
            // Best-effort: tell the receiver to discard the partial session.
            let _ = client::cancel_session(
                &self.state.http_client,
                peer.protocol,
                peer.ip,
                peer.port,
                &prepared.session_id,
            )
            .await;
        }

        let summary = json!({
            "target": peer_json(&peer),
            "sessionId": prepared.session_id,
            "status": if failed.is_empty() { "sent" } else if uploaded.is_empty() { "failed" } else { "partial" },
            "uploaded": uploaded,
            "failed": failed,
            "skippedFileIds": skipped,
            "bytesSent": bytes_sent,
        });

        if uploaded.is_empty() && !failed.is_empty() {
            Ok(failure_json(summary))
        } else {
            Ok(success_json(summary))
        }
    }

    #[tool(
        description = "Send a UTF-8 text snippet to a LocalSend device as a text/plain transfer."
    )]
    async fn send_text(
        &self,
        Parameters(params): Parameters<SendTextParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if params.text.is_empty() {
            return Ok(tool_error("text must not be empty"));
        }
        let peer = match resolve_target(&self.state, &params.target).await {
            Ok(peer) => peer,
            Err(message) => return Ok(tool_error(message)),
        };

        let bytes = params.text.as_bytes().to_vec();
        let id = uuid::Uuid::new_v4().to_string();
        let metadata = FileMetadata {
            id: id.clone(),
            file_name: TEXT_FILE_NAME.to_string(),
            size: bytes.len() as u64,
            file_type: TEXT_MIME.to_string(),
            sha256: Some(sha256_hex(&bytes)),
            preview: Some(params.text.clone()),
            metadata: None,
        };
        let mut files = HashMap::new();
        files.insert(id.clone(), metadata);
        let own = self.state.self_info().await;

        notify(&context, 0.0, 1.0, "sending text").await;

        let prepared = match client::prepare_upload(
            &self.state.http_client,
            peer.protocol,
            peer.ip,
            peer.port,
            &own,
            &files,
            params.pin.as_deref(),
        )
        .await
        {
            Ok(PrepareOutcome::Ready(prepared)) => prepared,
            Ok(PrepareOutcome::NoTransferNeeded) => {
                return Ok(success_json(json!({
                    "target": peer_json(&peer),
                    "status": "handled_without_upload",
                    "message": "the receiver consumed the text preview without an upload",
                })))
            }
            Err(error) => {
                return Ok(failure_json(json!({
                    "target": peer_json(&peer),
                    "error": client_error_message(error),
                })))
            }
        };

        let Some(token) = prepared.tokens.get(&id) else {
            return Ok(failure_json(json!({
                "target": peer_json(&peer),
                "error": "the receiver did not accept the text payload",
            })));
        };

        if let Err(error) = client::upload_bytes(
            &self.state.http_client,
            peer.protocol,
            peer.ip,
            peer.port,
            &prepared.session_id,
            &id,
            token,
            bytes.clone(),
        )
        .await
        {
            return Ok(failure_json(json!({
                "target": peer_json(&peer),
                "sessionId": prepared.session_id,
                "error": client_error_message(error),
            })));
        }

        notify(&context, 1.0, 1.0, "text delivered").await;
        Ok(success_json(json!({
            "target": peer_json(&peer),
            "sessionId": prepared.session_id,
            "status": "sent",
            "bytes": bytes.len(),
        })))
    }

    #[tool(description = "List inbound transfers waiting for approval (auto_accept is false).")]
    async fn get_pending_transfers(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        let pending = self.state.pending_views().await;
        Ok(success_json(json!({
            "pending": pending,
            "count": pending.len(),
        })))
    }

    #[tool(description = "Accept or reject a pending inbound transfer.")]
    async fn respond_transfer(
        &self,
        Parameters(params): Parameters<RespondTransferParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // Validate against the live entry before removing it, so a bad request
        // leaves the sender's pending transfer intact.
        let all_ids: Vec<String> = {
            let pending = self.state.pending_approvals.read().await;
            match pending.get(&params.session_id) {
                Some(transfer) => transfer.files.iter().map(|file| file.id.clone()).collect(),
                None => {
                    return Ok(tool_error(format!(
                        "no pending transfer with session id {}",
                        params.session_id
                    )));
                }
            }
        };

        let selected = params.selected_file_ids.unwrap_or_else(|| all_ids.clone());
        if params.accept && selected.is_empty() {
            return Ok(tool_error(
                "selected_file_ids must not be empty when accepting a transfer",
            ));
        }
        let valid: HashSet<&str> = all_ids.iter().map(String::as_str).collect();
        for id in &selected {
            if !valid.contains(id.as_str()) {
                return Ok(tool_error(format!(
                    "file id {id} is not part of session {}",
                    params.session_id
                )));
            }
        }

        let pending = self
            .state
            .pending_approvals
            .write()
            .await
            .remove(&params.session_id);
        let Some(pending) = pending else {
            return Ok(tool_error(format!(
                "the transfer {} was already handled or timed out",
                params.session_id
            )));
        };

        let decision = if params.accept {
            crate::state::ApprovalDecision::Accept(selected.clone())
        } else {
            crate::state::ApprovalDecision::Reject
        };
        if pending.decision.send(decision).is_err() {
            return Ok(tool_error(
                "the sender cancelled or timed out before the decision was delivered",
            ));
        }

        Ok(success_json(json!({
            "sessionId": params.session_id,
            "accepted": params.accept,
            "fileIds": if params.accept { selected } else { Vec::new() },
        })))
    }

    #[tool(description = "Return the current LocalSend MCP runtime configuration and identity.")]
    async fn get_config(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        Ok(success_json(self.config_json().await))
    }

    #[tool(
        description = "Update runtime configuration (alias, download directory, auto-accept, PIN) and re-announce."
    )]
    async fn update_config(
        &self,
        Parameters(params): Parameters<UpdateConfigParams>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let mut config = self.state.config.read().await.clone();
        if let Some(alias) = params.alias {
            config.alias = alias;
        }
        if let Some(directory) = params.download_dir {
            config.download_dir = expand_tilde(Path::new(&directory));
        }
        if let Some(auto_accept) = params.auto_accept {
            config.auto_accept = auto_accept;
        }
        if let Some(pin) = params.pin {
            let pin = pin.trim().to_string();
            config.pin = if pin.is_empty() { None } else { Some(pin) };
        }

        if let Err(error) = config.validate() {
            return Ok(tool_error(format!("invalid configuration: {error}")));
        }
        if let Err(error) = config.save(&self.state.config_path) {
            return Ok(tool_error(format!(
                "failed to persist configuration: {error}"
            )));
        }

        *self.state.config.write().await = config;
        let state = self.state.clone();
        tokio::spawn(async move {
            if let Err(error) = discovery::announce_once(&state).await {
                tracing::warn!(%error, "re-announcement after config update failed");
            }
        });

        Ok(success_json(self.config_json().await))
    }

    async fn config_json(&self) -> Value {
        let (
            alias,
            port,
            protocol,
            download_dir,
            auto_accept,
            pin_enabled,
            device_model,
            device_type,
        ) = {
            let config = self.state.config.read().await;
            (
                config.alias.clone(),
                config.port,
                config.protocol.as_str(),
                config.download_dir.to_string_lossy().to_string(),
                config.auto_accept,
                config.effective_pin().is_some(),
                config.device_model.clone(),
                config.device_type.clone(),
            )
        };
        let addresses: Vec<String> = discovery::local_ipv4_addresses()
            .into_iter()
            .map(|ip| ip.to_string())
            .collect();
        let active_sessions = self.state.active_sessions.read().await.len();
        let pending_transfers = self.state.pending_approvals.read().await.len();
        json!({
            "alias": alias,
            "port": port,
            "protocol": protocol,
            "downloadDir": download_dir,
            "autoAccept": auto_accept,
            "pinEnabled": pin_enabled,
            "fingerprint": self.state.identity.fingerprint,
            "deviceModel": device_model,
            "deviceType": device_type,
            "localAddresses": addresses,
            "activeSessions": active_sessions,
            "pendingTransfers": pending_transfers,
            "uptimeSecs": self.state.started_at.elapsed().as_secs(),
            "configPath": self.state.config_path.to_string_lossy(),
        })
    }
}

#[tool_handler(router = self.tool_router.clone())]
impl ServerHandler for LocalSendMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "localsend-mcp",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "LocalSend MCP server: discover LAN devices, send files or text over LocalSend v2, \
                 and receive files from nearby devices. Incoming transfers require \
                 get_pending_transfers + respond_transfer unless auto_accept is enabled.",
            )
    }
}

fn peer_json(peer: &ResolvedPeer) -> Value {
    json!({
        "alias": peer.alias,
        "ip": peer.ip.to_string(),
        "port": peer.port,
        "protocol": peer.protocol.as_str(),
        "fingerprint": peer.fingerprint,
    })
}

async fn notify(context: &RequestContext<RoleServer>, progress: f64, total: f64, message: &str) {
    if let Some(token) = context.meta.get_progress_token() {
        let param = ProgressNotificationParam::new(token, progress)
            .with_total(total)
            .with_message(message);
        if let Err(error) = context.peer.notify_progress(param).await {
            tracing::debug!(%error, "failed to send progress notification");
        }
    }
}

fn parse_target_address(target: &str) -> Result<(IpAddr, u16), String> {
    let cleaned = target
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    if let Ok(address) = cleaned.parse::<SocketAddr>() {
        return Ok((address.ip(), address.port()));
    }
    if let Ok(ip) = cleaned.parse::<IpAddr>() {
        return Ok((ip, DEFAULT_PORT));
    }
    Err(format!(
        "`{target}` is not a cached peer or a direct ip[:port] address; run discover_devices first"
    ))
}

async fn resolve_target(state: &Arc<AppState>, target: &str) -> Result<ResolvedPeer, String> {
    if let Some(peer) = state.find_peer(target).await {
        let protocol = peer
            .info
            .protocol
            .parse::<Protocol>()
            .unwrap_or(Protocol::Https);
        let port = if peer.info.port == 0 {
            DEFAULT_PORT
        } else {
            peer.info.port
        };
        return Ok(ResolvedPeer {
            ip: peer.ip,
            port,
            protocol,
            alias: peer.info.alias,
            fingerprint: peer.info.fingerprint,
        });
    }

    let (ip, port) = parse_target_address(target)?;
    let own = state.self_info().await;
    let preferred = state.config.read().await.protocol;
    if let Some((protocol, mut info)) = client::probe_and_register(
        &state.http_client,
        &own,
        ip,
        port,
        preferred,
        client::PEER_RESOLVE_TIMEOUT,
    )
    .await
    {
        info.protocol = protocol.as_str().to_string();
        if info.port == 0 {
            info.port = port;
        }
        let alias = info.alias.clone();
        let fingerprint = info.fingerprint.clone();
        let advertised_port = info.port;
        state.upsert_peer(info, ip).await;
        return Ok(ResolvedPeer {
            ip,
            port: advertised_port,
            protocol,
            alias,
            fingerprint,
        });
    }

    Err(format!(
        "no LocalSend device responded at {ip}:{port}. Check that LocalSend is open, \
         both devices are on the same network, and run discover_devices."
    ))
}

/// Walk the supplied paths (blocking) and return canonical files with their
/// LocalSend relative names.
fn collect_entries(paths: &[String]) -> Result<Vec<(PathBuf, String, u64, String)>, String> {
    let mut entries = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for raw in paths {
        let expanded = expand_tilde(Path::new(raw));
        let canonical = expanded
            .canonicalize()
            .map_err(|error| format!("cannot access {}: {error}", expanded.display()))?;
        let metadata = std::fs::metadata(&canonical)
            .map_err(|error| format!("cannot stat {}: {error}", canonical.display()))?;

        if metadata.is_dir() {
            let base = canonical.parent().unwrap_or(&canonical).to_path_buf();
            for entry in WalkDir::new(&canonical).follow_links(false) {
                let entry = entry
                    .map_err(|error| format!("failed to walk {}: {error}", canonical.display()))?;
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.path().to_path_buf();
                let relative = path.strip_prefix(&base).unwrap_or(&path);
                let name = relative.to_string_lossy().replace('\\', "/");
                let size = entry
                    .metadata()
                    .map_err(|error| format!("failed to stat {}: {error}", path.display()))?
                    .len();
                let mime = mime_guess::from_path(&path)
                    .first_or_octet_stream()
                    .to_string();
                if seen.insert(path.clone()) {
                    entries.push((path, name, size, mime));
                }
                if entries.len() > MAX_FILES_PER_TRANSFER {
                    return Err(format!(
                        "too many files (limit {MAX_FILES_PER_TRANSFER}); split the transfer"
                    ));
                }
            }
        } else if metadata.is_file() {
            let name = canonical
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .ok_or_else(|| format!("invalid file name: {}", canonical.display()))?;
            let mime = mime_guess::from_path(&canonical)
                .first_or_octet_stream()
                .to_string();
            if seen.insert(canonical.clone()) {
                entries.push((canonical, name, metadata.len(), mime));
            }
        } else {
            return Err(format!(
                "{} is neither a regular file nor a directory",
                canonical.display()
            ));
        }
    }

    Ok(entries)
}

async fn prepare_local_files(paths: &[String]) -> Result<Vec<LocalFile>, String> {
    let paths = paths.to_vec();
    let entries = tokio::task::spawn_blocking(move || collect_entries(&paths))
        .await
        .map_err(|error| format!("file walk failed: {error}"))??;

    let mut hashed: Vec<LocalFile> = stream::iter(entries)
        .map(|(path, file_name, size, mime)| async move {
            let sha256 = client::hash_file(&path)
                .await
                .map_err(|error| format!("failed to hash {}: {error}", path.display()))?;
            Ok(LocalFile {
                path,
                file_name,
                size,
                mime,
                sha256,
            })
        })
        .buffer_unordered(UPLOAD_CONCURRENCY)
        .collect::<Vec<Result<LocalFile, String>>>()
        .await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;

    hashed.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    Ok(hashed)
}
