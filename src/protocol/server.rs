//! Inbound LocalSend v2 receiver (axum).
//!
//! Implements `/register`, `/info`, `/prepare-upload`, `/upload` and `/cancel`.
//! Uploads are streamed to disk while hashing; nothing is buffered in memory.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::StreamExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::config::{Protocol, DEFAULT_PORT};
use crate::protocol::types::{
    ApiError, DeviceInfo, FileMetadata, PrepareUploadRequest, PrepareUploadResponse,
};
use crate::security;
use crate::state::{
    ActiveSession, AppState, ApprovalDecision, FileState, IncomingFile, IncomingRecord,
    PendingTransfer,
};

const PREPARE_BODY_LIMIT: usize = 16 * 1024 * 1024;
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
const PROGRESS_UPDATE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Deserialize)]
struct PinQuery {
    #[serde(default)]
    pin: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadQuery {
    session_id: String,
    file_id: String,
    token: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CancelQuery {
    session_id: String,
}

fn api_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(ApiError::new(message))).into_response()
}

/// Build the inbound LocalSend router.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/localsend/v2/info", get(info))
        .route("/api/localsend/v2/register", post(register))
        .route(
            "/api/localsend/v2/prepare-upload",
            post(prepare_upload).layer(DefaultBodyLimit::max(PREPARE_BODY_LIMIT)),
        )
        .route("/api/localsend/v2/upload", post(upload))
        .route("/api/localsend/v2/cancel", post(cancel))
        .fallback(|| async { api_error(StatusCode::NOT_FOUND, "unknown LocalSend endpoint") })
        .with_state(state)
}

/// Start the receiver, serving HTTPS or HTTP depending on config.
pub async fn run(state: Arc<AppState>, addr: SocketAddr, cancel: CancellationToken) -> Result<()> {
    let protocol = state.config.read().await.protocol;
    let app = router(state.clone());

    match protocol {
        Protocol::Https => {
            let cert = state
                .identity
                .cert_pem
                .clone()
                .context("HTTPS receiver requires a certificate")?;
            let key = state
                .identity
                .key_pem
                .clone()
                .context("HTTPS receiver requires a private key")?;
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
                cert.into_bytes(),
                key.into_bytes(),
            )
            .await
            .context("invalid TLS certificate material")?;

            let handle = axum_server::Handle::new();
            let server = axum_server::bind_rustls(addr, tls)
                .handle(handle.clone())
                .serve(app.into_make_service_with_connect_info::<SocketAddr>());
            tokio::select! {
                result = server => {
                    result.context("inbound HTTPS receiver failed")?;
                }
                _ = cancel.cancelled() => {
                    handle.graceful_shutdown(Some(Duration::from_secs(3)));
                }
            }
        }
        Protocol::Http => {
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("failed to bind inbound receiver on {addr}"))?;
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(cancel.cancelled_owned())
            .await
            .context("inbound HTTP receiver failed")?;
        }
    }
    Ok(())
}

async fn info(State(state): State<Arc<AppState>>) -> Json<DeviceInfo> {
    Json(state.self_info().await)
}

async fn register(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(info): Json<DeviceInfo>,
) -> Json<DeviceInfo> {
    // Peers omit `port`/`protocol` outside announcements; assume the default
    // port and that they speak the protocol this listener speaks.
    let own_protocol = state.config.read().await.protocol.as_str().to_string();
    let info = info.with_unspecified_defaults(DEFAULT_PORT, &own_protocol);
    if info.fingerprint != state.identity.fingerprint {
        let is_new = state.upsert_peer(info.clone(), addr.ip()).await;
        if is_new {
            tracing::info!(alias = %info.alias, ip = %addr.ip(), "peer registered over HTTP");
        }
    }
    Json(state.self_info().await)
}

async fn prepare_upload(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(query): Query<PinQuery>,
    Json(request): Json<PrepareUploadRequest>,
) -> Response {
    let (configured_pin, auto_accept, download_dir) = {
        let config = state.config.read().await;
        (
            config.effective_pin().map(str::to_string),
            config.auto_accept,
            config.download_dir.clone(),
        )
    };

    if !security::pin_matches(configured_pin.as_deref(), query.pin.as_deref()) {
        return api_error(StatusCode::UNAUTHORIZED, "PIN is required or incorrect");
    }

    // Normalize ids from the map keys and validate every path before prompting.
    let mut files: Vec<FileMetadata> = Vec::with_capacity(request.files.len());
    for (file_id, mut file) in request.files {
        file.id = file_id;
        if let Err(error) = security::sanitize_relative_path(&file.file_name) {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("unsafe file name {:?}: {error}", file.file_name),
            );
        }
        files.push(file);
    }

    if files.is_empty() {
        return StatusCode::NO_CONTENT.into_response();
    }

    if request.info.fingerprint != state.identity.fingerprint {
        let mut info = request.info.clone();
        if info.port == 0 {
            info.port = state.config.read().await.port;
        }
        state.upsert_peer(info, addr.ip()).await;
    }

    // One in-flight session per peer keeps token/state bookkeeping simple.
    {
        let sessions = state.active_sessions.read().await;
        if sessions
            .values()
            .any(|session| session.peer_ip == addr.ip() && !session.is_finished())
        {
            return api_error(
                StatusCode::CONFLICT,
                "another transfer from this device is still in progress",
            );
        }
    }

    let session_id = uuid::Uuid::new_v4().to_string();
    let peer_alias = request.info.alias.clone();

    let selected: Vec<String> = if auto_accept {
        files.iter().map(|file| file.id.clone()).collect()
    } else {
        let (sender, receiver) = oneshot::channel();
        {
            let mut pending = state.pending_approvals.write().await;
            pending.insert(
                session_id.clone(),
                PendingTransfer {
                    session_id: session_id.clone(),
                    peer_alias: peer_alias.clone(),
                    peer_ip: addr.ip(),
                    files: files.clone(),
                    created_at: std::time::Instant::now(),
                    decision: sender,
                },
            );
        }
        tracing::info!(
            session = %session_id,
            peer = %peer_alias,
            files = files.len(),
            "waiting for transfer approval"
        );

        let decision = match tokio::time::timeout(APPROVAL_TIMEOUT, receiver).await {
            Ok(Ok(decision)) => decision,
            Ok(Err(_)) => {
                state.pending_approvals.write().await.remove(&session_id);
                return api_error(StatusCode::FORBIDDEN, "transfer approval channel closed");
            }
            Err(_) => {
                state.pending_approvals.write().await.remove(&session_id);
                return api_error(StatusCode::FORBIDDEN, "transfer approval timed out");
            }
        };
        state.pending_approvals.write().await.remove(&session_id);

        match decision {
            ApprovalDecision::Reject => {
                return api_error(StatusCode::FORBIDDEN, "transfer rejected by receiver");
            }
            ApprovalDecision::Accept(ids) => {
                let valid: std::collections::HashSet<&str> =
                    files.iter().map(|file| file.id.as_str()).collect();
                let mut selected: Vec<String> = Vec::new();
                for id in ids {
                    if !valid.contains(id.as_str()) {
                        return api_error(
                            StatusCode::BAD_REQUEST,
                            format!("selected file id {id} is not part of this transfer"),
                        );
                    }
                    if !selected.contains(&id) {
                        selected.push(id);
                    }
                }
                selected
            }
        }
    };

    if selected.is_empty() {
        return StatusCode::NO_CONTENT.into_response();
    }

    let mut session_files = HashMap::new();
    let mut tokens = HashMap::new();
    for file in files {
        if !selected.contains(&file.id) {
            continue;
        }
        let token = uuid::Uuid::new_v4().simple().to_string();
        tokens.insert(file.id.clone(), token.clone());
        session_files.insert(
            file.id.clone(),
            IncomingFile {
                file_name: file.file_name.clone(),
                size: file.size,
                file_type: file.file_type.clone(),
                sha256: file.sha256.clone(),
                token,
                received: 0,
                state: FileState::Pending,
            },
        );
    }

    state.active_sessions.write().await.insert(
        session_id.clone(),
        ActiveSession {
            peer_ip: addr.ip(),
            peer_alias,
            files: session_files,
            download_dir,
            created_at: std::time::Instant::now(),
        },
    );

    (
        StatusCode::OK,
        Json(PrepareUploadResponse {
            session_id,
            files: tokens,
        }),
    )
        .into_response()
}

async fn upload(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(query): Query<UploadQuery>,
    body: Body,
) -> Response {
    let (file_name, file_type, expected_sha, declared_size, download_dir, peer_alias) = {
        let mut sessions = state.active_sessions.write().await;
        let Some(session) = sessions.get_mut(&query.session_id) else {
            return api_error(StatusCode::FORBIDDEN, "unknown session");
        };
        if session.peer_ip != addr.ip() {
            return api_error(StatusCode::FORBIDDEN, "session belongs to another device");
        }
        let peer_alias = session.peer_alias.clone();
        let download_dir = session.download_dir.clone();
        let Some(file) = session.files.get_mut(&query.file_id) else {
            return api_error(StatusCode::FORBIDDEN, "unknown file id");
        };
        if !security::constant_time_eq(&file.token, &query.token) {
            return api_error(StatusCode::FORBIDDEN, "invalid upload token");
        }
        match file.state {
            FileState::Pending => {}
            FileState::Uploading => {
                return api_error(StatusCode::CONFLICT, "file upload already in progress");
            }
            FileState::Done => {
                return api_error(StatusCode::CONFLICT, "file already uploaded");
            }
            FileState::Failed(_) => {
                return api_error(StatusCode::CONFLICT, "file upload previously failed");
            }
        }
        file.state = FileState::Uploading;
        (
            file.file_name.clone(),
            file.file_type.clone(),
            file.sha256.clone(),
            file.size,
            download_dir,
            peer_alias,
        )
    };

    let target = match security::resolve_download_path(&download_dir, &file_name).await {
        Ok(path) => path,
        Err(error) => {
            mark_failed(&state, &query.session_id, &query.file_id, error.to_string()).await;
            return api_error(StatusCode::BAD_REQUEST, error.to_string());
        }
    };

    let stream_result = stream_body(
        &state,
        body,
        &target,
        &query.session_id,
        &query.file_id,
        declared_size,
    )
    .await;

    let (received, actual_sha) = match stream_result {
        Ok(result) => result,
        Err(message) => {
            let _ = tokio::fs::remove_file(&target).await;
            mark_failed(&state, &query.session_id, &query.file_id, message.clone()).await;
            return api_error(StatusCode::BAD_REQUEST, message);
        }
    };

    if declared_size > 0 && received != declared_size {
        let _ = tokio::fs::remove_file(&target).await;
        let message = format!("size mismatch: expected {declared_size} bytes, received {received}");
        mark_failed(&state, &query.session_id, &query.file_id, message.clone()).await;
        return api_error(StatusCode::BAD_REQUEST, message);
    }

    if let Some(expected) = expected_sha {
        if !security::verify_sha256(&expected, &actual_sha) {
            let _ = tokio::fs::remove_file(&target).await;
            let message = "SHA-256 mismatch".to_string();
            mark_failed(&state, &query.session_id, &query.file_id, message.clone()).await;
            return api_error(StatusCode::UNPROCESSABLE_ENTITY, message);
        }
    }

    {
        let mut sessions = state.active_sessions.write().await;
        if let Some(session) = sessions.get_mut(&query.session_id) {
            if let Some(file) = session.files.get_mut(&query.file_id) {
                file.state = FileState::Done;
                file.received = received;
            }
        }
    }

    state
        .record_incoming(IncomingRecord {
            file_name: file_name.clone(),
            path: target.to_string_lossy().to_string(),
            size: received,
            file_type,
            peer_alias,
            peer_ip: addr.ip().to_string(),
            sha256: actual_sha,
        })
        .await;

    tracing::info!(file = %file_name, bytes = received, path = %target.display(), "inbound file saved");
    StatusCode::OK.into_response()
}

async fn cancel(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(query): Query<CancelQuery>,
) -> Response {
    let removed = {
        let mut sessions = state.active_sessions.write().await;
        match sessions.get(&query.session_id) {
            Some(session) if session.peer_ip != addr.ip() => {
                return api_error(StatusCode::FORBIDDEN, "session belongs to another device");
            }
            Some(_) => sessions.remove(&query.session_id).is_some(),
            None => false,
        }
    };

    if let Some(pending) = state
        .pending_approvals
        .write()
        .await
        .remove(&query.session_id)
    {
        let _ = pending.decision.send(ApprovalDecision::Reject);
    }

    if removed {
        tracing::info!(session = %query.session_id, "inbound session cancelled");
        StatusCode::OK.into_response()
    } else {
        api_error(StatusCode::NOT_FOUND, "unknown session")
    }
}

async fn mark_failed(state: &Arc<AppState>, session_id: &str, file_id: &str, message: String) {
    let mut sessions = state.active_sessions.write().await;
    if let Some(session) = sessions.get_mut(session_id) {
        if let Some(file) = session.files.get_mut(file_id) {
            file.state = FileState::Failed(message);
        }
    }
}

async fn stream_body(
    state: &Arc<AppState>,
    body: Body,
    target: &Path,
    session_id: &str,
    file_id: &str,
    declared_size: u64,
) -> Result<(u64, String), String> {
    let mut file = tokio::fs::File::create(target)
        .await
        .map_err(|error| format!("failed to create destination: {error}"))?;
    let mut stream = body.into_data_stream();
    let mut hasher = Sha256::new();
    let mut received: u64 = 0;
    let mut last_report: u64 = 0;

    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|error| format!("failed to read request body: {error}"))?;
        received += bytes.len() as u64;
        if declared_size > 0 && received > declared_size {
            return Err(format!(
                "body exceeded declared size of {declared_size} bytes"
            ));
        }
        hasher.update(&bytes);
        file.write_all(&bytes)
            .await
            .map_err(|error| format!("failed to write file: {error}"))?;

        if received - last_report >= PROGRESS_UPDATE_BYTES {
            last_report = received;
            let mut sessions = state.active_sessions.write().await;
            if let Some(session) = sessions.get_mut(session_id) {
                if let Some(incoming) = session.files.get_mut(file_id) {
                    incoming.received = received;
                }
            }
        }
    }

    file.flush()
        .await
        .map_err(|error| format!("failed to flush file: {error}"))?;
    Ok((received, hex::encode(hasher.finalize())))
}

/// Best-effort check that a peer IP is loopback (used by tests).
#[allow(dead_code)]
fn is_loopback(ip: IpAddr) -> bool {
    ip.is_loopback()
}
