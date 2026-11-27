//! Outbound LocalSend v2 client.
//!
//! LocalSend peers use ephemeral self-signed certificates, so this client is
//! intentionally scoped to LAN peer connections and accepts invalid certs.
//! Discovery fingerprints are still surfaced to the caller for pinning.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use reqwest::{Client, Response, StatusCode};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio_util::io::ReaderStream;

use crate::config::Protocol;
use crate::crypto::DeviceIdentity;
use crate::protocol::types::{DeviceInfo, PrepareUploadResponse};

pub const REGISTER_TIMEOUT: Duration = Duration::from_secs(2);
/// Devices waking from the background can take several seconds to finish the
/// TLS handshake, so a directly addressed target gets a more patient budget
/// than announcement replies and subnet scans.
pub const PEER_RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
const PREPARE_TIMEOUT: Duration = Duration::from_secs(120);
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("PIN is required or was incorrect")]
    PinRequired,
    #[error("peer rejected the transfer: {0}")]
    Rejected(String),
    #[error("peer is busy with another transfer")]
    Busy,
    #[error("peer rate-limited the request")]
    RateLimited,
    #[error("checksum verification failed on the receiver")]
    ChecksumMismatch,
    #[error("peer returned HTTP {code}: {message}")]
    Status { code: u16, message: String },
}

/// A receiver-accepted upload session.
#[derive(Debug, Clone)]
pub struct PreparedUpload {
    pub session_id: String,
    /// file id -> upload token
    pub tokens: HashMap<String, String>,
}

/// Result of `prepare-upload`.
#[derive(Debug)]
pub enum PrepareOutcome {
    /// The receiver accepted a subset of files and issued upload tokens.
    Ready(PreparedUpload),
    /// HTTP 204: the receiver handled the payload without an upload (text preview).
    NoTransferNeeded,
}

/// Build the shared outbound HTTP client.
///
/// Some LocalSend peers (observed on LocalSend 2.2 Android) enforce mutual TLS
/// and abort requests without a client certificate, so the ephemeral identity
/// is attached when available.
pub fn build_client(identity: &DeviceIdentity) -> Client {
    let mut builder = Client::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .connect_timeout(Duration::from_secs(3))
        .pool_max_idle_per_host(8)
        .user_agent(concat!("localsend-mcp/", env!("CARGO_PKG_VERSION")));
    if let (Some(key), Some(cert)) = (identity.key_pem.as_deref(), identity.cert_pem.as_deref()) {
        // reqwest expects the PKCS#8 private key followed by the certificate.
        let mut pem = String::with_capacity(key.len() + cert.len());
        pem.push_str(key);
        pem.push_str(cert);
        match reqwest::Identity::from_pem(pem.as_bytes()) {
            Ok(client_identity) => {
                builder = builder.identity(client_identity);
            }
            Err(error) => {
                tracing::warn!(%error, "failed to load client identity; outbound mTLS unavailable");
            }
        }
    }
    builder.build().expect("failed to build reqwest client")
}

/// Base URL for a peer.
pub fn base_url(protocol: Protocol, ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(_) => format!("{}://{}:{}", protocol.as_str(), ip, port),
        IpAddr::V6(_) => format!("{}://[{}]:{}", protocol.as_str(), ip, port),
    }
}

fn truncate_body(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.chars().count() <= 300 {
        trimmed.to_string()
    } else {
        let snippet: String = trimmed.chars().take(300).collect();
        format!("{snippet}...")
    }
}

async fn map_error(response: Response) -> ClientError {
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    let message = truncate_body(&body);
    match status {
        StatusCode::UNAUTHORIZED => ClientError::PinRequired,
        StatusCode::FORBIDDEN => ClientError::Rejected(if message.is_empty() {
            "transfer rejected by receiver".to_string()
        } else {
            message
        }),
        StatusCode::CONFLICT => ClientError::Busy,
        StatusCode::TOO_MANY_REQUESTS => ClientError::RateLimited,
        StatusCode::UNPROCESSABLE_ENTITY => ClientError::ChecksumMismatch,
        other => ClientError::Status {
            code: other.as_u16(),
            message,
        },
    }
}

/// Register with a peer using an already-known protocol.
pub async fn register_at(
    client: &Client,
    protocol: Protocol,
    ip: IpAddr,
    port: u16,
    info: &DeviceInfo,
    timeout: Duration,
) -> Result<DeviceInfo, ClientError> {
    let url = format!("{}/api/localsend/v2/register", base_url(protocol, ip, port));
    let response = client
        .post(url)
        .json(&info.as_registration())
        .timeout(timeout)
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(map_error(response).await);
    }
    let info: DeviceInfo = response.json().await?;
    // Peers omit `port`/`protocol` outside multicast announcements; the dialled
    // endpoint is the authoritative answer.
    Ok(info.with_unspecified_defaults(port, protocol.as_str()))
}

/// Render an error together with its source chain.
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut rendered = error.to_string();
    let mut source = error.source();
    while let Some(current) = source {
        rendered.push_str(": ");
        rendered.push_str(&current.to_string());
        source = current.source();
    }
    rendered
}

/// Probe a peer with the preferred protocol, then the alternate one.
pub async fn probe_and_register(
    client: &Client,
    info: &DeviceInfo,
    ip: IpAddr,
    port: u16,
    preferred: Protocol,
    timeout: Duration,
) -> Option<(Protocol, DeviceInfo)> {
    for protocol in [preferred, preferred.alternate()] {
        match register_at(client, protocol, ip, port, info, timeout).await {
            Ok(peer) => return Some((protocol, peer)),
            Err(error) => tracing::debug!(
                %protocol,
                %ip,
                port,
                error = %error_chain(&error),
                "register probe failed"
            ),
        }
    }
    None
}

/// Send `prepare-upload` and interpret the receiver's decision.
pub async fn prepare_upload(
    client: &Client,
    protocol: Protocol,
    ip: IpAddr,
    port: u16,
    info: &DeviceInfo,
    files: &HashMap<String, crate::protocol::types::FileMetadata>,
    pin: Option<&str>,
) -> Result<PrepareOutcome, ClientError> {
    let mut url = format!(
        "{}/api/localsend/v2/prepare-upload",
        base_url(protocol, ip, port)
    );
    if let Some(pin) = pin.filter(|pin| !pin.is_empty()) {
        url.push_str("?pin=");
        url.push_str(&urlencoding(pin));
    }

    let body = crate::protocol::types::PrepareUploadRequest {
        info: info.as_registration(),
        files: files.clone(),
    };
    let response = client
        .post(url)
        .json(&body)
        .timeout(PREPARE_TIMEOUT)
        .send()
        .await?;

    match response.status() {
        StatusCode::OK => {
            let parsed: PrepareUploadResponse = response.json().await?;
            Ok(PrepareOutcome::Ready(PreparedUpload {
                session_id: parsed.session_id,
                tokens: parsed.files,
            }))
        }
        StatusCode::NO_CONTENT => Ok(PrepareOutcome::NoTransferNeeded),
        _ => Err(map_error(response).await),
    }
}

/// Stream a local file to a receiver.
#[allow(clippy::too_many_arguments)]
pub async fn upload_file(
    client: &Client,
    protocol: Protocol,
    ip: IpAddr,
    port: u16,
    session_id: &str,
    file_id: &str,
    token: &str,
    path: &Path,
    size: u64,
) -> Result<(), ClientError> {
    let file = tokio::fs::File::open(path).await?;
    let body = reqwest::Body::wrap_stream(ReaderStream::new(file));
    let url = format!("{}/api/localsend/v2/upload", base_url(protocol, ip, port));
    let response = client
        .post(url)
        .query(&[
            ("sessionId", session_id),
            ("fileId", file_id),
            ("token", token),
        ])
        .header(reqwest::header::CONTENT_LENGTH, size)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(body)
        .timeout(UPLOAD_TIMEOUT)
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(map_error(response).await);
    }
    Ok(())
}

/// Upload an in-memory payload (used for text transfers).
#[allow(clippy::too_many_arguments)]
pub async fn upload_bytes(
    client: &Client,
    protocol: Protocol,
    ip: IpAddr,
    port: u16,
    session_id: &str,
    file_id: &str,
    token: &str,
    bytes: Vec<u8>,
) -> Result<(), ClientError> {
    let size = bytes.len() as u64;
    let url = format!("{}/api/localsend/v2/upload", base_url(protocol, ip, port));
    let response = client
        .post(url)
        .query(&[
            ("sessionId", session_id),
            ("fileId", file_id),
            ("token", token),
        ])
        .header(reqwest::header::CONTENT_LENGTH, size)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(bytes)
        .timeout(UPLOAD_TIMEOUT)
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(map_error(response).await);
    }
    Ok(())
}

/// Cancel an outbound session on the receiver.
pub async fn cancel_session(
    client: &Client,
    protocol: Protocol,
    ip: IpAddr,
    port: u16,
    session_id: &str,
) -> Result<(), ClientError> {
    let url = format!("{}/api/localsend/v2/cancel", base_url(protocol, ip, port));
    let response = client
        .post(url)
        .query(&[("sessionId", session_id)])
        .timeout(Duration::from_secs(5))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(map_error(response).await);
    }
    Ok(())
}

/// Hash a file with SHA-256 without buffering it in memory.
pub async fn hash_file(path: &Path) -> Result<String, std::io::Error> {
    use sha2::{Digest, Sha256};
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Minimal percent-encoding for query values (PINs are digits, but be strict).
fn urlencoding(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char)
            }
            other => encoded.push_str(&format!("%{other:02X}")),
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_ipv4_and_ipv6_base_urls() {
        assert_eq!(
            base_url(Protocol::Https, "192.168.1.5".parse().unwrap(), 53317),
            "https://192.168.1.5:53317"
        );
        assert_eq!(
            base_url(Protocol::Http, "::1".parse().unwrap(), 53317),
            "http://[::1]:53317"
        );
    }

    #[test]
    fn encodes_pin_query_values() {
        assert_eq!(urlencoding("1234"), "1234");
        assert_eq!(urlencoding("a b"), "a%20b");
    }

    #[test]
    fn build_client_accepts_ephemeral_identity() {
        let https = crate::crypto::generate_identity(Protocol::Https, &["localhost".to_string()])
            .expect("identity generation failed");
        let _ = build_client(&https);
        let http = crate::crypto::generate_identity(Protocol::Http, &[])
            .expect("identity generation failed");
        let _ = build_client(&http);
    }
}
