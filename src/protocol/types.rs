//! LocalSend Protocol v2 wire types.
//!
//! Field names on the wire are camelCase, while Rust uses snake_case.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::config::{Config, PROTOCOL_VERSION};

/// Device identity exchanged during discovery and registration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    pub alias: String,
    pub version: String,
    pub device_model: String,
    pub device_type: String,
    pub fingerprint: String,
    /// LocalSend apps only send this in multicast announcements; `0` means the
    /// field was absent until the transport fills in the dialled port.
    #[serde(default)]
    pub port: u16,
    /// Absent outside multicast announcements; empty means unspecified.
    #[serde(default)]
    pub protocol: String,
    /// Whether this device accepts `/prepare-download` requests.
    pub download: bool,
    /// `true` for multicast announcements, `false` for direct registration.
    #[serde(default)]
    pub announce: bool,
}

impl DeviceInfo {
    /// Fill in the fields LocalSend apps omit outside multicast announcements
    /// (`0` / empty via `#[serde(default)]`) with what the transport knows.
    pub fn with_unspecified_defaults(mut self, port: u16, protocol: &str) -> Self {
        if self.port == 0 {
            self.port = port;
        }
        if self.protocol.is_empty() {
            self.protocol = protocol.to_string();
        }
        self
    }

    pub fn from_config(config: &Config, fingerprint: &str) -> Self {
        Self {
            alias: config.alias.clone(),
            version: PROTOCOL_VERSION.to_string(),
            device_model: config.device_model.clone(),
            device_type: config.device_type.clone(),
            fingerprint: fingerprint.to_string(),
            port: config.port,
            protocol: config.protocol.as_str().to_string(),
            download: false,
            announce: true,
        }
    }

    pub fn as_registration(&self) -> Self {
        let mut info = self.clone();
        info.announce = false;
        info
    }
}

/// Metadata for a single file in a `prepare-upload` request.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FileMetadata {
    pub id: String,
    pub file_name: String,
    pub size: u64,
    pub file_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Text preview for `text/plain` transfers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    /// Free-form extra metadata (last modified, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

impl FileMetadata {
    pub fn is_text(&self) -> bool {
        self.file_type
            .split(';')
            .next()
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/plain"))
    }
}

/// `POST /api/localsend/v2/prepare-upload` request body.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareUploadRequest {
    pub info: DeviceInfo,
    pub files: HashMap<String, FileMetadata>,
}

/// `POST /api/localsend/v2/prepare-upload` success response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareUploadResponse {
    pub session_id: String,
    /// file id -> upload token
    pub files: HashMap<String, String>,
}

/// Error body returned by this server for protocol-level failures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiError {
    pub message: String,
}

impl ApiError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Text transfers use LocalSend's `text/plain` file convention.
pub const TEXT_FILE_NAME: &str = "message.txt";
pub const TEXT_MIME: &str = "text/plain";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_info_serializes_camel_case() {
        let info = DeviceInfo {
            alias: "LocalSend MCP".into(),
            version: "2.0".into(),
            device_model: "Rust MCP".into(),
            device_type: "headless".into(),
            fingerprint: "abc".into(),
            port: 53317,
            protocol: "https".into(),
            download: false,
            announce: true,
        };
        let value = serde_json::to_value(&info).unwrap();
        assert_eq!(value["deviceModel"], "Rust MCP");
        assert_eq!(value["deviceType"], "headless");
        assert_eq!(value["announce"], true);
        assert!(value.get("device_model").is_none());
    }

    #[test]
    fn device_info_accepts_reply_without_port_or_protocol() {
        // Shape LocalSend apps return for `/info` and `/register`.
        let payload = r#"{
            "alias": "Neon",
            "version": "2.2",
            "deviceModel": "Vivo",
            "deviceType": "mobile",
            "fingerprint": "C9D2",
            "download": false
        }"#;
        let info: DeviceInfo = serde_json::from_str(payload).unwrap();
        assert_eq!((info.port, info.protocol.as_str()), (0, ""));

        let filled = info.clone().with_unspecified_defaults(53318, "https");
        assert_eq!((filled.port, filled.protocol.as_str()), (53318, "https"));

        // Values a peer did announce are never overwritten.
        let announced = DeviceInfo {
            port: 53317,
            protocol: "http".into(),
            ..info
        }
        .with_unspecified_defaults(53318, "https");
        assert_eq!(
            (announced.port, announced.protocol.as_str()),
            (53317, "http")
        );
    }

    #[test]
    fn prepare_upload_request_deserializes_spec_payload() {
        let payload = r#"{
            "info": {
                "alias": "Phone",
                "version": "2.0",
                "deviceModel": "Pixel",
                "deviceType": "mobile",
                "fingerprint": "fp-1",
                "port": 53317,
                "protocol": "https",
                "download": false,
                "announce": false
            },
            "files": {
                "file-1": {
                    "id": "file-1",
                    "fileName": "docs/report.pdf",
                    "size": 1234,
                    "fileType": "application/pdf",
                    "sha256": "deadbeef",
                    "metadata": {"modified": "2026-01-01T00:00:00Z"}
                }
            }
        }"#;
        let request: PrepareUploadRequest = serde_json::from_str(payload).unwrap();
        let file = request.files.get("file-1").unwrap();
        assert_eq!(file.file_name, "docs/report.pdf");
        assert_eq!(file.file_type, "application/pdf");
        assert_eq!(file.size, 1234);
    }

    #[test]
    fn prepare_upload_response_serializes_session_id() {
        let response = PrepareUploadResponse {
            session_id: "session-1".into(),
            files: HashMap::from([("file-1".to_string(), "token-1".to_string())]),
        };
        let value = serde_json::to_value(&response).unwrap();
        assert_eq!(value["sessionId"], "session-1");
        assert_eq!(value["files"]["file-1"], "token-1");
    }

    #[test]
    fn text_file_detection_handles_parameters() {
        let file = FileMetadata {
            id: "1".into(),
            file_name: "message.txt".into(),
            size: 5,
            file_type: "text/plain; charset=utf-8".into(),
            sha256: None,
            preview: Some("hello".into()),
            metadata: None,
        };
        assert!(file.is_text());
    }
}
