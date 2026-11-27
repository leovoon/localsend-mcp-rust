//! Security hardening for inbound LocalSend transfers.
//!
//! CVE-2025-27142: the `fileName` field of `prepare-upload` is attacker
//! controlled and may contain `..`, absolute paths, Windows drive prefixes or
//! null bytes. Every inbound name is validated component by component and the
//! resolved path is checked against the canonical download root.

use std::path::{Component, Path, PathBuf};

use thiserror::Error;
use tokio::fs;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SecurityError {
    #[error("file name is empty")]
    EmptyName,
    #[error("file name is too long")]
    NameTooLong,
    #[error("file name contains a null byte or control character")]
    ControlCharacter,
    #[error("file name contains a backslash")]
    Backslash,
    #[error("file name must be relative")]
    AbsolutePath,
    #[error("file name contains a parent-directory component")]
    ParentTraversal,
    #[error("file name contains an empty or current-directory component")]
    InvalidComponent,
    #[error("file name contains a Windows drive prefix or reserved name")]
    WindowsPath,
    #[error("resolved path escapes the download directory")]
    Escape,
    #[error("failed to resolve download path: {0}")]
    Io(String),
}

impl From<std::io::Error> for SecurityError {
    fn from(error: std::io::Error) -> Self {
        SecurityError::Io(error.to_string())
    }
}

const MAX_NAME_LEN: usize = 4096;
const MAX_COMPONENT_LEN: usize = 255;
const RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validate a LocalSend `fileName` and convert it to a safe relative path.
///
/// Nested folder transfers are supported (`docs/report.pdf`). Anything that
/// could escape the download root is rejected.
pub fn sanitize_relative_path(file_name: &str) -> Result<PathBuf, SecurityError> {
    if file_name.is_empty() {
        return Err(SecurityError::EmptyName);
    }
    if file_name.len() > MAX_NAME_LEN {
        return Err(SecurityError::NameTooLong);
    }
    if file_name.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(SecurityError::ControlCharacter);
    }
    // Backslashes are ambiguous across platforms; reject rather than guess.
    if file_name.contains('\\') {
        return Err(SecurityError::Backslash);
    }
    if file_name.starts_with('/') {
        return Err(SecurityError::AbsolutePath);
    }

    let mut sanitized = PathBuf::new();
    for segment in file_name.split('/') {
        if segment.is_empty() || segment == "." {
            return Err(SecurityError::InvalidComponent);
        }
        if segment == ".." {
            return Err(SecurityError::ParentTraversal);
        }
        if segment.len() > MAX_COMPONENT_LEN {
            return Err(SecurityError::NameTooLong);
        }
        if segment.contains(':') {
            return Err(SecurityError::WindowsPath);
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(SecurityError::WindowsPath);
        }
        let stem = segment
            .split_once('.')
            .map(|(stem, _)| stem)
            .unwrap_or(segment)
            .to_ascii_uppercase();
        if RESERVED_NAMES.contains(&stem.as_str()) {
            return Err(SecurityError::WindowsPath);
        }
        sanitized.push(segment);
    }

    // Defense in depth: reject any component the platform parser considers
    // non-normal, even if the string checks above were bypassed.
    for component in sanitized.components() {
        match component {
            Component::Normal(_) => {}
            Component::CurDir => return Err(SecurityError::InvalidComponent),
            Component::ParentDir => return Err(SecurityError::ParentTraversal),
            Component::RootDir | Component::Prefix(_) => return Err(SecurityError::AbsolutePath),
        }
    }

    Ok(sanitized)
}

/// Resolve an inbound `fileName` to a concrete path inside `root`.
///
/// Creates missing parent directories, rejects symlink escapes by
/// canonicalizing the parent, and picks a non-colliding file name.
pub async fn resolve_download_path(root: &Path, file_name: &str) -> Result<PathBuf, SecurityError> {
    let relative = sanitize_relative_path(file_name)?;

    fs::create_dir_all(root).await?;
    let canonical_root = fs::canonicalize(root).await?;

    let candidate = canonical_root.join(&relative);
    if !candidate.starts_with(&canonical_root) {
        return Err(SecurityError::Escape);
    }

    let parent = candidate
        .parent()
        .ok_or(SecurityError::InvalidComponent)?
        .to_path_buf();
    fs::create_dir_all(&parent).await?;
    let canonical_parent = fs::canonicalize(&parent).await?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(SecurityError::Escape);
    }

    let file_name = candidate
        .file_name()
        .ok_or(SecurityError::InvalidComponent)?
        .to_os_string();
    let mut target = canonical_parent.join(&file_name);
    if fs::try_exists(&target).await.unwrap_or(false) {
        let stem = Path::new(&file_name)
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".to_string());
        let extension = Path::new(&file_name)
            .extension()
            .map(|s| s.to_string_lossy().to_string());
        let mut found = None;
        for index in 1..10_000u32 {
            let name = match &extension {
                Some(ext) => format!("{stem} ({index}).{ext}"),
                None => format!("{stem} ({index})"),
            };
            let attempt = canonical_parent.join(&name);
            if !fs::try_exists(&attempt).await.unwrap_or(false) {
                found = Some(attempt);
                break;
            }
        }
        target = found.unwrap_or_else(|| {
            canonical_parent.join(format!("{stem}-{}.tmp", uuid::Uuid::new_v4().simple()))
        });
    }

    if !target.starts_with(&canonical_root) {
        return Err(SecurityError::Escape);
    }
    Ok(target)
}

/// Compare two hex SHA-256 digests, ignoring case and an optional `sha256:` prefix.
pub fn verify_sha256(expected: &str, actual: &str) -> bool {
    fn normalize(value: &str) -> String {
        value
            .trim()
            .strip_prefix("sha256:")
            .unwrap_or(value.trim())
            .to_ascii_lowercase()
    }
    !expected.trim().is_empty() && normalize(expected) == normalize(actual)
}

/// Constant-time comparison for PINs and session tokens.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b.iter()) {
        diff |= left ^ right;
    }
    diff == 0
}

/// Check an inbound PIN against the configured PIN.
///
/// A missing configured PIN means "no PIN required". A configured PIN always
/// requires an exact match.
pub fn pin_matches(configured: Option<&str>, provided: Option<&str>) -> bool {
    match configured {
        None => true,
        Some(expected) => match provided {
            Some(actual) => constant_time_eq(expected, actual),
            None => false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_parent_traversal() {
        assert_eq!(
            sanitize_relative_path("../etc/passwd"),
            Err(SecurityError::ParentTraversal)
        );
        assert_eq!(
            sanitize_relative_path("foo/../../bar"),
            Err(SecurityError::ParentTraversal)
        );
    }

    #[test]
    fn rejects_absolute_paths() {
        assert_eq!(
            sanitize_relative_path("/absolute/path"),
            Err(SecurityError::AbsolutePath)
        );
    }

    #[test]
    fn rejects_windows_paths() {
        assert_eq!(
            sanitize_relative_path("C:\\Windows\\evil.exe"),
            Err(SecurityError::Backslash)
        );
        assert_eq!(
            sanitize_relative_path("C:/Windows/evil.exe"),
            Err(SecurityError::WindowsPath)
        );
        assert_eq!(
            sanitize_relative_path("CON.txt"),
            Err(SecurityError::WindowsPath)
        );
    }

    #[test]
    fn rejects_null_bytes_and_controls() {
        assert_eq!(
            sanitize_relative_path("evil\0.txt"),
            Err(SecurityError::ControlCharacter)
        );
        assert_eq!(
            sanitize_relative_path("evil\n.txt"),
            Err(SecurityError::ControlCharacter)
        );
    }

    #[test]
    fn rejects_empty_and_dot_components() {
        assert_eq!(sanitize_relative_path(""), Err(SecurityError::EmptyName));
        assert_eq!(
            sanitize_relative_path("foo/./bar"),
            Err(SecurityError::InvalidComponent)
        );
        assert_eq!(
            sanitize_relative_path("foo//bar"),
            Err(SecurityError::InvalidComponent)
        );
    }

    #[test]
    fn accepts_nested_folder_paths() {
        assert_eq!(
            sanitize_relative_path("docs/report.pdf").unwrap(),
            PathBuf::from("docs/report.pdf")
        );
        assert_eq!(
            sanitize_relative_path("photos/2026/img 1.jpg").unwrap(),
            PathBuf::from("photos/2026/img 1.jpg")
        );
    }

    #[tokio::test]
    async fn resolves_paths_inside_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("inbox");
        let path = resolve_download_path(&root, "docs/report.pdf")
            .await
            .unwrap();
        assert!(path.starts_with(root.canonicalize().unwrap()));
        assert!(path.parent().unwrap().ends_with("docs"));
    }

    #[tokio::test]
    async fn rejects_traversal_at_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("inbox");
        assert_eq!(
            resolve_download_path(&root, "../escape.txt").await,
            Err(SecurityError::ParentTraversal)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejects_symlink_escape() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("inbox");
        let outside = dir.path().join("outside");
        tokio::fs::create_dir_all(&root).await.unwrap();
        tokio::fs::create_dir_all(&outside).await.unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();

        assert_eq!(
            resolve_download_path(&root, "link/evil.txt").await,
            Err(SecurityError::Escape)
        );
    }

    #[tokio::test]
    async fn avoids_collisions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("inbox");
        tokio::fs::create_dir_all(&root).await.unwrap();
        tokio::fs::write(root.join("report.pdf"), b"one")
            .await
            .unwrap();
        let path = resolve_download_path(&root, "report.pdf").await.unwrap();
        assert_eq!(path.file_name().unwrap(), "report (1).pdf");
    }

    #[test]
    fn checksum_comparison_is_case_insensitive() {
        assert!(verify_sha256("ABCDEF", "abcdef"));
        assert!(verify_sha256("sha256:ABCDEF", "abcdef"));
        assert!(!verify_sha256("abc", "abd"));
        assert!(!verify_sha256("", ""));
    }

    #[test]
    fn pin_policy() {
        assert!(pin_matches(None, None));
        assert!(pin_matches(None, Some("1234")));
        assert!(pin_matches(Some("1234"), Some("1234")));
        assert!(!pin_matches(Some("1234"), Some("4321")));
        assert!(!pin_matches(Some("1234"), None));
    }
}
