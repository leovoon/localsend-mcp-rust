//! Ephemeral identity for the LocalSend receiver.
//!
//! In HTTPS mode the fingerprint is the SHA-256 digest of the DER-encoded
//! self-signed certificate, matching the LocalSend v2 convention. In HTTP mode
//! a random identifier is used instead.

use anyhow::{Context, Result};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_RSA_SHA256};
use rsa::pkcs8::EncodePrivateKey;
use sha2::{Digest, Sha256};

use crate::config::Protocol;

const RSA_KEY_BITS: u16 = 2048;

/// Identity material advertised to peers.
#[derive(Debug, Clone)]
pub struct DeviceIdentity {
    /// SHA-256 of the DER certificate (HTTPS) or a random UUID (HTTP).
    pub fingerprint: String,
    /// PEM-encoded self-signed certificate (HTTPS only).
    pub cert_pem: Option<String>,
    /// PEM-encoded private key (HTTPS only).
    pub key_pem: Option<String>,
}

/// Generate a fresh identity for this process.
///
/// `sans` should contain the local hostnames and IP addresses peers may use to
/// reach this receiver. The certificate is intentionally ephemeral: it is
/// regenerated on every start, exactly like the reference LocalSend apps.
pub fn generate_identity(protocol: Protocol, sans: &[String]) -> Result<DeviceIdentity> {
    match protocol {
        Protocol::Http => Ok(DeviceIdentity {
            fingerprint: uuid::Uuid::new_v4().simple().to_string(),
            cert_pem: None,
            key_pem: None,
        }),
        Protocol::Https => {
            // LocalSend 2.x peers (observed on Android) enforce mutual TLS and
            // abort connections whose client certificate is not RSA, so the
            // ephemeral identity uses RSA-2048.
            let mut rng = rand_core::OsRng;
            let private_key = rsa::RsaPrivateKey::new(&mut rng, RSA_KEY_BITS.into())
                .context("failed to generate RSA key")?;
            let key_pem = private_key
                .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
                .context("failed to serialize RSA key")?;
            let key_pair =
                KeyPair::from_pkcs8_pem_and_sign_algo(key_pem.as_str(), &PKCS_RSA_SHA256)
                    .context("failed to load RSA key pair")?;
            let mut params = CertificateParams::new(sans.to_vec())
                .context("failed to build certificate parameters")?;
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "LocalSend MCP");
            dn.push(DnType::OrganizationName, "LocalSend MCP");
            params.distinguished_name = dn;

            let cert = params
                .self_signed(&key_pair)
                .context("failed to self-sign TLS certificate")?;
            let fingerprint = fingerprint_der(cert.der().as_ref());
            Ok(DeviceIdentity {
                fingerprint,
                cert_pem: Some(cert.pem()),
                key_pem: Some(key_pem.to_string()),
            })
        }
    }
}

/// SHA-256 hex digest of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// SHA-256 hex digest of a DER-encoded certificate.
pub fn fingerprint_der(der: &[u8]) -> String {
    sha256_hex(der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_identity_has_certificate_and_fingerprint() {
        let identity = generate_identity(
            Protocol::Https,
            &["localhost".to_string(), "127.0.0.1".to_string()],
        )
        .unwrap();
        let cert = identity.cert_pem.unwrap();
        let key = identity.key_pem.unwrap();
        assert!(cert.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(key.starts_with("-----BEGIN PRIVATE KEY-----"));
        assert_eq!(identity.fingerprint.len(), 64);
        assert!(identity.fingerprint.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn http_identity_uses_random_fingerprint() {
        let a = generate_identity(Protocol::Http, &[]).unwrap();
        let b = generate_identity(Protocol::Http, &[]).unwrap();
        assert_eq!(a.fingerprint.len(), 32);
        assert_ne!(a.fingerprint, b.fingerprint);
        assert!(a.cert_pem.is_none());
    }

    #[test]
    fn fingerprint_is_sha256_of_der() {
        let der = b"example der bytes";
        let expected = sha256_hex(der);
        assert_eq!(fingerprint_der(der), expected);
        assert_eq!(expected.len(), 64);
    }
}
