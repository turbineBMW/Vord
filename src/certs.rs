//! Client certificates: for a server that only lets in devices holding one
//! (mutual TLS, often a proxy in front of Vaultwarden). One per host, kept
//! as PEM (the certificate, then its private key) in
//! `$XDG_DATA_HOME/vord/certs/<host>.pem`, 0600. The key is not encrypted:
//! Vord needs it before anything is unlocked, for the login itself. It opens
//! the server's door, never the vault.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The largest file worth reading as a certificate.
const MAX_SIZE: u64 = 256 * 1024;

fn host(server: &str) -> Option<String> {
    url::Url::parse(server).ok()?.host_str().map(str::to_string)
}

fn path_in(dir: &Path, server: &str) -> Option<PathBuf> {
    Some(dir.join("certs").join(format!("{}.pem", host(server)?)))
}

fn parse(pem: &[u8]) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("The certificate can't be read: {e}"))?;
    if certs.is_empty() {
        return Err("The file has no certificate. Vord needs a PEM file with the certificate and its private key.".into());
    }
    let key = PrivateKeyDer::from_pem_slice(pem).map_err(|_| {
        "The file has no private key Vord can use. It needs a PEM file with the certificate and its private key, without a password.".to_string()
    })?;
    Ok((certs, key))
}

fn config(pem: &[u8], roots: RootCertStore) -> Result<ClientConfig, String> {
    let (certs, key) = parse(pem)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| format!("The certificate and its private key don't work together: {e}"))
}

/// Whether this server has a certificate.
pub fn has(server: &str) -> bool {
    path_in(&crate::store::dir(), server).is_some_and(|p| p.is_file())
}

fn load(server: &str) -> Option<Vec<u8>> {
    let path = path_in(&crate::store::dir(), server)?;
    match std::fs::read(&path) {
        Ok(pem) => Some(pem),
        Err(error) => {
            if error.kind() != std::io::ErrorKind::NotFound {
                log::warn!("can't read the client certificate: {error}");
            }
            None
        }
    }
}

/// Keep the certificate and key in `file` for this server, once they are
/// known to be usable.
pub fn add(server: &str, file: &Path) -> Result<(), String> {
    add_to(&crate::store::dir(), server, file)
}

fn add_to(dir: &Path, server: &str, file: &Path) -> Result<(), String> {
    let to = path_in(dir, server).ok_or("The address has no host name.")?;
    let size = std::fs::metadata(file).map_err(|e| e.to_string())?.len();
    if size > MAX_SIZE {
        return Err("The file is too large to be a certificate.".into());
    }
    let pem = zeroize::Zeroizing::new(std::fs::read(file).map_err(|e| e.to_string())?);
    config(&pem, RootCertStore::empty())?;
    crate::store::write_private(&to, &pem).map_err(|e| e.to_string())
}

/// Forget this server's certificate.
pub fn remove(server: &str) -> Result<(), String> {
    let path = path_in(&crate::store::dir(), server).ok_or("The address has no host name.")?;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

/// The certificate as reqwest takes it, for the API.
pub fn identity(server: &str) -> Option<reqwest::Identity> {
    let pem = zeroize::Zeroizing::new(load(server)?);
    reqwest::Identity::from_pem(&pem)
        .inspect_err(|e| log::warn!("the client certificate is unusable: {e}"))
        .ok()
}

/// TLS settings with the certificate, for the notifications hub. `None`
/// when the host has none: the websocket's defaults do then.
pub fn tls(url: &str) -> Option<Result<Arc<ClientConfig>, String>> {
    let pem = zeroize::Zeroizing::new(load(url)?);
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    Some(config(&pem, roots).map(Arc::new))
}

/// What a TLS failure means when it is about the client's certificate.
pub fn explain(message: &str) -> Option<&'static str> {
    if message.contains("CertificateRequired") {
        return Some("it only lets in devices with a client certificate. Add this device's certificate and try again.");
    }
    let refused = [
        "BadCertificate",
        "UnknownCA",
        "CertificateUnknown",
        "CertificateExpired",
        "CertificateRevoked",
        "AccessDenied",
    ];
    (message.contains("received fatal alert") && refused.iter().any(|r| message.contains(r)))
        .then_some("it refused this device's client certificate.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const GOOD: &str = include_str!("../tests/vectors/client-cert.pem");
    const SERVER: &str = "https://vault.example.com:8443/base";

    fn file(dir: &Path, text: &str) -> PathBuf {
        let path = dir.join("in.pem");
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn keeps_a_usable_certificate_private_and_by_host() {
        let dir = tempfile::tempdir().unwrap();
        add_to(dir.path(), SERVER, &file(dir.path(), GOOD)).unwrap();
        let kept = dir.path().join("certs/vault.example.com.pem");
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), GOOD);
        let mode = std::fs::metadata(&kept).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // The hub (wss) finds what the API (https) was given.
        assert_eq!(
            path_in(dir.path(), "wss://vault.example.com/notifications/hub"),
            Some(kept)
        );
        assert!(reqwest::Identity::from_pem(GOOD.as_bytes()).is_ok());
    }

    #[test]
    fn refuses_what_would_not_work() {
        let dir = tempfile::tempdir().unwrap();
        let split = GOOD.find("-----BEGIN PRIVATE KEY").unwrap();
        for bad in ["", "not a certificate", &GOOD[..split], &GOOD[split..]] {
            assert!(add_to(dir.path(), SERVER, &file(dir.path(), bad)).is_err());
        }
        assert!(!dir.path().join("certs").exists());
    }

    #[test]
    fn explains_only_client_certificate_failures() {
        assert!(explain("received fatal alert: CertificateRequired")
            .unwrap()
            .contains("Add this device's"));
        assert!(explain("received fatal alert: BadCertificate")
            .unwrap()
            .contains("refused"));
        // The server's own certificate failing here is another matter.
        assert!(explain("invalid peer certificate: UnknownIssuer").is_none());
        assert!(explain("connection refused").is_none());
    }
}
