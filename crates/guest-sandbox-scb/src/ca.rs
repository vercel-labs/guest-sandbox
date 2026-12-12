//! Ephemeral sandbox egress CA and per-host leaf certificate minting.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt as _, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};
use time::{Duration as TimeDuration, OffsetDateTime};
use x509_parser::prelude::FromDer as _;
use zeroize::Zeroizing;

use crate::error::{ErrorCode, ScbError};
use crate::types::normalize_host;

const MAX_CA_KEYPAIR_BYTES: usize = 64 * 1024;
const MAX_LEAF_CACHE_ENTRIES: usize = 256;
const CA_TTL_DAYS: i64 = 14;
const LEAF_TTL_HOURS: i64 = 12;
const LEAF_REFRESH_SKEW_SECS: i64 = 300;

#[derive(Default)]
struct LeafCertCache {
    entries: HashMap<String, (Arc<CertifiedKey>, OffsetDateTime)>,
    order: VecDeque<String>,
}

impl LeafCertCache {
    fn get_valid(&mut self, host: &str, now: OffsetDateTime) -> Option<Arc<CertifiedKey>> {
        let refresh_cutoff = now + TimeDuration::seconds(LEAF_REFRESH_SKEW_SECS);
        let (cert, not_after) = self.entries.get(host)?;
        if *not_after <= refresh_cutoff {
            return None;
        }
        let cloned = cert.clone();
        self.touch(host);
        Some(cloned)
    }

    fn insert(&mut self, host: String, cert: Arc<CertifiedKey>, not_after: OffsetDateTime) {
        if self.entries.contains_key(&host) {
            self.entries.insert(host.clone(), (cert, not_after));
            self.touch(&host);
            return;
        }
        while self.entries.len() >= MAX_LEAF_CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.push_back(host.clone());
        self.entries.insert(host, (cert, not_after));
    }

    fn touch(&mut self, host: &str) {
        if let Some(pos) = self.order.iter().position(|entry| entry == host) {
            let _ = self.order.remove(pos);
            self.order.push_back(host.to_owned());
        }
    }
}

/// Ephemeral TLS certificate authority used to mint per-host leaf certificates
/// for intercepted Stage B HTTPS connections.
///
/// The private key stays strictly in memory (never registered in the host OS
/// trust store).
pub struct CertAuthority {
    ca_cert_der: CertificateDer<'static>,
    ca_cert_pem: String,
    ca_not_after: OffsetDateTime,
    issuer: Issuer<'static, KeyPair>,
    leaf_key: KeyPair,
    leaf_signing_key: Arc<dyn SigningKey>,
    provider: Arc<CryptoProvider>,
    leaf_cache: Mutex<LeafCertCache>,
}

impl std::fmt::Debug for CertAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertAuthority")
            .field("ca_cert_der_len", &self.ca_cert_der.len())
            .finish_non_exhaustive()
    }
}

impl CertAuthority {
    /// Generates a fresh ECDSA P-256 sandbox egress root CA using `ring`.
    ///
    /// # Errors
    /// Returns [`ErrorCode::UpstreamFailed`] if certificate generation fails.
    pub fn generate() -> Result<Self, ScbError> {
        let now = OffsetDateTime::now_utc();
        let ca_not_before = now - TimeDuration::minutes(5);
        let ca_not_after = now + TimeDuration::days(CA_TTL_DAYS);

        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("failed to create CA params: {err}"),
            )
        })?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.key_identifier_method = KeyIdMethod::Sha256;
        params.not_before = ca_not_before;
        params.not_after = ca_not_after;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "guest-sandbox-scb-ca");
        params.distinguished_name = dn;

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("failed to generate CA keypair: {err}"),
            )
        })?;
        let ca_cert = params.self_signed(&ca_key).map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("failed to self-sign CA certificate: {err}"),
            )
        })?;

        let ca_cert_der = ca_cert.der().clone();
        let ca_cert_pem = ca_cert.pem();
        let issuer = Issuer::new(params, ca_key);

        Self::from_parts(ca_cert_der, ca_cert_pem, ca_not_after, issuer)
    }

    fn from_parts(
        ca_cert_der: CertificateDer<'static>,
        ca_cert_pem: String,
        ca_not_after: OffsetDateTime,
        issuer: Issuer<'static, KeyPair>,
    ) -> Result<Self, ScbError> {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("failed to generate shared leaf keypair: {err}"),
            )
        })?;
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let leaf_signing_key = provider
            .key_provider
            .load_private_key(key_der)
            .map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("failed to load shared leaf private key: {err}"),
                )
            })?;
        Ok(Self {
            ca_cert_der,
            ca_cert_pem,
            ca_not_after,
            issuer,
            leaf_key,
            leaf_signing_key,
            provider,
            leaf_cache: Mutex::new(LeafCertCache::default()),
        })
    }

    /// Reconstructs a [`CertAuthority`] from separate PEM-encoded CA certificate
    /// and private key strings (`PKCS#8` or `SEC1` EC PEM).
    ///
    /// # Errors
    /// Returns [`ErrorCode::UpstreamFailed`] if either PEM is invalid or mismatched.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, ScbError> {
        let ca_cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("failed to parse CA certificate PEM: {err}"),
            )
        })?;
        let (_, parsed) = x509_parser::prelude::X509Certificate::from_der(ca_cert_der.as_ref())
            .map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("failed to inspect CA certificate validity: {err}"),
                )
            })?;
        let ca_not_after = OffsetDateTime::from_unix_timestamp(
            parsed.validity().not_after.timestamp(),
        )
        .map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("invalid CA expiration timestamp: {err}"),
            )
        })?;
        let ca_key = KeyPair::from_pem(key_pem).map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("failed to parse CA private key PEM: {err}"),
            )
        })?;
        let issuer = Issuer::from_ca_cert_pem(cert_pem, ca_key).map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("failed to build CA issuer from PEM: {err}"),
            )
        })?;

        Self::from_parts(ca_cert_der, cert_pem.to_owned(), ca_not_after, issuer)
    }

    /// Loads a [`CertAuthority`] from the combined PEM format containing one
    /// `CERTIFICATE` block and one `PRIVATE KEY` (or `EC PRIVATE KEY`) block.
    ///
    /// # Errors
    /// Returns [`ErrorCode::UpstreamFailed`] if blocks are missing, duplicated,
    /// unexpected, or invalid.
    pub fn from_combined_pem(combined_pem: &str) -> Result<Self, ScbError> {
        let mut cert_block: Option<String> = None;
        let mut key_block: Option<Zeroizing<String>> = None;

        let mut remaining = combined_pem;
        while let Some(begin_rel) = remaining.find("-----BEGIN ") {
            let after_begin = &remaining[begin_rel..];
            let Some(header_end_rel) = after_begin.find("-----") else {
                return Err(ScbError::new(
                    ErrorCode::UpstreamFailed,
                    "malformed PEM BEGIN line in CA keypair",
                ));
            };
            // Find the closing `-----` of the BEGIN header line.
            let label_start = "-----BEGIN ".len();
            let Some(label_end_rel) = after_begin[label_start..].find("-----") else {
                return Err(ScbError::new(
                    ErrorCode::UpstreamFailed,
                    "unterminated PEM BEGIN header in CA keypair",
                ));
            };
            let _ = header_end_rel;
            let label = &after_begin[label_start..label_start + label_end_rel];
            let end_marker = format!("-----END {label}-----");
            let Some(end_rel) = after_begin.find(&end_marker) else {
                return Err(ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("missing PEM END marker for '{label}'"),
                ));
            };
            let block_end = end_rel + end_marker.len();
            let block = &after_begin[..block_end];

            match label {
                "CERTIFICATE" => {
                    if cert_block.is_some() {
                        return Err(ScbError::new(
                            ErrorCode::UpstreamFailed,
                            "CA keypair contains multiple CERTIFICATE blocks",
                        ));
                    }
                    cert_block = Some(format!("{block}\n"));
                }
                "PRIVATE KEY" | "EC PRIVATE KEY" => {
                    if key_block.is_some() {
                        return Err(ScbError::new(
                            ErrorCode::UpstreamFailed,
                            "CA keypair contains multiple private key blocks",
                        ));
                    }
                    key_block = Some(Zeroizing::new(format!("{block}\n")));
                }
                other => {
                    return Err(ScbError::new(
                        ErrorCode::UpstreamFailed,
                        format!("CA keypair contains unexpected PEM block '{other}'"),
                    ));
                }
            }

            remaining = &after_begin[block_end..];
        }

        let cert_pem = cert_block.ok_or_else(|| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                "CA keypair is missing CERTIFICATE PEM block",
            )
        })?;
        let key_pem = key_block.ok_or_else(|| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                "CA keypair is missing private key PEM block",
            )
        })?;

        Self::from_pem(&cert_pem, &key_pem)
    }

    /// Serializes this [`CertAuthority`] into the combined `CERTIFICATE` +
    /// `PRIVATE KEY` PEM format.
    #[must_use]
    pub fn to_combined_pem(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(self.ca_cert_pem.len() + 512));
        out.push_str(&self.ca_cert_pem);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        let key_pem = Zeroizing::new(self.issuer.key().serialize_pem());
        out.push_str(&key_pem);
        out
    }

    /// Loads a [`CertAuthority`] from a host-only `0600` combined PEM file on disk,
    /// enforcing non-symlink, regular-file, mode (`& 0o077 == 0`), inode continuity,
    /// and 64 KiB size limits.
    ///
    /// # Errors
    /// Returns [`ErrorCode::UpstreamFailed`] if permissions, file type, or PEM parsing fail.
    pub fn load_from_file(path: &Path) -> Result<Self, ScbError> {
        let lstat = fs::symlink_metadata(path).map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("failed to stat CA keypair '{}': {err}", path.display()),
            )
        })?;
        check_file_security(path, &lstat)?;

        let mut file = open_regular_no_follow(path)?;
        let fstat = file.metadata().map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!(
                    "failed to stat opened CA keypair '{}': {err}",
                    path.display()
                ),
            )
        })?;
        check_file_security(path, &fstat)?;
        #[cfg(unix)]
        if lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                format!(
                    "CA keypair '{}' changed between stat and open",
                    path.display()
                ),
            ));
        }

        let mut buf = Zeroizing::new(Vec::new());
        (&mut file)
            .take((MAX_CA_KEYPAIR_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("failed to read CA keypair '{}': {err}", path.display()),
                )
            })?;
        if buf.len() > MAX_CA_KEYPAIR_BYTES {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                format!(
                    "CA keypair '{}' exceeds {MAX_CA_KEYPAIR_BYTES} bytes",
                    path.display()
                ),
            ));
        }

        let text = Zeroizing::new(String::from_utf8(std::mem::take(&mut *buf)).map_err(|_| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("CA keypair '{}' is not valid UTF-8", path.display()),
            )
        })?);
        Self::from_combined_pem(&text)
    }

    /// Returns the DER-encoded root CA certificate.
    #[must_use]
    pub fn ca_cert_der(&self) -> &[u8] {
        self.ca_cert_der.as_ref()
    }

    /// Returns the PEM-encoded root CA certificate.
    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Builds a [`rustls::RootCertStore`] trusting only this CA.
    ///
    /// # Errors
    /// Returns [`ErrorCode::UpstreamFailed`] if the CA DER cannot be added.
    pub fn root_cert_store(&self) -> Result<rustls::RootCertStore, ScbError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.ca_cert_der.clone()).map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("failed to insert CA root certificate: {err}"),
            )
        })?;
        Ok(roots)
    }

    /// Builds or fetches from cache a [`rustls::ServerConfig`] presenting a leaf
    /// certificate valid for `host` (DNS name or IP literal).
    ///
    /// # Errors
    /// Returns [`ErrorCode::UpstreamFailed`] if leaf minting or TLS setup fails.
    pub fn server_config_for_host(
        &self,
        host: &str,
    ) -> Result<Arc<rustls::ServerConfig>, ScbError> {
        let key_host = normalize_host(host);
        let certified = self.leaf_certified_key(&key_host)?;
        self.build_server_config(certified)
    }

    /// Async variant of [`Self::server_config_for_host`] that serves cache hits inline
    /// and offloads synchronous ECDSA leaf signing on cache miss to
    /// [`tokio::task::spawn_blocking`] so Tokio worker threads are never blocked.
    ///
    /// # Errors
    /// Returns [`ErrorCode::UpstreamFailed`] if leaf minting, task execution, or TLS setup fails.
    pub async fn server_config_for_host_async(
        self: &Arc<Self>,
        host: &str,
    ) -> Result<Arc<rustls::ServerConfig>, ScbError> {
        let key_host = normalize_host(host);
        let now = OffsetDateTime::now_utc();
        if now >= self.ca_not_after {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                "sandbox egress CA certificate has expired",
            ));
        }

        // Fast path: cache hit without spawning a blocking task.
        let cached = {
            let mut cache = self
                .leaf_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.get_valid(&key_host, now)
        };
        let certified = if let Some(cert) = cached {
            cert
        } else {
            let ca = Arc::clone(self);
            let mint_host = key_host;
            tokio::task::spawn_blocking(move || ca.leaf_certified_key(&mint_host))
                .await
                .map_err(|err| {
                    ScbError::new(
                        ErrorCode::UpstreamFailed,
                        format!("leaf certificate minting task failed: {err}"),
                    )
                })??
        };
        self.build_server_config(certified)
    }

    fn build_server_config(
        &self,
        certified: Arc<CertifiedKey>,
    ) -> Result<Arc<rustls::ServerConfig>, ScbError> {
        let mut cfg = rustls::ServerConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("TLS protocol version setup failed: {err}"),
                )
            })?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCertResolver(certified)));
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }

    fn leaf_certified_key(&self, normalized_host: &str) -> Result<Arc<CertifiedKey>, ScbError> {
        let now = OffsetDateTime::now_utc();
        if now >= self.ca_not_after {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                "sandbox egress CA certificate has expired",
            ));
        }

        {
            let mut cache = self
                .leaf_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = cache.get_valid(normalized_host, now) {
                return Ok(existing);
            }
        }

        // Sign outside `leaf_cache` so concurrent TLS handshakes on Tokio worker threads
        // never block waiting on the cache mutex while ECDSA signing runs.
        let not_before = now - TimeDuration::minutes(5);
        let not_after = (now + TimeDuration::hours(LEAF_TTL_HOURS)).min(self.ca_not_after);

        let mut params =
            CertificateParams::new(vec![normalized_host.to_owned()]).map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("invalid leaf certificate SAN '{normalized_host}': {err}"),
                )
            })?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.not_before = not_before;
        params.not_after = not_after;

        let leaf_cert = params
            .signed_by(&self.leaf_key, &self.issuer)
            .map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("failed to sign leaf certificate: {err}"),
                )
            })?;

        let certified = Arc::new(CertifiedKey::new(
            vec![leaf_cert.der().clone(), self.ca_cert_der.clone()],
            Arc::clone(&self.leaf_signing_key),
        ));
        let mut cache = self
            .leaf_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = cache.get_valid(normalized_host, now) {
            return Ok(existing);
        }
        cache.insert(normalized_host.to_owned(), certified.clone(), not_after);
        Ok(certified)
    }
}

#[derive(Debug)]
struct FixedCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn check_file_security(path: &Path, meta: &fs::Metadata) -> Result<(), ScbError> {
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ScbError::new(
            ErrorCode::UpstreamFailed,
            format!(
                "CA keypair '{}' must be a regular non-symlink file",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        let perm = meta.permissions().mode() & 0o777;
        if perm & 0o077 != 0 {
            return Err(ScbError::new(
                ErrorCode::UpstreamFailed,
                format!(
                    "CA keypair '{}' has insecure permissions {perm:#o} (expected 0600)",
                    path.display()
                ),
            ));
        }
    }
    Ok(())
}

fn open_regular_no_follow(path: &Path) -> Result<fs::File, ScbError> {
    #[cfg(windows)]
    {
        guest_sandbox_win32::open_file_verified_owner_only(path).map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("failed to open CA keypair '{}': {err}", path.display()),
            )
        })
    }
    #[cfg(not(windows))]
    {
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        opts.open(path).map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("failed to open CA keypair '{}': {err}", path.display()),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn temp_test_dir(tag: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("scb-ca-test-{tag}-"))
            .tempdir()
            .unwrap()
    }

    #[test]
    fn combined_pem_round_trip_and_leaf_minting() {
        let ca1 = CertAuthority::generate().unwrap();
        let combined = ca1.to_combined_pem();
        let ca2 = CertAuthority::from_combined_pem(&combined).unwrap();
        assert_eq!(ca1.ca_cert_der(), ca2.ca_cert_der());
        assert!(ca2.server_config_for_host("api.example.test").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn load_from_file_enforces_0600_and_no_symlink() {
        let tmp = temp_test_dir("perms");
        let dir = tmp.path();
        let ca = CertAuthority::generate().unwrap();
        let combined = ca.to_combined_pem();

        let key_path = dir.join("egress-ca-keypair.pem");
        fs::write(&key_path, combined.as_bytes()).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(CertAuthority::load_from_file(&key_path).is_err());

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = CertAuthority::load_from_file(&key_path).unwrap();
        assert_eq!(loaded.ca_cert_der(), ca.ca_cert_der());

        let sym_path = dir.join("egress-ca-symlink.pem");
        std::os::unix::fs::symlink(&key_path, &sym_path).unwrap();
        assert!(CertAuthority::load_from_file(&sym_path).is_err());
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn ca_emits_ski_and_leaf_emits_aki_across_from_pem_and_combined_pem() {
        // OID 2.5.29.14 (SubjectKeyIdentifier) and 2.5.29.35 (AuthorityKeyIdentifier)
        const OID_SKI: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0e];
        const OID_AKI: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x23];

        let ca1 = CertAuthority::generate().unwrap();
        assert!(
            contains_subslice(ca1.ca_cert_der(), OID_SKI),
            "root CA must contain SubjectKeyIdentifier extension"
        );
        let leaf1 = ca1.leaf_certified_key("api.example.test").unwrap();
        assert!(
            contains_subslice(leaf1.cert[0].as_ref(), OID_AKI),
            "leaf from generate() must contain AuthorityKeyIdentifier extension"
        );

        let key_pem = ca1.issuer.key().serialize_pem();
        let ca_from_pem = CertAuthority::from_pem(ca1.ca_cert_pem(), &key_pem).unwrap();
        let leaf2 = ca_from_pem.leaf_certified_key("api.example.test").unwrap();
        assert!(
            contains_subslice(leaf2.cert[0].as_ref(), OID_AKI),
            "leaf from from_pem() must contain AuthorityKeyIdentifier extension"
        );

        let combined = ca1.to_combined_pem();
        let ca_combined = CertAuthority::from_combined_pem(&combined).unwrap();
        let leaf3 = ca_combined.leaf_certified_key("api.example.test").unwrap();
        assert!(
            contains_subslice(leaf3.cert[0].as_ref(), OID_AKI),
            "leaf from from_combined_pem() must contain AuthorityKeyIdentifier extension"
        );

        // Also test a CA with a custom/SHA-1-like 20-byte SKI loaded via from_pem.
        let mut custom_ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        custom_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        custom_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        custom_ca_params.key_identifier_method = KeyIdMethod::PreSpecified(vec![0xAB; 20]);
        let custom_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let custom_cert = custom_ca_params.self_signed(&custom_key).unwrap();
        let ca_custom =
            CertAuthority::from_pem(&custom_cert.pem(), &custom_key.serialize_pem()).unwrap();
        let leaf_custom = ca_custom.leaf_certified_key("api.example.test").unwrap();
        assert!(
            contains_subslice(leaf_custom.cert[0].as_ref(), OID_AKI),
            "leaf from custom-SKI CA must contain AuthorityKeyIdentifier"
        );
        assert!(
            contains_subslice(leaf_custom.cert[0].as_ref(), &[0xAB; 20]),
            "leaf AKI must match the CA's pre-specified SKI"
        );
    }

    #[test]
    fn leaf_cache_evicts_and_clamps_to_ca_not_after() {
        let ca = CertAuthority::generate().unwrap();
        for i in 0..270u32 {
            let host = format!("h{i}.example.test");
            let cert = ca.leaf_certified_key(&host).unwrap();
            let (_, leaf_x509) =
                x509_parser::prelude::X509Certificate::from_der(cert.cert[0].as_ref()).unwrap();
            assert!(leaf_x509.validity().not_after.timestamp() <= ca.ca_not_after.unix_timestamp());
        }
        let cache = ca.leaf_cache.lock().unwrap();
        assert!(cache.entries.len() <= MAX_LEAF_CACHE_ENTRIES);
    }

    #[tokio::test]
    async fn server_config_for_host_async_serves_miss_and_hit() {
        let ca = Arc::new(CertAuthority::generate().unwrap());
        assert!(ca
            .server_config_for_host_async("async.example.test")
            .await
            .is_ok());
        assert!(ca
            .server_config_for_host_async("ASYNC.EXAMPLE.TEST")
            .await
            .is_ok());
    }
}
