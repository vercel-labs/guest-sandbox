//! Per-sandbox egress CA continuity, `0600` combined PEM persistence, and bounded
//! single-flight leaf minting, wrapping `guest_sandbox_scb::CertAuthority`.

use crate::error::{NetError, NetResult};
use guest_sandbox_core::runtime::rename_atomic;
use guest_sandbox_scb::CertAuthority as ScbCertAuthority;
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PublicKeyData, SanType, PKCS_ECDSA_P256_SHA256,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use time::{Duration, OffsetDateTime};
use tokio::sync::Notify;
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

/// Public CA certificate file name written in `runtime_dir` for the guest bootstrapper.
pub const CA_PEM_FILE: &str = "egress-ca.pem";

/// Maximum number of cached leaf certificates.
pub const LEAF_CACHE_LIMIT: usize = 256;

/// Maximum leaf certificate lifetime.
pub const LEAF_VALIDITY: Duration = Duration::hours(12);

/// Default egress CA validity.
pub const CA_VALIDITY: Duration = Duration::days(14);

/// Maximum size of a persisted combined CA keypair PEM file.
pub const MAX_CA_KEYPAIR_BYTES: usize = 64 * 1024;

/// Cached leaf certificate bundle minted by [`EgressAuthority`].
#[derive(Debug)]
pub struct LeafCert {
    /// Certified key chain (`[leaf_der, ca_der]`) ready for `rustls`.
    pub certified_key: Arc<CertifiedKey>,
    /// DER-encoded leaf certificate.
    pub cert_der: CertificateDer<'static>,
    /// Leaf certificate expiration (`min(now + 12h, ca_not_after)`).
    pub not_after: OffsetDateTime,
}

struct InflightMint {
    done: Mutex<bool>,
    cv: Condvar,
    notify: Notify,
}

impl InflightMint {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            done: Mutex::new(false),
            cv: Condvar::new(),
            notify: Notify::new(),
        })
    }

    fn wait(&self) {
        let mut guard = self
            .done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !*guard {
            guard = self
                .cv
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    async fn wait_async(&self) {
        loop {
            let notified = self.notify.notified();
            {
                let guard = self
                    .done
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if *guard {
                    return;
                }
            }
            notified.await;
        }
    }

    fn finish(&self) {
        let mut guard = self
            .done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = true;
        self.cv.notify_all();
        self.notify.notify_waiters();
    }
}

struct InflightGuard(Arc<InflightMint>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.finish();
    }
}

struct LeafCacheInner {
    entries: HashMap<String, Arc<LeafCert>>,
    order: VecDeque<String>,
    inflight: HashMap<String, Arc<InflightMint>>,
}

impl LeafCacheInner {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            inflight: HashMap::new(),
        }
    }

    fn touch(&mut self, host: &str) {
        if let Some(pos) = self.order.iter().position(|h| h == host) {
            self.order.remove(pos);
        }
        self.order.push_front(host.to_owned());
    }

    fn remove(&mut self, host: &str) {
        self.entries.remove(host);
        if let Some(pos) = self.order.iter().position(|h| h == host) {
            self.order.remove(pos);
        }
    }

    fn evict_to_capacity(&mut self, max_entries: usize) {
        while self.order.len() >= max_entries {
            if let Some(oldest) = self.order.pop_back() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

/// Per-sandbox egress CA wrapping [`guest_sandbox_scb::CertAuthority`] while enforcing
/// 14-day CA minting, `0600` combined PEM persistence, 256-entry LRU leaf caching,
/// single-flight leaf coalescing, expired-CA refusal, and `min(now + 12h, ca_not_after)`
/// leaf `NotAfter` clamping.
pub struct EgressAuthority {
    scb_ca: Arc<ScbCertAuthority>,
    ca_cert_der: CertificateDer<'static>,
    ca_cert_pem: String,
    ca_not_after: OffsetDateTime,
    spki_sha256: String,
    issuer: Issuer<'static, KeyPair>,
    leaf_key: KeyPair,
    leaf_key_der: Zeroizing<Vec<u8>>,
    provider: Arc<CryptoProvider>,
    cache: Mutex<LeafCacheInner>,
}

impl std::fmt::Debug for EgressAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressAuthority")
            .field("spki_sha256", &self.spki_sha256)
            .field("ca_not_after", &self.ca_not_after)
            .finish_non_exhaustive()
    }
}

impl EgressAuthority {
    /// Mints a fresh 14-day in-memory ECDSA P-256 egress CA (`NewCertAuthority`).
    pub fn generate() -> NetResult<Self> {
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::new(Vec::<String>::new())
            .map_err(|err| NetError::Backend(format!("egress: create CA params: {err}")))?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::CrlSign,
        ];
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + CA_VALIDITY;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "guest-sandbox egress CA");
        params.distinguished_name = dn;

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|err| NetError::Backend(format!("egress: generate CA key: {err}")))?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|err| NetError::Backend(format!("egress: sign CA certificate: {err}")))?;

        let cert_pem = ca_cert.pem();
        let key_pem = Zeroizing::new(ca_key.serialize_pem());
        Self::from_pem_parts(&cert_pem, &key_pem)
    }

    /// Reconstructs an [`EgressAuthority`] from separate PEM strings, validating CA constraints,
    /// `KeyCertSign` usage, validity window (`NotBefore <= now < NotAfter`), and public/private
    /// key correspondence.
    pub fn from_pem_parts(cert_pem: &str, key_pem: &str) -> NetResult<Self> {
        Self::from_pem_parts_at(cert_pem, key_pem, OffsetDateTime::now_utc())
    }

    fn from_pem_parts_at(cert_pem: &str, key_pem: &str, now: OffsetDateTime) -> NetResult<Self> {
        let cert_pem_lf = normalize_pem_lf(cert_pem);
        let key_pem_lf = Zeroizing::new(normalize_pem_lf(key_pem));
        let cert_pem = cert_pem_lf.as_str();
        let key_pem = key_pem_lf.as_str();
        let ca_cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|err| {
            NetError::InvalidInput(format!("egress: parse CA certificate: {err}"))
        })?;
        let ca_key = KeyPair::from_pem(key_pem).map_err(|err| {
            NetError::InvalidInput(format!("egress: parse CA private key: {err}"))
        })?;

        let (rem, parsed) = X509Certificate::from_der(ca_cert_der.as_ref())
            .map_err(|_| NetError::InvalidInput("egress: parse CA certificate DER".to_string()))?;
        if !rem.is_empty() {
            return Err(NetError::InvalidInput(
                "egress: CA certificate contains trailing bytes".to_string(),
            ));
        }

        let is_ca = parsed
            .basic_constraints()
            .ok()
            .flatten()
            .is_some_and(|bc| bc.value.ca);
        let key_cert_sign = parsed
            .key_usage()
            .ok()
            .flatten()
            .is_some_and(|ku| ku.value.key_cert_sign());
        if !is_ca || !key_cert_sign {
            return Err(NetError::InvalidInput(
                "egress: certificate in CA keypair is not a signing CA".to_string(),
            ));
        }

        let not_before = parsed.validity().not_before.to_datetime();
        let not_after = parsed.validity().not_after.to_datetime();
        if now < not_before {
            return Err(NetError::InvalidInput(
                "egress: persisted certificate authority is not yet valid".to_string(),
            ));
        }
        if not_after <= now {
            return Err(NetError::InvalidInput(
                "egress: persisted certificate authority has expired".to_string(),
            ));
        }

        if parsed.public_key().raw != ca_key.subject_public_key_info().as_slice() {
            return Err(NetError::InvalidInput(
                "egress: CA certificate public key does not match private key".to_string(),
            ));
        }

        let spki_digest = Sha256::digest(parsed.public_key().raw);
        let mut spki_sha256 = String::with_capacity(spki_digest.len() * 2);
        for byte in spki_digest {
            use std::fmt::Write;
            let _ = write!(spki_sha256, "{byte:02x}");
        }

        let scb_ca = Arc::new(
            ScbCertAuthority::from_pem(cert_pem, key_pem)
                .map_err(|err| NetError::InvalidInput(format!("egress: build SCB CA: {err}")))?,
        );
        let issuer = Issuer::from_ca_cert_pem(cert_pem, ca_key)
            .map_err(|err| NetError::InvalidInput(format!("egress: build CA issuer: {err}")))?;

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|err| NetError::Backend(format!("egress: generate leaf key: {err}")))?;
        let leaf_key_der = Zeroizing::new(leaf_key.serialize_der());

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Ok(Self {
            scb_ca,
            ca_cert_der,
            ca_cert_pem: cert_pem_lf,
            ca_not_after: not_after,
            spki_sha256,
            issuer,
            leaf_key,
            leaf_key_der,
            provider,
            cache: Mutex::new(LeafCacheInner::new()),
        })
    }

    /// Parses combined PEM (`CERTIFICATE` + `PRIVATE KEY` or `EC PRIVATE KEY`) and builds
    /// [`EgressAuthority`].
    pub fn from_combined_pem(combined_pem: &str) -> NetResult<Self> {
        let (cert_pem, key_pem) = split_combined_pem(combined_pem)?;
        Self::from_pem_parts(&cert_pem, &key_pem)
    }

    /// Loads an existing host-only `0600` combined CA keypair PEM file from `path`, or mints a
    /// fresh 14-day CA and atomically persists it with mode `0600` when `path` does not exist.
    pub fn load_or_create_cert_authority(path: &Path) -> NetResult<Self> {
        if path.as_os_str().is_empty() {
            return Err(NetError::InvalidInput(
                "egress: CA keypair path is empty".to_string(),
            ));
        }
        match load_cert_authority(path) {
            Ok(auth) => Ok(auth),
            Err(LoadError::NotFound) => {
                let minted = Self::generate()?;
                persist_cert_authority(path, minted)
            }
            Err(LoadError::Other(err)) => Err(err),
        }
    }

    /// Returns the underlying [`guest_sandbox_scb::CertAuthority`] sharing the same root CA
    /// certificate and private key.
    #[must_use]
    pub const fn scb_ca(&self) -> &Arc<ScbCertAuthority> {
        &self.scb_ca
    }

    /// Returns the public CA certificate in PEM form.
    #[must_use]
    pub fn ca_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Returns the public CA certificate in DER form.
    #[must_use]
    pub fn ca_der(&self) -> &[u8] {
        self.ca_cert_der.as_ref()
    }

    /// Returns the lowercase hex SHA-256 of the CA `SubjectPublicKeyInfo`.
    #[must_use]
    pub fn spki_sha256(&self) -> &str {
        &self.spki_sha256
    }

    /// Returns the CA `NotAfter` timestamp.
    #[must_use]
    pub const fn ca_not_after(&self) -> OffsetDateTime {
        self.ca_not_after
    }

    /// Returns the number of currently cached leaf certificates.
    #[must_use]
    pub fn cached_leaves(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }

    /// Builds a [`rustls::RootCertStore`] trusting only this egress CA.
    pub fn root_cert_store(&self) -> NetResult<rustls::RootCertStore> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(self.ca_cert_der.clone())
            .map_err(|err| NetError::Backend(format!("egress: add root cert: {err}")))?;
        Ok(roots)
    }

    /// Atomically writes only the public CA certificate PEM to `path` with mode `0600`,
    /// refusing pre-existing symlinks (including dangling symlinks) or non-regular files.
    pub fn write_public_pem(&self, path: &Path) -> NetResult<()> {
        if path.as_os_str().is_empty() {
            return Err(NetError::InvalidInput(
                "egress: certificate path is empty".to_string(),
            ));
        }
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(NetError::InvalidInput(format!(
                        "egress: public certificate path '{}' must not be a symlink",
                        path.display()
                    )));
                }
                if !meta.file_type().is_file() {
                    return Err(NetError::InvalidInput(format!(
                        "egress: public certificate path '{}' must be a regular file",
                        path.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(NetError::Backend(format!(
                    "egress: inspect public certificate path: {err}"
                )));
            }
        }

        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        mkdir_all_0700(parent)?;

        let tmp_name = format!(".egress-ca-{}.tmp", Uuid::new_v4());
        let tmp_path = parent.join(tmp_name);
        let mut tmp_guard = TempFileGuard::new(tmp_path.clone());

        let mut file = create_0600_file(&tmp_path)
            .map_err(|err| NetError::Backend(format!("egress: create temp public cert: {err}")))?;
        file.write_all(self.ca_cert_pem.as_bytes())
            .map_err(|err| NetError::Backend(format!("egress: write public cert: {err}")))?;
        file.sync_all()
            .map_err(|err| NetError::Backend(format!("egress: sync public cert: {err}")))?;
        drop(file);

        rename_atomic(&tmp_path, path)
            .map_err(|err| NetError::Backend(format!("egress: publish public cert: {err}")))?;
        tmp_guard.defuse();
        Ok(())
    }

    /// Returns the cached or newly minted leaf certificate for `host` at `OffsetDateTime::now_utc()`.
    pub fn leaf(&self, host: &str) -> NetResult<Arc<LeafCert>> {
        self.leaf_at(host, OffsetDateTime::now_utc())
    }

    /// Returns the cached or newly minted leaf certificate for `host` evaluated at `now`,
    /// enforcing 256-entry LRU eviction, single-flight coalescing, expired-CA refusal, and
    /// `min(now + 12h, ca_not_after)` clamping.
    pub fn leaf_at(&self, host: &str, now: OffsetDateTime) -> NetResult<Arc<LeafCert>> {
        let host = normalize_leaf_host(host);
        if host.is_empty() {
            return Err(NetError::InvalidInput(
                "egress: leaf host name is empty".to_string(),
            ));
        }

        loop {
            let flight = {
                let mut cache = self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(existing) = cache.entries.get(&host).cloned() {
                    if now < existing.not_after && now < self.ca_not_after {
                        cache.touch(&host);
                        return Ok(existing);
                    }
                    cache.remove(&host);
                }
                if let Some(waiter) = cache.inflight.get(&host).cloned() {
                    drop(cache);
                    waiter.wait();
                    continue;
                }
                let flight = InflightMint::new();
                cache.inflight.insert(host.clone(), Arc::clone(&flight));
                flight
            };

            let _guard = InflightGuard(Arc::clone(&flight));
            let minted = self.mint_leaf(&host, now);

            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.inflight.remove(&host);
            match minted {
                Ok(leaf) => {
                    let leaf = Arc::new(leaf);
                    cache.evict_to_capacity(LEAF_CACHE_LIMIT);
                    cache.entries.insert(host.clone(), Arc::clone(&leaf));
                    cache.touch(&host);
                    return Ok(leaf);
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Async variant of [`Self::leaf`] that serves cache hits inline, awaits in-flight
    /// single-flight mints with [`tokio::sync::Notify`], and offloads ECDSA P-256 leaf
    /// signing to [`tokio::task::spawn_blocking`] so Tokio worker threads never block.
    pub async fn leaf_async(self: &Arc<Self>, host: &str) -> NetResult<Arc<LeafCert>> {
        self.leaf_at_async(host, OffsetDateTime::now_utc()).await
    }

    /// Async variant of [`Self::leaf_at`].
    pub async fn leaf_at_async(
        self: &Arc<Self>,
        host: &str,
        now: OffsetDateTime,
    ) -> NetResult<Arc<LeafCert>> {
        enum LookupAction {
            Hit(Arc<LeafCert>),
            Wait(Arc<InflightMint>),
            Mint(Arc<InflightMint>),
        }

        let host = normalize_leaf_host(host);
        if host.is_empty() {
            return Err(NetError::InvalidInput(
                "egress: leaf host name is empty".to_string(),
            ));
        }

        loop {
            let action = {
                let mut cache = self
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(existing) = cache.entries.get(&host).cloned() {
                    if now < existing.not_after && now < self.ca_not_after {
                        cache.touch(&host);
                        LookupAction::Hit(existing)
                    } else {
                        cache.remove(&host);
                        if let Some(waiter) = cache.inflight.get(&host).cloned() {
                            LookupAction::Wait(waiter)
                        } else {
                            let flight = InflightMint::new();
                            cache.inflight.insert(host.clone(), Arc::clone(&flight));
                            LookupAction::Mint(flight)
                        }
                    }
                } else if let Some(waiter) = cache.inflight.get(&host).cloned() {
                    LookupAction::Wait(waiter)
                } else {
                    let flight = InflightMint::new();
                    cache.inflight.insert(host.clone(), Arc::clone(&flight));
                    LookupAction::Mint(flight)
                }
            };

            let flight = match action {
                LookupAction::Hit(existing) => return Ok(existing),
                LookupAction::Wait(waiter) => {
                    waiter.wait_async().await;
                    continue;
                }
                LookupAction::Mint(flight) => flight,
            };

            // Detach the cache-update + inflight-cleanup into a task so cancelling the caller
            // (e.g. guest TCP reset during TLS handshake) never leaves a stale `inflight` entry
            // behind for waiters to spin on.
            let authority = Arc::clone(self);
            let mint_host = host.clone();
            let mint_flight = Arc::clone(&flight);
            let mint_task = tokio::spawn(async move {
                let _guard = InflightGuard(mint_flight);
                let sign_authority = Arc::clone(&authority);
                let sign_host = mint_host.clone();
                let minted =
                    tokio::task::spawn_blocking(move || sign_authority.mint_leaf(&sign_host, now))
                        .await
                        .map_err(|err| {
                            NetError::Backend(format!("egress: leaf mint task failed: {err}"))
                        })?;

                let mut cache = authority
                    .cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                cache.inflight.remove(&mint_host);
                match minted {
                    Ok(leaf) => {
                        let leaf = Arc::new(leaf);
                        cache.evict_to_capacity(LEAF_CACHE_LIMIT);
                        cache.entries.insert(mint_host.clone(), Arc::clone(&leaf));
                        cache.touch(&mint_host);
                        Ok(leaf)
                    }
                    Err(err) => Err(err),
                }
            });
            return mint_task.await.map_err(|err| {
                NetError::Backend(format!("egress: leaf mint task failed: {err}"))
            })?;
        }
    }

    /// Builds a [`rustls::ServerConfig`] presenting a leaf certificate valid for `host`.
    pub fn server_config_for_host(&self, host: &str) -> NetResult<Arc<rustls::ServerConfig>> {
        let leaf = self.leaf(host)?;
        self.build_server_config(&leaf)
    }

    /// Async variant of [`Self::server_config_for_host`] that never blocks Tokio workers.
    pub async fn server_config_for_host_async(
        self: &Arc<Self>,
        host: &str,
    ) -> NetResult<Arc<rustls::ServerConfig>> {
        let leaf = self.leaf_async(host).await?;
        self.build_server_config(&leaf)
    }

    fn build_server_config(&self, leaf: &LeafCert) -> NetResult<Arc<rustls::ServerConfig>> {
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()
            .map_err(|err| NetError::Backend(format!("TLS protocol setup failed: {err}")))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCertResolver(Arc::clone(&leaf.certified_key))));
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    }

    fn mint_leaf(&self, host: &str, now: OffsetDateTime) -> NetResult<LeafCert> {
        let mut not_after = now + LEAF_VALIDITY;
        if not_after > self.ca_not_after {
            not_after = self.ca_not_after;
        }
        if not_after <= now {
            return Err(NetError::InvalidInput(
                "egress: certificate authority has expired".to_string(),
            ));
        }

        let mut params = CertificateParams::new(Vec::<String>::new())
            .map_err(|err| NetError::Backend(format!("egress: leaf params: {err}")))?;
        let san = if let Ok(ip) = host.parse::<IpAddr>() {
            SanType::IpAddress(ip)
        } else {
            let dns = Ia5String::try_from(host.to_owned()).map_err(|err| {
                NetError::InvalidInput(format!("egress: invalid leaf DNS SAN {host:?}: {err}"))
            })?;
            SanType::DnsName(dns)
        };
        params.subject_alt_names = vec![san];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        params.distinguished_name = dn;
        params.not_before = now - Duration::minutes(5);
        params.not_after = not_after;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let leaf_cert = params
            .signed_by(&self.leaf_key, &self.issuer)
            .map_err(|err| {
                NetError::Backend(format!("egress: sign leaf cert for {host}: {err}"))
            })?;
        let leaf_der = leaf_cert.der().clone();

        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key_der.to_vec()));
        let signing_key = self
            .provider
            .key_provider
            .load_private_key(key_der)
            .map_err(|err| NetError::Backend(format!("egress: load leaf private key: {err}")))?;

        let certified_key = Arc::new(CertifiedKey::new(
            vec![leaf_der.clone(), self.ca_cert_der.clone()],
            signing_key,
        ));
        Ok(LeafCert {
            certified_key,
            cert_der: leaf_der,
            not_after,
        })
    }
}

#[derive(Debug)]
struct FixedCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

pub(crate) fn normalize_leaf_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let host_part = split_host_port(trimmed).unwrap_or(trimmed);
    let stripped = host_part.trim_matches(|c| c == '[' || c == ']');
    stripped
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_owned()
}

fn split_host_port(raw: &str) -> Option<&str> {
    if let Some(rest) = raw.strip_prefix('[') {
        let end = rest.find(']')?;
        if rest[end + 1..].starts_with(':') {
            return Some(&rest[..end]);
        }
        return None;
    }
    let colon = raw.find(':')?;
    if raw[colon + 1..].contains(':') {
        return None;
    }
    Some(&raw[..colon])
}

enum LoadError {
    NotFound,
    Other(NetError),
}

fn load_cert_authority(path: &Path) -> Result<EgressAuthority, LoadError> {
    let lstat = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            LoadError::NotFound
        } else {
            LoadError::Other(NetError::Backend(format!(
                "egress: stat CA keypair '{}': {err}",
                path.display()
            )))
        }
    })?;
    check_keypair_file_info(path, &lstat).map_err(LoadError::Other)?;

    let mut file = open_keypair_nofollow(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            LoadError::NotFound
        } else if matches!(
            err.kind(),
            io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied
        ) {
            LoadError::Other(NetError::InvalidInput(format!(
                "egress: open CA keypair '{}': {err}",
                path.display()
            )))
        } else {
            LoadError::Other(NetError::Backend(format!(
                "egress: open CA keypair '{}': {err}",
                path.display()
            )))
        }
    })?;

    let fstat = file.metadata().map_err(|err| {
        LoadError::Other(NetError::Backend(format!(
            "egress: stat opened CA keypair '{}': {err}",
            path.display()
        )))
    })?;
    check_keypair_file_info(path, &fstat).map_err(LoadError::Other)?;
    #[cfg(unix)]
    if lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
        return Err(LoadError::Other(NetError::InvalidInput(format!(
            "egress: CA keypair '{}' changed between stat and open",
            path.display()
        ))));
    }

    let mut buf = Zeroizing::new(Vec::new());
    (&mut file)
        .take((MAX_CA_KEYPAIR_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|err| {
            LoadError::Other(NetError::Backend(format!(
                "egress: read CA keypair '{}': {err}",
                path.display()
            )))
        })?;
    if buf.len() > MAX_CA_KEYPAIR_BYTES {
        return Err(LoadError::Other(NetError::InvalidInput(format!(
            "egress: CA keypair '{}' exceeds {MAX_CA_KEYPAIR_BYTES} bytes",
            path.display()
        ))));
    }

    let text = Zeroizing::new(String::from_utf8(std::mem::take(&mut *buf)).map_err(|_| {
        LoadError::Other(NetError::InvalidInput(format!(
            "egress: CA keypair '{}' is not valid UTF-8",
            path.display()
        )))
    })?);
    EgressAuthority::from_combined_pem(&text).map_err(LoadError::Other)
}

fn check_keypair_file_info(path: &Path, meta: &fs::Metadata) -> NetResult<()> {
    if meta.file_type().is_symlink() {
        return Err(NetError::InvalidInput(format!(
            "egress: CA keypair '{}' must not be a symlink",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(NetError::InvalidInput(format!(
            "egress: CA keypair '{}' must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        let perm = meta.permissions().mode() & 0o777;
        if perm & 0o077 != 0 {
            return Err(NetError::InvalidInput(format!(
                "egress: CA keypair '{}' has insecure permissions {perm:#o} (must not be group/world-accessible)",
                path.display()
            )));
        }
    }
    Ok(())
}

fn open_keypair_nofollow(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        guest_sandbox_win32::open_file_verified_owner_only(path)
    }
    #[cfg(not(windows))]
    {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            opts.custom_flags(libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        opts.open(path)
    }
}

fn split_combined_pem(combined_pem: &str) -> NetResult<(String, Zeroizing<String>)> {
    let mut cert_block: Option<String> = None;
    let mut key_block: Option<Zeroizing<String>> = None;

    let mut remaining = combined_pem;
    while let Some(begin_rel) = remaining.find("-----BEGIN ") {
        let after_begin = &remaining[begin_rel..];
        let label_start = "-----BEGIN ".len();
        let Some(label_end_rel) = after_begin[label_start..].find("-----") else {
            return Err(NetError::InvalidInput(
                "egress: malformed PEM BEGIN header in CA keypair".to_string(),
            ));
        };
        let label = &after_begin[label_start..label_start + label_end_rel];
        let end_marker = format!("-----END {label}-----");
        let Some(end_rel) = after_begin.find(&end_marker) else {
            return Err(NetError::InvalidInput(format!(
                "egress: missing PEM END marker for '{label}'"
            )));
        };
        let block_end = end_rel + end_marker.len();
        let block = &after_begin[..block_end];

        match label {
            "CERTIFICATE" => {
                if cert_block.is_some() {
                    return Err(NetError::InvalidInput(
                        "egress: CA keypair contains multiple certificates".to_string(),
                    ));
                }
                cert_block = Some(format!("{block}\n"));
            }
            "PRIVATE KEY" | "EC PRIVATE KEY" => {
                if key_block.is_some() {
                    return Err(NetError::InvalidInput(
                        "egress: CA keypair contains multiple private keys".to_string(),
                    ));
                }
                key_block = Some(Zeroizing::new(format!("{block}\n")));
            }
            other => {
                return Err(NetError::InvalidInput(format!(
                    "egress: CA keypair contains unexpected PEM block '{other}'"
                )));
            }
        }
        remaining = &after_begin[block_end..];
    }

    let cert_pem = cert_block.ok_or_else(|| {
        NetError::InvalidInput("egress: CA keypair is missing CERTIFICATE PEM block".to_string())
    })?;
    let key_pem = key_block.ok_or_else(|| {
        NetError::InvalidInput("egress: CA keypair is missing private key PEM block".to_string())
    })?;
    Ok((cert_pem, key_pem))
}

fn normalize_pem_lf(pem: &str) -> String {
    let mut normalized = pem.replace("\r\n", "\n");
    if !normalized.ends_with('\n') {
        normalized.push('\n');
    }
    normalized
}

fn persist_cert_authority(path: &Path, authority: EgressAuthority) -> NetResult<EgressAuthority> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    mkdir_all_and_sync(dir)?;

    let combined = authority.scb_ca.to_combined_pem();
    let tmp_name = format!(".egress-ca-keypair-{}.tmp", Uuid::new_v4());
    let tmp_path = dir.join(tmp_name);
    let _tmp_guard = TempFileGuard::new(tmp_path.clone());

    let mut file = create_0600_file(&tmp_path)
        .map_err(|err| NetError::Backend(format!("egress: create temporary CA keypair: {err}")))?;
    file.write_all(combined.as_bytes())
        .map_err(|err| NetError::Backend(format!("egress: write CA keypair: {err}")))?;
    file.sync_all()
        .map_err(|err| NetError::Backend(format!("egress: sync CA keypair: {err}")))?;
    drop(file);

    match fs::hard_link(&tmp_path, path) {
        Ok(()) => {
            sync_dir(dir)?;
            Ok(authority)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => load_cert_authority(path)
            .map_err(|load_err| match load_err {
                LoadError::NotFound => {
                    NetError::Backend("egress: CA keypair vanished after AlreadyExists".to_string())
                }
                LoadError::Other(e) => e,
            }),
        Err(err) => Err(NetError::Backend(format!(
            "egress: publish CA keypair: {err}"
        ))),
    }
}

fn create_0600_file(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        guest_sandbox_win32::create_file_owner_only(path)
    }
    #[cfg(not(windows))]
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        opts.open(path)
    }
}

fn mkdir_all_0700(dir: &Path) -> NetResult<()> {
    if dir.as_os_str().is_empty() || dir == Path::new(".") {
        return Ok(());
    }
    #[cfg(windows)]
    {
        guest_sandbox_win32::create_dir_all_owner_only(dir)
            .map_err(|err| NetError::Backend(format!("egress: create directory: {err}")))
    }
    #[cfg(not(windows))]
    {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(dir)
            .map_err(|err| NetError::Backend(format!("egress: create directory: {err}")))
    }
}

fn mkdir_all_and_sync(dir: &Path) -> NetResult<()> {
    if dir.as_os_str().is_empty() || dir == Path::new(".") {
        return Ok(());
    }
    let mut to_create = Vec::new();
    let mut cur = dir.to_path_buf();
    loop {
        match fs::metadata(&cur) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(NetError::InvalidInput(format!(
                        "egress: path '{}' is not a directory",
                        cur.display()
                    )));
                }
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                to_create.push(cur.clone());
                let Some(parent) = cur.parent() else {
                    break;
                };
                if parent.as_os_str().is_empty() || parent == cur {
                    break;
                }
                cur = parent.to_path_buf();
            }
            Err(err) => {
                return Err(NetError::Backend(format!(
                    "egress: stat directory '{}': {err}",
                    cur.display()
                )));
            }
        }
    }

    for target in to_create.into_iter().rev() {
        #[cfg(windows)]
        let created = guest_sandbox_win32::create_dir_owner_only(&target);
        #[cfg(not(windows))]
        let created = {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&target)
        };
        match created {
            Ok(()) => {
                if let Some(parent) = target.parent() {
                    if !parent.as_os_str().is_empty() {
                        sync_dir(parent)?;
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                let meta = fs::metadata(&target).map_err(|e| {
                    NetError::Backend(format!(
                        "egress: stat directory '{}': {e}",
                        target.display()
                    ))
                })?;
                if !meta.is_dir() {
                    return Err(NetError::InvalidInput(format!(
                        "egress: path '{}' is not a directory",
                        target.display()
                    )));
                }
            }
            Err(err) => {
                return Err(NetError::Backend(format!(
                    "egress: create directory '{}': {err}",
                    target.display()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> NetResult<()> {
    let target = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let f = File::open(target).map_err(|err| {
        NetError::Backend(format!(
            "egress: open directory '{}' for sync: {err}",
            target.display()
        ))
    })?;
    f.sync_all().map_err(|err| {
        NetError::Backend(format!(
            "egress: sync directory '{}': {err}",
            target.display()
        ))
    })
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn sync_dir(_dir: &Path) -> NetResult<()> {
    Ok(())
}

struct TempFileGuard {
    path: std::path::PathBuf,
    active: bool,
}

impl TempFileGuard {
    const fn new(path: std::path::PathBuf) -> Self {
        Self { path, active: true }
    }

    const fn defuse(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    #[test]
    fn generate_persist_reload_and_leaf_cache_lru_clamping() {
        let dir = tempdir().unwrap();
        let keypair_path = dir.path().join("nested/dir/egress-ca-keypair.pem");

        let ca1 = EgressAuthority::load_or_create_cert_authority(&keypair_path).unwrap();
        let lifetime = ca1.ca_not_after() - OffsetDateTime::now_utc();
        assert!(lifetime >= Duration::days(13));
        assert!(lifetime <= CA_VALIDITY);

        let meta = fs::metadata(&keypair_path).unwrap();
        assert!(meta.is_file());
        #[cfg(unix)]
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        let ca2 = EgressAuthority::load_or_create_cert_authority(&keypair_path).unwrap();
        assert_eq!(ca1.ca_pem(), ca2.ca_pem());
        assert_eq!(ca1.spki_sha256(), ca2.spki_sha256());

        // Public PEM refuses symlinks without modifying target.
        #[cfg(unix)]
        {
            let secret_target = dir.path().join("secret.pem");
            fs::write(&secret_target, b"keep-me").unwrap();
            let link_path = dir.path().join(CA_PEM_FILE);
            std::os::unix::fs::symlink(&secret_target, &link_path).unwrap();
            assert!(ca2.write_public_pem(&link_path).is_err());
            assert_eq!(fs::read(&secret_target).unwrap(), b"keep-me");
        }

        let pub_path = dir.path().join("public/egress-ca.pem");
        ca2.write_public_pem(&pub_path).unwrap();
        let pub_bytes = fs::read_to_string(&pub_path).unwrap();
        assert!(!pub_bytes.contains("PRIVATE KEY"));
        assert_eq!(pub_bytes, ca2.ca_pem());

        // Leaf reuse, empty-host rejection, clamping, expiry refusal, and 256-entry LRU.
        assert!(ca2.leaf("").is_err());
        let l1 = ca2.leaf("api.example.com").unwrap();
        let l2 = ca2.leaf("API.Example.COM.").unwrap();
        assert!(Arc::ptr_eq(&l1, &l2));

        let near_expiry = ca2.ca_not_after() - Duration::hours(2);
        let clamped = ca2.leaf_at("clamped.example.com", near_expiry).unwrap();
        assert_eq!(clamped.not_after, ca2.ca_not_after());

        let after_expiry = ca2.ca_not_after() + Duration::minutes(1);
        assert!(ca2.leaf_at("expired.example.com", after_expiry).is_err());

        for i in 0..(LEAF_CACHE_LIMIT + 32) {
            ca2.leaf(&format!("host-{i}.example.com")).unwrap();
        }
        assert_eq!(ca2.cached_leaves(), LEAF_CACHE_LIMIT);
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_insecure_perms_and_symlinks() {
        let dir = tempdir().unwrap();
        let keypair_path = dir.path().join("egress-ca-keypair.pem");
        let _ = EgressAuthority::load_or_create_cert_authority(&keypair_path).unwrap();

        fs::set_permissions(&keypair_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(EgressAuthority::load_or_create_cert_authority(&keypair_path).is_err());

        fs::set_permissions(&keypair_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(EgressAuthority::load_or_create_cert_authority(&keypair_path).is_ok());

        let sym = dir.path().join("link.pem");
        std::os::unix::fs::symlink(&keypair_path, &sym).unwrap();
        assert!(EgressAuthority::load_or_create_cert_authority(&sym).is_err());
    }

    #[tokio::test]
    async fn leaf_async_coalesces_and_reuses_cache() {
        let ca = Arc::new(EgressAuthority::generate().unwrap());
        let mut handles = Vec::new();
        for _ in 0..8 {
            let ca = Arc::clone(&ca);
            handles.push(tokio::spawn(async move {
                ca.leaf_async("async.example.com").await.unwrap()
            }));
        }
        let mut leaves = Vec::new();
        for h in handles {
            leaves.push(h.await.unwrap());
        }
        for leaf in &leaves[1..] {
            assert!(Arc::ptr_eq(&leaves[0], leaf));
        }
        assert!(ca
            .server_config_for_host_async("async.example.com")
            .await
            .is_ok());
    }
}
