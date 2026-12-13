//! Per-sandbox egress CA continuity, `0600` combined PEM persistence, and bounded
//! single-flight leaf minting, delegating directly to [`guest_sandbox_scb::CertAuthority`].

use crate::error::{NetError, NetResult};
use guest_sandbox_core::runtime::rename_atomic;
pub use guest_sandbox_scb::{
    CertAuthority as ScbCertAuthority, LeafCert, CA_VALIDITY, LEAF_CACHE_LIMIT, LEAF_VALIDITY,
    MAX_CA_KEYPAIR_BYTES,
};
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Write as _};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

/// Public CA certificate file name written in `runtime_dir` for the guest bootstrapper.
pub const CA_PEM_FILE: &str = "egress-ca.pem";

/// Per-sandbox egress CA delegating key management, validation, 256-entry LRU leaf caching,
/// and cancellation-safe single-flight leaf minting to [`guest_sandbox_scb::CertAuthority`].
#[derive(Debug)]
pub struct EgressAuthority {
    scb_ca: Arc<ScbCertAuthority>,
}

#[allow(clippy::needless_pass_by_value)]
fn map_scb_err(err: guest_sandbox_scb::ScbError) -> NetError {
    NetError::InvalidInput(format!("egress: {err}"))
}

impl EgressAuthority {
    /// Mints a fresh 14-day in-memory ECDSA P-256 egress CA (`NewCertAuthority`).
    pub fn generate() -> NetResult<Self> {
        let scb_ca = ScbCertAuthority::generate()
            .map_err(|err| NetError::Backend(format!("egress: {err}")))?;
        Ok(Self {
            scb_ca: Arc::new(scb_ca),
        })
    }

    /// Reconstructs an [`EgressAuthority`] from separate PEM strings, validating CA constraints,
    /// `KeyCertSign` usage, validity window (`NotBefore <= now < NotAfter`), and public/private
    /// key correspondence.
    pub fn from_pem_parts(cert_pem: &str, key_pem: &str) -> NetResult<Self> {
        let scb_ca = ScbCertAuthority::from_pem(cert_pem, key_pem).map_err(map_scb_err)?;
        Ok(Self {
            scb_ca: Arc::new(scb_ca),
        })
    }

    /// Parses combined PEM (`CERTIFICATE` + `PRIVATE KEY` or `EC PRIVATE KEY`) and builds
    /// [`EgressAuthority`].
    pub fn from_combined_pem(combined_pem: &str) -> NetResult<Self> {
        let scb_ca = ScbCertAuthority::from_combined_pem(combined_pem).map_err(map_scb_err)?;
        Ok(Self {
            scb_ca: Arc::new(scb_ca),
        })
    }

    /// Loads an existing host-only `0600` combined CA keypair PEM file from `path`, or mints a
    /// fresh 14-day CA and atomically persists it with mode `0600` when `path` does not exist.
    pub fn load_or_create_cert_authority(path: &Path) -> NetResult<Self> {
        if path.as_os_str().is_empty() {
            return Err(NetError::InvalidInput(
                "egress: CA keypair path is empty".to_string(),
            ));
        }
        match fs::symlink_metadata(path) {
            Ok(_) => {
                let scb_ca = ScbCertAuthority::load_from_file(path).map_err(map_scb_err)?;
                Ok(Self {
                    scb_ca: Arc::new(scb_ca),
                })
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let minted = Self::generate()?;
                persist_cert_authority(path, minted)
            }
            Err(err) => Err(NetError::Backend(format!(
                "egress: stat CA keypair '{}': {err}",
                path.display()
            ))),
        }
    }

    /// Returns the underlying [`guest_sandbox_scb::CertAuthority`] sharing the same root CA
    /// certificate, private key, and leaf cache.
    #[must_use]
    pub const fn scb_ca(&self) -> &Arc<ScbCertAuthority> {
        &self.scb_ca
    }

    /// Returns the public CA certificate in PEM form.
    #[must_use]
    pub fn ca_pem(&self) -> &str {
        self.scb_ca.ca_cert_pem()
    }

    /// Returns the public CA certificate in DER form.
    #[must_use]
    pub fn ca_der(&self) -> &[u8] {
        self.scb_ca.ca_cert_der()
    }

    /// Returns the lowercase hex SHA-256 of the CA `SubjectPublicKeyInfo`.
    #[must_use]
    pub fn spki_sha256(&self) -> &str {
        self.scb_ca.spki_sha256()
    }

    /// Returns the CA `NotAfter` timestamp.
    #[must_use]
    pub fn ca_not_after(&self) -> OffsetDateTime {
        self.scb_ca.ca_not_after()
    }

    /// Returns the number of currently cached leaf certificates.
    #[must_use]
    pub fn cached_leaves(&self) -> usize {
        self.scb_ca.cached_leaves()
    }

    /// Builds a [`rustls::RootCertStore`] trusting only this egress CA.
    pub fn root_cert_store(&self) -> NetResult<rustls::RootCertStore> {
        self.scb_ca
            .root_cert_store()
            .map_err(|err| NetError::Backend(format!("egress: {err}")))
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
        file.write_all(self.ca_pem().as_bytes())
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
        self.scb_ca.leaf(host).map_err(map_scb_err)
    }

    /// Returns the cached or newly minted leaf certificate for `host` evaluated at `now`,
    /// enforcing 256-entry LRU eviction, single-flight coalescing, expired-CA refusal, and
    /// `min(now + 12h, ca_not_after)` clamping.
    pub fn leaf_at(&self, host: &str, now: OffsetDateTime) -> NetResult<Arc<LeafCert>> {
        self.scb_ca.leaf_at(host, now).map_err(map_scb_err)
    }

    /// Async variant of [`Self::leaf`] that never blocks Tokio worker threads.
    pub async fn leaf_async(self: &Arc<Self>, host: &str) -> NetResult<Arc<LeafCert>> {
        self.scb_ca.leaf_async(host).await.map_err(map_scb_err)
    }

    /// Async variant of [`Self::leaf_at`].
    pub async fn leaf_at_async(
        self: &Arc<Self>,
        host: &str,
        now: OffsetDateTime,
    ) -> NetResult<Arc<LeafCert>> {
        self.scb_ca
            .leaf_at_async(host, now)
            .await
            .map_err(map_scb_err)
    }

    /// Builds a [`rustls::ServerConfig`] presenting a leaf certificate valid for `host`.
    pub fn server_config_for_host(&self, host: &str) -> NetResult<Arc<rustls::ServerConfig>> {
        self.scb_ca
            .server_config_for_host(host)
            .map_err(map_scb_err)
    }

    /// Async variant of [`Self::server_config_for_host`] that never blocks Tokio workers.
    pub async fn server_config_for_host_async(
        self: &Arc<Self>,
        host: &str,
    ) -> NetResult<Arc<rustls::ServerConfig>> {
        self.scb_ca
            .server_config_for_host_async(host)
            .await
            .map_err(map_scb_err)
    }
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
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let scb_ca = ScbCertAuthority::load_from_file(path).map_err(map_scb_err)?;
            Ok(EgressAuthority {
                scb_ca: Arc::new(scb_ca),
            })
        }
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
    })?;
    Ok(())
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
    use time::Duration;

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
