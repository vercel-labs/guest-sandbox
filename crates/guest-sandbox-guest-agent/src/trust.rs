//! Privileged, repeatable, image-independent installation of the broker's public CA.
//!
//! Preserves distro trust-store updaters (`update-ca-trust`,
//! `update-ca-certificates`) when installed, writes the per-sandbox public CA
//! to `/run/guest-sandbox/ca.pem` for additive hooks (`NODE_EXTRA_CA_CERTS`),
//! and constructs `/run/guest-sandbox/ca-bundle.pem` ONLY when an existing
//! system or image-configured base CA bundle is present—so minimal OCI images
//! using runtime-bundled roots (such as Python `certifi`) never lose upstream
//! roots.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::{
    collections::BTreeMap,
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{OnceLock, RwLock},
};

/// Ephemeral runtime directory holding per-sandbox trust material.
pub const RUN_TRUST_DIR: &str = "/run/guest-sandbox";

/// Persistent compatibility trust directory.
const ETC_TRUST_DIR: &str = "/etc/guest-sandbox";
/// Guarded OpenSSL config path written only when OpenSSL/Node is present.
pub const NODE_OPENSSL_CONF_PATH: &str = "/etc/guest-sandbox/node-openssl.cnf";

const NODE_OPENSSL_CONF_CONTENT: &str = "\
nodejs_conf = nodejs_init

[nodejs_init]
ssl_conf = ssl_section

[ssl_section]
system_default = system_default_section

[system_default_section]
Groups = ?X25519MLKEM768:DEFAULT
";

/// Standard system CA bundle locations probed in priority order.
const STANDARD_BASE_CA_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
];

static INSTALL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static INSTALLED_TRUST_ENV: OnceLock<RwLock<Option<TrustEnvState>>> = OnceLock::new();

/// Environment variables exported to spawned user commands after `InstallTrust`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustEnvState {
    /// Additive CA PEM path (`NODE_EXTRA_CA_CERTS`).
    pub ca_path: PathBuf,
    /// Combined root + sandbox CA bundle (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`),
    /// present ONLY when a base system/image CA bundle existed.
    pub combined_bundle_path: Option<PathBuf>,
}

impl TrustEnvState {
    /// Return environment variables to export into spawned user commands.
    #[must_use]
    pub fn to_env_vars(&self) -> BTreeMap<String, String> {
        let mut vars = BTreeMap::new();
        vars.insert(
            "NODE_EXTRA_CA_CERTS".to_string(),
            self.ca_path.display().to_string(),
        );
        if let Some(ref bundle) = self.combined_bundle_path {
            let bundle_str = bundle.display().to_string();
            vars.insert("SSL_CERT_FILE".to_string(), bundle_str.clone());
            vars.insert("REQUESTS_CA_BUNDLE".to_string(), bundle_str);
        }
        vars
    }
}

/// Read the currently installed trust environment state, if `InstallTrust` has succeeded.
#[must_use]
pub fn current_trust_env() -> Option<TrustEnvState> {
    INSTALLED_TRUST_ENV
        .get()
        .and_then(|lock| lock.read().ok())
        .and_then(|guard| guard.clone())
}

fn set_current_trust_env(state: TrustEnvState) {
    let lock = INSTALLED_TRUST_ENV.get_or_init(|| RwLock::new(None));
    if let Ok(mut guard) = lock.write() {
        *guard = Some(state);
    }
}

fn protected_directory(path: &Path, owner: u32) -> io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "trust directory is not owned and protected",
        ));
    }
    Ok(())
}

/// Replace a public trust file atomically, without following an existing symlink.
/// The caller supplies a directory protected from the workload user.
fn replace_public_file(path: &Path, bytes: &[u8], owner: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing trust directory"))?;
    protected_directory(parent, owner)?;
    match std::fs::symlink_metadata(path) {
        Ok(metadata)
            if !metadata.is_file() || metadata.uid() != owner || metadata.mode() & 0o022 != 0 =>
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "existing trust file is not owned and protected",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let temporary = parent.join(format!(".trust-{}", uuid::Uuid::new_v4().simple()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)?;
        std::fs::File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

/// Full pure-Rust X.509 certificate parser check for a single PEM block.
///
/// Validates both PEM framing and the full X.509 DER certificate structure via
/// `x509-parser` (requiring zero trailing bytes and non-empty signature value),
/// rejecting arbitrary DER sequences even on minimal OCI images without
/// `/usr/bin/openssl`.
pub fn validate_certificate_pem_der(certificate: &str) -> io::Result<()> {
    use base64::{engine::general_purpose::STANDARD, Engine};

    let trimmed = certificate.trim();
    let Some(body) = trimmed
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|s| s.strip_suffix("-----END CERTIFICATE-----"))
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "certificate must be a single PEM CERTIFICATE block",
        ));
    };
    if body.contains("-----BEGIN ") || body.contains("-----END ") || body.contains("PRIVATE KEY") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid PEM certificate content",
        ));
    }
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty PEM certificate body",
        ));
    }
    let der = STANDARD.decode(compact.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid base64 in PEM certificate",
        )
    })?;
    let (remaining, cert) = x509_parser::parse_x509_certificate(&der).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid X.509 DER certificate: {error}"),
        )
    })?;
    if !remaining.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "trailing bytes after X.509 DER certificate",
        ));
    }
    if cert.signature_value.data.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "X.509 certificate has empty signature",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn validate_certificate(certificate: &str) -> io::Result<()> {
    use tokio::io::AsyncWriteExt;

    validate_certificate_pem_der(certificate)?;

    if !Path::new("/usr/bin/openssl").is_file() {
        return Ok(());
    }

    let mut cmd = tokio::process::Command::new("/usr/bin/openssl");
    cmd.args(["x509", "-noout"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);

    let (mut child, _tracked) = crate::reaper::tracked_children().spawn_tracked(&mut cmd)?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing certificate input"))?;
    input.write_all(certificate.as_bytes()).await?;
    drop(input);
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "certificate validation timed out")
        })??;
    if !status.success() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid broker certificate",
        ));
    }
    Ok(())
}

/// Locate an existing base system or image-configured CA root bundle, skipping
/// any paths owned by `guest-sandbox` itself so reinstalls remain idempotent.
#[must_use]
pub fn find_base_ca_bundle(
    image_env: &BTreeMap<String, String>,
    standard_candidates: &[&Path],
    generated_paths: &[&Path],
) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    for key in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"] {
        if let Some(val) = image_env.get(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                candidates.push(PathBuf::from(trimmed));
            }
        }
    }
    for path in standard_candidates {
        candidates.push((*path).to_path_buf());
    }

    for candidate in candidates {
        if generated_paths.contains(&candidate.as_path()) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(&candidate) {
            if bytes
                .windows("-----BEGIN CERTIFICATE-----".len())
                .any(|w| w == b"-----BEGIN CERTIFICATE-----")
            {
                return Some(candidate);
            }
        }
    }
    None
}

/// Write per-sandbox CA and, ONLY when a real base bundle exists, build the
/// combined bundle; returns the resulting [`TrustEnvState`].
pub fn install_runtime_files(
    run_dir: &Path,
    etc_dir: Option<&Path>,
    certificate: &str,
    image_env: &BTreeMap<String, String>,
    standard_bundles: &[&Path],
    owner: u32,
) -> io::Result<TrustEnvState> {
    std::fs::create_dir_all(run_dir)?;
    protected_directory(run_dir, owner)?;

    let run_ca = run_dir.join("ca.pem");
    let run_bundle = run_dir.join("ca-bundle.pem");
    replace_public_file(&run_ca, certificate.as_bytes(), owner)?;

    let etc_ca = etc_dir.map(|d| d.join("egress-ca.pem"));
    let etc_bundle = etc_dir.map(|d| d.join("ca-bundle.pem"));

    if let (Some(etc_d), Some(ref etc_ca_path)) = (etc_dir, &etc_ca) {
        if std::fs::create_dir_all(etc_d).is_ok() && protected_directory(etc_d, owner).is_ok() {
            let _ = replace_public_file(etc_ca_path, certificate.as_bytes(), owner);
        }
    }

    let mut generated: Vec<&Path> = vec![run_ca.as_path(), run_bundle.as_path()];
    if let Some(ref p) = etc_ca {
        generated.push(p.as_path());
    }
    if let Some(ref p) = etc_bundle {
        generated.push(p.as_path());
    }

    let combined_bundle_path =
        if let Some(base_bundle) = find_base_ca_bundle(image_env, standard_bundles, &generated) {
            let mut bundle = std::fs::read(&base_bundle)?;
            if !bundle.ends_with(b"\n") {
                bundle.push(b'\n');
            }
            bundle.extend_from_slice(certificate.as_bytes());
            replace_public_file(&run_bundle, &bundle, owner)?;
            if let (Some(etc_d), Some(ref etc_bundle_path)) = (etc_dir, &etc_bundle) {
                if protected_directory(etc_d, owner).is_ok() {
                    let _ = replace_public_file(etc_bundle_path, &bundle, owner);
                }
            }
            Some(run_bundle)
        } else {
            // Never fabricate a CA-only replacement bundle when no system roots exist.
            let _ = std::fs::remove_file(&run_bundle);
            None
        };

    Ok(TrustEnvState {
        ca_path: run_ca,
        combined_bundle_path,
    })
}

/// Detect whether an OpenSSL runtime/config or Node.js runtime is present in the image.
#[must_use]
pub fn has_openssl_or_node(probe_paths: &[&Path], image_env: &BTreeMap<String, String>) -> bool {
    if image_env
        .get("OPENSSL_CONF")
        .is_some_and(|v| !v.trim().is_empty())
    {
        return true;
    }
    if probe_paths.iter().any(|p| p.is_file()) {
        return true;
    }
    if let Some(path_var) = image_env.get("PATH") {
        for dir in path_var.split(':').filter(|s| !s.is_empty()) {
            let dir_path = Path::new(dir);
            if dir_path.join("openssl").is_file() || dir_path.join("node").is_file() {
                return true;
            }
        }
    }
    false
}

/// Write `/etc/guest-sandbox/node-openssl.cnf` ONLY when OpenSSL or Node is present
/// or configured in the guest image.
pub fn maybe_install_node_openssl_conf_at(
    conf_path: &Path,
    probe_paths: &[&Path],
    image_env: &BTreeMap<String, String>,
    owner: u32,
) -> io::Result<bool> {
    if conf_path.is_file() {
        return Ok(false);
    }
    if !has_openssl_or_node(probe_paths, image_env) {
        return Ok(false);
    }
    let Some(parent) = conf_path.parent() else {
        return Ok(false);
    };
    std::fs::create_dir_all(parent)?;
    protected_directory(parent, owner)?;
    replace_public_file(conf_path, NODE_OPENSSL_CONF_CONTENT.as_bytes(), owner)?;
    Ok(true)
}

/// Best-effort installation of `/etc/guest-sandbox/node-openssl.cnf` on Linux guests.
#[cfg(target_os = "linux")]
pub fn maybe_install_node_openssl_conf(image_env: &BTreeMap<String, String>) {
    let probes = [
        Path::new("/usr/bin/openssl"),
        Path::new("/etc/ssl/openssl.cnf"),
        Path::new("/etc/pki/tls/openssl.cnf"),
        Path::new("/usr/bin/node"),
        Path::new("/usr/local/bin/node"),
        Path::new("/vercel/runtimes/node24/bin/node"),
        Path::new("/vercel/runtimes/node22/bin/node"),
    ];
    if let Err(error) =
        maybe_install_node_openssl_conf_at(Path::new(NODE_OPENSSL_CONF_PATH), &probes, image_env, 0)
    {
        eprintln!(
            "guest-sandbox-guest-agent: warning: could not write {NODE_OPENSSL_CONF_PATH}: {error}"
        );
    }
}

#[cfg(target_os = "linux")]
async fn maybe_run_distro_trust_updater(certificate: &str) -> io::Result<()> {
    let (anchor, program, args): (&str, &str, &[&str]) =
        if Path::new("/usr/bin/update-ca-trust").is_file() {
            (
                "/etc/pki/ca-trust/source/anchors/guest-sandbox-egress-ca.pem",
                "/usr/bin/update-ca-trust",
                &["extract"],
            )
        } else if Path::new("/usr/sbin/update-ca-certificates").is_file() {
            (
                "/usr/local/share/ca-certificates/guest-sandbox-egress-ca.crt",
                "/usr/sbin/update-ca-certificates",
                &[],
            )
        } else {
            // Minimal OCI images often omit distro trust-store utilities.
            return Ok(());
        };

    if let Some(parent) = Path::new(anchor).parent() {
        std::fs::create_dir_all(parent)?;
    }
    replace_public_file(Path::new(anchor), certificate.as_bytes(), 0)?;

    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let (mut child, _tracked) = crate::reaper::tracked_children().spawn_tracked(&mut cmd)?;
    let status = tokio::time::timeout(std::time::Duration::from_secs(20), child.wait())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "system trust refresh timed out"))??;
    if !status.success() {
        return Err(io::Error::other("system trust refresh failed"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) async fn install(
    certificate: &str,
    image_env: &BTreeMap<String, String>,
) -> io::Result<TrustEnvState> {
    let _guard = INSTALL_LOCK.lock().await;
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "trust bootstrap requires root",
        ));
    }
    // A malformed replacement must not destroy the last installed certificate.
    validate_certificate(certificate).await?;
    maybe_run_distro_trust_updater(certificate).await?;
    maybe_install_node_openssl_conf(image_env);

    let standard_bundles: Vec<&Path> = STANDARD_BASE_CA_BUNDLES.iter().map(Path::new).collect();
    let state = install_runtime_files(
        Path::new(RUN_TRUST_DIR),
        Some(Path::new(ETC_TRUST_DIR)),
        certificate,
        image_env,
        &standard_bundles,
        0,
    )?;
    set_current_trust_env(state.clone());
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real self-signed X.509 v3 ECDSA P-256 test CA certificate (public PEM only).
    const VALID_TEST_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBczCCARqgAwIBAgIUMXqqCGn7wmfUeHTXaUQhs0Cd/L0wCgYIKoZIzj0EAwIw
IDEeMBwGA1UEAwwVbG9jYWwtc2FuZGJveC10ZXN0LWNhMB4XDTI2MTIwNzE4NDYw
OFoXDTM2MTIwNDE4NDYwOFowIDEeMBwGA1UEAwwVbG9jYWwtc2FuZGJveC10ZXN0
LWNhMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEuXqAxYPZUMmyvw6Qw7REGilY
E5EBPiNDoNGUpflQKP08nrKFpksnTkv3a1Q4yfRXdB0YP0rG6gFIlpuZYcqcfKMy
MDAwHQYDVR0OBBYEFFP0XI2EZjU5Pt3OATREFQrmcg1oMA8GA1UdEwEB/wQFMAMB
Af8wCgYIKoZIzj0EAwIDRwAwRAIgQm6UefYJ1WSrnbf424ldXvb/5GWqNIocJOKp
QKfAjEYCIA35bW+DmZvzX70EQq2AAI+UbC6mxVbkU+5AUP+F+nLw
-----END CERTIFICATE-----
";

    fn directory() -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("guest-trust-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn public_trust_file_can_be_reinstalled_and_replaced() {
        let dir = directory();
        let owner = std::fs::metadata(&dir).unwrap().uid();
        let path = dir.join("ca.pem");
        for bytes in [
            b"first".as_slice(),
            b"first".as_slice(),
            b"second".as_slice(),
        ] {
            replace_public_file(&path, bytes, owner).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o644);
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn public_trust_rejects_symlinks_and_writable_directories() {
        let dir = directory();
        let owner = std::fs::metadata(&dir).unwrap().uid();
        let target = dir.join("target");
        let path = dir.join("ca.pem");
        std::fs::write(&target, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(replace_public_file(&path, b"replacement", owner).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"unchanged");
        std::fs::remove_file(&path).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(replace_public_file(&path, b"replacement", owner).is_err());
        assert!(!path.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn validates_pem_der_certificate_without_openssl_binary() {
        use base64::{engine::general_purpose::STANDARD, Engine};

        validate_certificate_pem_der(VALID_TEST_CERT_PEM).unwrap();
        assert!(validate_certificate_pem_der("not a pem").is_err());
        assert!(validate_certificate_pem_der(
            "-----BEGIN CERTIFICATE-----\n!!!invalid!!!\n-----END CERTIFICATE-----\n"
        )
        .is_err());
        // Valid base64 ("YWJj" -> b"abc"), NOT a DER SEQUENCE.
        assert!(validate_certificate_pem_der(
            "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"
        )
        .is_err());
        // Valid DER SEQUENCE (0x30 0x03 0x02 0x01 0x01), NOT an X.509 certificate -> MUST fail!
        assert!(validate_certificate_pem_der(
            "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n"
        )
        .is_err());
        // Valid X.509 cert with trailing garbage bytes -> MUST fail!
        let compact: String = VALID_TEST_CERT_PEM
            .trim()
            .strip_prefix("-----BEGIN CERTIFICATE-----")
            .unwrap()
            .strip_suffix("-----END CERTIFICATE-----")
            .unwrap()
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let mut der_with_trailing = STANDARD.decode(compact.as_bytes()).unwrap();
        der_with_trailing.push(0x00);
        let trailing_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(&der_with_trailing)
        );
        assert!(validate_certificate_pem_der(&trailing_pem).is_err());
    }

    #[test]
    fn builds_combined_bundle_only_when_base_bundle_exists() {
        let root = tempfile::tempdir().unwrap();
        let owner = std::fs::metadata(root.path()).unwrap().uid();
        let run_dir = root.path().join("run");
        let etc_dir = root.path().join("etc");
        std::fs::create_dir(&run_dir).unwrap();
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir(&etc_dir).unwrap();
        std::fs::set_permissions(&etc_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let empty_env = BTreeMap::new();

        // Case 1: Minimal image with NO base CA bundle -> export ONLY NODE_EXTRA_CA_CERTS.
        let minimal = install_runtime_files(
            &run_dir,
            Some(&etc_dir),
            VALID_TEST_CERT_PEM,
            &empty_env,
            &[],
            owner,
        )
        .unwrap();
        assert_eq!(minimal.ca_path, run_dir.join("ca.pem"));
        assert!(minimal.combined_bundle_path.is_none());
        assert!(!run_dir.join("ca-bundle.pem").exists());
        let env_minimal = minimal.to_env_vars();
        assert_eq!(
            env_minimal.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
            Some(run_dir.join("ca.pem").to_str().unwrap())
        );
        assert!(!env_minimal.contains_key("SSL_CERT_FILE"));
        assert!(!env_minimal.contains_key("REQUESTS_CA_BUNDLE"));

        // Case 2: Image WITH base CA bundle -> construct combined ca-bundle.pem and export replacement vars.
        let base_bundle = root.path().join("system-ca-bundle.crt");
        let base_pem = "-----BEGIN CERTIFICATE-----\nBASE\n-----END CERTIFICATE-----\n";
        std::fs::write(&base_bundle, base_pem).unwrap();

        let combined = install_runtime_files(
            &run_dir,
            Some(&etc_dir),
            VALID_TEST_CERT_PEM,
            &empty_env,
            &[base_bundle.as_path()],
            owner,
        )
        .unwrap();
        let bundle_path = combined.combined_bundle_path.as_ref().unwrap();
        assert_eq!(bundle_path, &run_dir.join("ca-bundle.pem"));
        let content = std::fs::read_to_string(bundle_path).unwrap();
        assert!(content.contains("BASE"));
        assert!(content.contains("MIIBczCCARqgAwIBAgIUMXqq"));
        let env_combined = combined.to_env_vars();
        assert_eq!(
            env_combined.get("SSL_CERT_FILE").map(String::as_str),
            Some(bundle_path.to_str().unwrap())
        );
        assert_eq!(
            env_combined.get("REQUESTS_CA_BUNDLE").map(String::as_str),
            Some(bundle_path.to_str().unwrap())
        );
    }

    #[test]
    fn writes_node_openssl_conf_only_when_openssl_or_node_present() {
        let root = tempfile::tempdir().unwrap();
        let owner = std::fs::metadata(root.path()).unwrap().uid();
        let etc_dir = root.path().join("etc-lsb");
        std::fs::create_dir(&etc_dir).unwrap();
        std::fs::set_permissions(&etc_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let conf_path = etc_dir.join("node-openssl.cnf");
        let missing_probe = root.path().join("no-openssl");
        let empty_env = BTreeMap::new();

        // Absent OpenSSL/Node -> skipped.
        assert!(!maybe_install_node_openssl_conf_at(
            &conf_path,
            &[missing_probe.as_path()],
            &empty_env,
            owner
        )
        .unwrap());
        assert!(!conf_path.exists());

        // Present OpenSSL probe -> written.
        let present_probe = root.path().join("openssl");
        std::fs::write(&present_probe, b"").unwrap();
        assert!(maybe_install_node_openssl_conf_at(
            &conf_path,
            &[present_probe.as_path()],
            &empty_env,
            owner
        )
        .unwrap());
        let body = std::fs::read_to_string(&conf_path).unwrap();
        assert!(body.contains("nodejs_conf = nodejs_init"));
        assert!(body.contains("Groups = ?X25519MLKEM768:DEFAULT"));
    }
}
