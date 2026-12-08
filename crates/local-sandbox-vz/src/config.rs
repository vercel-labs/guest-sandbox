//! Native `Virtualization.framework` (`local-sandbox-vz`) provider configuration,
//! RFC 0011 cache layout helpers, and legacy `vfkit` migration guards.

use local_sandbox_core::{
    runtime::RuntimeConfig, SandboxArchitecture, SandboxError, SandboxResult,
};
use std::{
    env,
    ffi::OsString,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

const DEFAULT_RUNTIME: &str = "default";
const NODE24_RUNTIME: &str = "node24";

/// Environment variable selecting the `local-sandbox-vz` Swift runner binary.
pub const ENV_VZ_RUNNER: &str = "LOCAL_SANDBOX_VZ_RUNNER";
/// Environment variable selecting the guest Linux kernel (`vmlinux-arm64`).
pub const ENV_KERNEL: &str = "LOCAL_SANDBOX_KERNEL";
/// Environment variable selecting the guest initramfs (`initrd-arm64.cpio.gz`).
pub const ENV_INITRD: &str = "LOCAL_SANDBOX_INITRD";
/// Environment variable selecting the base pure-OCI ext4 disk image.
pub const ENV_BASE_IMAGE: &str = "LOCAL_SANDBOX_BASE_IMAGE";
/// Environment variable overriding the per-sandbox runtime state directory.
pub const ENV_ROOT_DIR: &str = "LOCAL_SANDBOX_ROOT_DIR";
/// Host loopback address for daemon-owned services exposed through the
/// network stack's explicit port allow-list.
pub const HOST_SERVICE_BIND_IP: &str = "127.0.0.1";

/// Default `local-sandbox-vz` runner filename under `~/.cache/local-sandbox/runtime/`.
pub const DEFAULT_VZ_RUNNER_FILENAME: &str = "local-sandbox-vz";
/// Default arm64 guest Linux kernel filename under `~/.cache/local-sandbox/runtime/`.
pub const DEFAULT_KERNEL_FILENAME: &str = "vmlinux-arm64";
/// Default arm64 guest initramfs filename under `~/.cache/local-sandbox/runtime/`.
pub const DEFAULT_INITRD_FILENAME: &str = "initrd-arm64.cpio.gz";
/// Default pure-OCI ext4 base image filename under `~/.cache/local-sandbox/images/`.
pub const DEFAULT_BASE_IMAGE_FILENAME: &str = "default.ext4";

const LEGACY_VFKIT_ENV_PREFIX: &str = "LOCAL_SANDBOX_VFKIT_";
const EXT4_PROBE_LEN: usize = 2048;
const EXT4_MAGIC_OFFSET: usize = 0x438;
const EXT4_MAGIC_LE: [u8; 2] = [0x53, 0xEF];
const MBR_SIGNATURE_OFFSET: usize = 0x1FE;
const MBR_SIGNATURE: [u8; 2] = [0x55, 0xAA];
const GPT_HEADER_OFFSET: usize = 0x200;
const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";

/// Configuration for the native macOS `Virtualization.framework` provider.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VzConfig {
    /// Directory used for per-sandbox disk state and snapshots.
    pub root_dir: PathBuf,
    /// Apply deny-all before attaching a guest to its network backend.
    pub initial_deny_all: bool,
    /// Install per-instance broker trust before guest admission and bound grants to its lifetime.
    pub credential_broker: bool,
    /// Enforce command execution deadlines in a version-2+ guest agent.
    pub command_deadlines: bool,
    /// Architectures this provider accepts.
    pub supported_architectures: Vec<SandboxArchitecture>,
    /// Runtime profile names this provider accepts.
    pub supported_runtimes: Vec<String>,
    /// Runtime profile used when a create request omits `runtime`.
    pub default_runtime: String,
    /// Host used when constructing local route URLs.
    pub route_host: String,
    /// Path to the `local-sandbox-vz` Swift runner binary.
    pub vz_runner_binary: PathBuf,
    /// Path to the uncompressed Linux kernel image (`vmlinux-arm64`).
    pub kernel_path: PathBuf,
    /// Path to the guest initramfs (`initrd-arm64.cpio.gz`).
    pub initrd_path: PathBuf,
    /// Base pure-OCI ext4 disk image cloned per VM.
    pub base_image_path: PathBuf,
    /// Directory storing cached OCI ext4 rootfs images and tag index.
    pub images_dir: PathBuf,
    /// Disable network pulls when resolving OCI images (cache-only).
    pub offline: bool,
    /// Whether to attach Rosetta (`vz-rosetta`) when available on the host.
    pub rosetta: bool,
    /// Whether the host `local-sandbox-vz` runner supports live VM save/restore (`persistent: "processes"`).
    pub save_restore_supported: bool,
    /// Whether the host `local-sandbox-vz` runner supports live VM save/restore with Rosetta attached.
    pub save_restore_with_rosetta_supported: bool,
    /// Daemon-owned host TCP ports retained under restrictive policy.
    pub host_service_tcp_ports: Vec<u16>,
}

impl VzConfig {
    /// Translate this VZ configuration into the backend-agnostic [`RuntimeConfig`].
    #[must_use]
    pub fn to_runtime_config(&self) -> RuntimeConfig {
        RuntimeConfig {
            provider_name: "vz".to_string(),
            root_dir: self.root_dir.clone(),
            default_root_dir: default_sandboxes_dir(),
            initial_deny_all: self.initial_deny_all,
            credential_broker: self.credential_broker,
            command_deadlines: self.command_deadlines,
            supported_architectures: self.supported_architectures.clone(),
            supported_runtimes: self.supported_runtimes.clone(),
            default_runtime: self.default_runtime.clone(),
            route_host: self.route_host.clone(),
            base_image_path: self.base_image_path.clone(),
            base_image_architecture: SandboxArchitecture::Arm64,
            process_persistence: self.save_restore_supported,
            supports_service_registration: true,
            network_backend_name: "smoltcp".to_string(),
        }
    }
}

impl Default for VzConfig {
    fn default() -> Self {
        Self {
            root_dir: configured_root_dir(),
            initial_deny_all: false,
            credential_broker: false,
            command_deadlines: false,
            supported_architectures: vec![SandboxArchitecture::Arm64],
            supported_runtimes: vec![DEFAULT_RUNTIME.to_string(), NODE24_RUNTIME.to_string()],
            default_runtime: DEFAULT_RUNTIME.to_string(),
            route_host: "127.0.0.1".to_string(),
            vz_runner_binary: configured_vz_runner_path(),
            kernel_path: configured_kernel_path(),
            initrd_path: configured_initrd_path(),
            base_image_path: configured_base_image_path(),
            images_dir: default_images_dir(),
            offline: false,
            rosetta: true,
            save_restore_supported: false,
            save_restore_with_rosetta_supported: false,
            host_service_tcp_ports: Vec::new(),
        }
    }
}

/// Root cache directory under `$HOME/.cache/local-sandbox`.
#[must_use]
pub fn default_cache_root_dir() -> PathBuf {
    match env::var_os("HOME").filter(|home| !home.is_empty()) {
        Some(home) => PathBuf::from(home).join(".cache/local-sandbox"),
        None => PathBuf::from(".cache/local-sandbox"),
    }
}

/// Directory storing digest-pinned VM runtime artifacts (`vmlinux-arm64`,
/// `initrd-arm64.cpio.gz`, `local-sandbox-vz`).
#[must_use]
pub fn default_runtime_dir() -> PathBuf {
    default_cache_root_dir().join("runtime")
}

/// Directory storing digest-keyed pure OCI ext4 base images.
#[must_use]
pub fn default_images_dir() -> PathBuf {
    default_cache_root_dir().join("images")
}

/// Directory storing per-sandbox APFS-cloned disks, metadata, and snapshots.
#[must_use]
pub fn default_sandboxes_dir() -> PathBuf {
    default_cache_root_dir().join("sandboxes")
}

/// Default `local-sandbox-vz` runner path inside [`default_runtime_dir`].
#[must_use]
pub fn default_vz_runner_path() -> PathBuf {
    default_runtime_dir().join(DEFAULT_VZ_RUNNER_FILENAME)
}

/// Default guest Linux kernel path inside [`default_runtime_dir`].
#[must_use]
pub fn default_kernel_path() -> PathBuf {
    default_runtime_dir().join(DEFAULT_KERNEL_FILENAME)
}

/// Default guest initramfs path inside [`default_runtime_dir`].
#[must_use]
pub fn default_initrd_path() -> PathBuf {
    default_runtime_dir().join(DEFAULT_INITRD_FILENAME)
}

/// Default pure-OCI ext4 base image path inside [`default_images_dir`].
#[must_use]
pub fn default_base_image_path() -> PathBuf {
    default_images_dir().join(DEFAULT_BASE_IMAGE_FILENAME)
}

fn nonempty_env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn configured_root_dir() -> PathBuf {
    nonempty_env_path(ENV_ROOT_DIR).unwrap_or_else(default_sandboxes_dir)
}

fn configured_vz_runner_path() -> PathBuf {
    nonempty_env_path(ENV_VZ_RUNNER).unwrap_or_else(default_vz_runner_path)
}

fn configured_kernel_path() -> PathBuf {
    nonempty_env_path(ENV_KERNEL).unwrap_or_else(default_kernel_path)
}

fn configured_initrd_path() -> PathBuf {
    nonempty_env_path(ENV_INITRD).unwrap_or_else(default_initrd_path)
}

fn configured_base_image_path() -> PathBuf {
    nonempty_env_path(ENV_BASE_IMAGE).unwrap_or_else(default_base_image_path)
}

/// Reject any legacy `LOCAL_SANDBOX_VFKIT_*` environment variables with an
/// actionable RFC 0011 migration message.
pub fn check_legacy_vfkit_env() -> SandboxResult<()> {
    check_legacy_vfkit_env_from(env::vars_os())
}

pub(crate) fn check_legacy_vfkit_env_from(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
) -> SandboxResult<()> {
    let mut legacy: Vec<String> = vars
        .into_iter()
        .filter_map(|(key, _)| {
            let key_str = key.to_string_lossy();
            if key_str.starts_with(LEGACY_VFKIT_ENV_PREFIX) {
                Some(key_str.into_owned())
            } else {
                None
            }
        })
        .collect();
    legacy.sort();
    legacy.dedup();
    if legacy.is_empty() {
        return Ok(());
    }
    Err(SandboxError::invalid_request(format!(
        "legacy vfkit environment variable(s) are no longer supported: {}. \
         `vfkit` and NativeNat were retired in favor of native Virtualization.framework \
         direct kernel boot (RFC 0011). Unset these variables and migrate to \
         {ENV_VZ_RUNNER}, {ENV_KERNEL}, {ENV_INITRD}, {ENV_BASE_IMAGE}, and {ENV_ROOT_DIR} \
         (cache layout: ~/.cache/local-sandbox/{{runtime,images,sandboxes}}).",
        legacy.join(", ")
    )))
}

/// Validate that `path` is a raw ext4 filesystem image (not a legacy UEFI/GPT
/// partitioned `vfkit` disk image).
///
/// Inspects the first 2 KiB for the ext2/3/4 superblock magic (`0xEF53` LE at
/// offset `0x438`). Rejects GPT (`"EFI PART"` at `0x200`) and MBR (`0x55AA` at
/// `0x1FE`) images without an ext4 superblock using an actionable migration
/// message.
pub fn validate_ext4_disk_image(path: &Path) -> SandboxResult<()> {
    let mut file = File::open(path).map_err(|error| {
        SandboxError::invalid_request(format!(
            "cannot open disk image {}: {error}",
            path.display()
        ))
    })?;
    let mut header = [0_u8; EXT4_PROBE_LEN];
    let mut total_read = 0_usize;
    while total_read < header.len() {
        let count = file.read(&mut header[total_read..]).map_err(|error| {
            SandboxError::invalid_request(format!(
                "cannot read disk image header from {}: {error}",
                path.display()
            ))
        })?;
        if count == 0 {
            break;
        }
        total_read += count;
    }

    if total_read >= EXT4_MAGIC_OFFSET + EXT4_MAGIC_LE.len()
        && header[EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET + 2] == EXT4_MAGIC_LE
    {
        return Ok(());
    }

    let has_gpt = total_read >= GPT_HEADER_OFFSET + GPT_SIGNATURE.len()
        && &header[GPT_HEADER_OFFSET..GPT_HEADER_OFFSET + GPT_SIGNATURE.len()] == GPT_SIGNATURE;
    let has_mbr = total_read >= MBR_SIGNATURE_OFFSET + MBR_SIGNATURE.len()
        && header[MBR_SIGNATURE_OFFSET..MBR_SIGNATURE_OFFSET + 2] == MBR_SIGNATURE;

    if has_gpt || has_mbr {
        let kind = if has_gpt {
            "GPT/UEFI partitioned"
        } else {
            "MBR partitioned"
        };
        return Err(SandboxError::invalid_request(format!(
            "disk image {} appears to be a legacy {kind} image (for example an old vfkit UEFI \
             base.img) rather than a pure OCI ext4 filesystem. Direct kernel boot (RFC 0011) \
             mounts /dev/vda directly as ext4 without partitions or UEFI. Replace it with a \
             pure ext4 rootfs image (for example via `local-sandbox image unpack --layer <tar> \
             --output ~/.cache/local-sandbox/images/default.ext4`).",
            path.display()
        )));
    }

    Err(SandboxError::invalid_request(format!(
        "disk image {} is not a valid ext4 filesystem (missing ext4 superblock magic 0xEF53 at \
         offset 0x438; read {total_read} bytes). Build one with `local-sandbox image unpack`.",
        path.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsStr, fs, sync::Mutex};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: impl AsRef<OsStr>) -> Self {
            let previous = env::var_os(key);
            env::set_var(key, value);
            Self { key, previous }
        }

        fn remove(key: &'static str) -> Self {
            let previous = env::var_os(key);
            env::remove_var(key);
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => env::set_var(self.key, value),
                None => env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn cache_layout_follows_rfc0011_directories() {
        let _lock = ENV_LOCK.lock().expect("env lock poisoned");
        let _home = EnvVarGuard::set("HOME", "/tmp/local-sandbox-home-test");
        let _root = EnvVarGuard::remove(ENV_ROOT_DIR);
        let _base = EnvVarGuard::remove(ENV_BASE_IMAGE);
        let _runner = EnvVarGuard::remove(ENV_VZ_RUNNER);
        let _kernel = EnvVarGuard::remove(ENV_KERNEL);
        let _initrd = EnvVarGuard::remove(ENV_INITRD);

        assert_eq!(
            default_cache_root_dir(),
            PathBuf::from("/tmp/local-sandbox-home-test/.cache/local-sandbox")
        );
        assert_eq!(
            default_runtime_dir(),
            PathBuf::from("/tmp/local-sandbox-home-test/.cache/local-sandbox/runtime")
        );
        assert_eq!(
            default_images_dir(),
            PathBuf::from("/tmp/local-sandbox-home-test/.cache/local-sandbox/images")
        );
        assert_eq!(
            default_sandboxes_dir(),
            PathBuf::from("/tmp/local-sandbox-home-test/.cache/local-sandbox/sandboxes")
        );

        let config = VzConfig::default();
        assert_eq!(config.root_dir, default_sandboxes_dir());
        assert_eq!(
            config.vz_runner_binary,
            default_runtime_dir().join("local-sandbox-vz")
        );
        assert_eq!(
            config.kernel_path,
            default_runtime_dir().join("vmlinux-arm64")
        );
        assert_eq!(
            config.initrd_path,
            default_runtime_dir().join("initrd-arm64.cpio.gz")
        );
        assert_eq!(
            config.base_image_path,
            default_images_dir().join("default.ext4")
        );
        assert!(config.rosetta);
        let runtime = config.to_runtime_config();
        assert_eq!(runtime.provider_name, "vz");
        assert_eq!(runtime.network_backend_name, "smoltcp");
        assert!(runtime.supports_service_registration);
    }

    #[test]
    fn env_overrides_configure_vz_paths() {
        let _lock = ENV_LOCK.lock().expect("env lock poisoned");
        let _runner = EnvVarGuard::set(ENV_VZ_RUNNER, "/opt/vz/local-sandbox-vz");
        let _kernel = EnvVarGuard::set(ENV_KERNEL, "/opt/vz/vmlinux-arm64");
        let _initrd = EnvVarGuard::set(ENV_INITRD, "/opt/vz/initrd-arm64.cpio.gz");
        let _base = EnvVarGuard::set(ENV_BASE_IMAGE, "/opt/vz/alpine.ext4");
        let _root = EnvVarGuard::set(ENV_ROOT_DIR, "/opt/vz/sandboxes");

        let config = VzConfig::default();
        assert_eq!(
            config.vz_runner_binary,
            PathBuf::from("/opt/vz/local-sandbox-vz")
        );
        assert_eq!(config.kernel_path, PathBuf::from("/opt/vz/vmlinux-arm64"));
        assert_eq!(
            config.initrd_path,
            PathBuf::from("/opt/vz/initrd-arm64.cpio.gz")
        );
        assert_eq!(config.base_image_path, PathBuf::from("/opt/vz/alpine.ext4"));
        assert_eq!(config.root_dir, PathBuf::from("/opt/vz/sandboxes"));
        assert_eq!(config.to_runtime_config().network_backend_name, "smoltcp");
    }

    #[test]
    fn legacy_vfkit_env_vars_fail_loudly_with_migration_guidance() {
        assert!(check_legacy_vfkit_env_from([
            (OsString::from("HOME"), OsString::from("/Users/test")),
            (
                OsString::from("LOCAL_SANDBOX_BASE_IMAGE"),
                OsString::from("/tmp/default.ext4"),
            ),
        ])
        .is_ok());

        let err = check_legacy_vfkit_env_from([
            (
                OsString::from("LOCAL_SANDBOX_VFKIT_NETWORK_BACKEND"),
                OsString::from("nat"),
            ),
            (
                OsString::from("LOCAL_SANDBOX_VFKIT_BIN"),
                OsString::from("/opt/homebrew/bin/vfkit"),
            ),
            (
                OsString::from("LOCAL_SANDBOX_VFKIT_ROOT_DIR"),
                OsString::from("/tmp/old"),
            ),
        ])
        .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("LOCAL_SANDBOX_VFKIT_BIN"), "{message}");
        assert!(
            message.contains("LOCAL_SANDBOX_VFKIT_NETWORK_BACKEND"),
            "{message}"
        );
        assert!(
            message.contains("LOCAL_SANDBOX_VFKIT_ROOT_DIR"),
            "{message}"
        );
        assert!(message.contains(ENV_VZ_RUNNER), "{message}");
        assert!(message.contains("RFC 0011"), "{message}");
    }

    #[test]
    fn validate_ext4_accepts_ext4_and_rejects_gpt_mbr_and_garbage() {
        let dir = tempfile::tempdir().unwrap();

        let ext4_path = dir.path().join("valid.ext4");
        let mut ext4_buf = vec![0_u8; 4096];
        ext4_buf[EXT4_MAGIC_OFFSET] = 0x53;
        ext4_buf[EXT4_MAGIC_OFFSET + 1] = 0xEF;
        fs::write(&ext4_path, &ext4_buf).unwrap();
        validate_ext4_disk_image(&ext4_path).expect("valid ext4 image should pass");

        let gpt_path = dir.path().join("legacy-gpt.img");
        let mut gpt_buf = vec![0_u8; 4096];
        gpt_buf[MBR_SIGNATURE_OFFSET] = 0x55;
        gpt_buf[MBR_SIGNATURE_OFFSET + 1] = 0xAA;
        gpt_buf[GPT_HEADER_OFFSET..GPT_HEADER_OFFSET + 8].copy_from_slice(GPT_SIGNATURE);
        fs::write(&gpt_path, &gpt_buf).unwrap();
        let gpt_err = validate_ext4_disk_image(&gpt_path).unwrap_err().to_string();
        assert!(gpt_err.contains("GPT/UEFI"), "{gpt_err}");
        assert!(gpt_err.contains("local-sandbox image unpack"), "{gpt_err}");

        let mbr_path = dir.path().join("legacy-mbr.img");
        let mut mbr_buf = vec![0_u8; 4096];
        mbr_buf[MBR_SIGNATURE_OFFSET] = 0x55;
        mbr_buf[MBR_SIGNATURE_OFFSET + 1] = 0xAA;
        fs::write(&mbr_path, &mbr_buf).unwrap();
        let mbr_err = validate_ext4_disk_image(&mbr_path).unwrap_err().to_string();
        assert!(mbr_err.contains("MBR partitioned"), "{mbr_err}");

        let garbage_path = dir.path().join("garbage.img");
        fs::write(&garbage_path, b"not a filesystem").unwrap();
        let garbage_err = validate_ext4_disk_image(&garbage_path)
            .unwrap_err()
            .to_string();
        assert!(garbage_err.contains("0xEF53"), "{garbage_err}");
    }
}
