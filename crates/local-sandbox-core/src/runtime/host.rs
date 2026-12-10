//! Host-neutral environment constants, cache paths, architecture helpers, and ext4 validation.

use crate::{SandboxArchitecture, SandboxError, SandboxResult};
use std::{
    env,
    ffi::OsString,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

/// Environment variable overriding the `local-sandbox-vz` Swift runner binary path (macOS).
pub const ENV_VZ_RUNNER: &str = "LOCAL_SANDBOX_VZ_RUNNER";
/// Environment variable overriding the host VMM binary path (Firecracker on Linux, `OpenVMM` on Windows).
pub const ENV_VMM_BINARY: &str = "LOCAL_SANDBOX_VMM_BINARY";
/// Environment variable overriding the guest Linux kernel path (`vmlinux-<arch>`).
pub const ENV_KERNEL: &str = "LOCAL_SANDBOX_KERNEL";
/// Environment variable overriding the guest initramfs path (`initrd-<arch>.cpio.gz`).
pub const ENV_INITRD: &str = "LOCAL_SANDBOX_INITRD";
/// Environment variable overriding the pure-OCI ext4 base image path (`default.ext4`).
pub const ENV_BASE_IMAGE: &str = "LOCAL_SANDBOX_BASE_IMAGE";
/// Environment variable overriding the per-sandbox disk state root directory.
pub const ENV_ROOT_DIR: &str = "LOCAL_SANDBOX_ROOT_DIR";

/// Prefix of retired legacy `vfkit` environment variables.
pub const LEGACY_VFKIT_ENV_PREFIX: &str = "LOCAL_SANDBOX_VFKIT_";

/// Default `local-sandbox-vz` runner filename inside [`default_runtime_dir`].
pub const DEFAULT_VZ_RUNNER_FILENAME: &str = "local-sandbox-vz";
/// Default pure-OCI ext4 base disk image filename inside [`default_images_dir`].
pub const DEFAULT_BASE_IMAGE_FILENAME: &str = "default.ext4";

const EXT4_MAGIC_OFFSET: usize = 0x438;
const EXT4_MAGIC_LE: [u8; 2] = [0x53, 0xEF];
const MBR_SIGNATURE_OFFSET: usize = 0x1FE;
const MBR_SIGNATURE: [u8; 2] = [0x55, 0xAA];
const GPT_HEADER_OFFSET: usize = 0x200;
const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
const EXT4_PROBE_LEN: usize = 2048;

/// Native guest architecture matching the current host CPU.
#[must_use]
pub const fn host_native_architecture() -> SandboxArchitecture {
    if cfg!(target_arch = "aarch64") {
        SandboxArchitecture::Arm64
    } else {
        SandboxArchitecture::X86_64
    }
}

/// Default guest Linux kernel filename for the current host CPU architecture.
#[must_use]
pub const fn default_kernel_filename() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "vmlinux-arm64"
    } else {
        "vmlinux-x86_64"
    }
}

/// Default guest initramfs filename for the current host CPU architecture.
#[must_use]
pub const fn default_initrd_filename() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "initrd-arm64.cpio.gz"
    } else {
        "initrd-x86_64.cpio.gz"
    }
}

/// Root cache directory for `local-sandbox` runtime artifacts, base images, and sandboxes.
///
/// - On Windows: `%LOCALAPPDATA%\local-sandbox` (falling back to `%USERPROFILE%\.cache\local-sandbox`).
/// - On Unix (macOS/Linux): `$HOME/.cache/local-sandbox`.
#[must_use]
pub fn default_cache_root_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local_app_data) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local_app_data).join("local-sandbox");
        }
        if let Some(profile) = env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return PathBuf::from(profile).join(".cache").join("local-sandbox");
        }
        PathBuf::from(".cache").join("local-sandbox")
    }
    #[cfg(not(windows))]
    {
        match env::var_os("HOME").filter(|home| !home.is_empty()) {
            Some(home) => PathBuf::from(home).join(".cache/local-sandbox"),
            None => PathBuf::from(".cache/local-sandbox"),
        }
    }
}

/// Directory storing digest-pinned VM runtime artifacts (`vmlinux-<arch>`,
/// `initrd-<arch>.cpio.gz`, host VMM runner).
#[must_use]
pub fn default_runtime_dir() -> PathBuf {
    default_cache_root_dir().join("runtime")
}

/// Directory storing digest-keyed pure OCI ext4 base images.
#[must_use]
pub fn default_images_dir() -> PathBuf {
    default_cache_root_dir().join("images")
}

/// Directory storing per-sandbox cloned disks, metadata, and snapshots.
#[must_use]
pub fn default_sandboxes_dir() -> PathBuf {
    default_cache_root_dir().join("sandboxes")
}

/// Default guest Linux kernel path inside [`default_runtime_dir`].
#[must_use]
pub fn default_kernel_path() -> PathBuf {
    default_runtime_dir().join(default_kernel_filename())
}

/// Default guest initramfs path inside [`default_runtime_dir`].
#[must_use]
pub fn default_initrd_path() -> PathBuf {
    default_runtime_dir().join(default_initrd_filename())
}

/// Default pure-OCI ext4 base image path inside [`default_images_dir`].
#[must_use]
pub fn default_base_image_path() -> PathBuf {
    default_images_dir().join(DEFAULT_BASE_IMAGE_FILENAME)
}

/// Canonicalize `path` and strip Windows verbatim `\\?\` / `\\?\UNC\` prefixes so
/// resolved paths never leak verbatim syntax into `runtime.json`, Winsock, or VMM CLI flags.
pub fn canonicalize_normalized(path: &Path) -> std::io::Result<PathBuf> {
    let canonical = path.canonicalize()?;
    #[cfg(windows)]
    {
        Ok(local_sandbox_win32::strip_verbatim_prefix(canonical))
    }
    #[cfg(not(windows))]
    {
        Ok(canonical)
    }
}

/// Rename `from` to `to`, retrying transient Windows Defender sharing/access violations.
pub fn rename_atomic(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        local_sandbox_win32::rename_with_retry(from, to)
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to)
    }
}

/// Reject any legacy `LOCAL_SANDBOX_VFKIT_*` environment variables with an
/// actionable RFC 0011 migration message.
pub fn check_legacy_vfkit_env() -> SandboxResult<()> {
    check_legacy_vfkit_env_from(env::vars_os())
}

/// Pure testable variant of [`check_legacy_vfkit_env`].
pub fn check_legacy_vfkit_env_from(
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
/// or MBR partitioned disk image).
///
/// Inspects the first 2 KiB for the ext2/3/4 superblock magic (`0xEF53` LE at
/// offset `0x438`).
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
