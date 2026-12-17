//! Host-neutral environment constants, cache paths, architecture helpers, and ext4 validation.

use crate::{SandboxArchitecture, SandboxError, SandboxResult};
use std::{
    env,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

/// Environment variable overriding the `guest-sandbox-vz` Swift runner binary path (macOS).
pub const ENV_VZ_RUNNER: &str = "GUEST_SANDBOX_VZ_RUNNER";
/// Environment variable overriding the host VMM binary path (Firecracker on Linux, `OpenVMM` on Windows).
pub const ENV_VMM_BINARY: &str = "GUEST_SANDBOX_VMM_BINARY";
/// Environment variable overriding the guest Linux kernel path (`vmlinux-<arch>`).
pub const ENV_KERNEL: &str = "GUEST_SANDBOX_KERNEL";
/// Environment variable overriding the guest initramfs path (`initrd-<arch>.cpio.gz`).
pub const ENV_INITRD: &str = "GUEST_SANDBOX_INITRD";
/// Environment variable overriding the pure-OCI ext4 base image path (`default.ext4`).
pub const ENV_BASE_IMAGE: &str = "GUEST_SANDBOX_BASE_IMAGE";
/// Environment variable overriding the per-sandbox disk state root directory.
pub const ENV_ROOT_DIR: &str = "GUEST_SANDBOX_ROOT_DIR";

/// Default `guest-sandbox-vz` runner filename inside [`default_runtime_dir`].
pub const DEFAULT_VZ_RUNNER_FILENAME: &str = "guest-sandbox-vz";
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

/// Root cache directory for `guest-sandbox` runtime artifacts, base images, and sandboxes.
///
/// - On Windows: `%LOCALAPPDATA%\guest-sandbox` (falling back to `%USERPROFILE%\.cache\guest-sandbox`).
/// - On Unix (macOS/Linux): `$HOME/.cache/guest-sandbox`.
#[must_use]
pub fn default_cache_root_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local_app_data) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local_app_data).join("guest-sandbox");
        }
        if let Some(profile) = env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return PathBuf::from(profile).join(".cache").join("guest-sandbox");
        }
        PathBuf::from(".cache").join("guest-sandbox")
    }
    #[cfg(not(windows))]
    {
        match env::var_os("HOME").filter(|home| !home.is_empty()) {
            Some(home) => PathBuf::from(home).join(".cache/guest-sandbox"),
            None => PathBuf::from(".cache/guest-sandbox"),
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
        Ok(guest_sandbox_win32::strip_verbatim_prefix(canonical))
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
        guest_sandbox_win32::rename_with_retry(from, to)
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to)
    }
}

/// Escape terminal control characters from untrusted guest or log text so ANSI/OSC
/// escape sequences cannot alter or spoof host terminal output, while preserving
/// newlines and horizontal tabs for readable multi-line diagnostics.
#[must_use]
pub fn escape_console_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\n' || ch == '\t' {
            out.push(ch);
        } else if ch == '\r' {
            // Strip CR so CRLF serial output renders cleanly without cursor-overwrite tricks.
        } else if ch.is_control() {
            for escaped in ch.escape_default() {
                out.push(escaped);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Open (or create) a private host log file (`0o600`) relative to a verified parent
/// directory descriptor with `O_NOFOLLOW` and post-open `fstat` regular-file verification,
/// truncating only after confirming the opened handle is a regular file.
#[cfg(unix)]
pub fn open_log_file_nofollow_truncate(path: &Path) -> std::io::Result<File> {
    use rustix::fs::{fstat, ftruncate, open, openat, FileType, Mode, OFlags};
    use std::ffi::CString;
    use std::io::{Error, ErrorKind};
    use std::os::unix::ffi::OsStrExt;

    let file_name = path.file_name().ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidInput,
            format!("log path {} has no filename", path.display()),
        )
    })?;
    let c_name = CString::new(file_name.as_bytes()).map_err(|_| {
        Error::new(
            ErrorKind::InvalidInput,
            format!("log path {} contains interior NUL", path.display()),
        )
    })?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let dir_fd = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(Error::from)?;

    // Open WITHOUT O_TRUNC so a non-regular file or unexpected entry cannot be truncated
    // before we validate the opened descriptor with `fstat`.
    let file_fd = openat(
        &dir_fd,
        c_name.as_c_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(Error::from)?;
    let st = fstat(&file_fd).map_err(Error::from)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("refusing to write non-regular log file {}", path.display()),
        ));
    }
    ftruncate(&file_fd, 0).map_err(Error::from)?;
    Ok(File::from(file_fd))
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
             pure ext4 rootfs image (for example via `guest-sandbox image unpack --layer <tar> \
             --output ~/.cache/guest-sandbox/images/default.ext4`).",
            path.display()
        )));
    }

    Err(SandboxError::invalid_request(format!(
        "disk image {} is not a valid ext4 filesystem (missing ext4 superblock magic 0xEF53 at \
         offset 0x438; read {total_read} bytes). Build one with `guest-sandbox image unpack`.",
        path.display()
    )))
}
