//! Ground-truth unprivileged Windows Hypervisor Platform (`WinHvPlatform.dll`)
//! readiness probe and NTFS/ReFS sparse-volume detection.

#![cfg(windows)]

use crate::config::{SparseStorageStatus, WhpStatus, ENABLE_WHP_DISM_COMMAND};
use std::ffi::c_void;
use std::io;
use std::mem::transmute;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetVolumeInformationByHandleW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::SystemServices::FILE_SUPPORTS_SPARSE_FILES;
use windows_sys::Win32::System::Threading::{IsProcessorFeaturePresent, PF_VIRT_FIRMWARE_ENABLED};

/// `WHvCapabilityCodeHypervisorPresent` (`0x0000_0000`) in `WinHvPlatformDefs.h`.
const WHV_CAPABILITY_CODE_HYPERVISOR_PRESENT: u32 = 0x0000_0000;

type RawProcFn = unsafe extern "system" fn() -> isize;
type WhvCreatePartitionFn = unsafe extern "system" fn(*mut *mut c_void) -> i32;
type WhvDeletePartitionFn = unsafe extern "system" fn(*mut c_void) -> i32;
type WhvGetCapabilityFn = unsafe extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32;

struct LibraryGuard(HMODULE);

impl Drop for LibraryGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned by `LoadLibraryExW` and is freed once on drop.
            #[allow(unsafe_code)]
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

fn whp_dism_remediation() -> Vec<String> {
    vec![
        format!("Run in an elevated terminal, then reboot: {ENABLE_WHP_DISM_COMMAND}"),
        "Windows Hypervisor Platform works on both Windows 11 Home and Pro without requiring full Hyper-V.".to_string(),
    ]
}

/// Probe Windows Hypervisor Platform readiness using an unprivileged
/// `WHvCreatePartition` + `WHvDeletePartition` round-trip.
///
/// Only consults `WHvGetCapability` and `IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED)`
/// for diagnostic classification when partition creation fails (because
/// `PF_VIRT_FIRMWARE_ENABLED` returns `FALSE` inside Hyper-V/WHP hosts and nested VMs
/// even when WHP is active and healthy).
#[must_use]
pub(crate) fn probe_whp_readiness() -> WhpStatus {
    if std::env::consts::ARCH != "x86_64" {
        return WhpStatus::UnsupportedArchitecture {
            detail: format!(
                "Windows {} is not yet supported by local-sandbox Phase 1 (x86_64 only until ARM64 WHP hardware validation)",
                std::env::consts::ARCH
            ),
            remediation: vec![
                "Use an x86_64 Windows 11 host for Phase 1 native WHP sandboxes.".to_string(),
            ],
        };
    }

    let dll_name: Vec<u16> = "WinHvPlatform.dll\0".encode_utf16().collect();
    // SAFETY: `dll_name` is a NUL-terminated UTF-16 string and `LOAD_LIBRARY_SEARCH_SYSTEM32`
    // restricts DLL resolution strictly to `%SystemRoot%\System32`.
    #[allow(unsafe_code)]
    let module =
        unsafe { LoadLibraryExW(dll_name.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        let err = io::Error::last_os_error();
        return WhpStatus::FeatureDisabled {
            detail: format!("WinHvPlatform.dll could not be loaded from System32 ({err})"),
            remediation: whp_dism_remediation(),
        };
    }
    let _lib_guard = LibraryGuard(module);

    // SAFETY: `module` is a valid loaded `WinHvPlatform.dll` handle and symbol names are
    // NUL-terminated ASCII strings.
    #[allow(unsafe_code)]
    let (create_sym, delete_sym, cap_sym) = unsafe {
        (
            GetProcAddress(module, c"WHvCreatePartition".as_ptr().cast::<u8>()),
            GetProcAddress(module, c"WHvDeletePartition".as_ptr().cast::<u8>()),
            GetProcAddress(module, c"WHvGetCapability".as_ptr().cast::<u8>()),
        )
    };

    let (Some(create_raw), Some(delete_raw)) = (create_sym, delete_sym) else {
        return WhpStatus::FeatureDisabled {
            detail: "WinHvPlatform.dll is missing WHvCreatePartition or WHvDeletePartition exports"
                .to_string(),
            remediation: whp_dism_remediation(),
        };
    };

    // SAFETY: `WHvCreatePartition` and `WHvDeletePartition` match the documented
    // `WinHvPlatform.h` ABI (`HRESULT (WINAPI *)(WHV_PARTITION_HANDLE*)` and
    // `HRESULT (WINAPI *)(WHV_PARTITION_HANDLE)`).
    #[allow(unsafe_code)]
    let (create_partition, delete_partition) = unsafe {
        (
            transmute::<RawProcFn, WhvCreatePartitionFn>(create_raw),
            transmute::<RawProcFn, WhvDeletePartitionFn>(delete_raw),
        )
    };

    let mut partition: *mut c_void = null_mut();
    // SAFETY: `partition` is a valid aligned out-pointer.
    #[allow(unsafe_code)]
    let hr = unsafe { create_partition(&raw mut partition) };
    if hr == 0 {
        if !partition.is_null() {
            // SAFETY: `create_partition` returned `S_OK` and initialized `partition`.
            #[allow(unsafe_code)]
            let _ = unsafe { delete_partition(partition) };
        }
        return WhpStatus::Ready;
    }

    classify_whp_partition_failure(cap_sym, hr)
}

fn classify_whp_partition_failure(
    cap_sym: windows_sys::Win32::Foundation::FARPROC,
    hr: i32,
) -> WhpStatus {
    // Partition creation failed: classify the failure for an actionable error message.
    let mut hypervisor_present = false;
    if let Some(cap_raw) = cap_sym {
        // SAFETY: `WHvGetCapability` matches `WinHvPlatform.h` ABI.
        #[allow(unsafe_code)]
        let get_cap = unsafe { transmute::<RawProcFn, WhvGetCapabilityFn>(cap_raw) };
        let mut present_val: u32 = 0;
        let mut written: u32 = 0;
        // SAFETY: `present_val` (4 bytes) and `written` are valid writable out-buffers.
        #[allow(unsafe_code)]
        let cap_hr = unsafe {
            get_cap(
                WHV_CAPABILITY_CODE_HYPERVISOR_PRESENT,
                (&raw mut present_val).cast::<c_void>(),
                u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4),
                &raw mut written,
            )
        };
        if cap_hr == 0 && present_val != 0 {
            hypervisor_present = true;
        }
    }

    if !hypervisor_present {
        // Only consult `PF_VIRT_FIRMWARE_ENABLED` when no hypervisor is active.
        // SAFETY: `IsProcessorFeaturePresent` has no memory preconditions.
        #[allow(unsafe_code)]
        let virt_firmware_enabled =
            unsafe { IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED) != 0 };
        if !virt_firmware_enabled {
            return WhpStatus::HardwareVirtualizationDisabled {
                detail: format!(
                    "Windows Hypervisor Platform is inactive and hardware virtualization (VT-x/AMD-V) is not exposed (WHvCreatePartition HRESULT 0x{:08x})",
                    u32::from_ne_bytes(hr.to_ne_bytes())
                ),
                remediation: vec![
                    "Enable Intel VT-x / AMD-V (SVM) in your BIOS/UEFI firmware settings (or enable nested virtualization if running in a VM).".to_string(),
                    format!("Then enable Windows Hypervisor Platform in an elevated terminal and reboot: {ENABLE_WHP_DISM_COMMAND}"),
                ],
            };
        }

        return WhpStatus::FeatureDisabled {
            detail: format!(
                "Windows Hypervisor Platform hypervisor is not active (WHvCreatePartition HRESULT 0x{:08x})",
                u32::from_ne_bytes(hr.to_ne_bytes())
            ),
            remediation: whp_dism_remediation(),
        };
    }

    WhpStatus::Unavailable {
        detail: format!(
            "WHvCreatePartition failed despite active hypervisor (HRESULT 0x{:08x})",
            u32::from_ne_bytes(hr.to_ne_bytes())
        ),
        remediation: whp_dism_remediation(),
    }
}

/// Probe whether the volume backing `data_dir` (or its nearest existing ancestor)
/// supports sparse files (`FILE_SUPPORTS_SPARSE_FILES`) and report its filesystem name.
#[must_use]
pub(crate) fn probe_sparse_storage(data_dir: &Path) -> SparseStorageStatus {
    let mut probe_path = data_dir.to_path_buf();
    while !probe_path.exists() {
        let Some(parent) = probe_path.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() || parent == probe_path {
            break;
        }
        probe_path = parent.to_path_buf();
    }

    let mut wide: Vec<u16> = probe_path.as_os_str().encode_wide().collect();
    if wide.is_empty() || wide.contains(&0) {
        return SparseStorageStatus::Unavailable {
            detail: format!("cannot probe volume for '{}'", data_dir.display()),
        };
    }
    wide.push(0);

    // SAFETY: `wide` is NUL-terminated UTF-16; opens an existing directory handle for
    // read-only volume metadata queries.
    #[allow(unsafe_code)]
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        let err = io::Error::last_os_error();
        return SparseStorageStatus::Unavailable {
            detail: format!(
                "failed opening '{}' for volume probe: {err}",
                probe_path.display()
            ),
        };
    }
    // SAFETY: `CreateFileW` succeeded and returned an owned valid handle.
    #[allow(unsafe_code)]
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };

    let mut flags: u32 = 0;
    let mut fs_name = [0_u16; 64];
    // SAFETY: `owned` is a valid open directory handle and `fs_name` is 64 UTF-16 code units.
    #[allow(unsafe_code)]
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            owned.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &raw mut flags,
            fs_name.as_mut_ptr(),
            u32::try_from(fs_name.len()).unwrap_or(64),
        )
    };
    if ok == 0 {
        let err = io::Error::last_os_error();
        return SparseStorageStatus::Unavailable {
            detail: format!("GetVolumeInformationByHandleW failed: {err}"),
        };
    }

    let nul_pos = fs_name
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(fs_name.len());
    let filesystem = String::from_utf16_lossy(&fs_name[..nul_pos]);

    if (flags & FILE_SUPPORTS_SPARSE_FILES) != 0 {
        SparseStorageStatus::Supported { filesystem }
    } else {
        SparseStorageStatus::Unsupported {
            detail: format!(
                "volume filesystem {filesystem:?} does not advertise FILE_SUPPORTS_SPARSE_FILES; 30 GiB sandbox disks will allocate dense storage"
            ),
            filesystem,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_storage_probe_detects_ntfs_or_refs_in_temp_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        match probe_sparse_storage(tmp.path()) {
            SparseStorageStatus::Supported { filesystem } => {
                assert!(!filesystem.is_empty(), "expected non-empty filesystem name");
            }
            other => panic!("expected sparse-capable filesystem for temp dir, got {other:?}"),
        }
    }

    #[test]
    fn whp_probe_completes_without_crashing() {
        // GitHub windows-2025 runners may or may not expose nested WHP; verify the
        // dynamic WinHvPlatform.dll probe always returns a structured status cleanly.
        let status = probe_whp_readiness();
        match status {
            WhpStatus::Ready
            | WhpStatus::FeatureDisabled { .. }
            | WhpStatus::HardwareVirtualizationDisabled { .. }
            | WhpStatus::UnsupportedArchitecture { .. }
            | WhpStatus::Unavailable { .. } => {}
        }
    }
}
