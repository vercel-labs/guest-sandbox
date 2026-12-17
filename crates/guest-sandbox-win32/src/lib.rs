//! Safe, `OwnedHandle`-based Win32 FFI leaf crate for `guest-sandbox`.
//!
//! This crate quarantines exactly four cross-crate Windows primitives so that
//! all shared workspace crates (`guest-sandbox-core`, `guest-sandbox-net`,
//! `guest-sandbox-oci`, `guest-sandbox-scb`, `guest-sandbox-daemon`, and
//! `guest-sandbox-cli`) keep `#![forbid(unsafe_code)]`:
//!
//! 1. Handle-based owner-only NTFS DACL creation/verification and reparse-point checks.
//! 2. NTFS sparse file IOCTLs (`FSCTL_SET_SPARSE`, `FSCTL_QUERY_ALLOCATED_RANGES`)
//!    and handle-based physical allocated size queries.
//! 3. Process liveness probing (`OpenProcess` + `WaitForSingleObject`) and creation time.
//! 4. Verbatim `\\?\` path prefix stripping and bounded-retry renames.
//!
//! On non-Windows targets this crate compiles cleanly as an empty stub so
//! workspace-wide `cargo test --workspace` and `cargo clippy --workspace` work
//! seamlessly on macOS and Linux without compiling any Win32 code.

#[cfg(windows)]
mod acl;
#[cfg(windows)]
pub mod console;
#[cfg(windows)]
mod path;
#[cfg(windows)]
mod process;
#[cfg(windows)]
mod sparse;

#[cfg(windows)]
pub use acl::{
    create_dir_all_owner_only, create_dir_owner_only, create_file_owner_only,
    open_file_verified_owner_only, open_or_create_lock_file_owner_only, open_regular_file_nofollow,
    reject_symlink_or_mount_point, remove_stale_unix_socket, set_unix_socket_owner_only,
    verify_dir_owner_only, verify_non_reparse_dir,
};
#[cfg(windows)]
pub use path::{rename_with_retry, strip_verbatim_prefix};
#[cfg(windows)]
pub use process::{process_creation_time, process_definitely_dead, CREATE_NO_WINDOW_FLAG};
#[cfg(windows)]
pub use sparse::{allocated_file_size, allocated_size_for_path, clone_sparse_file, set_sparse};
