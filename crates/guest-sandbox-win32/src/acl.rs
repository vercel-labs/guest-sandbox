//! Handle-based owner-only NTFS DACL creation/verification and reparse-point checks.

use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::mem::{size_of, MaybeUninit};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    GetSecurityInfo, SetEntriesInAclW, SetSecurityInfo, EXPLICIT_ACCESS_W, GRANT_ACCESS,
    NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
    TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, CreateWellKnownSid, EqualSid, GetAce, GetAclInformation,
    GetTokenInformation, InitializeSecurityDescriptor, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    ACCESS_ALLOWED_ACE, ACE_FLAGS, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, CONTAINER_INHERIT_ACE,
    DACL_SECURITY_INFORMATION, NO_INHERITANCE, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
    SECURITY_MAX_SID_SIZE, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FileAttributeTagInfo, GetFileInformationByHandleEx, CREATE_NEW,
    FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_ALWAYS,
    OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, IO_REPARSE_TAG_AF_UNIX,
    IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK, SECURITY_DESCRIPTOR_REVISION,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// Maximum SID buffer in `u64` words (80 bytes >= `SECURITY_MAX_SID_SIZE` = 68, 8-byte aligned).
const SID_WORDS: usize = 10;

struct LocalAllocGuard(*mut c_void);

impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `SetEntriesInAclW` or `GetSecurityInfo`
            // and is freed exactly once on drop via `LocalFree`.
            #[allow(unsafe_code)]
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

struct OwnerAllowlist {
    /// 8-byte aligned storage for `TOKEN_USER` followed by the user's SID bytes.
    user_token_buf: Vec<u64>,
    system_sid: [u64; SID_WORDS],
    admins_sid: [u64; SID_WORDS],
}

impl OwnerAllowlist {
    fn for_current_process() -> io::Result<Self> {
        let mut raw_token: HANDLE = null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle valid for the calling process;
        // `raw_token` is a valid out-pointer.
        #[allow(unsafe_code)]
        let opened =
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw_token) };
        if opened == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `OpenProcessToken` succeeded and returned a valid owned kernel token handle.
        #[allow(unsafe_code)]
        let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };

        let mut needed: u32 = 0;
        // SAFETY: Querying required buffer length with a null output pointer is documented Win32 usage.
        #[allow(unsafe_code)]
        let probe = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                null_mut(),
                0,
                &raw mut needed,
            )
        };
        if probe != 0 || needed == 0 {
            return Err(io::Error::other(
                "unexpected GetTokenInformation probe result",
            ));
        }
        let probe_err = io::Error::last_os_error();
        if probe_err.raw_os_error() != Some(i32::try_from(ERROR_INSUFFICIENT_BUFFER).unwrap_or(122))
        {
            return Err(probe_err);
        }

        let word_count = usize::try_from(needed)
            .map_err(io::Error::other)?
            .div_ceil(size_of::<u64>());
        let mut user_token_buf = vec![0_u64; word_count];
        let buf_len =
            u32::try_from(user_token_buf.len() * size_of::<u64>()).map_err(io::Error::other)?;
        // SAFETY: `user_token_buf` is 8-byte aligned and at least `needed` bytes long.
        #[allow(unsafe_code)]
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                user_token_buf.as_mut_ptr().cast::<c_void>(),
                buf_len,
                &raw mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }

        let system_sid = well_known_sid(WinLocalSystemSid)?;
        let admins_sid = well_known_sid(WinBuiltinAdministratorsSid)?;

        Ok(Self {
            user_token_buf,
            system_sid,
            admins_sid,
        })
    }

    fn user_sid(&self) -> PSID {
        // SAFETY: `user_token_buf` was populated by `GetTokenInformation(TokenUser)` and is 8-byte aligned.
        #[allow(unsafe_code)]
        unsafe {
            (*self.user_token_buf.as_ptr().cast::<TOKEN_USER>())
                .User
                .Sid
        }
    }

    fn system_sid(&self) -> PSID {
        self.system_sid.as_ptr().cast::<c_void>().cast_mut()
    }

    fn admins_sid(&self) -> PSID {
        self.admins_sid.as_ptr().cast::<c_void>().cast_mut()
    }

    fn contains(&self, candidate: PSID) -> bool {
        if candidate.is_null() {
            return false;
        }
        // SAFETY: `candidate` is non-null from an OS-returned security descriptor / ACE, and
        // `user_sid`/`system_sid`/`admins_sid` are valid SIDs owned by `self`.
        #[allow(unsafe_code)]
        unsafe {
            EqualSid(candidate, self.user_sid()) != 0
                || EqualSid(candidate, self.system_sid()) != 0
                || EqualSid(candidate, self.admins_sid()) != 0
        }
    }
}

fn well_known_sid(sid_type: WELL_KNOWN_SID_TYPE) -> io::Result<[u64; SID_WORDS]> {
    let mut buf = [0_u64; SID_WORDS];
    let mut size = SECURITY_MAX_SID_SIZE;
    // SAFETY: `buf` is 80 bytes (>= `SECURITY_MAX_SID_SIZE`) and valid for writes.
    #[allow(unsafe_code)]
    let ok = unsafe {
        CreateWellKnownSid(
            sid_type,
            null_mut(),
            buf.as_mut_ptr().cast::<c_void>(),
            &raw mut size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

struct OwnerSecurityDescriptor {
    _allowlist: OwnerAllowlist,
    dacl_guard: LocalAllocGuard,
    descriptor: SECURITY_DESCRIPTOR,
}

impl OwnerSecurityDescriptor {
    fn new(inheritance: ACE_FLAGS) -> io::Result<Self> {
        let allowlist = OwnerAllowlist::for_current_process()?;
        let entries = [
            explicit_access(allowlist.user_sid(), TRUSTEE_IS_USER, inheritance),
            explicit_access(
                allowlist.system_sid(),
                TRUSTEE_IS_WELL_KNOWN_GROUP,
                inheritance,
            ),
            explicit_access(
                allowlist.admins_sid(),
                TRUSTEE_IS_WELL_KNOWN_GROUP,
                inheritance,
            ),
        ];

        let mut dacl: *mut ACL = null_mut();
        // SAFETY: `entries` has 3 valid `EXPLICIT_ACCESS_W` structs whose SID pointers live in `allowlist`.
        #[allow(unsafe_code)]
        let status = unsafe {
            SetEntriesInAclW(
                u32::try_from(entries.len()).unwrap_or(3),
                entries.as_ptr(),
                null(),
                &raw mut dacl,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(status).unwrap_or(5),
            ));
        }
        let dacl_guard = LocalAllocGuard(dacl.cast::<c_void>());

        let mut descriptor = MaybeUninit::<SECURITY_DESCRIPTOR>::zeroed();
        // SAFETY: `descriptor` is valid memory of `SECURITY_DESCRIPTOR` size.
        #[allow(unsafe_code)]
        let init_ok = unsafe {
            InitializeSecurityDescriptor(
                descriptor.as_mut_ptr().cast::<c_void>(),
                SECURITY_DESCRIPTOR_REVISION,
            )
        };
        if init_ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `InitializeSecurityDescriptor` succeeded, so `descriptor` is initialized.
        #[allow(unsafe_code)]
        let mut descriptor = unsafe { descriptor.assume_init() };

        // SAFETY: `descriptor` is initialized and `dacl` remains alive inside `dacl_guard` for the
        // lifetime of `OwnerSecurityDescriptor`.
        #[allow(unsafe_code)]
        let set_dacl_ok = unsafe {
            SetSecurityDescriptorDacl(
                (&raw mut descriptor).cast::<c_void>(),
                1,
                dacl.cast_const(),
                0,
            )
        };
        if set_dacl_ok == 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `descriptor` is initialized; setting `SE_DACL_PROTECTED` prevents inheriting
        // broader parent ACEs when the kernel creates the file or directory.
        #[allow(unsafe_code)]
        let set_ctrl_ok = unsafe {
            SetSecurityDescriptorControl(
                (&raw mut descriptor).cast::<c_void>(),
                SE_DACL_PROTECTED,
                SE_DACL_PROTECTED,
            )
        };
        if set_ctrl_ok == 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            _allowlist: allowlist,
            dacl_guard,
            descriptor,
        })
    }

    fn dacl_ptr(&self) -> *const ACL {
        self.dacl_guard.0.cast::<ACL>().cast_const()
    }

    fn with_security_attributes<R>(&self, f: impl FnOnce(&SECURITY_ATTRIBUTES) -> R) -> R {
        let mut descriptor_copy = self.descriptor;
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: (&raw mut descriptor_copy).cast::<c_void>(),
            bInheritHandle: 0,
        };
        f(&sa)
    }
}

const fn explicit_access(
    sid: PSID,
    trustee_type: i32,
    inheritance: ACE_FLAGS,
) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_ALL_ACCESS,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: inheritance,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: trustee_type,
            ptstrName: sid.cast::<u16>(),
        },
    }
}

pub(crate) fn wide_null(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("path contains interior NUL: {}", path.display()),
        ));
    }
    wide.push(0);
    Ok(wide)
}

fn query_attribute_tag(handle: HANDLE) -> io::Result<FILE_ATTRIBUTE_TAG_INFO> {
    let mut info = MaybeUninit::<FILE_ATTRIBUTE_TAG_INFO>::zeroed();
    let size = u32::try_from(size_of::<FILE_ATTRIBUTE_TAG_INFO>()).map_err(io::Error::other)?;
    // SAFETY: `handle` is an open file or directory handle and `info` has `size` bytes.
    #[allow(unsafe_code)]
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            info.as_mut_ptr().cast::<c_void>(),
            size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetFileInformationByHandleEx` succeeded and populated `FILE_ATTRIBUTE_TAG_INFO`.
    #[allow(unsafe_code)]
    Ok(unsafe { info.assume_init() })
}

fn verify_handle_dacl_owner_only(handle: HANDLE, path: &Path) -> io::Result<()> {
    let allowlist = OwnerAllowlist::for_current_process()?;
    let mut owner_sid: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd: *mut c_void = null_mut();

    // SAFETY: `handle` is an open kernel handle with `READ_CONTROL` access; `GetSecurityInfo`
    // allocates `sd` via `LocalAlloc`, which we wrap immediately in `LocalAllocGuard`.
    #[allow(unsafe_code)]
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
            &raw mut owner_sid,
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut sd,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(5),
        ));
    }
    let _sd_guard = LocalAllocGuard(sd);

    if owner_sid.is_null() || !allowlist.contains(owner_sid) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "path '{}' is not owned by the current user, SYSTEM, or Administrators",
                path.display()
            ),
        ));
    }

    if dacl.is_null() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "path '{}' has a NULL DACL (grants unrestricted access to Everyone)",
                path.display()
            ),
        ));
    }

    verify_dacl_aces(dacl.cast_const(), &allowlist, path)
}

fn verify_dacl_aces(dacl: *const ACL, allowlist: &OwnerAllowlist, path: &Path) -> io::Result<()> {
    let mut acl_size = MaybeUninit::<ACL_SIZE_INFORMATION>::zeroed();
    let acl_size_bytes =
        u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).map_err(io::Error::other)?;
    // SAFETY: `dacl` is a valid non-null ACL owned by the caller's security descriptor.
    #[allow(unsafe_code)]
    let info_ok = unsafe {
        GetAclInformation(
            dacl,
            acl_size.as_mut_ptr().cast::<c_void>(),
            acl_size_bytes,
            AclSizeInformation,
        )
    };
    if info_ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetAclInformation` succeeded and initialized `acl_size`.
    #[allow(unsafe_code)]
    let acl_size = unsafe { acl_size.assume_init() };

    if acl_size.AceCount == 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("path '{}' has an empty DACL", path.display()),
        ));
    }

    let allowed_type = u8::try_from(ACCESS_ALLOWED_ACE_TYPE).unwrap_or(0);
    let denied_type = u8::try_from(ACCESS_DENIED_ACE_TYPE).unwrap_or(1);

    for index in 0..acl_size.AceCount {
        let mut ace_ptr: *mut c_void = null_mut();
        // SAFETY: `index < acl_size.AceCount` and `dacl` is valid for the duration of this call.
        #[allow(unsafe_code)]
        let ace_ok = unsafe { GetAce(dacl, index, &raw mut ace_ptr) };
        if ace_ok == 0 || ace_ptr.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Every Win32 ACE begins with `ACE_HEADER`.
        #[allow(unsafe_code)]
        let header = unsafe { *ace_ptr.cast::<ACE_HEADER>() };
        if header.AceType != allowed_type && header.AceType != denied_type {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "path '{}' has unsupported ACE type {} in DACL",
                    path.display(),
                    header.AceType
                ),
            ));
        }
        // SAFETY: Both `ACCESS_ALLOWED_ACE` and `ACCESS_DENIED_ACE` share the exact layout
        // `{ Header: ACE_HEADER, Mask: u32, SidStart: u32 }`.
        #[allow(unsafe_code)]
        let sid_ptr = unsafe {
            std::ptr::addr_of!((*ace_ptr.cast::<ACCESS_ALLOWED_ACE>()).SidStart)
                .cast::<c_void>()
                .cast_mut()
        };
        if !allowlist.contains(sid_ptr) {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "path '{}' grants or names a non-allowlisted trustee in its NTFS DACL",
                    path.display()
                ),
            ));
        }
    }

    Ok(())
}

fn check_reparse_not_symlink_or_mount(
    info: FILE_ATTRIBUTE_TAG_INFO,
    path: &Path,
) -> io::Result<()> {
    if (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        && (info.ReparseTag == IO_REPARSE_TAG_SYMLINK
            || info.ReparseTag == IO_REPARSE_TAG_MOUNT_POINT)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing to follow symlink or mount point reparse point at '{}'",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Atomically create a single directory with a protected owner-only NTFS DACL
/// allowing only `{TokenUser, SYSTEM, BuiltinAdministrators}`.
pub fn create_dir_owner_only(path: &Path) -> io::Result<()> {
    let wide = wide_null(path)?;
    let sd = OwnerSecurityDescriptor::new(OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)?;
    let ok = sd.with_security_attributes(|sa| {
        // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` points to a valid `SECURITY_DESCRIPTOR`.
        #[allow(unsafe_code)]
        unsafe {
            CreateDirectoryW(wide.as_ptr(), sa)
        }
    });
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Recursively create `path` and any missing parent directories with protected
/// owner-only NTFS DACLs.
pub fn create_dir_all_owner_only(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() || path == Path::new(".") {
        return Ok(());
    }
    let mut to_create = Vec::new();
    let mut cur = path.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        ErrorKind::AlreadyExists,
                        format!("path '{}' exists and is not a directory", cur.display()),
                    ));
                }
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                to_create.push(cur.clone());
                let Some(parent) = cur.parent() else {
                    break;
                };
                if parent.as_os_str().is_empty() || parent == cur {
                    break;
                }
                cur = parent.to_path_buf();
            }
            Err(err) => return Err(err),
        }
    }

    for target in to_create.into_iter().rev() {
        match create_dir_owner_only(&target) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&target)?;
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        ErrorKind::AlreadyExists,
                        format!("path '{}' exists and is not a directory", target.display()),
                    ));
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Atomically create a brand-new regular file (`CREATE_NEW`) with a protected
/// owner-only NTFS DACL allowing only `{TokenUser, SYSTEM, BuiltinAdministrators}`.
pub fn create_file_owner_only(path: &Path) -> io::Result<File> {
    let wide = wide_null(path)?;
    let sd = OwnerSecurityDescriptor::new(NO_INHERITANCE)?;
    let raw = sd.with_security_attributes(|sa| {
        // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` points to a valid `SECURITY_DESCRIPTOR`.
        #[allow(unsafe_code)]
        unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                SHARE_ALL,
                sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        }
    });
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreateFileW` succeeded and returned an owned valid file handle.
    #[allow(unsafe_code)]
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };
    Ok(File::from(owned))
}

/// Open or create a lock file with an owner-only DACL, refusing reparse points
/// and verifying the handle's NTFS DACL when the file already existed.
pub fn open_or_create_lock_file_owner_only(path: &Path) -> io::Result<File> {
    let wide = wide_null(path)?;
    let sd = OwnerSecurityDescriptor::new(NO_INHERITANCE)?;
    let raw = sd.with_security_attributes(|sa| {
        // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` points to a valid `SECURITY_DESCRIPTOR`.
        #[allow(unsafe_code)]
        unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                SHARE_ALL,
                sa,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        }
    });
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreateFileW` succeeded and returned an owned valid handle.
    #[allow(unsafe_code)]
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };

    let info = query_attribute_tag(owned.as_raw_handle())?;
    if (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("lock path '{}' must be a regular file", path.display()),
        ));
    }
    if (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "lock path '{}' must not be a symlink or reparse point",
                path.display()
            ),
        ));
    }
    verify_handle_dacl_owner_only(owned.as_raw_handle(), path)?;
    Ok(File::from(owned))
}

/// Open an existing regular file without following reparse points and verify on
/// the open handle that it is a regular non-reparse file whose NTFS DACL allows
/// only `{TokenUser, SYSTEM, BuiltinAdministrators}`.
pub fn open_file_verified_owner_only(path: &Path) -> io::Result<File> {
    let wide = wide_null(path)?;
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_OPEN_REPARSE_POINT` prevents
    // symlink/junction traversal during open.
    #[allow(unsafe_code)]
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | READ_CONTROL,
            SHARE_ALL,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreateFileW` succeeded and returned an owned valid handle.
    #[allow(unsafe_code)]
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };

    let info = query_attribute_tag(owned.as_raw_handle())?;
    if (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "file '{}' must not be a symlink or reparse point",
                path.display()
            ),
        ));
    }
    if (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("path '{}' must be a regular file", path.display()),
        ));
    }
    verify_handle_dacl_owner_only(owned.as_raw_handle(), path)?;
    Ok(File::from(owned))
}

/// Verify on an open handle that `path` is a real directory (not a symlink or
/// mount point / junction) whose NTFS DACL allows only `{TokenUser, SYSTEM,
/// BuiltinAdministrators}`.
pub fn verify_dir_owner_only(path: &Path) -> io::Result<()> {
    let wide = wide_null(path)?;
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_BACKUP_SEMANTICS` allows opening
    // directories and `FILE_FLAG_OPEN_REPARSE_POINT` prevents traversing junctions/symlinks.
    #[allow(unsafe_code)]
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL,
            SHARE_ALL,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreateFileW` succeeded and returned an owned valid handle.
    #[allow(unsafe_code)]
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };

    let info = query_attribute_tag(owned.as_raw_handle())?;
    if (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "directory '{}' must not be a symlink or mount point",
                path.display()
            ),
        ));
    }
    if (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("path '{}' must be a directory", path.display()),
        ));
    }
    verify_handle_dacl_owner_only(owned.as_raw_handle(), path)
}

/// Open an existing directory without following symlinks or mount points/junctions
/// and verify via `FileAttributeTagInfo` on the opened handle that it is a real
/// non-reparse directory.
pub fn verify_non_reparse_dir(path: &Path) -> io::Result<()> {
    let wide = wide_null(path)?;
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_BACKUP_SEMANTICS` allows opening
    // directories and `FILE_FLAG_OPEN_REPARSE_POINT` prevents traversing junctions/symlinks.
    #[allow(unsafe_code)]
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            SHARE_ALL,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreateFileW` succeeded and returned an owned valid handle.
    #[allow(unsafe_code)]
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };

    let info = query_attribute_tag(owned.as_raw_handle())?;
    check_reparse_not_symlink_or_mount(info, path)?;
    if (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("expected directory at '{}'", path.display()),
        ));
    }
    Ok(())
}

/// Open an existing regular file without following symlinks or mount points.
pub fn open_regular_file_nofollow(path: &Path) -> io::Result<File> {
    let wide = wide_null(path)?;
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_OPEN_REPARSE_POINT` opens any
    // symlink/junction directly so we can inspect and reject it via `FileAttributeTagInfo`.
    #[allow(unsafe_code)]
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | FILE_READ_ATTRIBUTES,
            SHARE_ALL,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreateFileW` succeeded and returned an owned valid handle.
    #[allow(unsafe_code)]
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };

    let info = query_attribute_tag(owned.as_raw_handle())?;
    check_reparse_not_symlink_or_mount(info, path)?;
    if (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("expected regular file at '{}'", path.display()),
        ));
    }
    Ok(File::from(owned))
}

/// Reject `path` if it exists and is a symlink or directory junction / mount point.
///
/// Missing paths return `Ok(())`.
pub fn reject_symlink_or_mount_point(path: &Path) -> io::Result<()> {
    let wide = wide_null(path)?;
    // SAFETY: `wide` is NUL-terminated UTF-16; metadata-only open with `FILE_READ_ATTRIBUTES`.
    #[allow(unsafe_code)]
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            SHARE_ALL,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        let err = io::Error::last_os_error();
        return if err.kind() == ErrorKind::NotFound {
            Ok(())
        } else {
            Err(err)
        };
    }
    // SAFETY: `CreateFileW` succeeded and returned an owned valid handle.
    #[allow(unsafe_code)]
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };
    let info = query_attribute_tag(owned.as_raw_handle())?;
    check_reparse_not_symlink_or_mount(info, path)
}

/// Remove a stale Windows `AF_UNIX` socket file (`IO_REPARSE_TAG_AF_UNIX`).
///
/// Missing paths return `Ok(())`. Regular files, directories, symlinks, and
/// mount points are rejected without deletion.
pub fn remove_stale_unix_socket(path: &Path) -> io::Result<()> {
    let wide = wide_null(path)?;
    // SAFETY: `wide` is NUL-terminated UTF-16; opens the reparse point itself for tag inspection.
    #[allow(unsafe_code)]
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            SHARE_ALL,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        let err = io::Error::last_os_error();
        return if err.kind() == ErrorKind::NotFound {
            Ok(())
        } else {
            Err(err)
        };
    }
    // SAFETY: `CreateFileW` succeeded and returned an owned valid handle.
    #[allow(unsafe_code)]
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };
    let info = query_attribute_tag(owned.as_raw_handle())?;
    drop(owned);

    if (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        || (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0
        || info.ReparseTag != IO_REPARSE_TAG_AF_UNIX
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing to remove non-AF_UNIX path '{}' (attributes={:#x}, reparse_tag={:#x})",
                path.display(),
                info.FileAttributes,
                info.ReparseTag
            ),
        ));
    }

    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Apply and verify a protected owner-only NTFS DACL (`{TokenUser, SYSTEM,
/// BuiltinAdministrators}`) on an existing Windows `AF_UNIX` socket file
/// (`IO_REPARSE_TAG_AF_UNIX`) via an open reparse-point handle.
///
/// Rejects directories, regular files, symlinks, and mount points without
/// modifying their ACLs.
pub fn set_unix_socket_owner_only(path: &Path) -> io::Result<()> {
    let wide = wide_null(path)?;
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_OPEN_REPARSE_POINT`
    // opens the AF_UNIX reparse point itself without traversing symlinks.
    #[allow(unsafe_code)]
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
            SHARE_ALL,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreateFileW` succeeded and returned an owned valid handle.
    #[allow(unsafe_code)]
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };

    let info = query_attribute_tag(owned.as_raw_handle())?;
    if (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        || (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0
        || info.ReparseTag != IO_REPARSE_TAG_AF_UNIX
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing to set ACL on non-AF_UNIX path '{}' (attributes={:#x}, reparse_tag={:#x})",
                path.display(),
                info.FileAttributes,
                info.ReparseTag
            ),
        ));
    }

    let sd = OwnerSecurityDescriptor::new(NO_INHERITANCE)?;
    // SAFETY: `owned` is a valid file handle with `WRITE_DAC` and `sd.dacl_ptr()`
    // points to a valid `ACL` kept alive by `sd` across the call.
    #[allow(unsafe_code)]
    let status = unsafe {
        SetSecurityInfo(
            owned.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            sd.dacl_ptr(),
            null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(5),
        ));
    }

    verify_handle_dacl_owner_only(owned.as_raw_handle(), path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::process::Command;

    #[test]
    fn owner_only_dir_and_file_roundtrip_and_reject_everyone_dacl() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let private_dir = tmp.path().join("private");
        create_dir_owner_only(&private_dir).expect("create owner-only dir");
        verify_dir_owner_only(&private_dir).expect("verify owner-only dir");

        let secret = private_dir.join("secret.txt");
        let mut file = create_file_owner_only(&secret).expect("create owner-only file");
        file.write_all(b"top-secret").expect("write");
        drop(file);

        let mut opened = open_file_verified_owner_only(&secret).expect("open verified file");
        let mut contents = String::new();
        opened.read_to_string(&mut contents).expect("read");
        assert_eq!(contents, "top-secret");
        drop(opened);

        // Grant Everyone (S-1-1-0) read permission via icacls and verify rejection.
        let status = Command::new("icacls")
            .arg(&secret)
            .arg("/grant")
            .arg("*S-1-1-0:R")
            .status()
            .expect("run icacls");
        assert!(status.success(), "icacls grant failed");

        let err = open_file_verified_owner_only(&secret)
            .expect_err("file readable by Everyone must be rejected");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);

        let dir_status = Command::new("icacls")
            .arg(&private_dir)
            .arg("/grant")
            .arg("*S-1-1-0:(OI)(CI)R")
            .status()
            .expect("run icacls on dir");
        assert!(dir_status.success(), "icacls dir grant failed");

        let dir_err = verify_dir_owner_only(&private_dir)
            .expect_err("dir readable by Everyone must be rejected");
        assert_eq!(dir_err.kind(), ErrorKind::PermissionDenied);
    }

    #[test]
    fn rejects_directory_junction_reparse_point() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let target = tmp.path().join("target");
        create_dir_owner_only(&target).expect("create target");
        let junction = tmp.path().join("junction");

        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .status()
            .expect("create junction via mklink /J");
        assert!(status.success(), "mklink /J failed");

        let err =
            verify_dir_owner_only(&junction).expect_err("directory junction must be rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        let err = reject_symlink_or_mount_point(&junction)
            .expect_err("reject_symlink_or_mount_point must reject junction");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn remove_stale_unix_socket_refuses_regular_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let regular = tmp.path().join("not-a-socket");
        fs::write(&regular, b"hello").expect("write");

        let err = remove_stale_unix_socket(&regular)
            .expect_err("regular file must not be removed as AF_UNIX socket");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(regular.exists());
    }
}
