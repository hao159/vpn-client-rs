//! Reads the owner and DACL of an open file or directory on Windows, and keeps this
//! process's standard handles out of the children it spawns.
//!
//! This is the only module in the workspace allowed to use `unsafe` (ADR 0005, ADR 0009,
//! ADR 0010). It opens the object without following a reparse point, then reads the
//! security descriptor of that same handle, so nothing can be swapped in between the
//! check and the read. The rules themselves are in the safe [`acl`](super::acl) module.

#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_SUCCESS, HANDLE, HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetLengthSid, GetTokenInformation,
    IsValidSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
    TOKEN_QUERY, TOKEN_USER, TokenUser, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, READ_CONTROL, SECURITY_IDENTIFICATION,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::acl::{self, Object, Refusal, Sid};

/// Why [`open_checked`] did not return a handle.
pub(crate) enum OpenError {
    /// The object could not be opened or its security information read.
    Io(io::Error),
    /// The object is a symbolic link, junction or other reparse point.
    ReparsePoint,
    /// A file was expected and this is a directory, or the other way round.
    WrongType,
    /// The owner or the DACL breaks the rule for this kind of object.
    Refused(Refusal),
}

/// Opens `path` without following a reparse point and checks the handle's type, owner
/// and DACL against the rule for `object`. Returns the checked handle: a file is
/// readable through it, a directory handle only carries the check.
pub(crate) fn open_checked(path: &Path, object: Object) -> Result<File, OpenError> {
    let mut options = std::fs::OpenOptions::new();
    let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
    let directory = matches!(object, Object::ProfileDir | Object::RuntimeDir);
    if directory {
        options.access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES);
        flags |= FILE_FLAG_BACKUP_SEMANTICS;
    } else {
        // GENERIC_READ includes READ_CONTROL, which `GetSecurityInfo` needs.
        options.read(true);
        // Readers only: the open fails while any handle can write the file, so a
        // principal that opened it for writing while its ACL was loose cannot keep
        // changing it after the ACL is tightened, nor during the read.
        options.share_mode(FILE_SHARE_READ);
    }
    // Identification-level impersonation only: should the path still reach a named pipe,
    // its server can identify this user but not act as them. This does not stop NTLM
    // authentication to an SMB server; only the key path rules prevent that.
    let file = options
        .custom_flags(flags)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(path)
        .map_err(OpenError::Io)?;
    let meta = file.metadata().map_err(OpenError::Io)?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(OpenError::ReparsePoint);
    }
    let right_type = match object {
        Object::KeyFile | Object::ProfileFile => meta.is_file(),
        Object::ProfileDir | Object::RuntimeDir => meta.is_dir(),
    };
    if !right_type {
        return Err(OpenError::WrongType);
    }
    let (owner, dacl) = security_info(&file).map_err(OpenError::Io)?;
    let trusted = trusted_sids().map_err(OpenError::Io)?;
    acl::check(object, &owner, dacl.as_deref(), &trusted).map_err(OpenError::Refused)?;
    Ok(file)
}

/// The principals that may own a checked object and hold every right on it: the
/// current user, SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544).
fn trusted_sids() -> io::Result<[Sid; 3]> {
    Ok([
        current_user_sid()?,
        well_known_sid(WinLocalSystemSid)?,
        well_known_sid(WinBuiltinAdministratorsSid)?,
    ])
}

/// The owner SID and the raw DACL bytes (`None` for a NULL DACL) of an open handle.
fn security_info(file: &File) -> io::Result<(Sid, Option<Vec<u8>>)> {
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the handle is open for the duration of the borrow of `file`. The owner,
    // DACL and descriptor out-pointers are valid locals; the group and SACL are not
    // requested, so their out-pointers may be null.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle() as HANDLE,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    // `owner` and `dacl` point into the descriptor; the guard frees it after the copies.
    let _descriptor = LocalAllocation(descriptor);
    // SAFETY: on success `owner` is null or points to a SID inside the live descriptor.
    let owner = unsafe { copy_sid(owner) }.ok_or_else(invalid_data)?;
    let dacl = if dacl.is_null() {
        None
    } else {
        // SAFETY: a non-null `dacl` points to an ACL inside the live descriptor. Its
        // 8-byte header is read first; `AclSize` (bytes 2..4) is the size of the whole
        // ACL, header included, which the descriptor holds in full.
        let header = unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), 8) };
        let size = usize::from(u16::from_le_bytes([header[2], header[3]])).max(8);
        // SAFETY: as above; `size` bytes from `dacl` lie inside the descriptor.
        Some(unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), size) }.to_vec())
    };
    Ok((owner, dacl))
}

/// The `S-1-...` string of the SID of the user the current process runs as.
pub(crate) fn current_user_sid_string() -> io::Result<String> {
    Ok(current_user_sid()?.to_string())
}

/// The SID of the user the current process runs as.
fn current_user_sid() -> io::Result<Sid> {
    let mut token: HANDLE = null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle that needs no closing, and
    // `token` is a valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _token = OwnedHandle(token);
    let mut len = 0u32;
    // SAFETY: a null buffer of length 0 only asks for the needed size, written to `len`.
    // The call fails with ERROR_INSUFFICIENT_BUFFER by design, so its result is unused.
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len) };
    // u64 elements give the buffer the alignment TOKEN_USER needs.
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    let capacity = u32::try_from(buf.len() * 8).map_err(|_| invalid_data())?;
    // SAFETY: `buf` is writable for `capacity` bytes and 8-byte aligned.
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            capacity,
            &mut len,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose `Sid` points to a SID
    // stored later in the same buffer, which outlives this read.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: `sid` points into `buf`, which is alive until the end of this function.
    unsafe { copy_sid(sid) }.ok_or_else(invalid_data)
}

/// A well-known SID that needs no domain, such as SYSTEM or Administrators.
fn well_known_sid(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Sid> {
    let mut buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut len = SECURITY_MAX_SID_SIZE;
    // SAFETY: `buf` is writable for `len` bytes, the maximum size of any SID; the
    // requested types need no domain SID, so that argument is null.
    if unsafe { CreateWellKnownSid(kind, null_mut(), buf.as_mut_ptr().cast(), &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    buf.get(..len as usize)
        .and_then(Sid::parse)
        .ok_or_else(invalid_data)
}

/// Copies a SID out of memory owned by Windows.
///
/// # Safety
///
/// `sid` is null or points to memory that holds a SID and stays valid during the call.
unsafe fn copy_sid(sid: PSID) -> Option<Sid> {
    // SAFETY: the caller guarantees `sid` points to a readable SID when non-null;
    // `IsValidSid` checks its structure before `GetLengthSid` relies on it.
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return None;
    }
    // SAFETY: `sid` is a valid SID (checked above).
    let len = unsafe { GetLengthSid(sid) } as usize;
    // SAFETY: a valid SID occupies exactly `GetLengthSid` readable bytes.
    Sid::parse(unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), len) })
}

fn invalid_data() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "malformed security information")
}

/// Frees a security descriptor that `GetSecurityInfo` allocated.
struct LocalAllocation(PSECURITY_DESCRIPTOR);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: the pointer came from `GetSecurityInfo`, which allocates with
        // `LocalAlloc`, and this guard frees it exactly once. Null is accepted.
        unsafe { LocalFree(self.0) };
    }
}

/// Closes a token handle that `OpenProcessToken` opened.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful `OpenProcessToken` and this guard
        // closes it exactly once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Clears the inherit flag on this process's standard input, output and error handles.
///
/// `std::process::Command` creates children with handle inheritance on, so a detached
/// child (the CLI's daemon) would otherwise hold a pipe that a caller reads to EOF,
/// such as `$out = vpn-client connect ...`, and that caller would wait for as long as
/// the child lives. Best effort: a handle that is absent or does not take the flag (a
/// console) cannot keep a pipe open, so failures are ignored.
pub(crate) fn disinherit_std_handles() {
    use std::os::windows::io::AsRawHandle as _;

    for handle in [
        std::io::stdin().as_raw_handle(),
        std::io::stdout().as_raw_handle(),
        std::io::stderr().as_raw_handle(),
    ] {
        if handle.is_null() {
            continue;
        }
        // SAFETY: `handle` is one of this process's standard handles, borrowed for the
        // call; SetHandleInformation only changes its inherit flag and neither closes nor
        // transfers it. std's `AsRawHandle` for the standard streams turns
        // INVALID_HANDLE_VALUE, which is also the current-process pseudo-handle, into
        // null, and null is skipped above, so the call never acts on the process itself.
        // Any other failure is ignored.
        unsafe {
            SetHandleInformation(handle as HANDLE, HANDLE_FLAG_INHERIT, 0);
        }
    }
}
