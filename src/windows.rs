//! The native `windows-dpapi` store: the same file layout, envelope and
//! write path as the PowerShell bridge, in process.
//!
//! Entry files live in `%LOCALAPPDATA%\<tool>\credentials\<entry-id>.dpapi`.
//! A write, under the mutation lock `credentials\locks\<entry-id>.lock`
//! (opened with no sharing), stages `<entry-id>.<random>.tmp` write-through,
//! flushes and verifies it, renames it over the entry with POSIX semantics on
//! a write-through handle, flushes that handle, and only then reports
//! `Stored`. The volume root is flushed afterwards on a best-effort basis,
//! as it is after a delete.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_WRITE, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, DACL_SECURITY_INFORMATION,
    GetLengthSid, GetTokenInformation, InitializeAcl, PROTECTED_DACL_SECURITY_INFORMATION,
    TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ALL_ACCESS, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_WRITE_THROUGH,
    FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfoEx,
    FileRenameInfoEx, GetVolumePathNameW, SetFileInformationByHandle,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, SHGetKnownFolderPath};
use zeroize::Zeroizing;

use crate::WarnSink;
use crate::binding::Binding;
use crate::coalesce::Coalesced;
use crate::entry::{Expected, ProbeReport, Version};
use crate::error::{Error, ErrorKind, Result};
use crate::limits::FILE_MAX;
use crate::store::{Conditional, Lookup, Removal};

const FILE_RENAME_FLAG_REPLACE_IF_EXISTS: u32 = 0x1;
const FILE_RENAME_FLAG_POSIX_SEMANTICS: u32 = 0x2;
const FILE_RENAME_FLAG_IGNORE_READONLY_ATTRIBUTE: u32 = 0x40;

const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_PATH_NOT_FOUND: i32 = 3;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SHARING_VIOLATION: i32 = 32;
const ERROR_NOT_SUPPORTED: i32 = 50;
const ERROR_INVALID_PARAMETER: i32 = 87;
const STATUS_DELETE_PENDING: i32 = 0xC000_0056_u32 as i32;
const NTE_BAD_KEY_STATE: i32 = 0x8009_000B_u32 as i32;

const LOCK_WAIT: Duration = Duration::from_secs(5);
const DELETE_PENDING_WAIT: Duration = Duration::from_secs(2);
const STALE_TEMP: Duration = Duration::from_secs(10 * 60);

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetLastNtStatus() -> i32;
}

/// The current user's local application data folder.
pub(crate) fn local_app_data() -> Result<PathBuf> {
    let mut raw: *mut u16 = std::ptr::null_mut();
    // SAFETY: SHGetKnownFolderPath writes a CoTaskMem string we free below.
    let hr =
        unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, 0, std::ptr::null_mut(), &mut raw) };
    if hr < 0 || raw.is_null() {
        if !raw.is_null() {
            // SAFETY: allocated by SHGetKnownFolderPath.
            unsafe { CoTaskMemFree(raw.cast()) };
        }
        return Err(Error::new(
            ErrorKind::Unavailable,
            format!("the local application data folder is unavailable (HRESULT {hr:#010x})"),
        ));
    }
    // SAFETY: a NUL-terminated wide string from the shell, freed once.
    let path = unsafe {
        let len = (0..).take_while(|&i| *raw.add(i) != 0).count();
        let path = OsString::from_wide(std::slice::from_raw_parts(raw, len));
        CoTaskMemFree(raw.cast());
        path
    };
    Ok(PathBuf::from(path))
}

/// The store root, which must be an absolute, existing directory.
pub(crate) fn validated_root(root: OsString) -> Result<PathBuf> {
    let path = PathBuf::from(root);
    if !path.is_absolute() || !path.is_dir() {
        return Err(Error::new(
            ErrorKind::Unavailable,
            format!(
                "the store root {} is not an existing absolute directory",
                path.display()
            ),
        ));
    }
    Ok(path)
}

pub(crate) struct NativeStore {
    root_override: Option<OsString>,
    warn: WarnSink,
    /// Flushes the volume root holding the given path, warning on failure.
    root_flush: Coalesced<PathBuf>,
}

fn os_error(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn version_of(file: &[u8]) -> Version {
    Version(Sha256::digest(file).into())
}

fn io_error(what: impl std::fmt::Display, path: &Path, e: &std::io::Error) -> Error {
    Error::io(format_args!("{what} {}", path.display()), e)
}

/// Retries `op` while it fails with a sharing violation, up to `wait`.
fn retry_sharing<T>(
    wait: Duration,
    mut op: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    let deadline = Instant::now() + wait;
    let mut backoff = Duration::from_millis(5);
    loop {
        match op() {
            Err(e) if os_error(&e) == ERROR_SHARING_VIOLATION && Instant::now() < deadline => {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_millis(100));
            }
            other => return other,
        }
    }
}

fn busy(what: &str) -> Error {
    Error::new(ErrorKind::Busy, format!("{what}; retry"))
}

fn protect(plain: &[u8]) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: the input blob borrows `plain`; the output is LocalAlloc'd and
    // freed below.
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        let e = std::io::Error::last_os_error();
        return Err(Error::new(
            ErrorKind::Locked,
            format!("DPAPI could not encrypt the entry: {e}"),
        ));
    }
    // SAFETY: DPAPI returned a buffer of cbData bytes.
    let bytes =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    // SAFETY: allocated by CryptProtectData.
    unsafe { LocalFree(output.pbData.cast()) };
    Ok(bytes)
}

fn unprotect(cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: cipher.len() as u32,
        pbData: cipher.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    // SAFETY: as in `protect`.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        let e = std::io::Error::last_os_error();
        let kind = match os_error(&e) {
            NTE_BAD_KEY_STATE => ErrorKind::Locked,
            _ => ErrorKind::Corrupt,
        };
        return Err(Error::new(
            kind,
            format!("DPAPI could not decrypt the entry: {e}"),
        ));
    }
    // SAFETY: DPAPI returned a buffer of cbData bytes; it is wiped before it
    // is freed, since it holds the plaintext envelope.
    unsafe {
        let len = output.cbData as usize;
        let plain = Zeroizing::new(std::slice::from_raw_parts(output.pbData, len).to_vec());
        std::ptr::write_bytes(output.pbData, 0, len);
        LocalFree(output.pbData.cast());
        Ok(plain)
    }
}

/// Reads at most `FILE_MAX` bytes; a longer file is `TooLarge`.
fn read_limited(file: &mut File, path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(FILE_MAX as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io_error("cannot read", path, &e))?;
    if bytes.len() > FILE_MAX {
        return Err(Error::new(
            ErrorKind::TooLarge,
            format!("{} is over the file limit", path.display()),
        ));
    }
    Ok(bytes)
}

/// Opens an entry for reading. `None` when it does not exist; a file in
/// delete-pending state is retried briefly.
fn open_entry(path: &Path) -> Result<Option<File>> {
    let deadline = Instant::now() + DELETE_PENDING_WAIT;
    loop {
        let opened = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(path);
        match opened {
            Ok(f) => return Ok(Some(f)),
            Err(e) if matches!(os_error(&e), ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => {
                return Ok(None);
            }
            Err(e) if os_error(&e) == ERROR_ACCESS_DENIED => {
                // SAFETY: reads the calling thread's last NT status.
                if unsafe { RtlGetLastNtStatus() } != STATUS_DELETE_PENDING {
                    return Err(io_error("cannot open", path, &e));
                }
                if Instant::now() >= deadline {
                    return Err(busy("the entry is being deleted"));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(io_error("cannot open", path, &e)),
        }
    }
}

fn rename_info(target: &Path) -> Vec<u64> {
    let name: Vec<u16> = target.as_os_str().encode_wide().collect();
    let offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = offset + (name.len() + 1) * 2;
    let mut buf = vec![0u64; size.div_ceil(8)];
    // SAFETY: `buf` is 8-aligned and large enough for the header and the
    // name with its terminating NUL.
    unsafe {
        let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        (*info).Anonymous.Flags = FILE_RENAME_FLAG_REPLACE_IF_EXISTS
            | FILE_RENAME_FLAG_POSIX_SEMANTICS
            | FILE_RENAME_FLAG_IGNORE_READONLY_ATTRIBUTE;
        (*info).RootDirectory = std::ptr::null_mut();
        (*info).FileNameLength = (name.len() * 2) as u32;
        let dst = buf.as_mut_ptr().cast::<u8>().add(offset).cast::<u16>();
        std::ptr::copy_nonoverlapping(name.as_ptr(), dst, name.len());
    }
    buf
}

/// Renames the file `handle` refers to over `target` with POSIX semantics.
fn posix_rename(handle: &File, target: &Path) -> std::io::Result<()> {
    let info = rename_info(target);
    let size = std::mem::offset_of!(FILE_RENAME_INFO, FileName)
        + (target.as_os_str().encode_wide().count() + 1) * 2;
    // SAFETY: `info` holds a FILE_RENAME_INFO of `size` bytes.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle.as_raw_handle(),
            FileRenameInfoEx,
            info.as_ptr().cast(),
            size as u32,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Deletes the file `handle` refers to with POSIX semantics: the name goes
/// at once, even while other handles are open.
fn posix_delete(handle: &File) -> std::io::Result<()> {
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    // SAFETY: a FILE_DISPOSITION_INFO_EX of its own size.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle.as_raw_handle(),
            FileDispositionInfoEx,
            (&info as *const FILE_DISPOSITION_INFO_EX).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Flushes the root directory of the volume holding `path`. A
/// non-administrator may be refused.
fn flush_volume_root(path: &Path) -> std::io::Result<()> {
    let name = wide(path);
    let mut root = vec![0u16; 1024];
    // SAFETY: `name` is NUL-terminated and `root` has the length passed.
    if unsafe { GetVolumePathNameW(name.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let len = root.iter().position(|&c| c == 0).unwrap_or(root.len());
    let root = PathBuf::from(OsString::from_wide(&root[..len]));
    OpenOptions::new()
        .access_mode(GENERIC_WRITE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&root)?
        .sync_all()
}

/// Closes a handle when dropped.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by us and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Replaces the DACL of `file` (opened with `WRITE_DAC`) with a protected
/// one granting full access to the current user only, so the file inherits
/// nothing from its folder.
pub(crate) fn restrict_to_current_user(file: &File) -> std::io::Result<()> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess is a pseudo-handle; `token` receives a handle
    // we own and close through OwnedHandle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let token = OwnedHandle(token);
    // TOKEN_USER holds a pointer into the same buffer, so align it for one.
    let mut info = vec![0u64; 64];
    let mut needed = 0u32;
    let size = (info.len() * 8) as u32;
    // SAFETY: `info` is writable for `size` bytes.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            info.as_mut_ptr().cast(),
            size,
            &mut needed,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID points
    // into the buffer, which outlives every use below.
    let sid = unsafe { (*info.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: a valid SID from the token.
    let sid_len = unsafe { GetLengthSid(sid) } as usize;
    let acl_len = size_of::<ACL>() + size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>() + sid_len;
    let mut acl_buf = vec![0u64; acl_len.div_ceil(8)];
    let acl = acl_buf.as_mut_ptr().cast::<ACL>();
    // SAFETY: `acl_buf` is aligned and at least `acl_len` bytes long.
    if unsafe { InitializeAcl(acl, acl_len as u32, ACL_REVISION) } == 0
        // SAFETY: an initialized ACL sized for exactly this ACE.
        || unsafe { AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, sid) } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `file` is an open handle with WRITE_DAC; `acl` is valid.
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            acl,
            std::ptr::null(),
        )
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

fn random_hex() -> Result<String> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random)
        .map_err(|e| Error::new(ErrorKind::Io, format!("no randomness: {e}")))?;
    Ok(crate::binding::hex(&random))
}

fn is_temp_of(name: &str, entry: &str) -> bool {
    name.strip_prefix(entry)
        .and_then(|r| r.strip_prefix('.'))
        .and_then(|r| r.strip_suffix(".tmp"))
        .is_some_and(|r| r.len() == 16 && r.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl NativeStore {
    pub(crate) fn new(root_override: Option<OsString>, warn: WarnSink) -> Self {
        let flush_warn = Arc::clone(&warn);
        Self {
            root_override,
            warn,
            root_flush: Coalesced::new(move |path: PathBuf| {
                if let Err(e) = flush_volume_root(&path) {
                    flush_warn(&format!(
                        "could not flush the volume root after a change: {e}"
                    ));
                }
            }),
        }
    }

    fn credentials_dir(&self, tool: &str) -> Result<PathBuf> {
        let root = match &self.root_override {
            Some(r) => r.clone(),
            None => local_app_data()?.into_os_string(),
        };
        Ok(validated_root(root)?.join(tool).join("credentials"))
    }

    fn entry_path(&self, binding: &Binding) -> Result<PathBuf> {
        Ok(self
            .credentials_dir(binding.tool())?
            .join(format!("{}.dpapi", binding.entry_id())))
    }

    pub(crate) fn get(&self, binding: &Binding) -> Result<Lookup> {
        let path = self.entry_path(binding)?;
        let Some(mut file) = open_entry(&path)? else {
            return Ok(Lookup::Missing);
        };
        let bytes = read_limited(&mut file, &path)?;
        drop(file);
        let envelope = unprotect(&bytes)?;
        let secret = crate::envelope::open(binding, &envelope)?;
        Ok(Lookup::Found {
            secret,
            version: version_of(&bytes),
        })
    }

    /// Takes the mutation lock for one entry; it is released when the file
    /// closes.
    fn mutation_lock(&self, dir: &Path, binding: &Binding) -> Result<File> {
        let locks = dir.join("locks");
        std::fs::create_dir_all(&locks).map_err(|e| io_error("cannot create", &locks, &e))?;
        let path = locks.join(format!("{}.lock", binding.entry_id()));
        retry_sharing(LOCK_WAIT, || {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(&path)
        })
        .map_err(|e| match os_error(&e) {
            ERROR_SHARING_VIOLATION => busy("another writer holds the entry"),
            _ => io_error("cannot open", &path, &e),
        })
    }

    fn remove_stale_temps(&self, dir: &Path, entry: &str) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let now = SystemTime::now();
        for e in entries.flatten() {
            let stale = e.file_name().to_str().is_some_and(|n| is_temp_of(n, entry))
                && e.metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| now.duration_since(t).ok())
                    .is_some_and(|age| age > STALE_TEMP);
            if stale {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    /// Writes `secret`; with `expected`, only if the entry is still exactly
    /// that.
    pub(crate) fn write(
        &self,
        binding: &Binding,
        expected: Option<Expected>,
        secret: &[u8],
    ) -> Result<Conditional> {
        let dir = self.credentials_dir(binding.tool())?;
        std::fs::create_dir_all(&dir).map_err(|e| io_error("cannot create", &dir, &e))?;
        let path = dir.join(format!("{}.dpapi", binding.entry_id()));
        let lock = self.mutation_lock(&dir, binding)?;

        if let Some(expected) = expected {
            let current = match open_entry(&path)? {
                Some(mut f) => Some(version_of(&read_limited(&mut f, &path)?)),
                None => None,
            };
            let matches = match expected {
                Expected::Absent => current.is_none(),
                Expected::Version(v) => current == Some(v),
            };
            if !matches {
                return Ok(Conditional::Changed);
            }
        }

        let entry = binding.entry_id().to_string();
        self.remove_stale_temps(&dir, &entry);
        let sealed = crate::envelope::seal(binding, secret)?;
        let cipher = protect(&sealed)?;
        let tmp = dir.join(format!("{entry}.{}.tmp", random_hex()?));
        // Created exclusively before any cleanup can run: a name that is
        // taken belongs to another writer, and its file is left alone.
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_WRITE_THROUGH)
            .open(&tmp)
            .map_err(|e| io_error("cannot create", &tmp, &e))?;
        let staged = self.stage(file, &tmp, &cipher, &sealed);
        if let Err(e) = staged {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }

        let handle = OpenOptions::new()
            .access_mode(DELETE | GENERIC_WRITE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_WRITE_THROUGH)
            .open(&tmp);
        let handle = match handle {
            Ok(h) => h,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(io_error("cannot reopen", &tmp, &e));
            }
        };
        if let Err(e) = retry_sharing(LOCK_WAIT, || posix_rename(&handle, &path)) {
            drop(handle);
            let _ = std::fs::remove_file(&tmp);
            return Err(match os_error(&e) {
                ERROR_SHARING_VIOLATION => busy("the entry file is in use"),
                ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED => Error::new(
                    ErrorKind::Unavailable,
                    "this volume does not support POSIX rename (NTFS on Windows 10 1809 or later)",
                ),
                _ => io_error("cannot replace", &path, &e),
            });
        }
        if let Err(e) = handle.sync_all() {
            return Err(Error::new(
                ErrorKind::OutcomeUnknown,
                format!(
                    "the entry was replaced but the flush failed ({e}); it may not survive a power cut"
                ),
            ));
        }
        drop(handle);
        drop(lock);
        // Best effort and off the result path, as in the bridge: the entry
        // is already replaced and flushed, so a stalled, refused or
        // unscheduled flush of the volume root must not hold the caller,
        // its entry lock or its result.
        if let Err(e) = self.root_flush.submit(path) {
            (self.warn)(&format!(
                "could not start the volume root flush after a write: {e}"
            ));
        }
        Ok(Conditional::Stored(version_of(&cipher)))
    }

    /// Writes the staged copy through `file`, just created at `tmp`
    /// write-through, flushes it, and checks that it reads back and decrypts
    /// to the sealed envelope.
    fn stage(&self, mut file: File, tmp: &Path, cipher: &[u8], sealed: &[u8]) -> Result<()> {
        file.write_all(cipher)
            .map_err(|e| io_error("cannot write", tmp, &e))?;
        file.sync_all()
            .map_err(|e| io_error("cannot flush", tmp, &e))?;
        drop(file);
        let mut file = File::open(tmp).map_err(|e| io_error("cannot reopen", tmp, &e))?;
        let back = read_limited(&mut file, tmp)?;
        let ok = back == cipher && unprotect(&back).is_ok_and(|plain| *plain == *sealed);
        if !ok {
            return Err(Error::new(
                ErrorKind::Io,
                format!("{} did not read back as written", tmp.display()),
            ));
        }
        Ok(())
    }

    pub(crate) fn delete(&self, binding: &Binding) -> Result<Removal> {
        let dir = self.credentials_dir(binding.tool())?;
        let path = dir.join(format!("{}.dpapi", binding.entry_id()));
        // Only "not found" means no entry: an unreadable store is an error,
        // never taken for an empty one.
        match std::fs::metadata(&dir) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => {
                return Err(Error::new(
                    ErrorKind::Io,
                    format!("{} is not a directory", dir.display()),
                ));
            }
            Err(e) if matches!(os_error(&e), ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => {
                return Ok(Removal::Missing);
            }
            Err(e) => return Err(io_error("cannot inspect", &dir, &e)),
        }
        let lock = self.mutation_lock(&dir, binding)?;
        let opened = retry_sharing(LOCK_WAIT, || {
            OpenOptions::new()
                .access_mode(DELETE)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_WRITE_THROUGH)
                .open(&path)
        });
        let handle = match opened {
            Ok(h) => h,
            Err(e) if matches!(os_error(&e), ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => {
                return Ok(Removal::Missing);
            }
            Err(e) if os_error(&e) == ERROR_SHARING_VIOLATION => {
                return Err(busy("the entry file is in use"));
            }
            Err(e) => return Err(io_error("cannot open", &path, &e)),
        };
        retry_sharing(LOCK_WAIT, || posix_delete(&handle)).map_err(|e| match os_error(&e) {
            ERROR_SHARING_VIOLATION => busy("the entry file is in use"),
            ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED => Error::new(
                ErrorKind::Unavailable,
                "this volume does not support POSIX delete (NTFS on Windows 10 1809 or later)",
            ),
            _ => io_error("cannot delete", &path, &e),
        })?;
        drop(handle);
        drop(lock);
        // The delete is not flushed by its handle (opened for DELETE only),
        // so the best-effort volume-root flush is all that makes it durable.
        if let Err(e) = self.root_flush.submit(dir) {
            (self.warn)(&format!(
                "could not start the volume root flush after a delete: {e}"
            ));
        }
        Ok(Removal::Deleted)
    }

    /// Checks POSIX rename over an open file, POSIX delete of an open file
    /// and the volume-root flush in the tool's store directory.
    pub(crate) fn probe(&self, tool: &str) -> Result<ProbeReport> {
        if !crate::binding::valid_tool_name(tool) {
            return Err(Error::new(ErrorKind::Corrupt, "invalid tool name"));
        }
        let dir = self.credentials_dir(tool)?;
        std::fs::create_dir_all(&dir).map_err(|e| io_error("cannot create", &dir, &e))?;
        let id = random_hex()?;
        let source = dir.join(format!("probe.{id}.a"));
        let target = dir.join(format!("probe.{id}.b"));
        let doomed = dir.join(format!("probe.{id}.c"));
        let create =
            |p: &Path| std::fs::write(p, b"probe").map_err(|e| io_error("cannot create", p, &e));
        let shared = |p: &Path| {
            OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .open(p)
        };
        let result = (|| {
            create(&source)?;
            create(&target)?;
            create(&doomed)?;
            let rename = {
                let _open_target =
                    shared(&target).map_err(|e| io_error("cannot open", &target, &e))?;
                OpenOptions::new()
                    .access_mode(DELETE | GENERIC_WRITE)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
                    .custom_flags(FILE_FLAG_WRITE_THROUGH)
                    .open(&source)
                    .and_then(|h| posix_rename(&h, &target))
                    .is_ok()
            };
            let delete = {
                let _other = shared(&doomed).map_err(|e| io_error("cannot open", &doomed, &e))?;
                let deleted = OpenOptions::new()
                    .access_mode(DELETE)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                    .open(&doomed)
                    .and_then(|h| posix_delete(&h))
                    .is_ok();
                deleted && !doomed.exists()
            };
            Ok(ProbeReport {
                posix_rename: rename,
                posix_delete: delete,
                root_flush: flush_volume_root(&dir).is_ok(),
            })
        })();
        for p in [&source, &target, &doomed] {
            let _ = std::fs::remove_file(p);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_names_match_only_their_entry() {
        assert!(is_temp_of("abc.0123456789abcdef.tmp", "abc"));
        assert!(!is_temp_of("abcd.0123456789abcdef.tmp", "abc"));
        assert!(!is_temp_of("abc.0123456789abcde.tmp", "abc"));
        assert!(!is_temp_of("abc.dpapi", "abc"));
    }

    #[test]
    fn dpapi_round_trips_and_rejects_altered_bytes() {
        let cipher = protect(b"envelope").unwrap();
        assert_eq!(&*unprotect(&cipher).unwrap(), b"envelope");
        let mut bad = cipher.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(unprotect(&bad).unwrap_err().kind(), ErrorKind::Corrupt);
    }
}
