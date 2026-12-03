//! The entry lock: an exclusive lock on `<lock dir>/<entry-id>.lock`, held by
//! an `EntryGuard` for every mutation.
//!
//! Acquisition (home resolution, directory creation, open and the `try_lock`
//! loop) runs on a worker thread, because an open on a hung network home can
//! block before any loop starts. The caller waits on a shared slot until the
//! deadline and makes no blocking system call after it: a handle it abandons
//! is closed on a detached cleanup thread, since `close` itself can block.
//!
//! A worker that outlives its caller's deadline (stuck in I/O) keeps its
//! entry marked busy until it finishes, and the next acquisition of that
//! entry waits for it instead of starting a second worker that would block
//! on the same I/O: a caller retrying timeouts adds no threads.

use std::ffi::OsString;
use std::fs::File;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::binding::Binding;
use crate::error::{Error, ErrorKind, Result};

/// Points where tests pause or observe lock acquisition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookPoint {
    /// The worker is about to resolve the lock directory and open the file.
    BeforeOpen,
    /// The worker opened the lock file, not yet locked, and is about to
    /// read its identity.
    BeforeIdentity,
    /// The worker has the lock file's identity and is about to call `try_lock`.
    BeforeTryLock,
    /// `try_lock` succeeded; the identity re-check is next.
    BeforeRecheck,
    /// The worker marked the handle ready; the caller is about to claim it.
    BeforeClaim,
    /// A cleanup thread is about to close an abandoned handle.
    CleanupClose,
}

pub(crate) type Hook = Arc<dyn Fn(HookPoint) + Send + Sync>;

pub(crate) fn no_hook() -> Hook {
    Arc::new(|_| {})
}

/// Where lock directories live.
#[derive(Clone)]
pub(crate) struct LockSpace {
    /// The home directory to use instead of the passwd entry (Unix) or the
    /// local application data folder (Windows); tests only.
    pub(crate) root_override: Option<std::ffi::OsString>,
    pub(crate) hook: Hook,
}

/// Proof that the caller holds the entry lock for one binding. Every mutation
/// takes it by `&mut`, so mutations under one guard never run concurrently.
/// The lock is released when the guard drops or the process exits.
pub struct EntryGuard {
    binding: Binding,
    _file: File,
}

impl EntryGuard {
    pub fn binding(&self) -> &Binding {
        &self.binding
    }
}

impl std::fmt::Debug for EntryGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntryGuard")
            .field("entry", &self.binding.entry_id())
            .finish()
    }
}

#[derive(Default)]
struct Slot {
    abandoned: bool,
    handle: Option<File>,
    ready: bool,
    failed: Option<Error>,
    /// The worker found the lock held by another caller at least once.
    contended: bool,
}

type Shared = Arc<(Mutex<Slot>, Condvar)>;

/// A lock file: its home override (tests), tool and file name.
type Entry = (Option<OsString>, String, String);

/// Entries with a worker still running, and a signal when one ends.
static BUSY: Mutex<Vec<Entry>> = Mutex::new(Vec::new());
static BUSY_ENDED: Condvar = Condvar::new();

fn busy() -> MutexGuard<'static, Vec<Entry>> {
    BUSY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Marks an entry busy for as long as it lives; moved into the worker, so
/// it ends with the worker thread, or at once if the thread never started.
struct BusyMark(Entry);

impl Drop for BusyMark {
    fn drop(&mut self) {
        busy().retain(|e| *e != self.0);
        BUSY_ENDED.notify_all();
    }
}

fn cleanup(hook: Hook, file: File) {
    // A thread that cannot start drops its closure, and with it the file, on
    // this thread: the close then happens here, which can only delay it.
    let _ = std::thread::Builder::new().spawn(move || {
        hook(HookPoint::CleanupClose);
        drop(file);
    });
}

fn timeout(why: &str, wait: Duration) -> Error {
    Error::new(
        ErrorKind::LockTimeout,
        format!("{why} (waited {} ms); retry", wait.as_millis()),
    )
}

/// Waits for `cond` up to `deadline` (none: without limit).
fn wait_until<'a, T>(
    cond: &Condvar,
    guard: MutexGuard<'a, T>,
    deadline: Option<Instant>,
    now: Instant,
) -> MutexGuard<'a, T> {
    match deadline {
        Some(d) => {
            cond.wait_timeout(guard, d - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0
        }
        None => cond.wait(guard).unwrap_or_else(PoisonError::into_inner),
    }
}

impl LockSpace {
    pub(crate) fn acquire(&self, binding: &Binding, wait: Duration) -> Result<EntryGuard> {
        // A wait too long for an Instant to represent has no deadline.
        let deadline = Instant::now().checked_add(wait);
        let passed = |now: Instant| deadline.is_some_and(|d| now >= d);
        let tool = binding.tool().to_owned();
        let name = format!("{}.lock", binding.entry_id());
        let entry: Entry = (self.root_override.clone(), tool.clone(), name.clone());
        let mark = {
            let mut busy = busy();
            while busy.contains(&entry) {
                let now = Instant::now();
                if passed(now) {
                    return Err(timeout(
                        "an earlier attempt on this entry in this process has not finished: \
                         it waits for another caller or is blocked in file-system I/O",
                        wait,
                    ));
                }
                busy = wait_until(&BUSY_ENDED, busy, deadline, now);
            }
            busy.push(entry.clone());
            BusyMark(entry)
        };
        let shared: Shared = Arc::new((Mutex::new(Slot::default()), Condvar::new()));
        let worker_shared = Arc::clone(&shared);
        let space = self.clone();
        std::thread::Builder::new()
            .spawn(move || {
                let _mark = mark;
                worker(&space, &tool, &name, deadline, &worker_shared);
            })
            .map_err(|e| Error::io(format_args!("cannot start the lock worker"), &e))?;

        let (mutex, cond) = &*shared;
        let mut slot = mutex.lock().expect("lock slot poisoned");
        loop {
            if let Some(err) = slot.failed.take() {
                slot.abandoned = true;
                return Err(err);
            }
            if slot.ready {
                drop(slot);
                (self.hook)(HookPoint::BeforeClaim);
                slot = mutex.lock().expect("lock slot poisoned");
                if !deadline.is_some_and(|d| Instant::now() > d)
                    && let Some(file) = slot.handle.take()
                {
                    return Ok(EntryGuard {
                        binding: binding.clone(),
                        _file: file,
                    });
                }
            }
            let now = Instant::now();
            if passed(now) {
                slot.abandoned = true;
                if let Some(file) = slot.handle.take() {
                    cleanup(Arc::clone(&self.hook), file);
                }
                let why = if slot.contended {
                    "another caller holds the entry lock"
                } else {
                    "the lock file was not opened and locked in time (file-system I/O)"
                };
                return Err(timeout(why, wait));
            }
            slot = wait_until(cond, slot, deadline, now);
        }
    }
}

fn worker(space: &LockSpace, tool: &str, name: &str, deadline: Option<Instant>, shared: &Shared) {
    let (mutex, cond) = &**shared;
    let abandoned = || mutex.lock().map(|s| s.abandoned).unwrap_or(true);
    let fail = |err: Error| {
        if let Ok(mut s) = mutex.lock() {
            s.failed = Some(err);
        }
        cond.notify_all();
    };
    let mut backoff = Duration::from_millis(5);
    loop {
        if abandoned() {
            return;
        }
        (space.hook)(HookPoint::BeforeOpen);
        let (file, path) = match platform::open_lock_file(space, tool, name) {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
        // Taken before locking: a stall here (a slow network home) must not
        // hold a lock the caller may already have given up on, and once
        // try_lock succeeds the handle goes to the slot with nothing between.
        (space.hook)(HookPoint::BeforeIdentity);
        let identity = match platform::identity_of(&file) {
            Ok(id) => id,
            Err(e) => {
                return fail(Error::io(
                    format_args!("cannot stat {}", path.display()),
                    &e,
                ));
            }
        };
        (space.hook)(HookPoint::BeforeTryLock);
        let locked = loop {
            match file.try_lock() {
                Ok(()) => break true,
                Err(std::fs::TryLockError::WouldBlock) => {
                    if let Ok(mut s) = mutex.lock() {
                        s.contended = true;
                    }
                    if abandoned() || deadline.is_some_and(|d| Instant::now() >= d) {
                        break false;
                    }
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_millis(100));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return fail(Error::io(
                        format_args!("cannot lock {}", path.display()),
                        &e,
                    ));
                }
            }
        };
        if !locked {
            return;
        }
        {
            let mut s = match mutex.lock() {
                Ok(s) => s,
                Err(_) => return,
            };
            if s.abandoned {
                // Never handed out; this thread may block on close.
                drop(s);
                drop(file);
                return;
            }
            s.handle = Some(file);
        }
        (space.hook)(HookPoint::BeforeRecheck);
        let current = platform::identity_at(space, tool, name);
        let mut s = match mutex.lock() {
            Ok(s) => s,
            Err(_) => return,
        };
        if s.abandoned {
            // The caller moved any handle to the cleanup thread.
            return;
        }
        match current {
            Ok(Some(now)) if now == identity => {
                s.ready = true;
                drop(s);
                cond.notify_all();
                return;
            }
            Ok(_) => {
                // The file at the path is not the one locked: retry from the
                // open. The stale handle closes on this worker thread.
                let stale = s.handle.take();
                drop(s);
                drop(stale);
            }
            Err(e) => {
                let stale = s.handle.take();
                s.failed = Some(e);
                drop(s);
                cond.notify_all();
                drop(stale);
                return;
            }
        }
    }
}

#[cfg(unix)]
mod platform {
    use std::ffi::{CStr, CString, OsStr, OsString};
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    use super::LockSpace;
    use crate::error::{Error, ErrorKind, Result};

    pub(super) type Identity = (u64, u64);

    /// The real uid's home from the passwd database, never `$HOME`.
    fn passwd_home() -> Result<OsString> {
        // SAFETY: getpwuid_r writes into the buffers we pass and returns a
        // pointer into them; both outlive every use below.
        unsafe {
            let uid = libc::getuid();
            let mut pwd: libc::passwd = std::mem::zeroed();
            let mut buf = vec![0 as libc::c_char; 16 * 1024];
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            let rc = libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result);
            if rc != 0 || result.is_null() || pwd.pw_dir.is_null() {
                return Err(Error::new(
                    ErrorKind::Io,
                    format!("no passwd entry for uid {uid}; cannot place the entry lock"),
                ));
            }
            Ok(OsStr::from_bytes(CStr::from_ptr(pwd.pw_dir).to_bytes()).to_owned())
        }
    }

    fn home(space: &LockSpace) -> Result<PathBuf> {
        let raw = match &space.root_override {
            Some(h) => h.clone(),
            None => passwd_home()?,
        };
        let path = PathBuf::from(&raw);
        if raw.is_empty() || !path.is_absolute() {
            return Err(Error::new(
                ErrorKind::Io,
                format!(
                    "the passwd home {:?} is not an absolute path; cannot place the entry lock",
                    raw
                ),
            ));
        }
        Ok(path)
    }

    fn cstr(s: &[u8]) -> Result<CString> {
        CString::new(s).map_err(|_| Error::new(ErrorKind::Io, "path contains a NUL byte"))
    }

    fn open_dir_at(
        parent: Option<&OwnedFd>,
        name: &[u8],
        nofollow: bool,
    ) -> std::io::Result<OwnedFd> {
        let c = CString::new(name)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        let mut flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        if nofollow {
            flags |= libc::O_NOFOLLOW;
        }
        // SAFETY: valid C string and descriptor; the result is checked.
        let fd = unsafe {
            match parent {
                Some(p) => libc::openat(p.as_raw_fd(), c.as_ptr(), flags),
                None => libc::open(c.as_ptr(), flags),
            }
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fd is a fresh descriptor we own.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn mkdir_at(parent: &OwnedFd, name: &[u8]) -> std::io::Result<()> {
        let c = CString::new(name)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        // SAFETY: valid descriptor and C string.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), 0o700) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            Ok(())
        } else {
            Err(err)
        }
    }

    fn fstat(fd: i32) -> std::io::Result<libc::stat> {
        // SAFETY: stat buffer is written by fstat on success.
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstat(fd, &mut st) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(st)
        }
    }

    /// Opens (creating as needed) `<home>/.local/state/dpapi-store/locks/<tool>`
    /// one level at a time. The crate-owned levels are opened without
    /// following symlinks and must be owned by the real uid with no group or
    /// other permissions.
    fn lock_dir(space: &LockSpace, tool: &str) -> Result<(OwnedFd, PathBuf)> {
        let home = home(space)?;
        let mut path = home.clone();
        let io = |path: &PathBuf, e: std::io::Error| {
            Error::new(
                ErrorKind::Io,
                format!("lock directory {}: {e}", path.display()),
            )
        };
        let mut dir = open_dir_at(None, cstr(home.as_os_str().as_bytes())?.as_bytes(), false)
            .map_err(|e| io(&path, e))?;
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        let levels: [(&[u8], bool); 5] = [
            (b".local", false),
            (b"state", false),
            (b"dpapi-store", true),
            (b"locks", true),
            (tool.as_bytes(), true),
        ];
        for (name, owned) in levels {
            path.push(OsStr::from_bytes(name));
            mkdir_at(&dir, name).map_err(|e| io(&path, e))?;
            let next = open_dir_at(Some(&dir), name, owned).map_err(|e| io(&path, e))?;
            if owned {
                let st = fstat(next.as_raw_fd()).map_err(|e| io(&path, e))?;
                if st.st_uid != uid || st.st_mode & 0o077 != 0 {
                    return Err(Error::new(
                        ErrorKind::Io,
                        format!(
                            "lock directory {} must be owned by uid {uid} with no group or other permissions",
                            path.display()
                        ),
                    ));
                }
            }
            dir = next;
        }
        Ok((dir, path))
    }

    pub(super) fn open_lock_file(
        space: &LockSpace,
        tool: &str,
        name: &str,
    ) -> Result<(File, PathBuf)> {
        let (dir, dir_path) = lock_dir(space, tool)?;
        let path = dir_path.join(name);
        let c = cstr(name.as_bytes())?;
        // SAFETY: valid descriptor and C string; the result is checked.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            let e = std::io::Error::last_os_error();
            return Err(Error::io(
                format_args!("cannot open {}", path.display()),
                &e,
            ));
        }
        // SAFETY: fd is a fresh descriptor we own.
        Ok((unsafe { File::from_raw_fd(fd) }, path))
    }

    pub(super) fn identity_of(file: &File) -> std::io::Result<Identity> {
        let st = fstat(file.as_raw_fd())?;
        Ok((st.st_dev as u64, st.st_ino as u64))
    }

    /// The identity of the file now at the lock path, resolved afresh from
    /// the home directory; `None` when the name is gone.
    pub(super) fn identity_at(
        space: &LockSpace,
        tool: &str,
        name: &str,
    ) -> Result<Option<Identity>> {
        let (dir, dir_path) = lock_dir(space, tool)?;
        let c = cstr(name.as_bytes())?;
        // SAFETY: stat buffer is written by fstatat on success.
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            if libc::fstatat(
                dir.as_raw_fd(),
                c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            ) != 0
            {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::NotFound {
                    return Ok(None);
                }
                return Err(Error::io(
                    format_args!("cannot stat {}", dir_path.join(name).display()),
                    &e,
                ));
            }
            Ok(Some((st.st_dev as u64, st.st_ino as u64)))
        }
    }

    /// The lock directory for a tool, for `doctor`.
    pub(crate) fn describe(space: &LockSpace, tool: &str) -> Result<PathBuf> {
        lock_dir(space, tool).map(|(_, p)| p)
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::OsString;
    use std::fs::{File, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::PathBuf;

    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandleEx,
    };

    use super::LockSpace;
    use crate::error::{Error, Result};

    pub(super) type Identity = (u64, [u8; 16]);

    fn lock_dir(space: &LockSpace, tool: &str) -> Result<PathBuf> {
        let root: OsString = match &space.root_override {
            Some(r) => r.clone(),
            None => crate::windows::local_app_data()?.into_os_string(),
        };
        let root = crate::windows::validated_root(root)?;
        let dir = root.join("dpapi-store").join("locks").join(tool);
        std::fs::create_dir_all(&dir)
            .map_err(|e| Error::io(format_args!("lock directory {}", dir.display()), &e))?;
        Ok(dir)
    }

    pub(super) fn open_lock_file(
        space: &LockSpace,
        tool: &str,
        name: &str,
    ) -> Result<(File, PathBuf)> {
        let path = lock_dir(space, tool)?.join(name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .map_err(|e| Error::io(format_args!("cannot open {}", path.display()), &e))?;
        Ok((file, path))
    }

    pub(crate) fn identity_of(file: &File) -> std::io::Result<Identity> {
        // SAFETY: the info buffer has the size the call is given.
        unsafe {
            let mut info: FILE_ID_INFO = std::mem::zeroed();
            if GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileIdInfo,
                (&mut info as *mut FILE_ID_INFO).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            ) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok((info.VolumeSerialNumber, info.FileId.Identifier))
        }
    }

    pub(super) fn identity_at(
        space: &LockSpace,
        tool: &str,
        name: &str,
    ) -> Result<Option<Identity>> {
        let path = lock_dir(space, tool)?.join(name);
        // A metadata-only open (no read or write access).
        let opened = OpenOptions::new()
            .access_mode(0)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(&path);
        match opened {
            Ok(f) => identity_of(&f)
                .map(Some)
                .map_err(|e| Error::io(format_args!("cannot stat {}", path.display()), &e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::io(
                format_args!("cannot open {}", path.display()),
                &e,
            )),
        }
    }

    pub(crate) fn describe(space: &LockSpace, tool: &str) -> Result<PathBuf> {
        lock_dir(space, tool)
    }
}

pub(crate) use platform::describe as lock_dir_for;
#[cfg(windows)]
pub(crate) use platform::identity_of as file_identity;
