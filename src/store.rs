//! The `Store` a tool constructs from a profile's recorded backend.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::binding::{Backend, Binding};
use crate::entry::{Expected, ProbeReport, Version};
use crate::error::{Error, ErrorKind, Result};
use crate::lock::{EntryGuard, LockSpace};
use crate::{Timing, WarnSink};

/// The result of `get`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Found {
        secret: Zeroizing<Vec<u8>>,
        version: Version,
    },
    Missing,
}

/// The result of `set_if`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conditional {
    Stored(Version),
    /// The entry was no longer what the caller expected; nothing was written.
    Changed,
}

/// The result of `delete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    Deleted,
    Missing,
}

/// What `doctor` found for one tool.
#[derive(Debug)]
pub struct Doctor {
    pub backend: Backend,
    /// Whether this backend stores secrets inside the at-rest guarantee.
    /// Always true for the crate's backends; tools report their own
    /// backends as outside it.
    pub inside_guarantee: bool,
    pub lock_dir: Result<PathBuf>,
    /// The PowerShell the bridge runs (WSL only), or the guessed path it
    /// refuses to run when no mount of the C: drive holds PowerShell (the
    /// probe then says so).
    pub powershell: Option<PathBuf>,
    /// What the `WSLInterop` binfmt_misc handler says: `Some(true)` when it
    /// is disabled, a definite reason Windows programs cannot start;
    /// `Some(false)` when it is enabled, which does not show that this
    /// session can start them (a distro's `[interop] enabled=false` may
    /// block launches while the handler stays enabled). `probe` is the
    /// check that launches the bridge.
    pub interop_disabled: Option<bool>,
    /// The store directory probe (POSIX rename and delete, root flush).
    pub probe: Result<ProbeReport>,
}

/// A PowerShell path from a user-scoped source (the user's own config file
/// or environment). Tools must never build one from repository-discovered or
/// project configuration: the bridge runs whatever this names.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedPowershellPath(PathBuf);

#[cfg(unix)]
impl TrustedPowershellPath {
    /// Accepts an absolute path from a user-scoped source.
    pub fn from_user_scope(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(Error::new(
                ErrorKind::Unavailable,
                format!("PowerShell path {} must be absolute", path.display()),
            ));
        }
        Ok(Self(path))
    }
}

/// Options for the `wsl-dpapi` store.
#[cfg(unix)]
#[derive(Default)]
pub struct WslOptions {
    /// The PowerShell to run. Default: Windows PowerShell where the C: drive
    /// is mounted, from the mount table: a mount of the whole drive (not a
    /// bind mount of a folder in it) that nothing else is mounted over on
    /// the way to PowerShell. When no such mount of C: holds it, there
    /// is no default: every bridge call fails with `BridgeLaunch`, naming the
    /// path the drive's automount root suggests (from `/etc/wsl.conf`,
    /// `/mnt/` when it is absent or unreadable), which is never run because
    /// nothing shows it is on a Windows drive. A non-C system drive, or a
    /// distro without C: mounted, needs this.
    pub powershell: Option<TrustedPowershellPath>,
    pub on_warning: Option<WarnSink>,
}

/// Options for the native `windows-dpapi` store.
#[cfg(windows)]
#[derive(Default)]
pub struct WindowsOptions {
    pub on_warning: Option<WarnSink>,
}

/// The process's WSL identity, read once at construction.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub(crate) struct WslEnvironment {
    pub(crate) distro: Option<String>,
    pub(crate) uid: u32,
}

#[cfg(unix)]
impl WslEnvironment {
    fn current() -> Self {
        Self {
            distro: std::env::var("WSL_DISTRO_NAME")
                .ok()
                .filter(|d| !d.is_empty()),
            // SAFETY: getuid has no preconditions.
            uid: unsafe { libc::getuid() },
        }
    }
    /// The distro name to send to the bridge: set, and a name WSL could
    /// have given (the rule bindings follow), never an arbitrary value.
    pub(crate) fn distro(&self) -> Result<&str> {
        match self.distro.as_deref() {
            None => Err(Error::new(
                ErrorKind::WrongEnvironment,
                "WSL_DISTRO_NAME is not set; the wsl-dpapi store runs only inside WSL",
            )),
            Some(d) if !crate::binding::valid_distro_name(d) => Err(Error::new(
                ErrorKind::WrongEnvironment,
                "WSL_DISTRO_NAME is not a WSL distro name (up to 256 letters, digits, '.', '_' and '-')",
            )),
            Some(d) => Ok(d),
        }
    }
}

enum Imp {
    #[cfg(unix)]
    Wsl {
        bridge: crate::bridge::Bridge,
        env: WslEnvironment,
    },
    #[cfg(windows)]
    Windows(crate::windows::NativeStore),
}

/// One of the two DPAPI stores.
pub struct Store {
    imp: Imp,
    locks: LockSpace,
    warn: WarnSink,
}

fn default_warn() -> WarnSink {
    Arc::new(|_| {})
}

#[cfg(unix)]
fn bridge_error(kind: ErrorKind) -> Error {
    let detail = match kind {
        ErrorKind::Unavailable => {
            "the Windows store is unavailable (local application data folder, or POSIX rename and delete on NTFS, Windows 10 1809 or later)"
        }
        ErrorKind::Locked => "the Windows user's DPAPI keys are not available",
        ErrorKind::AccessDenied => {
            "Windows denied access to the entry file (its ACL or read-only attribute)"
        }
        ErrorKind::Io => "a Windows file operation failed",
        ErrorKind::Corrupt => {
            "the entry does not decrypt or fails its checks; sign in again to replace it"
        }
        ErrorKind::TooLarge => "the entry is over its size limit",
        ErrorKind::Busy => "another writer holds the entry; retry",
        ErrorKind::WrongEnvironment => {
            "this sign-in belongs to another distro or user; sign in here"
        }
        _ => "the bridge reported an error",
    };
    Error::new(kind, detail)
}

impl Store {
    /// The `wsl-dpapi` store for this process.
    #[cfg(unix)]
    pub fn wsl(options: WslOptions) -> Self {
        let powershell = options
            .powershell
            .map_or_else(crate::bridge::system_powershell, |p| {
                crate::bridge::Powershell::exact(p.0)
            });
        let warn = options.on_warning.unwrap_or_else(default_warn);
        Self::wsl_from_parts(
            powershell,
            crate::bridge::Timers::default(),
            WslEnvironment::current(),
            Vec::new(),
            LockSpace {
                root_override: None,
                hook: crate::lock::no_hook(),
            },
            warn,
        )
    }

    #[cfg(unix)]
    pub(crate) fn wsl_from_parts(
        powershell: crate::bridge::Powershell,
        timers: crate::bridge::Timers,
        env: WslEnvironment,
        extra_env: Vec<(std::ffi::OsString, std::ffi::OsString)>,
        locks: LockSpace,
        warn: WarnSink,
    ) -> Self {
        Self {
            imp: Imp::Wsl {
                bridge: crate::bridge::Bridge {
                    powershell,
                    timers,
                    warn: Arc::clone(&warn),
                    extra_env,
                },
                env,
            },
            locks,
            warn,
        }
    }

    /// The native `windows-dpapi` store.
    #[cfg(windows)]
    pub fn windows(options: WindowsOptions) -> Self {
        let warn = options.on_warning.unwrap_or_else(default_warn);
        Self::windows_from_parts(
            None,
            LockSpace {
                root_override: None,
                hook: crate::lock::no_hook(),
            },
            warn,
        )
    }

    #[cfg(windows)]
    pub(crate) fn windows_from_parts(
        root_override: Option<std::ffi::OsString>,
        locks: LockSpace,
        warn: WarnSink,
    ) -> Self {
        Self {
            imp: Imp::Windows(crate::windows::NativeStore::new(
                root_override,
                Arc::clone(&warn),
            )),
            locks,
            warn,
        }
    }

    pub fn backend(&self) -> Backend {
        match &self.imp {
            #[cfg(unix)]
            Imp::Wsl { .. } => Backend::WslDpapi,
            #[cfg(windows)]
            Imp::Windows(_) => Backend::WindowsDpapi,
        }
    }

    pub(crate) fn warn(&self, message: &str) {
        (self.warn)(message);
    }

    /// Checks that `binding` belongs to this store and to this process's
    /// distro and user, before any lock file is created or bridge started.
    fn check_environment(&self, binding: &Binding) -> Result<()> {
        if binding.backend() != self.backend() {
            return Err(Error::new(
                ErrorKind::WrongEnvironment,
                format!(
                    "the binding is for {}, this store is {}",
                    binding.backend().name(),
                    self.backend().name()
                ),
            ));
        }
        match &self.imp {
            #[cfg(unix)]
            Imp::Wsl { env, .. } => {
                let wsl = binding
                    .wsl_identity()
                    .expect("wsl-dpapi bindings carry a WSL identity");
                let distro = env.distro()?;
                if distro != wsl.distro || env.uid != wsl.uid {
                    return Err(Error::new(
                        ErrorKind::WrongEnvironment,
                        "this sign-in belongs to another distro or user; sign in here",
                    ));
                }
                Ok(())
            }
            #[cfg(windows)]
            Imp::Windows(_) => Ok(()),
        }
    }

    /// Reads an entry. No lock is taken: publication is a single rename.
    pub fn get(&self, binding: &Binding, timing: Timing) -> Result<Lookup> {
        self.read(binding, false, timing)
    }

    /// Reads the entry `guard` holds, for a decision made under the guard
    /// (a refresh exchange, a migration, or checking what an
    /// [`ErrorKind::OutcomeUnknown`](crate::ErrorKind::OutcomeUnknown)
    /// mutation did). On WSL the bridge first takes the entry's Windows
    /// mutation lock: a caller killed after committing releases the Linux
    /// lock while its bridge is still applying the change, and this read
    /// waits for that change instead of returning the entry from before it.
    pub fn get_locked(&self, guard: &EntryGuard, timing: Timing) -> Result<Lookup> {
        self.read(guard.binding(), true, timing)
    }

    fn read(&self, binding: &Binding, locked: bool, timing: Timing) -> Result<Lookup> {
        self.check_environment(binding)?;
        match &self.imp {
            #[cfg(unix)]
            Imp::Wsl { bridge, env } => {
                use crate::wire::{Request, Response};
                let distro = env.distro.as_deref().expect("checked");
                let request = Request::Get {
                    binding: binding.canonical(),
                    locked,
                };
                match bridge.call(distro, &request, timing)? {
                    Response::Found { envelope, version } => {
                        let secret = crate::envelope::open(binding, &envelope)?;
                        Ok(Lookup::Found { secret, version })
                    }
                    Response::Missing => Ok(Lookup::Missing),
                    Response::Error(kind) => Err(bridge_error(kind)),
                    _ => unreachable!("decode_response admits only get statuses"),
                }
            }
            #[cfg(windows)]
            Imp::Windows(native) => {
                // In process, a mutation ends with its caller: none can be
                // pending once the guard is taken.
                let _ = (locked, timing);
                native.get(binding)
            }
        }
    }

    /// Takes the entry lock for `binding`, waiting at most `wait` (a wait
    /// too long to represent has no limit). An earlier attempt still
    /// blocked in file-system I/O is waited for, not repeated, so retries
    /// add no threads; it also ends in `LockTimeout` if it outlasts `wait`.
    /// The lock file is opened and locked on a worker thread, so `wait` must
    /// also cover that: a zero or near-zero wait times out even on a free
    /// entry and is no try-lock.
    pub fn lock(&self, binding: &Binding, wait: Duration) -> Result<EntryGuard> {
        self.check_environment(binding)?;
        self.locks.acquire(binding, wait)
    }

    /// Writes unconditionally (signing in). Never reads the entry first, so a
    /// corrupt entry is replaced.
    pub fn set(&self, guard: &mut EntryGuard, secret: &[u8]) -> Result<Version> {
        crate::envelope::check_secret(secret)?;
        let binding = guard.binding();
        self.check_environment(binding)?;
        match &self.imp {
            #[cfg(unix)]
            Imp::Wsl { bridge, env } => {
                use crate::wire::{Request, Response};
                let request = Request::Set {
                    binding: binding.canonical(),
                    secret,
                };
                match bridge.call(
                    env.distro.as_deref().expect("checked"),
                    &request,
                    Timing::Bounded,
                )? {
                    Response::Stored(v) => Ok(v),
                    Response::Error(kind) => Err(bridge_error(kind)),
                    _ => unreachable!("decode_response admits only set statuses"),
                }
            }
            #[cfg(windows)]
            Imp::Windows(native) => native.write(binding, None, secret).map(|c| match c {
                Conditional::Stored(v) => v,
                Conditional::Changed => unreachable!("unconditional write"),
            }),
        }
    }

    /// Writes only if the entry is still exactly `expected`.
    pub fn set_if(
        &self,
        guard: &mut EntryGuard,
        expected: Expected,
        secret: &[u8],
        timing: Timing,
    ) -> Result<Conditional> {
        crate::envelope::check_secret(secret)?;
        let binding = guard.binding();
        self.check_environment(binding)?;
        match &self.imp {
            #[cfg(unix)]
            Imp::Wsl { bridge, env } => {
                use crate::wire::{Request, Response};
                let request = Request::SetIf {
                    binding: binding.canonical(),
                    expected,
                    secret,
                };
                match bridge.call(env.distro.as_deref().expect("checked"), &request, timing)? {
                    Response::Stored(v) => Ok(Conditional::Stored(v)),
                    Response::Changed => Ok(Conditional::Changed),
                    Response::Error(kind) => Err(bridge_error(kind)),
                    _ => unreachable!("decode_response admits only set_if statuses"),
                }
            }
            #[cfg(windows)]
            Imp::Windows(native) => {
                let _ = timing;
                native.write(binding, Some(expected), secret)
            }
        }
    }

    /// Removes the entry `guard` holds; [`Removal::Missing`] when there was
    /// none. Unlike a write, a delete is not flushed before it is reported:
    /// only the best-effort volume-root flush that follows it makes it
    /// durable, so a power cut right after `Deleted` can bring the entry
    /// back.
    pub fn delete(&self, guard: &mut EntryGuard) -> Result<Removal> {
        let binding = guard.binding();
        self.check_environment(binding)?;
        match &self.imp {
            #[cfg(unix)]
            Imp::Wsl { bridge, env } => {
                use crate::wire::{Request, Response};
                let request = Request::Delete {
                    binding: binding.canonical(),
                };
                match bridge.call(
                    env.distro.as_deref().expect("checked"),
                    &request,
                    Timing::Bounded,
                )? {
                    Response::Deleted => Ok(Removal::Deleted),
                    Response::Missing => Ok(Removal::Missing),
                    Response::Error(kind) => Err(bridge_error(kind)),
                    _ => unreachable!("decode_response admits only delete statuses"),
                }
            }
            #[cfg(windows)]
            Imp::Windows(native) => native.delete(binding),
        }
    }

    /// The registration GUID of the current WSL distro, for enrollment. Reads
    /// no secret.
    #[cfg(unix)]
    pub fn identify(&self) -> Result<crate::DistroGuid> {
        let Imp::Wsl { bridge, env } = &self.imp;
        let distro = env.distro()?;
        use crate::wire::{Request, Response};
        match bridge.call(distro, &Request::Identify, Timing::Bounded)? {
            Response::Identified(guid) => crate::DistroGuid::parse(&guid).map_err(|_| {
                Error::new(
                    ErrorKind::Bridge,
                    "the bridge returned an invalid distro GUID",
                )
            }),
            Response::Error(kind) => Err(bridge_error(kind)),
            _ => unreachable!("decode_response admits only identify statuses"),
        }
    }

    /// The real uid, for a `wsl-dpapi` binding.
    #[cfg(unix)]
    pub fn uid(&self) -> u32 {
        let Imp::Wsl { env, .. } = &self.imp;
        env.uid
    }

    /// The current distro name, for a `wsl-dpapi` binding.
    #[cfg(unix)]
    pub fn distro(&self) -> Option<&str> {
        let Imp::Wsl { env, .. } = &self.imp;
        env.distro.as_deref()
    }

    /// Reports the backend, lock directory and store capabilities for `tool`.
    pub fn doctor(&self, tool: &str) -> Doctor {
        let lock_dir = if crate::binding::valid_tool_name(tool) {
            crate::lock::lock_dir_for(&self.locks, tool)
        } else {
            Err(Error::new(ErrorKind::Corrupt, "invalid tool name"))
        };
        match &self.imp {
            #[cfg(unix)]
            Imp::Wsl { bridge, env } => {
                use crate::wire::{Request, Response};
                let probe = match env.distro() {
                    Err(e) => Err(e),
                    Ok(_) if !crate::binding::valid_tool_name(tool) => {
                        Err(Error::new(ErrorKind::Corrupt, "invalid tool name"))
                    }
                    Ok(distro) => {
                        match bridge.call(distro, &Request::Probe { tool }, Timing::Bounded) {
                            Ok(Response::Probed(p)) => Ok(p),
                            Ok(Response::Error(kind)) => Err(bridge_error(kind)),
                            Ok(_) => unreachable!("decode_response admits only probe statuses"),
                            Err(e) => Err(e),
                        }
                    }
                };
                Doctor {
                    backend: Backend::WslDpapi,
                    inside_guarantee: true,
                    lock_dir,
                    powershell: Some(bridge.powershell.path.clone()),
                    interop_disabled: interop_disabled(),
                    probe,
                }
            }
            #[cfg(windows)]
            Imp::Windows(native) => Doctor {
                backend: Backend::WindowsDpapi,
                inside_guarantee: true,
                lock_dir,
                powershell: None,
                interop_disabled: None,
                probe: native.probe(tool),
            },
        }
    }
}

/// The `WSLInterop*` binfmt_misc handler state: `Some(false)` when one is
/// enabled, `Some(true)` when one exists and none is enabled.
#[cfg(unix)]
fn interop_disabled() -> Option<bool> {
    let dir = std::fs::read_dir("/proc/sys/fs/binfmt_misc").ok()?;
    let mut seen = None;
    for entry in dir.flatten() {
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with("WSLInterop")
        {
            continue;
        }
        let text = std::fs::read_to_string(entry.path()).ok()?;
        match text.lines().next().map(str::trim) {
            Some("enabled") => return Some(false),
            Some("disabled") => seen = Some(true),
            _ => {}
        }
    }
    seen
}
