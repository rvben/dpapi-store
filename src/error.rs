use std::fmt;

/// What went wrong, as a caller decides on it.
///
/// Every kind is a fact about the operation; none of them stands for "no
/// entry". Absence is reported as `Missing` by the operations that can find
/// it absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The backend cannot be used here (no store root, a Windows build or
    /// volume without POSIX rename and delete).
    Unavailable,
    /// The user's DPAPI keys are not loaded (for example a profile that is
    /// not signed in interactively).
    Locked,
    /// The operating system refused access to the entry or its directory.
    AccessDenied,
    /// A file system operation failed.
    Io,
    /// The entry exists but does not decrypt, or fails its digest or binding
    /// check. Signing in again (`set`) replaces it.
    Corrupt,
    /// A secret, binding or frame is over its limit, or a file name is too
    /// long to stage a copy beside it; nothing was stored.
    TooLarge,
    /// Another writer holds the entry's mutation lock, or the entry is being
    /// deleted. Retryable; nothing was changed.
    Busy,
    /// The bridge did not start: PowerShell missing or no handshake in time.
    /// Nothing was sent.
    BridgeLaunch,
    /// The bridge started but the exchange failed. For a mutation this is
    /// returned only when its commit was not completely delivered, so
    /// nothing was changed.
    Bridge,
    /// The entry lock was not acquired before the deadline. Retryable.
    LockTimeout,
    /// The binding belongs to another WSL distro, Linux user or backend.
    WrongEnvironment,
    /// A mutation's commit was delivered but its result could not be
    /// observed; it may or may not have taken effect. Read the entry with
    /// [`Store::get_locked`](crate::Store::get_locked), which waits for a
    /// change still being applied.
    OutcomeUnknown,
}

impl ErrorKind {
    /// Whether a later attempt of the same call can succeed without the user
    /// doing anything.
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::Busy | Self::BridgeLaunch | Self::Bridge | Self::LockTimeout
        )
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Locked => "locked",
            Self::AccessDenied => "access denied",
            Self::Io => "i/o error",
            Self::Corrupt => "corrupt entry",
            Self::TooLarge => "too large",
            Self::Busy => "busy",
            Self::BridgeLaunch => "bridge did not start",
            Self::Bridge => "bridge failed",
            Self::LockTimeout => "entry lock timed out",
            Self::WrongEnvironment => "wrong environment",
            Self::OutcomeUnknown => "outcome unknown",
        }
    }
}

/// An error with its kind and a human-readable detail. The detail never
/// contains secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    detail: String,
}

impl Error {
    /// An error of `kind`. A tool's [`LegacySource`](crate::LegacySource),
    /// [`SourceSession`](crate::SourceSession) or binding selection reports
    /// its own failures with this, choosing the kind by what the caller
    /// should do next: for example `LockTimeout` for a config lock it did not
    /// get, `Io` for a record it could not write. The detail is shown to the
    /// user: it must never hold secret material.
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// A file system error with what was being done: `AccessDenied` when
    /// the system refused access, `Io` otherwise.
    pub fn io(context: impl fmt::Display, err: &std::io::Error) -> Self {
        Self::new(io_kind(err), format!("{context}: {err}"))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            f.write_str(self.kind.as_str())
        } else {
            write!(f, "{}: {}", self.kind.as_str(), self.detail)
        }
    }
}

impl std::error::Error for Error {}

/// As [`Error::io`] without context, so a tool's source can use `?` on a
/// file system call.
impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Self::new(io_kind(&err), err.to_string())
    }
}

fn io_kind(err: &std::io::Error) -> ErrorKind {
    match err.kind() {
        std::io::ErrorKind::PermissionDenied => ErrorKind::AccessDenied,
        _ => ErrorKind::Io,
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_io_error_keeps_its_kind_and_message() {
        let denied = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "no entry");
        let e = Error::from(denied);
        assert_eq!(
            (e.kind(), e.detail()),
            (ErrorKind::AccessDenied, "no entry")
        );
        let other = std::io::Error::new(std::io::ErrorKind::NotFound, "gone");
        let e = Error::from(other);
        assert_eq!((e.kind(), e.detail()), (ErrorKind::Io, "gone"));
        let e = Error::io("reading the config", &std::io::Error::other("bad sector"));
        assert_eq!(
            (e.kind(), e.detail()),
            (ErrorKind::Io, "reading the config: bad sector")
        );
    }
}
