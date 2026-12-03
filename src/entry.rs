//! Types both stores share: entry versions, write expectations and probe
//! reports.

/// Length of a [`Version`] in bytes.
pub(crate) const VERSION_LEN: usize = 32;

/// An entry version: the SHA-256 of the DPAPI file's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Version(pub(crate) [u8; VERSION_LEN]);

impl Version {
    /// The version as 64 lowercase hex digits, for logs.
    pub fn to_hex(&self) -> String {
        crate::binding::hex(&self.0)
    }
}

/// What a conditional write expects the entry to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expected {
    Absent,
    Version(Version),
}

/// What the store's volume supports, from a probe in the store directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    /// A POSIX-semantics rename over an open destination succeeded.
    pub posix_rename: bool,
    /// A POSIX-semantics delete of an open file succeeded.
    pub posix_delete: bool,
    /// The volume root directory opened and flushed (best effort; a
    /// non-administrator may be refused).
    pub root_flush: bool,
}
