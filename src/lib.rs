//! Credential files encrypted with Windows DPAPI (CurrentUser), reachable
//! from native Windows in-process and from WSL through a PowerShell bridge.
//!
//! The guarantee: a credential file written by a DPAPI store cannot be
//! decrypted from the WSL disk image, its backups or `\\wsl$` without the
//! Windows user's DPAPI keys. Malware running as the same user, process
//! memory (and so swap and core dumps) and copies that existed before a
//! secret entered the store are not covered.
//!
//! The crate owns two backends, `wsl-dpapi` and `windows-dpapi`. A tool keeps
//! its own code for every other backend (pass, a plaintext file, Secret
//! Service, macOS Keychain, Credential Manager); the crate never falls back to
//! one.
//!
//! Every mutation takes `&mut EntryGuard`, the entry lock for one binding, so
//! holding the lock is a precondition the type system enforces.

#[cfg(any(unix, test, feature = "test-support"))]
mod base64;
mod binding;
#[cfg(unix)]
mod bridge;
#[cfg(any(windows, test))]
mod coalesce;
mod codec;
pub mod durable;
mod entry;
mod envelope;
mod error;
mod limits;
mod lock;
mod migrate;
mod refresh;
mod store;
#[cfg(windows)]
mod windows;
#[cfg(unix)]
mod wire;

#[cfg(feature = "test-support")]
pub mod test_support;

use std::sync::Arc;

pub use binding::{
    Backend, Binding, BindingFields, DistroGuid, EntryId, OAuthClient, Origin, WslIdentity,
};
pub use entry::{Expected, ProbeReport, Version};
pub use error::{Error, ErrorKind, Result};
pub use limits::{BINDING_MAX, ENVELOPE_MAX, FILE_MAX, FRAME_MAX, SECRET_MAX};
pub use lock::EntryGuard;
pub use migrate::{Commit, LegacySource, Migration, Snapshot, SourceSession};
pub use refresh::{Refresh, RefreshError, RefreshPolicy};
#[cfg(windows)]
pub use store::WindowsOptions;
pub use store::{Conditional, Doctor, Lookup, Removal, Store};
#[cfg(unix)]
pub use store::{TrustedPowershellPath, WslOptions};

/// How long a store call may wait on the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timing {
    /// The bridge's handshake (15 s) and response (30 s) timers end the call.
    Bounded,
    /// The timers only log a warning; the call ends at a typed result, a
    /// malformed frame or the bridge's exit. A refresh passes this for every
    /// store call it makes after the exchange, so once the provider has
    /// answered, a slow launch, DPAPI call or disk is never abandoned. The bridge's own 10 s wait for
    /// a mutation's commit still applies. The native store ignores it.
    Patient,
}

/// Receives warnings (slow bridge, failed best-effort steps). They never
/// contain secret material.
pub type WarnSink = Arc<dyn Fn(&str) + Send + Sync>;

/// Compiles the README's examples; each is built for its own target and is
/// an empty `main` elsewhere.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
