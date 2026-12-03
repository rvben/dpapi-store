//! Moving a legacy plaintext credential into a DPAPI store.
//!
//! Migration never removes the plaintext source: a store entry can still be
//! lost (a Windows power cut undoing a rename, or a process that bypasses
//! the Linux entry lock), and the source is then the only other copy. The tool
//! tells the user to check with `<tool> auth verify` and delete it.
//!
//! A migration whose store write landed but which did not commit (its
//! answer was lost, or the process stopped first) is completed by the next
//! one while the source still holds the same secret. Once the source has
//! changed, the store's copy cannot be told apart from a credential written
//! by anyone else, so it is never replaced: the migration reports
//! [`Migration::Conflict`] and signing in again resolves it.

use std::path::PathBuf;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::Timing;
use crate::binding::Binding;
use crate::entry::Expected;
use crate::error::Result;
use crate::lock::EntryGuard;
use crate::store::{Conditional, Lookup, Store};

/// A legacy credential as read under the source's lock.
pub struct Snapshot {
    pub secret: Zeroizing<Vec<u8>>,
    /// The binding derived from the snapshot (origin, account, kind,
    /// resource), which must equal the guard's.
    pub binding: Binding,
    /// Whether the profile is still eligible for migration.
    pub eligible: bool,
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot")
            .field("entry", &self.binding.entry_id())
            .field("eligible", &self.eligible)
            .finish_non_exhaustive()
    }
}

/// Whether an enrollment record is known to be on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Commit {
    Confirmed,
    /// The record was renamed into place but a later sync failed. The tool
    /// shows no success message and no removal advice.
    NotConfirmed,
}

/// A tool's legacy plaintext credential source.
pub trait LegacySource {
    /// Takes the source's lock (the tool's config lock), waiting at most
    /// `wait`. The session releases it when dropped.
    fn lock(&mut self, wait: Duration) -> Result<Box<dyn SourceSession + '_>>;
    /// Every file that may still hold the plaintext: the config file and any
    /// staged copies (`<config file name>.<random>.tmp`) next to it.
    fn location(&self) -> Vec<PathBuf>;
}

/// The source, locked.
pub trait SourceSession {
    /// The current legacy credential, or `None` if there is none.
    fn read(&mut self) -> Result<Option<Snapshot>>;
    /// Durably records the enrollment (backend and binding) in a
    /// secret-free record of its own, so the tool reads the store from then
    /// on. Never rewrites the file that holds the plaintext. See
    /// [`crate::durable::write_atomic`].
    fn commit(&mut self, snapshot: &Snapshot, binding: &Binding) -> Result<Commit>;
}

/// The outcome of a migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Migration {
    /// The secret was stored and the enrollment committed.
    Migrated(Commit),
    /// The store already held the identical secret; it was rewritten (so it
    /// has passed the post-publication flush) and the enrollment committed.
    AlreadyPresent(Commit),
    /// The store holds a different secret; nothing changed. This includes
    /// the copy an uncommitted earlier migration left when the source has
    /// changed since, which is never replaced; signing in again (`set`)
    /// resolves it.
    Conflict,
    /// The source holds no credential.
    NothingToMigrate,
    /// The profile was replaced between choosing the binding and reading the
    /// snapshot; release the guard and start again from binding selection.
    BindingChanged,
    /// The store or the source changed during migration, so the enrollment
    /// was not committed.
    Interrupted(String),
}

impl Store {
    /// Migrates `source` into the entry `guard` holds.
    ///
    /// The existing entry is read first, and its errors are returned as
    /// they are: a corrupt, locked or oversized entry fails every attempt,
    /// since migration never overwrites what it cannot compare. Signing in
    /// again ([`Store::set`]) replaces such an entry.
    pub fn migrate(
        &self,
        source: &mut dyn LegacySource,
        guard: &mut EntryGuard,
        source_wait: Duration,
    ) -> Result<Migration> {
        let mut session = source.lock(source_wait)?;
        let Some(snapshot) = session.read()? else {
            return Ok(Migration::NothingToMigrate);
        };
        if snapshot.binding != *guard.binding() || !snapshot.eligible {
            return Ok(Migration::BindingChanged);
        }

        let mut stored = None;
        for _ in 0..2 {
            stored = match self.get_locked(guard, Timing::Bounded)? {
                Lookup::Missing => {
                    match self.set_if(guard, Expected::Absent, &snapshot.secret, Timing::Bounded)? {
                        Conditional::Stored(_) => Some(Migration::Migrated(Commit::Confirmed)),
                        Conditional::Changed => continue,
                    }
                }
                Lookup::Found { secret, version } if *secret == *snapshot.secret => {
                    // Rewrite so the entry is known to have passed the flush
                    // after publication; a found entry alone does not prove it.
                    match self.set_if(
                        guard,
                        Expected::Version(version),
                        &snapshot.secret,
                        Timing::Bounded,
                    )? {
                        Conditional::Stored(_) => {
                            Some(Migration::AlreadyPresent(Commit::Confirmed))
                        }
                        Conditional::Changed => continue,
                    }
                }
                Lookup::Found { .. } => return Ok(Migration::Conflict),
            };
            break;
        }
        let Some(outcome) = stored else {
            return Ok(Migration::Interrupted(
                "the store entry kept changing during migration".into(),
            ));
        };

        // Commit only if the destination holds the migrated secret and the
        // source still holds the snapshot.
        match self.get_locked(guard, Timing::Bounded)? {
            Lookup::Found { secret, .. } if *secret == *snapshot.secret => {}
            _ => {
                return Ok(Migration::Interrupted(
                    "the store entry changed before the enrollment was committed".into(),
                ));
            }
        }
        let unchanged = session.read()?.is_some_and(|now| {
            *now.secret == *snapshot.secret && now.binding == snapshot.binding && now.eligible
        });
        if !unchanged {
            return Ok(Migration::Interrupted(
                "the legacy source changed before the enrollment was committed".into(),
            ));
        }
        let commit = session.commit(&snapshot, guard.binding())?;
        Ok(match outcome {
            Migration::Migrated(_) => Migration::Migrated(commit),
            _ => Migration::AlreadyPresent(commit),
        })
    }

    /// Runs [`Store::migrate`] from binding selection, starting over at most
    /// twice when the profile changes underneath it.
    ///
    /// `select` returns the binding for the profile as it is now, or `None`
    /// when the profile is no longer eligible.
    pub fn migrate_profile(
        &self,
        source: &mut dyn LegacySource,
        lock_wait: Duration,
        mut select: impl FnMut() -> Result<Option<Binding>>,
    ) -> Result<Migration> {
        for _ in 0..3 {
            let Some(binding) = select()? else {
                return Ok(Migration::NothingToMigrate);
            };
            let mut guard = self.lock(&binding, lock_wait)?;
            match self.migrate(source, &mut guard, lock_wait)? {
                Migration::BindingChanged => continue,
                other => return Ok(other),
            }
        }
        Ok(Migration::Interrupted(
            "the profile kept changing during migration; nothing was stored".into(),
        ))
    }
}
