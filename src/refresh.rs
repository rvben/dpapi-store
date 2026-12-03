//! Single-flight refresh of a stored bundle (an OAuth access and refresh
//! token, or anything else that expires).
//!
//! The caller reads the bundle; if it is expired it takes the entry lock,
//! reads again and only refreshes if the entry still holds the expired
//! bundle it first read: a bundle another caller saved meanwhile, even a
//! stale one, came from an exchange of the same refresh token. On WSL
//! that second read waits for the entry's Windows lock, so a save left in
//! flight by a refresher killed after committing lands first and the
//! rotated-away refresh token is never exchanged twice. That read is
//! `Timing::Bounded`: nothing has been exchanged yet, so a read that times
//! out ends the refresh with a retryable error and a hung bridge cannot hold
//! the lock for good. Every store call after the exchange is
//! `Timing::Patient`: once the provider has answered with a new bundle
//! (possibly rotating the stored refresh token), discarding it is worse than
//! any wait, so the caller abandons none of them for lack of time. The bridge still bounds its wait for the caller's commit (10 s,
//! so a stalled caller cannot hold the Windows lock for good); a save that
//! times out there did not land and is retried.

use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::Timing;
use crate::binding::Binding;
use crate::entry::{Expected, Version};
use crate::error::{Error, ErrorKind};
use crate::lock::EntryGuard;
use crate::store::{Conditional, Lookup, Store};

/// Refresh limits.
#[derive(Debug, Clone)]
pub struct RefreshPolicy {
    /// How long to wait for the entry lock. Sign-in and logout use the same
    /// 90 s, so they wait for an in-flight refresh rather than interleave.
    pub lock_wait: Duration,
    /// Save attempts in all for a refreshed bundle whose write certainly did
    /// not land (`Busy`, `BridgeLaunch`, `Bridge`, or an unknown outcome that
    /// the read under the lock shows did not land), or that landed but is
    /// not known to be on disk (an unknown outcome that the read shows did
    /// land, written again so it passes the flush). The read that settles
    /// each unknown outcome is also tried up to this many times while it
    /// fails retryably.
    pub save_attempts: u32,
    /// Pause between save attempts.
    pub save_backoff: Duration,
    /// A refresh that held the entry lock longer than this logs a warning:
    /// every other sign-in, logout and refresh of the entry waited for it.
    pub hold_warning: Duration,
}

impl Default for RefreshPolicy {
    fn default() -> Self {
        Self {
            lock_wait: Duration::from_secs(90),
            save_attempts: 3,
            save_backoff: Duration::from_millis(250),
            hold_warning: Duration::from_secs(30),
        }
    }
}

/// A usable bundle.
#[derive(Debug)]
pub struct Refresh {
    pub secret: Zeroizing<Vec<u8>>,
    /// Whether this call obtained the bundle from the provider.
    pub refreshed: bool,
    /// How long the entry lock was held, when it was taken.
    pub lock_held: Option<Duration>,
}

/// Why a refresh produced no usable bundle.
#[derive(Debug)]
pub enum RefreshError<E> {
    /// The entry is absent (never signed in, or a logout won).
    NotSignedIn,
    /// A store call failed before anything was sent to the provider, or the
    /// read after `Changed` failed. Retryable when its kind is.
    Store(Error),
    /// The provider exchange failed (for example a timeout); the stored
    /// bundle is unchanged. The tool decides whether its error means "sign in
    /// again" (`invalid_grant`) or "retry".
    Exchange(E),
    /// The bundle stored now is expired too: another caller's (including
    /// one saved while this call waited for the lock, which this call does
    /// not exchange again), or this call's own, which was usable on receipt
    /// but expired before the save completed. Retryable.
    StillExpired,
    /// The provider's new bundle already failed `is_fresh` when it arrived:
    /// it lives shorter than the caller's freshness margin. It was saved
    /// (the provider may have rotated the refresh token), but every retry
    /// would exchange and fail the same way. Not retryable: the margin must
    /// be smaller than the lifetime the provider issues.
    ExpiredOnReceipt,
    /// The provider answered but the new bundle could not be saved. The
    /// stored refresh token may no longer be valid: sign in again.
    SaveFailed(Error),
    /// The new bundle is not known to be on disk: a save's result was
    /// unknown and the read under the lock meant to settle it failed (every
    /// try, when it failed retryably), or
    /// the bundle was published but no save of it was confirmed (a failed
    /// flush). A power cut may bring back the previous bundle, whose
    /// refresh token the provider may have rotated away. Not retried; a
    /// later read reports what the entry holds then.
    OutcomeUnknown(Error),
}

impl<E: std::fmt::Display> std::fmt::Display for RefreshError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSignedIn => f.write_str("not signed in"),
            Self::Store(e) => write!(f, "{e}"),
            Self::Exchange(e) => write!(f, "refresh failed: {e}"),
            Self::StillExpired => f.write_str("the saved sign-in is still expired; retry"),
            Self::ExpiredOnReceipt => f.write_str(
                "the provider issued a sign-in that is already expired by this tool's \
                 freshness margin; retrying will not help",
            ),
            Self::SaveFailed(e) => {
                write!(
                    f,
                    "the refreshed sign-in could not be saved ({e}); sign in again"
                )
            }
            Self::OutcomeUnknown(e) => write!(f, "saving the refreshed sign-in: {e}"),
        }
    }
}

impl<E: std::fmt::Debug + std::fmt::Display> std::error::Error for RefreshError<E> {}

impl Store {
    /// Returns a usable bundle for `binding`, refreshing it through
    /// `exchange` at most once across cooperating processes.
    ///
    /// `is_fresh` says whether a stored bundle can be used as is.
    /// `exchange` sends the refresh request (built from the binding's OAuth
    /// authority and client id, with its own timeout) and returns the new
    /// bundle.
    pub fn refresh<E>(
        &self,
        binding: &Binding,
        policy: &RefreshPolicy,
        is_fresh: impl Fn(&[u8]) -> bool,
        exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
    ) -> Result<Refresh, RefreshError<E>> {
        let seen = match self
            .get(binding, Timing::Bounded)
            .map_err(RefreshError::Store)?
        {
            Lookup::Missing => return Err(RefreshError::NotSignedIn),
            Lookup::Found { secret, .. } if is_fresh(&secret) => {
                return Ok(Refresh {
                    secret,
                    refreshed: false,
                    lock_held: None,
                });
            }
            Lookup::Found { version, .. } => version,
        };

        let mut guard = self
            .lock(binding, policy.lock_wait)
            .map_err(RefreshError::Store)?;
        let start = Instant::now();
        let outcome = self.refresh_locked(&mut guard, seen, policy, &is_fresh, exchange);
        // Every exit taken under the lock comes through here, failures
        // included. The lock is released before the hold warning, so a slow
        // warning sink holds up no one else; the last freshness check comes
        // after the warning, so nothing is spent between it and the return.
        let held = start.elapsed();
        drop(guard);
        if held > policy.hold_warning {
            self.warn(&format!(
                "refresh held the entry lock for {} ms",
                held.as_millis()
            ));
        }
        let (secret, obtained) = outcome?;
        if !is_fresh(&secret) {
            return Err(match obtained {
                Obtained::Exchanged {
                    fresh_on_receipt: false,
                } => RefreshError::ExpiredOnReceipt,
                _ => RefreshError::StillExpired,
            });
        }
        Ok(Refresh {
            secret,
            refreshed: matches!(obtained, Obtained::Exchanged { .. }),
            lock_held: Some(held),
        })
    }

    /// The part of [`Store::refresh`] run under the entry lock: returns the
    /// bundle to use and where it came from, before the final freshness
    /// check.
    fn refresh_locked<E>(
        &self,
        guard: &mut EntryGuard,
        seen: Version,
        policy: &RefreshPolicy,
        is_fresh: impl Fn(&[u8]) -> bool,
        exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
    ) -> Result<(Zeroizing<Vec<u8>>, Obtained), RefreshError<E>> {
        // Bounded: nothing has been exchanged yet, so a read that ends early
        // costs only a retry, and a hung bridge cannot keep the lock forever.
        let (current, version) = match self.get_locked(guard, Timing::Bounded) {
            Err(e) => return Err(RefreshError::Store(e)),
            Ok(Lookup::Missing) => return Err(RefreshError::NotSignedIn),
            Ok(Lookup::Found { secret, version }) if is_fresh(&secret) || version != seen => {
                return Ok((secret, Obtained::Stored));
            }
            Ok(Lookup::Found { secret, version }) => (secret, version),
        };

        let fresh = Zeroizing::new(exchange(&current).map_err(RefreshError::Exchange)?);
        drop(current);
        let obtained = Obtained::Exchanged {
            fresh_on_receipt: is_fresh(&fresh),
        };

        // The version the next save expects, and whether the bundle is known
        // to be published but not known to be on disk.
        let mut expected = version;
        let mut unconfirmed = false;
        let mut last = None;
        for attempt in 0..policy.save_attempts.max(1) {
            if attempt > 0 {
                std::thread::sleep(policy.save_backoff);
            }
            match self.set_if(guard, Expected::Version(expected), &fresh, Timing::Patient) {
                Ok(Conditional::Stored(_)) => {
                    // A slow save or backoff can outlast the new bundle. It
                    // stays saved (the provider may have rotated the refresh
                    // token), but the caller never returns an expired one.
                    return Ok((fresh, obtained));
                }
                Ok(Conditional::Changed) => {
                    // The entry moved on: use the winner's bundle if it is
                    // usable, once.
                    return match self.get_locked(guard, Timing::Patient) {
                        Err(e) => Err(RefreshError::Store(e)),
                        Ok(Lookup::Missing) => Err(RefreshError::NotSignedIn),
                        Ok(Lookup::Found { secret, .. }) => Ok((secret, Obtained::Stored)),
                    };
                }
                Err(e) if e.kind() == ErrorKind::OutcomeUnknown => {
                    // The new bundle may be the only copy of a rotated
                    // refresh token: settle the outcome with the read that
                    // waits for a change still being applied, instead of
                    // dropping it.
                    match self.read_back(guard, policy) {
                        // An unchanged version (a hash of the file's bytes)
                        // is an unchanged file, whatever the bundle holds:
                        // a provider may answer with the very bytes stored.
                        Ok(Lookup::Found { version: now, .. }) if now == expected => {
                            self.warn(&format!(
                                "saving the refreshed sign-in did not land ({e}); retrying"
                            ));
                            last = Some(e);
                        }
                        Ok(Lookup::Found {
                            secret,
                            version: now,
                        }) if *secret == *fresh => {
                            // Published, but a failed flush also ends this
                            // way: write it again so it passes the flush.
                            self.warn(&format!(
                                "the refreshed sign-in was saved but is not confirmed on disk \
                                 ({e}); saving it again"
                            ));
                            expected = now;
                            unconfirmed = true;
                            last = Some(e);
                        }
                        Ok(Lookup::Found { secret, .. }) => return Ok((secret, Obtained::Stored)),
                        Ok(Lookup::Missing) => return Err(RefreshError::NotSignedIn),
                        Err(_) => return Err(RefreshError::OutcomeUnknown(e)),
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::Busy | ErrorKind::BridgeLaunch | ErrorKind::Bridge
                    ) =>
                {
                    self.warn(&format!(
                        "saving the refreshed sign-in failed ({e}); retrying"
                    ));
                    last = Some(e);
                }
                Err(e) => return Err(failed(e, unconfirmed)),
            }
        }
        Err(failed(last.expect("at least one attempt"), unconfirmed))
    }

    /// The read under the lock that settles a save whose outcome is unknown,
    /// tried up to `save_attempts` times while it fails retryably: the
    /// bundle being saved is kept until the outcome is known.
    fn read_back(&self, guard: &EntryGuard, policy: &RefreshPolicy) -> Result<Lookup, Error> {
        let reads = policy.save_attempts.max(1);
        let mut read = 1;
        loop {
            match self.get_locked(guard, Timing::Patient) {
                Err(e) if e.kind().is_retryable() && read < reads => {
                    self.warn(&format!(
                        "reading back the refreshed sign-in failed ({e}); retrying"
                    ));
                    read += 1;
                    std::thread::sleep(policy.save_backoff);
                }
                result => return result,
            }
        }
    }
}

/// The error for a save given up on: the bundle is published (but not known
/// to be on disk) once a read under the lock found it.
fn failed<E>(e: Error, unconfirmed: bool) -> RefreshError<E> {
    if unconfirmed {
        RefreshError::OutcomeUnknown(e)
    } else {
        RefreshError::SaveFailed(e)
    }
}

/// Where the bundle [`Store::refresh`] returns came from.
enum Obtained {
    /// The store: a bundle another caller saved.
    Stored,
    /// This call's exchange, and whether `is_fresh` accepted the bundle the
    /// moment the provider answered.
    Exchanged { fresh_on_receipt: bool },
}
