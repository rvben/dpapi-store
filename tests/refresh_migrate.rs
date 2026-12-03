//! Single-flight refresh and legacy migration against the fake bridge.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

use dpapi_store::test_support::{FakeWsl, HookPoint};
use dpapi_store::{
    Binding, Commit, Error, ErrorKind, LegacySource, Lookup, Migration, RefreshError,
    RefreshPolicy, Snapshot, SourceSession, Timing,
};
use zeroize::Zeroizing;

const HELPER: &str = env!("CARGO_BIN_EXE_dpapi-store-test-helper");

fn fake(root: &Path) -> FakeWsl {
    FakeWsl::new(HELPER, root)
}

fn quick(root: &Path, faults: &str) -> FakeWsl {
    let mut f = fake(root).with_faults(faults);
    f.handshake = Duration::from_millis(400);
    f.response = Duration::from_millis(400);
    f
}

/// Runs `body` on a thread and fails if it has not returned within
/// `limit`, so a refresh that never returns fails the test instead of
/// hanging the suite.
fn within(limit: Duration, body: impl FnOnce() + Send + 'static) {
    let (done, finished) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        body();
        let _ = done.send(());
    });
    match finished.recv_timeout(limit) {
        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            if let Err(panic) = worker.join() {
                std::panic::resume_unwind(panic);
            }
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("still running after {limit:?}"),
    }
}

fn seed(root: &Path, secret: &[u8]) {
    let f = FakeWsl {
        log: None,
        ..fake(root)
    };
    let store = f.store();
    let mut guard = store
        .lock(&f.binding("default"), Duration::from_secs(5))
        .unwrap();
    store.set(&mut guard, secret).unwrap();
}

fn stored(root: &Path) -> Option<Vec<u8>> {
    let f = FakeWsl {
        log: None,
        ..fake(root)
    };
    match f
        .store()
        .get(&f.binding("default"), Timing::Bounded)
        .unwrap()
    {
        Lookup::Found { secret, .. } => Some(secret.to_vec()),
        Lookup::Missing => None,
    }
}

fn policy() -> RefreshPolicy {
    RefreshPolicy {
        lock_wait: Duration::from_secs(5),
        save_attempts: 3,
        save_backoff: Duration::from_millis(10),
        hold_warning: Duration::from_secs(30),
    }
}

/// A warning sink and the warnings it received.
fn collect_warnings() -> (Arc<Mutex<Vec<String>>>, dpapi_store::WarnSink) {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let s = Arc::clone(&seen);
    (
        seen,
        Arc::new(move |m: &str| s.lock().unwrap().push(m.to_owned())),
    )
}

fn is_fresh(secret: &[u8]) -> bool {
    secret.starts_with(b"fresh")
}

type Outcome = Result<dpapi_store::Refresh, RefreshError<String>>;

/// Refreshes profile `default` of `f`, counting provider exchanges.
fn refresh(f: &FakeWsl, exchanges: &AtomicUsize) -> Outcome {
    f.store()
        .refresh(&f.binding("default"), &policy(), is_fresh, |old| {
            exchanges.fetch_add(1, Ordering::SeqCst);
            assert!(old.starts_with(b"expired"), "exchange got {old:?}");
            Ok(b"fresh-2".to_vec())
        })
}

#[test]
fn a_fresh_bundle_is_returned_without_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"fresh-1");
    let f = fake(dir.path());
    let n = AtomicUsize::new(0);
    let r = refresh(&f, &n).unwrap();
    assert_eq!(&*r.secret, b"fresh-1");
    assert!(!r.refreshed && r.lock_held.is_none());
    assert_eq!(n.load(Ordering::SeqCst), 0);
    assert_eq!(f.ops(), ["get"]);
}

#[test]
fn an_expired_bundle_is_exchanged_once_and_saved_conditionally() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    let f = fake(dir.path());
    let n = AtomicUsize::new(0);
    let r = refresh(&f, &n).unwrap();
    assert_eq!(&*r.secret, b"fresh-2");
    assert!(r.refreshed && r.lock_held.is_some());
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert_eq!(f.ops(), ["get", "get_locked", "set_if"]);
    assert_eq!(stored(dir.path()).unwrap(), b"fresh-2");
}

#[test]
fn a_missing_entry_is_not_signed_in() {
    let dir = tempfile::tempdir().unwrap();
    let n = AtomicUsize::new(0);
    assert!(matches!(
        refresh(&fake(dir.path()), &n),
        Err(RefreshError::NotSignedIn)
    ));
    assert_eq!(n.load(Ordering::SeqCst), 0);
}

#[test]
fn a_bundle_refreshed_while_waiting_for_the_lock_is_used_as_is() {
    let dir = tempfile::tempdir().unwrap();
    let probe = fake(dir.path());
    let file = dpapi_store::test_support::entry_file(&probe.store_dir, &probe.binding("default"));
    seed(dir.path(), b"fresh-other");
    let fresh = std::fs::read(&file).unwrap();
    seed(dir.path(), b"expired-1");
    let once = AtomicBool::new(true);
    let f = FakeWsl {
        // Another process refreshes between this caller's first read and
        // its lock: its entry file appears (that process holds this
        // entry's lock only in its own process, so none is taken here).
        hook: Some(Arc::new(move |p: HookPoint| {
            if p == HookPoint::BeforeOpen && once.swap(false, Ordering::SeqCst) {
                std::fs::write(&file, &fresh).unwrap();
            }
        })),
        ..fake(dir.path())
    };
    let n = AtomicUsize::new(0);
    let r = refresh(&f, &n).unwrap();
    assert_eq!(&*r.secret, b"fresh-other");
    assert!(!r.refreshed && r.lock_held.is_some());
    assert_eq!(n.load(Ordering::SeqCst), 0);
    assert_eq!(f.ops(), ["get", "get_locked"]);
}

#[test]
fn a_stale_bundle_saved_while_waiting_for_the_lock_is_not_exchanged_again() {
    let dir = tempfile::tempdir().unwrap();
    let probe = fake(dir.path());
    let file = dpapi_store::test_support::entry_file(&probe.store_dir, &probe.binding("default"));
    seed(dir.path(), b"expired-other");
    let other = std::fs::read(&file).unwrap();
    seed(dir.path(), b"expired-1");
    let once = AtomicBool::new(true);
    let f = FakeWsl {
        // Another refresher saves between this caller's first read and its
        // lock, and its bundle is stale too (the provider issued it expired,
        // or it expired during that save). It exchanged the refresh token
        // this caller read: exchanging again is a second refresh.
        hook: Some(Arc::new(move |p: HookPoint| {
            if p == HookPoint::BeforeOpen && once.swap(false, Ordering::SeqCst) {
                std::fs::write(&file, &other).unwrap();
            }
        })),
        ..fake(dir.path())
    };
    let n = AtomicUsize::new(0);
    let outcome = refresh(&f, &n);
    assert!(
        matches!(outcome, Err(RefreshError::StillExpired)),
        "{outcome:?}"
    );
    assert_eq!(n.load(Ordering::SeqCst), 0);
    assert_eq!(f.ops(), ["get", "get_locked"]);
    assert_eq!(stored(dir.path()).unwrap(), b"expired-other");
}

#[test]
fn concurrent_refreshers_exchange_once() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    let n = Arc::new(AtomicUsize::new(0));
    let start = Arc::new(Barrier::new(4));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let (root, n, start) = (dir.path().to_path_buf(), Arc::clone(&n), Arc::clone(&start));
            std::thread::spawn(move || {
                let f = FakeWsl {
                    log: None,
                    ..fake(&root)
                };
                let store = f.store();
                start.wait();
                store
                    .refresh(&f.binding("default"), &policy(), is_fresh, |_| {
                        n.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(200));
                        Ok::<_, String>(b"fresh-2".to_vec())
                    })
                    .unwrap()
                    .secret
                    .to_vec()
            })
        })
        .collect();
    for t in threads {
        assert_eq!(t.join().unwrap(), b"fresh-2");
    }
    assert_eq!(n.load(Ordering::SeqCst), 1);
}

#[test]
fn a_failed_exchange_leaves_the_entry_alone() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    let f = fake(dir.path());
    let r = f
        .store()
        .refresh(&f.binding("default"), &policy(), is_fresh, |_| {
            Err("timeout".to_owned())
        });
    assert!(matches!(r, Err(RefreshError::Exchange(ref e)) if e == "timeout"));
    assert_eq!(f.ops(), ["get", "get_locked"]);
    assert_eq!(stored(dir.path()).unwrap(), b"expired-1");
}

#[test]
fn a_save_that_races_another_writer_uses_the_winner_or_reports_still_expired() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    let f = fake(dir.path()).with_faults("race-write");
    let n = AtomicUsize::new(0);
    // The racing writer stores "raced-by-another-writer", which is expired.
    assert!(matches!(refresh(&f, &n), Err(RefreshError::StillExpired)));
    assert_eq!(f.ops(), ["get", "get_locked", "set_if", "get_locked"]);

    seed(dir.path(), b"expired-1");
    let r = f
        .store()
        .refresh(
            &f.binding("default"),
            &policy(),
            |s| !s.starts_with(b"expired"),
            |_| Ok::<_, String>(b"fresh-2".to_vec()),
        )
        .unwrap();
    assert_eq!(&*r.secret, b"raced-by-another-writer");
    assert!(!r.refreshed);
}

#[test]
fn a_save_refused_as_busy_is_retried() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    let (warned, sink) = collect_warnings();
    let f = FakeWsl {
        warn: Some(sink),
        ..fake(dir.path()).with_faults("set_if=busy-times:2")
    };
    let n = AtomicUsize::new(0);
    let r = refresh(&f, &n).unwrap();
    assert!(r.refreshed);
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert_eq!(f.ops(), ["get", "get_locked", "set_if", "set_if", "set_if"]);
    assert_eq!(warned.lock().unwrap().len(), 2);
    assert_eq!(stored(dir.path()).unwrap(), b"fresh-2");
}

#[test]
fn the_backoff_separates_save_attempts_and_never_precedes_the_first() {
    let backoff = Duration::from_secs(1);
    let timed = |faults: &str| {
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), b"expired-1");
        let f = fake(dir.path()).with_faults(faults);
        let policy = RefreshPolicy {
            save_backoff: backoff,
            ..policy()
        };
        let start = Instant::now();
        let r = f
            .store()
            .refresh(&f.binding("default"), &policy, is_fresh, |_| {
                Ok::<_, String>(b"fresh-2".to_vec())
            })
            .unwrap();
        assert!(r.refreshed);
        start.elapsed()
    };
    let first_try = timed("");
    assert!(first_try < backoff, "{first_try:?}");
    let third_try = timed("set_if=busy-times:2");
    assert!(third_try >= backoff * 2, "{third_try:?}");
}

#[test]
fn holding_the_lock_past_the_policy_limit_warns() {
    for (limit, warns) in [
        (Duration::from_millis(100), true),
        (Duration::from_secs(30), false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), b"expired-1");
        let (warned, sink) = collect_warnings();
        let f = FakeWsl {
            warn: Some(sink),
            ..fake(dir.path())
        };
        let policy = RefreshPolicy {
            hold_warning: limit,
            ..policy()
        };
        let r = f
            .store()
            .refresh(&f.binding("default"), &policy, is_fresh, |_| {
                std::thread::sleep(Duration::from_millis(300));
                Ok::<_, String>(b"fresh-2".to_vec())
            })
            .unwrap();
        assert!(r.lock_held.unwrap() >= Duration::from_millis(300));
        let warned = warned.lock().unwrap();
        assert_eq!(
            warned.iter().any(|w| w.contains("held the entry lock")),
            warns,
            "{limit:?}: {warned:?}"
        );
    }
}

#[test]
fn refresh_errors_describe_the_cause() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path()).with_faults("error:busy");
    let store_error = || {
        f.store()
            .get(&f.binding("default"), Timing::Bounded)
            .unwrap_err()
    };
    let detail = store_error().to_string();
    assert!(!detail.is_empty());
    let cases: [(RefreshError<String>, Vec<&str>); 7] = [
        (RefreshError::NotSignedIn, vec!["not signed in"]),
        (RefreshError::Store(store_error()), vec![&detail]),
        (
            RefreshError::Exchange("provider said no".into()),
            vec!["refresh failed", "provider said no"],
        ),
        (RefreshError::StillExpired, vec!["still expired"]),
        (
            RefreshError::ExpiredOnReceipt,
            vec!["already expired", "freshness margin", "will not help"],
        ),
        (
            RefreshError::SaveFailed(store_error()),
            vec!["could not be saved", &detail, "sign in again"],
        ),
        (
            RefreshError::OutcomeUnknown(store_error()),
            vec!["saving the refreshed sign-in", &detail],
        ),
    ];
    for (error, parts) in cases {
        let text = error.to_string();
        for part in parts {
            assert!(text.contains(part), "{text:?} lacks {part:?}");
        }
    }
}

#[test]
fn a_refresh_that_fails_after_holding_the_lock_too_long_warns() {
    for (faults, exchange_fails) in [("", true), ("set_if=error:access-denied", false)] {
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), b"expired-1");
        let (warned, sink) = collect_warnings();
        let f = FakeWsl {
            warn: Some(sink),
            ..fake(dir.path()).with_faults(faults)
        };
        let policy = RefreshPolicy {
            hold_warning: Duration::from_millis(100),
            ..policy()
        };
        let r = f
            .store()
            .refresh(&f.binding("default"), &policy, is_fresh, |_| {
                std::thread::sleep(Duration::from_millis(300));
                if exchange_fails {
                    Err("timeout".to_owned())
                } else {
                    Ok(b"fresh-2".to_vec())
                }
            });
        match (&r, exchange_fails) {
            (Err(RefreshError::Exchange(_)), true) | (Err(RefreshError::SaveFailed(_)), false) => {}
            _ => panic!("{faults:?}: {r:?}"),
        }
        let warned = warned.lock().unwrap();
        assert!(
            warned.iter().any(|w| w.contains("held the entry lock")),
            "{faults:?}: {warned:?}"
        );
    }
}

#[test]
fn the_hold_warning_is_sent_after_the_lock_is_released() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    let root = dir.path().to_owned();
    // What a lock attempt made from inside the sink got, per warning.
    let probes = Arc::new(Mutex::new(Vec::<bool>::new()));
    let seen = Arc::clone(&probes);
    let sink: dpapi_store::WarnSink = Arc::new(move |m: &str| {
        if m.contains("held the entry lock") {
            let other = FakeWsl {
                log: None,
                ..fake(&root)
            };
            let got = other
                .store()
                .lock(&other.binding("default"), Duration::from_millis(200))
                .is_ok();
            seen.lock().unwrap().push(got);
        }
    });
    let f = FakeWsl {
        warn: Some(sink),
        ..fake(dir.path())
    };
    let policy = RefreshPolicy {
        hold_warning: Duration::ZERO,
        ..policy()
    };
    let n = AtomicUsize::new(0);
    let r = f
        .store()
        .refresh(&f.binding("default"), &policy, is_fresh, |_| {
            n.fetch_add(1, Ordering::SeqCst);
            Ok::<_, String>(b"fresh-2".to_vec())
        })
        .unwrap();
    assert!(r.refreshed);
    assert_eq!(
        *probes.lock().unwrap(),
        [true],
        "the sink ran under the lock"
    );
}

#[test]
fn a_save_still_busy_after_every_attempt_fails() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    let f = fake(dir.path()).with_faults("set_if=busy-times:3");
    let n = AtomicUsize::new(0);
    match refresh(&f, &n) {
        Err(RefreshError::SaveFailed(e)) => assert_eq!(e.kind(), ErrorKind::Busy),
        other => panic!("{other:?}"),
    }
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert_eq!(stored(dir.path()).unwrap(), b"expired-1");
}

#[test]
fn a_save_with_an_unknown_outcome_that_landed_is_written_again_to_confirm_it() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    // Launches: get 0, get_locked 1, set_if 2 (applies the write, then exits
    // without answering, as after a failed flush), get_locked 3, set_if 4.
    // Finding the bundle proves it was published, not that it is on disk:
    // the rewrite passes the flush.
    let (warnings, sink) = collect_warnings();
    let f = FakeWsl {
        warn: Some(sink),
        ..fake(dir.path()).with_faults("apply-then-exit@2")
    };
    let n = AtomicUsize::new(0);
    let r = refresh(&f, &n).unwrap();
    assert_eq!(&*r.secret, b"fresh-2");
    assert!(r.refreshed);
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert_eq!(
        f.ops(),
        ["get", "get_locked", "set_if", "get_locked", "set_if"]
    );
    assert_eq!(stored(dir.path()).unwrap(), b"fresh-2");
    let warnings = warnings.lock().unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("not confirmed"), "{warnings:?}");
}

#[test]
fn a_save_never_confirmed_on_disk_stays_unknown() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    // Every save is published and then loses its answer.
    let f = fake(dir.path()).with_faults("set_if=apply-then-exit");
    let n = AtomicUsize::new(0);
    match refresh(&f, &n) {
        Err(RefreshError::OutcomeUnknown(e)) => assert_eq!(e.kind(), ErrorKind::OutcomeUnknown),
        other => panic!("{other:?}"),
    }
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert_eq!(
        f.ops(),
        [
            "get",
            "get_locked",
            "set_if",
            "get_locked",
            "set_if",
            "get_locked",
            "set_if",
            "get_locked"
        ]
    );
    // Published, so a later read finds it.
    assert_eq!(stored(dir.path()).unwrap(), b"fresh-2");
}

#[test]
fn a_published_save_whose_rewrite_fails_stays_unknown() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    // The first save is published without an answer; the rewrite meant to
    // confirm it fails for good. The bundle is in the store, so this is not
    // a failed save ("sign in again").
    let f = fake(dir.path()).with_faults("apply-then-exit@2,error:io@4");
    let n = AtomicUsize::new(0);
    match refresh(&f, &n) {
        Err(RefreshError::OutcomeUnknown(e)) => assert_eq!(e.kind(), ErrorKind::Io),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        f.ops(),
        ["get", "get_locked", "set_if", "get_locked", "set_if"]
    );
    assert_eq!(stored(dir.path()).unwrap(), b"fresh-2");
}

#[test]
fn a_save_with_an_unknown_outcome_that_did_not_land_is_retried() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    // Launches: get 0, get_locked 1, set_if 2. The first save's commit is
    // delivered, then its bridge exits without writing; the new bundle
    // (the only copy of a rotated refresh token) must not be dropped.
    let f = fake(dir.path()).with_faults("exit-after-commit@2");
    let n = AtomicUsize::new(0);
    let r = refresh(&f, &n).unwrap();
    assert_eq!(&*r.secret, b"fresh-2");
    assert!(r.refreshed);
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert_eq!(
        f.ops(),
        ["get", "get_locked", "set_if", "get_locked", "set_if"]
    );
    assert_eq!(stored(dir.path()).unwrap(), b"fresh-2");
}

#[test]
fn a_save_whose_outcome_cannot_be_read_stays_unknown() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    // The save's answer is lost and the read meant to settle it fails too.
    let f = fake(dir.path()).with_faults("exit-after-commit@2,error:io@3");
    let n = AtomicUsize::new(0);
    match refresh(&f, &n) {
        Err(RefreshError::OutcomeUnknown(e)) => assert_eq!(e.kind(), ErrorKind::OutcomeUnknown),
        other => panic!("{other:?}"),
    }
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert_eq!(f.ops(), ["get", "get_locked", "set_if", "get_locked"]);
}

#[test]
fn a_read_back_that_fails_for_a_moment_is_retried_before_the_save() {
    // Launches: get 0, get_locked 1, set_if 2 (answer lost, not applied),
    // get_locked 3 (fails retryably), get_locked 4, set_if 5. The new
    // bundle may be the only copy of a rotated refresh token: a passing
    // failure of the read that settles the save must not drop it. A bridge
    // that exits before its handshake logs no op.
    let busy = [
        "get",
        "get_locked",
        "set_if",
        "get_locked",
        "get_locked",
        "set_if",
    ];
    let unlaunched = ["get", "get_locked", "set_if", "get_locked", "set_if"];
    for (read_fault, ops) in [
        ("error:busy@3", &busy[..]),
        ("exit-before-handshake@3", &unlaunched[..]),
    ] {
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), b"expired-1");
        let f = fake(dir.path()).with_faults(&format!("exit-after-commit@2,{read_fault}"));
        let n = AtomicUsize::new(0);
        let r = refresh(&f, &n).unwrap_or_else(|e| panic!("{read_fault}: {e:?}"));
        assert_eq!(&*r.secret, b"fresh-2");
        assert!(r.refreshed);
        assert_eq!(n.load(Ordering::SeqCst), 1);
        assert_eq!(f.ops(), ops, "{read_fault}");
        assert_eq!(stored(dir.path()).unwrap(), b"fresh-2");
    }
}

#[test]
fn a_read_back_that_keeps_failing_leaves_the_save_unknown() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    // Every read meant to settle the save fails retryably: save_attempts
    // (3) reads, then the outcome stays unknown, with no further save.
    let f =
        fake(dir.path()).with_faults("exit-after-commit@2,error:busy@3,error:busy@4,error:busy@5");
    let n = AtomicUsize::new(0);
    match refresh(&f, &n) {
        Err(RefreshError::OutcomeUnknown(e)) => assert_eq!(e.kind(), ErrorKind::OutcomeUnknown),
        other => panic!("{other:?}"),
    }
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert_eq!(
        f.ops(),
        [
            "get",
            "get_locked",
            "set_if",
            "get_locked",
            "get_locked",
            "get_locked"
        ]
    );
}

#[test]
fn a_bundle_identical_to_the_stored_one_whose_save_never_lands_is_a_failed_save() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    // The provider answers with the very bytes stored, and no save lands:
    // reading them back must not pass for a published save.
    let f = fake(dir.path()).with_faults("set_if=exit-after-commit");
    let result = f
        .store()
        .refresh(&f.binding("default"), &policy(), is_fresh, |old| {
            Ok::<_, String>(old.to_vec())
        });
    match result {
        Err(RefreshError::SaveFailed(e)) => assert_eq!(e.kind(), ErrorKind::OutcomeUnknown),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        f.ops(),
        [
            "get",
            "get_locked",
            "set_if",
            "get_locked",
            "set_if",
            "get_locked",
            "set_if",
            "get_locked"
        ]
    );
}

#[test]
fn a_save_that_cannot_succeed_is_not_retried() {
    for (faults, kind) in [
        ("set_if=error:access-denied", ErrorKind::AccessDenied),
        ("set_if=error:io", ErrorKind::Io),
    ] {
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), b"expired-1");
        let f = fake(dir.path()).with_faults(faults);
        let n = AtomicUsize::new(0);
        match refresh(&f, &n) {
            Err(RefreshError::SaveFailed(e)) => assert_eq!(e.kind(), kind, "{faults}"),
            other => panic!("{faults}: {other:?}"),
        }
        assert_eq!(f.ops(), ["get", "get_locked", "set_if"], "{faults}");
    }
}

#[test]
fn a_save_that_never_reached_the_bridge_is_retried() {
    // A save carries its secret only in the commit, after the bridge is
    // ready: a bridge that fails before then has changed nothing, and so
    // has one that exits saying it did not apply a commit it took.
    // At the limit the commit is larger than any pipe buffer, so a bridge
    // that stops reading it leaves most of it undelivered; a small commit
    // is taken whole, and only the exit code tells it was not applied.
    let mut large = b"fresh".to_vec();
    large.resize(dpapi_store::SECRET_MAX, b'z');
    let small = b"fresh".to_vec();
    // Launch 2 is the first save (after the two reads). A launch that never
    // decoded a request logs no op.
    for (faults, fresh, cause, ops) in [
        (
            "exit-before-handshake@2",
            &large,
            "before its handshake",
            &["get", "get_locked", "set_if"][..],
        ),
        (
            "exit-during-request@2",
            &large,
            "before the bridge was ready",
            &["get", "get_locked", "set_if"][..],
        ),
        (
            "exit-during-commit@2",
            &large,
            "commit bytes delivered",
            &["get", "get_locked", "set_if", "set_if"][..],
        ),
        (
            "commit-timeout@2",
            &small,
            "before applying the commit",
            &["get", "get_locked", "set_if", "set_if"][..],
        ),
        (
            "commit-malformed@2",
            &small,
            "before applying the commit",
            &["get", "get_locked", "set_if", "set_if"][..],
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), b"expired-1");
        let (warned, sink) = collect_warnings();
        let f = FakeWsl {
            warn: Some(sink),
            ..fake(dir.path()).with_faults(faults)
        };
        let n = AtomicUsize::new(0);
        let outcome = f
            .store()
            .refresh(&f.binding("default"), &policy(), is_fresh, |_| {
                n.fetch_add(1, Ordering::SeqCst);
                Ok::<_, String>(fresh.clone())
            })
            .unwrap();
        assert!(outcome.refreshed, "{faults}");
        assert_eq!(n.load(Ordering::SeqCst), 1, "{faults}");
        assert_eq!(f.ops(), ops, "{faults}");
        // The seed, then the one save that took effect.
        assert_eq!(f.commits(), ["set", "set_if"], "{faults}");
        let warned = warned.lock().unwrap().clone();
        assert_eq!(warned.len(), 1, "{faults}: {warned:?}");
        assert!(warned[0].contains(cause), "{faults}: {warned:?}");
        assert_eq!(&stored(dir.path()).unwrap(), fresh, "{faults}");
    }
}

#[test]
fn a_bundle_that_expires_while_it_is_saved_is_kept_but_not_returned() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    let f = fake(dir.path()).with_faults("set_if=slow-response:400");
    // The provider's bundle is usable for 100 ms; the save takes 400.
    let expires = std::sync::OnceLock::<Instant>::new();
    let outcome = f.store().refresh(
        &f.binding("default"),
        &policy(),
        |secret| is_fresh(secret) && expires.get().is_some_and(|at| Instant::now() < *at),
        |_| {
            expires
                .set(Instant::now() + Duration::from_millis(100))
                .unwrap();
            Ok::<_, String>(b"fresh-short".to_vec())
        },
    );
    assert!(
        matches!(outcome, Err(RefreshError::StillExpired)),
        "{outcome:?}"
    );
    // The provider may have rotated the refresh token: the save stands.
    assert_eq!(stored(dir.path()).unwrap(), b"fresh-short");
}

#[test]
fn a_bundle_expired_on_receipt_is_saved_and_reported_as_not_retryable() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    let f = fake(dir.path());
    let n = AtomicUsize::new(0);
    // The provider's lifetime is shorter than the caller's margin: its
    // bundle fails `is_fresh` from the start.
    let outcome = f
        .store()
        .refresh(&f.binding("default"), &policy(), is_fresh, |_| {
            n.fetch_add(1, Ordering::SeqCst);
            Ok::<_, String>(b"expired-2".to_vec())
        });
    assert!(
        matches!(outcome, Err(RefreshError::ExpiredOnReceipt)),
        "{outcome:?}"
    );
    assert_eq!(n.load(Ordering::SeqCst), 1);
    // The provider may have rotated the refresh token: the save stands.
    assert_eq!(stored(dir.path()).unwrap(), b"expired-2");
    assert_eq!(f.ops(), ["get", "get_locked", "set_if"]);
}

#[test]
fn a_bundle_that_expires_during_the_hold_warning_is_not_returned() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    // The warning sink takes longer than the new bundle lives.
    let f = FakeWsl {
        warn: Some(Arc::new(|_| std::thread::sleep(Duration::from_millis(400)))),
        ..fake(dir.path())
    };
    let policy = RefreshPolicy {
        hold_warning: Duration::ZERO,
        ..policy()
    };
    let expires = std::sync::OnceLock::<Instant>::new();
    let outcome = f.store().refresh(
        &f.binding("default"),
        &policy,
        |secret| is_fresh(secret) && expires.get().is_some_and(|at| Instant::now() < *at),
        |_| {
            expires
                .set(Instant::now() + Duration::from_millis(100))
                .unwrap();
            Ok::<_, String>(b"fresh-short".to_vec())
        },
    );
    assert!(
        matches!(outcome, Err(RefreshError::StillExpired)),
        "{outcome:?}"
    );
    assert_eq!(stored(dir.path()).unwrap(), b"fresh-short");
}

#[test]
fn the_save_after_the_exchange_outlasts_the_bridge_timers() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    // Both reads are prompt; the save is slower than the timers.
    let f = quick(dir.path(), "set_if=slow-response:900");
    let n = AtomicUsize::new(0);
    let started = Instant::now();
    assert!(refresh(&f, &n).unwrap().refreshed);
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert_eq!(f.ops(), ["get", "get_locked", "set_if"]);
    assert_eq!(stored(dir.path()).unwrap(), b"fresh-2");
}

#[test]
fn a_hung_read_before_the_exchange_releases_the_lock_without_exchanging() {
    // Launches: get 0, get_locked 1 (hangs). Nothing has been exchanged,
    // so the bridge timers end the read and the refresh can be retried.
    for fault in ["hang-before-handshake@1", "hang-after-request@1"] {
        within(Duration::from_secs(20), move || {
            let dir = tempfile::tempdir().unwrap();
            seed(dir.path(), b"expired-1");
            let f = quick(dir.path(), fault);
            let n = AtomicUsize::new(0);
            let outcome = refresh(&f, &n);
            match &outcome {
                Err(RefreshError::Store(e)) => {
                    assert!(e.kind().is_retryable(), "{fault}: {e:?}");
                }
                other => panic!("{fault}: {other:?}"),
            }
            assert_eq!(n.load(Ordering::SeqCst), 0, "{fault}");
            // The lock is free again: a second refresh takes it and succeeds.
            let f = fake(dir.path());
            assert!(refresh(&f, &n).unwrap().refreshed, "{fault}");
            assert_eq!(n.load(Ordering::SeqCst), 1, "{fault}");
            assert_eq!(stored(dir.path()).unwrap(), b"fresh-2");
        });
    }
}

#[test]
fn the_read_that_settles_an_unknown_save_outlasts_the_bridge_timers() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"expired-1");
    // Launches: get 0, get_locked 1, set_if 2 (its bridge exits after the
    // commit without writing), get_locked 3 (slower than the timers), set_if 4.
    let f = quick(dir.path(), "exit-after-commit@2,slow-response:900@3");
    let n = AtomicUsize::new(0);
    let r = refresh(&f, &n).unwrap();
    assert!(r.refreshed);
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert_eq!(
        f.ops(),
        ["get", "get_locked", "set_if", "get_locked", "set_if"]
    );
    assert_eq!(stored(dir.path()).unwrap(), b"fresh-2");
}

// Migration.

#[derive(Default)]
struct Legacy {
    secret: Option<Vec<u8>>,
    binding: Option<Binding>,
    eligible: bool,
    /// Replaces the secret after this many reads.
    change_after_reads: Option<(usize, Vec<u8>)>,
    /// Binds the source to another profile after this many reads.
    rebind_after_reads: Option<(usize, Binding)>,
    reads: usize,
    commits: Vec<Binding>,
    commit_result: Option<Commit>,
    /// The commit's failure, built as a tool's source builds one.
    commit_error: Option<Error>,
    /// A config file the source reads before each read of the secret.
    config: Option<PathBuf>,
}

struct Session<'a>(&'a mut Legacy);

impl LegacySource for Legacy {
    fn lock(&mut self, _wait: Duration) -> dpapi_store::Result<Box<dyn SourceSession + '_>> {
        Ok(Box::new(Session(self)))
    }

    fn location(&self) -> Vec<PathBuf> {
        vec![PathBuf::from("/config/demo-cli.toml")]
    }
}

impl SourceSession for Session<'_> {
    fn read(&mut self) -> dpapi_store::Result<Option<Snapshot>> {
        let l = &mut *self.0;
        if let Some(config) = &l.config {
            std::fs::read(config)?;
        }
        l.reads += 1;
        if let Some((after, next)) = &l.change_after_reads
            && l.reads > *after
        {
            l.secret = Some(next.clone());
        }
        if let Some((after, next)) = &l.rebind_after_reads
            && l.reads > *after
        {
            l.binding = Some(next.clone());
        }
        Ok(l.secret.as_ref().map(|s| Snapshot {
            secret: Zeroizing::new(s.clone()),
            binding: l.binding.clone().expect("binding set with the secret"),
            eligible: l.eligible,
        }))
    }

    fn commit(&mut self, _snapshot: &Snapshot, binding: &Binding) -> dpapi_store::Result<Commit> {
        if let Some(e) = &self.0.commit_error {
            return Err(e.clone());
        }
        self.0.commits.push(binding.clone());
        Ok(self.0.commit_result.unwrap_or(Commit::Confirmed))
    }
}

fn legacy(f: &FakeWsl, secret: &[u8]) -> Legacy {
    Legacy {
        secret: Some(secret.to_vec()),
        binding: Some(f.binding("default")),
        eligible: true,
        ..Legacy::default()
    }
}

fn migrate(f: &FakeWsl, source: &mut Legacy) -> dpapi_store::Result<Migration> {
    let binding = f.binding("default");
    f.store()
        .migrate_profile(source, Duration::from_secs(5), || Ok(Some(binding.clone())))
}

#[test]
fn a_source_that_cannot_read_its_config_fails_the_migration_with_its_error() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let mut source = legacy(&f, b"token");
    source.config = Some(dir.path().join("absent.toml"));
    let err = migrate(&f, &mut source).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Io);
    assert!(err.detail().contains("No such file"), "{err}");
    assert!(source.commits.is_empty());
    assert_eq!(f.ops(), Vec::<String>::new());
}

#[test]
fn a_commit_that_fails_returns_the_sources_error_and_keeps_the_store_entry() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let mut source = legacy(&f, b"token");
    let failure = Error::new(ErrorKind::Io, "the enrollment record was not saved");
    source.commit_error = Some(failure.clone());
    assert_eq!(migrate(&f, &mut source).unwrap_err(), failure);
    assert!(source.commits.is_empty());
    // The store write stands; the next migration finds it and commits.
    assert_eq!(stored(dir.path()).unwrap(), b"token");
    source.commit_error = None;
    assert_eq!(
        migrate(&f, &mut source).unwrap(),
        Migration::AlreadyPresent(Commit::Confirmed)
    );
}

#[test]
fn a_legacy_secret_is_stored_then_the_enrollment_committed() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let mut source = legacy(&f, b"token");
    assert_eq!(
        migrate(&f, &mut source).unwrap(),
        Migration::Migrated(Commit::Confirmed)
    );
    assert_eq!(source.commits, [f.binding("default")]);
    assert_eq!(stored(dir.path()).unwrap(), b"token");
    assert_eq!(f.ops(), ["get_locked", "set_if", "get_locked"]);
    // The source is never cleared.
    assert_eq!(source.secret.as_deref(), Some(&b"token"[..]));
}

#[test]
fn an_unconfirmed_commit_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let mut source = Legacy {
        commit_result: Some(Commit::NotConfirmed),
        ..legacy(&f, b"token")
    };
    assert_eq!(
        migrate(&f, &mut source).unwrap(),
        Migration::Migrated(Commit::NotConfirmed)
    );
}

#[test]
fn an_identical_entry_is_rewritten_and_committed() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"token");
    let f = fake(dir.path());
    let mut source = legacy(&f, b"token");
    assert_eq!(
        migrate(&f, &mut source).unwrap(),
        Migration::AlreadyPresent(Commit::Confirmed)
    );
    assert_eq!(f.ops(), ["get_locked", "set_if", "get_locked"]);
    assert_eq!(source.commits.len(), 1);
}

#[test]
fn a_different_entry_is_a_conflict_and_nothing_changes() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"newer");
    let f = fake(dir.path());
    let mut source = legacy(&f, b"token");
    assert_eq!(migrate(&f, &mut source).unwrap(), Migration::Conflict);
    assert!(source.commits.is_empty());
    assert_eq!(stored(dir.path()).unwrap(), b"newer");
    assert_eq!(f.ops(), ["get_locked"]);
}

#[test]
fn an_empty_source_has_nothing_to_migrate() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let mut source = Legacy::default();
    assert_eq!(
        migrate(&f, &mut source).unwrap(),
        Migration::NothingToMigrate
    );
    assert!(f.ops().is_empty());

    let mut source = legacy(&f, b"token");
    let r = f
        .store()
        .migrate_profile(&mut source, Duration::from_secs(5), || Ok(None));
    assert_eq!(r.unwrap(), Migration::NothingToMigrate);
}

#[test]
fn a_profile_that_changed_restarts_from_binding_selection() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    // The source now holds a sign-in for another profile.
    let mut source = Legacy {
        binding: Some(f.binding("other")),
        ..legacy(&f, b"token")
    };
    let selections = AtomicUsize::new(0);
    let binding = f.binding("default");
    let r = f
        .store()
        .migrate_profile(&mut source, Duration::from_secs(5), || {
            selections.fetch_add(1, Ordering::SeqCst);
            Ok(Some(binding.clone()))
        })
        .unwrap();
    assert!(matches!(r, Migration::Interrupted(_)), "{r:?}");
    assert_eq!(selections.load(Ordering::SeqCst), 3);
    assert!(f.ops().is_empty());

    // An ineligible profile is treated the same way.
    let mut source = Legacy {
        eligible: false,
        ..legacy(&f, b"token")
    };
    assert!(matches!(
        migrate(&f, &mut source).unwrap(),
        Migration::Interrupted(_)
    ));
    assert!(source.commits.is_empty());
    // Refused before the store was touched, not only before the commit.
    assert!(f.ops().is_empty(), "{:?}", f.ops());
    assert_eq!(stored(dir.path()), None);
}

#[test]
fn a_source_changed_during_migration_is_not_committed() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let mut source = Legacy {
        change_after_reads: Some((1, b"token-2".to_vec())),
        ..legacy(&f, b"token")
    };
    let r = migrate(&f, &mut source).unwrap();
    assert!(
        matches!(&r, Migration::Interrupted(why) if why.contains("legacy source changed")),
        "{r:?}"
    );
    assert!(source.commits.is_empty());
}

#[test]
fn a_source_rebound_during_migration_is_not_committed() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    // Same secret, but the source now belongs to another profile.
    let mut source = Legacy {
        rebind_after_reads: Some((1, f.binding("other"))),
        ..legacy(&f, b"token")
    };
    let r = migrate(&f, &mut source).unwrap();
    assert!(
        matches!(&r, Migration::Interrupted(why) if why.contains("legacy source changed")),
        "{r:?}"
    );
    assert!(source.commits.is_empty());
}

#[test]
fn a_store_entry_that_appears_during_migration_is_a_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path()).with_faults("race-write");
    let mut source = legacy(&f, b"token");
    assert_eq!(migrate(&f, &mut source).unwrap(), Migration::Conflict);
    assert!(source.commits.is_empty());
    assert_eq!(f.ops(), ["get_locked", "set_if", "get_locked"]);
}

#[test]
fn a_store_entry_replaced_after_the_write_is_not_committed() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path()).with_faults("race-after-write");
    let mut source = legacy(&f, b"token");
    let r = migrate(&f, &mut source).unwrap();
    assert!(
        matches!(&r, Migration::Interrupted(why) if why.contains("store entry changed")),
        "{r:?}"
    );
    assert!(source.commits.is_empty());
    assert_eq!(stored(dir.path()).unwrap(), b"raced-by-another-writer");
}

#[test]
fn a_snapshot_debug_names_the_entry_but_not_the_secret() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let canary = b"CANARY-0b6f2a91-legacy-secret";
    let snapshot = Snapshot {
        secret: Zeroizing::new(canary.to_vec()),
        binding: f.binding("default"),
        eligible: true,
    };
    let text = format!("{snapshot:?}");
    assert!(text.starts_with("Snapshot"), "{text}");
    assert!(
        text.contains(f.binding("default").entry_id().as_str()),
        "{text}"
    );
    assert_eq!(
        dpapi_store::test_support::canary_encodings(text.as_bytes(), canary),
        Vec::<&str>::new()
    );
}

#[test]
fn a_store_failure_stops_migration_before_the_commit() {
    for (faults, kind) in [
        ("set_if=apply-then-exit", ErrorKind::OutcomeUnknown),
        ("set_if=error:locked", ErrorKind::Locked),
        ("get_locked=error:corrupt", ErrorKind::Corrupt),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let f = fake(dir.path()).with_faults(faults);
        let mut source = legacy(&f, b"token");
        let err: Error = migrate(&f, &mut source).unwrap_err();
        assert_eq!(err.kind(), kind, "{faults}");
        assert!(source.commits.is_empty(), "{faults}");
    }
}

#[test]
fn an_uncommitted_migration_is_completed_only_while_its_source_is_unchanged() {
    // The first migration's write lands but its answer is lost. While the
    // source holds the same secret the next migration finds it and commits;
    // once the source has moved on (the documented limit), the store's copy
    // is never replaced, since nothing tells it apart from anyone else's.
    for (next, outcome, kept) in [
        (
            &b"token-1"[..],
            Migration::AlreadyPresent(Commit::Confirmed),
            &b"token-1"[..],
        ),
        (&b"token-2"[..], Migration::Conflict, &b"token-1"[..]),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let f = fake(dir.path()).with_faults("set_if=apply-then-exit");
        let mut source = legacy(&f, b"token-1");
        let err = migrate(&f, &mut source).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::OutcomeUnknown);
        assert_eq!(stored(dir.path()).unwrap(), b"token-1");
        source.secret = Some(next.to_vec());
        let f = fake(dir.path());
        assert_eq!(migrate(&f, &mut source).unwrap(), outcome);
        assert_eq!(stored(dir.path()).unwrap(), kept);
        let committed = matches!(outcome, Migration::AlreadyPresent(_));
        assert_eq!(source.commits.len(), usize::from(committed));
    }
}

#[test]
fn a_migration_beaten_by_another_writer_does_not_claim_its_entry_later() {
    // Each first migration ends with someone else's secret in the store:
    // a write between its read and its own, or one right after its own.
    // The next migration, from the same source holding a new secret, must
    // see a conflict and leave that secret in place.
    for (faults, first) in [
        ("race-write", Migration::Conflict),
        (
            "race-after-write",
            Migration::Interrupted(
                "the store entry changed before the enrollment was committed".into(),
            ),
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let f = fake(dir.path()).with_faults(faults);
        let mut source = legacy(&f, b"token-1");
        assert_eq!(migrate(&f, &mut source).unwrap(), first, "{faults}");
        assert_eq!(
            stored(dir.path()).unwrap(),
            b"raced-by-another-writer",
            "{faults}"
        );
        source.secret = Some(b"token-2".to_vec());
        let f = fake(dir.path());
        assert_eq!(
            migrate(&f, &mut source).unwrap(),
            Migration::Conflict,
            "{faults}"
        );
        assert_eq!(
            stored(dir.path()).unwrap(),
            b"raced-by-another-writer",
            "{faults}"
        );
        assert!(source.commits.is_empty(), "{faults}");
    }
}
