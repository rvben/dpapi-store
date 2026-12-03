//! The `wsl-dpapi` store against the fake bridge: round trips, environment
//! checks, and how every bridge failure is classified.
#![cfg(unix)]

use std::path::Path;
use std::process::Command;
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dpapi_store::test_support::{FakeWsl, canary_encodings, entry_file, files_under};
use dpapi_store::{
    Conditional, EntryGuard, Error, ErrorKind, Expected, Lookup, RefreshPolicy, Removal,
    SECRET_MAX, Store, Timing,
};

const HELPER: &str = env!("CARGO_BIN_EXE_dpapi-store-test-helper");
const LOCK_WAIT: Duration = Duration::from_secs(5);

fn fake(root: &Path) -> FakeWsl {
    FakeWsl::new(HELPER, root)
}

/// A fake with short timers, for the timeout cases.
fn quick(root: &Path, faults: &str) -> FakeWsl {
    let mut f = fake(root).with_faults(faults);
    f.handshake = Duration::from_millis(400);
    f.response = Duration::from_millis(400);
    f
}

/// Runs `body` on its own thread and fails if it is still running after
/// `limit`, so a bridge call that never returns fails the test instead of
/// hanging the suite.
fn within(limit: Duration, body: impl FnOnce() + Send + 'static) {
    let (done, finished) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        body();
        let _ = done.send(());
    });
    match finished.recv_timeout(limit) {
        Ok(()) | Err(RecvTimeoutError::Disconnected) => {
            if let Err(panic) = worker.join() {
                std::panic::resume_unwind(panic);
            }
        }
        Err(RecvTimeoutError::Timeout) => panic!("still running after {limit:?}"),
    }
}

/// Whether a process with this id exists.
fn alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .expect("kill runs")
        .success()
}

fn warnings() -> (Arc<Mutex<Vec<String>>>, dpapi_store::WarnSink) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    (
        seen,
        Arc::new(move |m: &str| sink.lock().unwrap().push(m.to_owned())),
    )
}

fn found(lookup: Lookup) -> (Vec<u8>, dpapi_store::Version) {
    match lookup {
        Lookup::Found { secret, version } => (secret.to_vec(), version),
        Lookup::Missing => panic!("expected an entry"),
    }
}

/// Stores `secret` for profile `default` through a fault-free bridge.
fn seed(root: &Path, secret: &[u8]) -> dpapi_store::Version {
    let f = fake(root);
    let store = f.store();
    let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
    store.set(&mut guard, secret).unwrap()
}

fn stored_secret(root: &Path) -> Option<Vec<u8>> {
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

#[test]
fn set_get_delete_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store = f.store();
    let binding = f.binding("default");

    assert_eq!(
        store.get(&binding, Timing::Bounded).unwrap(),
        Lookup::Missing
    );
    let mut guard = store.lock(&binding, LOCK_WAIT).unwrap();
    let version = store.set(&mut guard, b"bundle-1").unwrap();
    let (secret, read_version) = found(store.get(&binding, Timing::Bounded).unwrap());
    assert_eq!(secret, b"bundle-1");
    assert_eq!(read_version, version);
    assert!(entry_file(&f.store_dir, &binding).is_file());

    assert_eq!(store.delete(&mut guard).unwrap(), Removal::Deleted);
    assert_eq!(store.delete(&mut guard).unwrap(), Removal::Missing);
    assert_eq!(
        store.get(&binding, Timing::Patient).unwrap(),
        Lookup::Missing
    );
    assert_eq!(f.ops(), ["get", "set", "get", "delete", "delete", "get"]);
}

#[test]
fn profiles_are_separate_entries() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store = f.store();
    let (a, b) = (f.binding("work"), f.binding("home"));
    store
        .set(&mut store.lock(&a, LOCK_WAIT).unwrap(), b"a")
        .unwrap();
    store
        .set(&mut store.lock(&b, LOCK_WAIT).unwrap(), b"b")
        .unwrap();
    assert_eq!(found(store.get(&a, Timing::Bounded).unwrap()).0, b"a");
    assert_eq!(found(store.get(&b, Timing::Bounded).unwrap()).0, b"b");
}

#[test]
fn set_if_writes_only_over_the_expected_entry() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store = f.store();
    let binding = f.binding("default");
    let mut guard = store.lock(&binding, LOCK_WAIT).unwrap();

    let Conditional::Stored(v1) = store
        .set_if(&mut guard, Expected::Absent, b"one", Timing::Bounded)
        .unwrap()
    else {
        panic!("absent entry must be stored");
    };
    assert_eq!(
        store
            .set_if(&mut guard, Expected::Absent, b"two", Timing::Bounded)
            .unwrap(),
        Conditional::Changed
    );
    let v2 = store.set(&mut guard, b"two").unwrap();
    assert_ne!(v1, v2);
    assert_eq!(
        store
            .set_if(&mut guard, Expected::Version(v1), b"three", Timing::Bounded)
            .unwrap(),
        Conditional::Changed
    );
    assert_eq!(
        found(store.get(&binding, Timing::Bounded).unwrap()).0,
        b"two"
    );
    assert!(matches!(
        store
            .set_if(&mut guard, Expected::Version(v2), b"three", Timing::Bounded)
            .unwrap(),
        Conditional::Stored(_)
    ));
    assert_eq!(
        found(store.get(&binding, Timing::Bounded).unwrap()).0,
        b"three"
    );
}

#[test]
fn race_write_before_set_if_is_reported_as_changed() {
    let dir = tempfile::tempdir().unwrap();
    let v = seed(dir.path(), b"old");
    let f = fake(dir.path()).with_faults("race-write");
    let store = f.store();
    let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
    assert_eq!(
        store
            .set_if(&mut guard, Expected::Version(v), b"mine", Timing::Bounded)
            .unwrap(),
        Conditional::Changed
    );
    assert_eq!(
        stored_secret(dir.path()).unwrap(),
        b"raced-by-another-writer"
    );
}

#[test]
fn an_oversized_secret_is_refused_before_the_bridge_starts() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store = f.store();
    let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
    let big = vec![b'x'; SECRET_MAX + 1];
    assert_eq!(
        store.set(&mut guard, &big).unwrap_err().kind(),
        ErrorKind::TooLarge
    );
    assert_eq!(
        store
            .set_if(&mut guard, Expected::Absent, &big, Timing::Bounded)
            .unwrap_err()
            .kind(),
        ErrorKind::TooLarge
    );
    assert!(f.ops().is_empty());
    // The limit itself is accepted.
    store.set(&mut guard, &vec![b'x'; SECRET_MAX]).unwrap();
}

#[test]
fn outside_wsl_nothing_runs_and_no_lock_file_is_made() {
    let dir = tempfile::tempdir().unwrap();
    let inside = fake(dir.path());
    let binding = inside.binding("default");
    let outside = FakeWsl {
        distro: None,
        ..fake(dir.path())
    };
    let store = outside.store();
    assert_eq!(
        store.get(&binding, Timing::Bounded).unwrap_err().kind(),
        ErrorKind::WrongEnvironment
    );
    assert_eq!(
        store.lock(&binding, LOCK_WAIT).unwrap_err().kind(),
        ErrorKind::WrongEnvironment
    );
    assert_eq!(
        store.identify().unwrap_err().kind(),
        ErrorKind::WrongEnvironment
    );
    assert_eq!(
        store.doctor("demo-cli").probe.unwrap_err().kind(),
        ErrorKind::WrongEnvironment
    );
    assert!(outside.ops().is_empty());
    assert!(files_under(&outside.home).unwrap().is_empty());
}

#[test]
fn a_distro_name_wsl_could_not_have_given_is_refused_locally() {
    // Over the frame limit (once a debug assertion), over the bridge's field
    // limit, and an invalid name: none reaches the bridge.
    for distro in [
        "x".repeat(83_000),
        "x".repeat(3_000),
        "x".repeat(257),
        "bad name".to_owned(),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let f = FakeWsl {
            distro: Some(distro.clone()),
            ..fake(dir.path())
        };
        let store = f.store();
        let err = store.identify().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WrongEnvironment, "{}", distro.len());
        assert!(err.detail().contains("not a WSL distro name"), "{err}");
        assert_eq!(
            store.doctor("demo-cli").probe.unwrap_err().kind(),
            ErrorKind::WrongEnvironment
        );
        let binding = fake(dir.path()).binding("default");
        assert_eq!(
            store.get(&binding, Timing::Bounded).unwrap_err().kind(),
            ErrorKind::WrongEnvironment
        );
        assert!(f.ops().is_empty(), "{:?}", f.ops());
    }
}

#[test]
fn a_distro_with_the_longest_name_wsl_allows_works_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let name = "Ubuntu-".to_owned() + &"x".repeat(249);
    assert_eq!(name.len(), 256);
    let f = FakeWsl {
        distro: Some(name.clone()),
        registered_distro: name,
        ..fake(dir.path())
    };
    let store = f.store();
    let binding = f.binding("default");
    assert_eq!(store.identify().unwrap(), f.identity().guid);
    let mut guard = store.lock(&binding, LOCK_WAIT).unwrap();
    let version = store.set(&mut guard, b"secret").unwrap();
    drop(guard);
    let found = found(store.get(&binding, Timing::Bounded).unwrap());
    assert_eq!(found, (b"secret".to_vec(), version));
}

#[test]
fn a_binding_from_another_distro_or_user_is_refused_locally() {
    let dir = tempfile::tempdir().unwrap();
    let here = fake(dir.path());
    let store = here.store();
    for other in [
        FakeWsl {
            distro: Some("Debian".into()),
            ..fake(dir.path())
        },
        FakeWsl {
            uid: here.uid + 1,
            ..fake(dir.path())
        },
    ] {
        let binding = other.binding("default");
        assert_eq!(
            store.get(&binding, Timing::Bounded).unwrap_err().kind(),
            ErrorKind::WrongEnvironment
        );
        assert_eq!(
            store.lock(&binding, LOCK_WAIT).unwrap_err().kind(),
            ErrorKind::WrongEnvironment
        );
    }
    assert!(here.ops().is_empty());
    assert!(files_under(&here.home).unwrap().is_empty());
}

#[test]
fn the_bridge_refuses_a_distro_or_guid_windows_does_not_know() {
    let dir = tempfile::tempdir().unwrap();
    // The distro is renamed on the Windows side.
    let renamed = FakeWsl {
        registered_distro: "Ubuntu-24.04".into(),
        ..fake(dir.path())
    };
    let store = renamed.store();
    let binding = renamed.binding("default");
    assert_eq!(
        store.get(&binding, Timing::Bounded).unwrap_err().kind(),
        ErrorKind::WrongEnvironment
    );
    assert_eq!(
        store.identify().unwrap_err().kind(),
        ErrorKind::WrongEnvironment
    );

    // The distro was unregistered and imported again under the same name.
    let reimported = fake(dir.path());
    let old_binding = reimported.binding("default");
    let reimported = FakeWsl {
        guid: "7d4b5e6f-0a1b-4c2d-8e3f-405162738495".into(),
        ..reimported
    };
    let store = reimported.store();
    let err = store.get(&old_binding, Timing::Bounded).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WrongEnvironment);
    assert!(err.detail().contains("sign in here"), "{err}");
    assert_eq!(
        store.identify().unwrap().as_str(),
        "7d4b5e6f-0a1b-4c2d-8e3f-405162738495"
    );
}

#[test]
fn identify_and_doctor() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store = f.store();
    assert_eq!(store.identify().unwrap().as_str(), f.guid);

    let doctor = store.doctor("demo-cli");
    assert!(doctor.inside_guarantee);
    assert_eq!(doctor.powershell.as_deref(), Some(Path::new(HELPER)));
    assert!(doctor.lock_dir.unwrap().starts_with(&f.home));
    let probe = doctor.probe.unwrap();
    assert!(probe.posix_rename && probe.posix_delete && probe.root_flush);

    let no_flush = fake(dir.path()).with_faults("no-root-flush").store();
    assert!(!no_flush.doctor("demo-cli").probe.unwrap().root_flush);

    let bad = store.doctor("../escape");
    assert_eq!(bad.lock_dir.unwrap_err().kind(), ErrorKind::Corrupt);
    assert_eq!(bad.probe.unwrap_err().kind(), ErrorKind::Corrupt);
    assert_eq!(f.ops(), ["identify", "probe", "probe"]);
}

#[test]
fn a_missing_powershell_is_a_launch_error() {
    let dir = tempfile::tempdir().unwrap();
    let f = FakeWsl::new(dir.path().join("no-such-powershell.exe"), dir.path());
    let err = f
        .store()
        .get(&f.binding("default"), Timing::Bounded)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BridgeLaunch);
    assert!(err.detail().contains("not found"), "{err}");
}

#[test]
fn bridge_error_statuses_keep_their_kind() {
    let dir = tempfile::tempdir().unwrap();
    for (token, kind) in [
        ("unavailable", ErrorKind::Unavailable),
        ("locked", ErrorKind::Locked),
        ("access-denied", ErrorKind::AccessDenied),
        ("io", ErrorKind::Io),
        ("corrupt", ErrorKind::Corrupt),
        ("too-large", ErrorKind::TooLarge),
        ("busy", ErrorKind::Busy),
        ("wrong-environment", ErrorKind::WrongEnvironment),
    ] {
        let f = fake(dir.path()).with_faults(&format!("error:{token}"));
        let store = f.store();
        let binding = f.binding("default");
        assert_eq!(
            store.get(&binding, Timing::Bounded).unwrap_err().kind(),
            kind,
            "{token}"
        );
        let mut guard = store.lock(&binding, LOCK_WAIT).unwrap();
        assert_eq!(
            store.set(&mut guard, b"s").unwrap_err().kind(),
            kind,
            "{token}"
        );
        assert_eq!(
            store.delete(&mut guard).unwrap_err().kind(),
            kind,
            "{token}"
        );
    }
}

#[test]
fn an_envelope_sealed_for_another_binding_is_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"secret");
    let f = fake(dir.path()).with_faults("foreign-envelope");
    let err = f
        .store()
        .get(&f.binding("default"), Timing::Bounded)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Corrupt);
}

#[test]
fn failures_before_the_handshake_are_launch_errors() {
    within(Duration::from_secs(30), || {
        let dir = tempfile::tempdir().unwrap();
        for faults in [
            "exit-before-handshake",
            "bad-handshake",
            "hang-before-handshake",
        ] {
            let f = quick(dir.path(), faults);
            let store = f.store();
            let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
            let err = store.set(&mut guard, b"s").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::BridgeLaunch, "{faults}: {err}");
            assert!(f.ops().is_empty(), "{faults}");
        }
        assert_eq!(stored_secret(dir.path()), None);
    });
}

#[test]
fn bridge_stderr_is_reported_as_a_bounded_tail() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path()).with_faults("exit-before-handshake");
    let err = f
        .store()
        .get(&f.binding("default"), Timing::Bounded)
        .unwrap_err();
    assert!(err.detail().contains("ParseException"), "{err}");

    // 64 KiB on stderr neither blocks the exchange nor floods the message.
    let f = fake(dir.path()).with_faults("stderr-noise,exit-before-handshake");
    let err = f
        .store()
        .get(&f.binding("default"), Timing::Bounded)
        .unwrap_err();
    assert!(err.detail().contains("ParseException"), "{err}");
    assert!(err.detail().len() < 4096, "{} bytes", err.detail().len());

    let f = fake(dir.path()).with_faults("stderr-noise");
    let store = f.store();
    store
        .set(
            &mut store.lock(&f.binding("default"), LOCK_WAIT).unwrap(),
            b"ok",
        )
        .unwrap();
}

#[test]
fn a_request_the_bridge_never_received_whole_changed_nothing() {
    within(Duration::from_secs(30), || {
        let dir = tempfile::tempdir().unwrap();
        // A secret at the limit makes the frame larger than any pipe buffer, so
        // the bridge stops reading with most of the request undelivered.
        let big = vec![b'y'; SECRET_MAX];
        for faults in ["exit-during-request", "stall-request"] {
            let f = quick(dir.path(), faults);
            let store = f.store();
            let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
            let err = store.set(&mut guard, &big).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Bridge, "{faults}: {err}");
            assert!(
                err.detail().contains("nothing was changed"),
                "{faults}: {err}"
            );
            assert!(err.kind().is_retryable(), "{faults}");
        }
        assert_eq!(stored_secret(dir.path()), None);
    });
}

/// Run in a child process by the test below; does nothing on its own.
#[test]
fn sigpipe_child() {
    if std::env::var_os("DPAPI_STORE_SIGPIPE_CHILD").is_none() {
        return;
    }
    // A host that restores the default disposition, as many CLIs do so
    // that `| head` ends them quietly.
    // SAFETY: setting a signal disposition to its default is always sound.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    let dir = tempfile::tempdir().unwrap();
    let f = quick(dir.path(), "exit-during-request");
    let store = f.store();
    let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
    let err = store.set(&mut guard, &vec![b'y'; SECRET_MAX]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Bridge, "{err}");
    // A SIGPIPE the host already holds blocked and pending is its own: the
    // call must leave it pending.
    // SAFETY: valid sets; the mask and the raised signal are this thread's.
    unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGPIPE);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        libc::raise(libc::SIGPIPE);
    }
    let err = store.set(&mut guard, &vec![b'y'; SECRET_MAX]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Bridge, "{err}");
    // SAFETY: sigpending fills a set owned here.
    let pending = unsafe {
        let mut set = std::mem::zeroed();
        libc::sigpending(&mut set);
        libc::sigismember(&set, libc::SIGPIPE) == 1
    };
    assert!(pending, "the host's pending SIGPIPE was taken");
    println!("sigpipe-child-survived");
}

#[test]
fn a_bridge_that_stops_reading_does_not_kill_the_host() {
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sigpipe_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("DPAPI_STORE_SIGPIPE_CHILD", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("sigpipe-child-survived"),
        "child ended with {:?}\n{stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Run in a child process by the test below; does nothing on its own.
#[test]
fn orphan_child() {
    let Some(root) = std::env::var_os("DPAPI_STORE_ORPHAN_CHILD") else {
        return;
    };
    let f = quick(Path::new(&root), "set=slow-apply:1500");
    let store = f.store();
    let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
    let err = store.set(&mut guard, b"late").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::OutcomeUnknown, "{err}");
    // A short-lived CLI exits as soon as it has reported the error.
    println!("orphan-child-exiting");
    std::process::exit(0);
}

#[test]
fn a_timed_out_bridge_is_stopped_before_the_caller_can_exit() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"before");
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "orphan_child", "--nocapture", "--test-threads=1"])
        .env("DPAPI_STORE_ORPHAN_CHILD", dir.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("orphan-child-exiting"),
        "child ended with {:?}\n{stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    // An orphaned bridge would apply the write 1.5 s after reading it.
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(stored_secret(dir.path()).as_deref(), Some(&b"before"[..]));
}

/// Run in a child process by the tests below, which kill it mid-set; does
/// nothing on its own.
#[test]
fn killed_child() {
    let Some(root) = std::env::var_os("DPAPI_STORE_KILLED_CHILD") else {
        return;
    };
    let faults = std::env::var("DPAPI_STORE_KILLED_FAULTS").unwrap();
    let f = fake(Path::new(&root)).with_faults(&faults);
    let store = f.store();
    let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
    let _ = store.set(&mut guard, b"late");
    panic!("the test kills this process during the set");
}

/// Starts `killed_child` setting "late" over "before" in `root` with
/// `faults`, waits until `reached` holds for the fake, then kills it with
/// SIGKILL, so it cannot stop its bridge.
fn kill_a_set(root: &Path, faults: &str, reached: fn(&FakeWsl) -> bool) -> FakeWsl {
    seed(root, b"before");
    let f = fake(root);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "killed_child", "--nocapture", "--test-threads=1"])
        .env("DPAPI_STORE_KILLED_CHILD", root)
        .env("DPAPI_STORE_KILLED_FAULTS", faults)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !reached(&f) {
        assert!(
            Instant::now() < deadline,
            "{faults}: the set never got there"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    f
}

/// After [`kill_a_set`], a delete from this process must be the last word.
fn a_later_delete_survives_a_killed_set(faults: &'static str, reached: fn(&FakeWsl) -> bool) {
    within(Duration::from_secs(30), move || {
        let dir = tempfile::tempdir().unwrap();
        let f = kill_a_set(dir.path(), faults, reached);
        let store = f.store();
        let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
        assert_eq!(
            store.delete(&mut guard).unwrap(),
            Removal::Deleted,
            "{faults}"
        );
        drop(guard);
        // Both faults delay the orphan by 1.5 s; give it time to land.
        std::thread::sleep(Duration::from_millis(2500));
        assert_eq!(stored_secret(dir.path()), None, "{faults}");
    });
}

#[test]
fn a_set_killed_before_its_commit_cannot_undo_a_later_delete() {
    // The bridge has the request but not the secret; the commit never comes.
    a_later_delete_survives_a_killed_set("set=slow-lock:1500", |f| {
        f.ops().iter().filter(|op| *op == "set").count() == 2
    });
}

#[test]
fn a_set_killed_after_its_commit_lands_before_a_later_delete() {
    // The orphaned bridge holds the Windows lock until its write is done,
    // so the delete waits for it and comes last.
    a_later_delete_survives_a_killed_set("set=slow-apply:1500", |f| {
        f.commits().iter().filter(|op| *op == "set").count() == 2
    });
}

#[test]
fn a_refresh_after_a_killed_save_reads_the_saved_bundle_instead_of_exchanging_again() {
    // A refresher killed after committing its new bundle frees the entry
    // guard while its orphaned bridge is still saving. The next refresher's
    // read under the guard waits for that save, so it never sends the
    // rotated-away refresh token to the provider a second time.
    within(Duration::from_secs(30), || {
        let dir = tempfile::tempdir().unwrap();
        let f = kill_a_set(dir.path(), "set=slow-apply:1500", |f| {
            f.commits().iter().filter(|op| *op == "set").count() == 2
        });
        let store = f.store();
        let mut exchanged = false;
        let refresh = store
            .refresh(
                &f.binding("default"),
                &RefreshPolicy::default(),
                |bundle| bundle != b"before",
                |_| {
                    exchanged = true;
                    Ok::<_, String>(b"again".to_vec())
                },
            )
            .unwrap();
        assert!(!exchanged, "the old bundle was exchanged again");
        assert_eq!(&refresh.secret[..], b"late");
        assert!(!refresh.refreshed);
        assert_eq!(f.ops(), ["set", "set", "get", "get_locked"]);
    });
}

#[test]
fn a_mutation_refused_before_its_commit_changed_nothing() {
    // The request carries no secret: until the bridge says it is ready and
    // takes the commit, a failure leaves the entry as it was, so the call is
    // retryable.
    within(Duration::from_secs(60), || {
        for faults in [
            "exit-during-request",
            "exit-after-request",
            "hang-after-request",
            "oversized-response",
            "exit-during-commit",
        ] {
            let dir = tempfile::tempdir().unwrap();
            seed(dir.path(), b"before");
            let f = quick(dir.path(), faults);
            let store = f.store();
            let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
            // At the limit the commit is larger than any pipe buffer, so a
            // bridge that stops reading it leaves most of it undelivered.
            let err = store.set(&mut guard, &[b'm'; SECRET_MAX]).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Bridge, "{faults}: {err}");
            assert!(err.kind().is_retryable(), "{faults}");
            assert!(
                err.detail().contains("nothing was changed"),
                "{faults}: {err}"
            );
            // A delete's commit is small enough for the pipe to take whole
            // (outcome unknown), so it is refused here only before ready.
            if faults != "exit-during-commit" {
                let err = store.delete(&mut guard).unwrap_err();
                assert_eq!(err.kind(), ErrorKind::Bridge, "{faults}: {err}");
                assert!(
                    err.detail().contains("nothing was changed"),
                    "{faults}: {err}"
                );
            }
            drop(guard);
            assert_eq!(
                stored_secret(dir.path()).as_deref(),
                Some(&b"before"[..]),
                "{faults}"
            );
            // Only the seed committed.
            assert_eq!(f.commits(), ["set"], "{faults}");
        }
    });
}

#[test]
fn a_reader_under_the_guard_waits_out_an_orphaned_save() {
    // The orphan holds the Windows lock for 4 s, about 3 s past this
    // read's start: longer than the fake's 2 s plain lock wait, shorter
    // than its 5 s mutation lock wait. While it applies a committed save, `get_locked` waits for it, where a
    // plain `get` returns the entry from before it.
    within(Duration::from_secs(30), || {
        let dir = tempfile::tempdir().unwrap();
        let mut f = kill_a_set(dir.path(), "set=slow-apply:4000", |f| {
            f.commits().iter().filter(|op| *op == "set").count() == 2
        });
        // Timers well past the orphan's hold, so only the lock wait can
        // end the read early.
        f.handshake = Duration::from_secs(10);
        f.response = Duration::from_secs(10);
        let store = f.store();
        let guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
        let (before, _) = found(store.get(&f.binding("default"), Timing::Bounded).unwrap());
        assert_eq!(before, b"before");
        let (late, _) = found(store.get_locked(&guard, Timing::Bounded).unwrap());
        assert_eq!(late, b"late");
    });
}

#[test]
fn a_commit_the_bridge_did_not_apply_changed_nothing() {
    // The pipe took the commit whole, but the bridge's exit code says it
    // timed out reading it or found it malformed: nothing was applied, so
    // the call is retryable. The fake exits 300 ms after `ready`; the
    // default response window leaves that exit a wide margin on a loaded
    // host, where the short one of `quick` can expire first.
    for faults in ["commit-timeout", "commit-malformed"] {
        let dir = tempfile::tempdir().unwrap();
        let seeded = seed(dir.path(), b"before");
        let f = fake(dir.path()).with_faults(faults);
        let store = f.store();
        let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
        let errors = [
            store.set(&mut guard, b"small").unwrap_err(),
            store
                .set_if(
                    &mut guard,
                    Expected::Version(seeded),
                    b"small",
                    Timing::Bounded,
                )
                .unwrap_err(),
            store.delete(&mut guard).unwrap_err(),
        ];
        for err in errors {
            assert_eq!(err.kind(), ErrorKind::Bridge, "{faults}: {err}");
            assert!(err.kind().is_retryable(), "{faults}");
            assert!(
                err.detail().contains("nothing was changed"),
                "{faults}: {err}"
            );
        }
        drop(guard);
        assert_eq!(
            stored_secret(dir.path()).as_deref(),
            Some(&b"before"[..]),
            "{faults}"
        );
        assert_eq!(f.commits(), ["set"], "{faults}");
    }
}

#[test]
fn a_commit_the_pipe_took_whole_is_outcome_unknown_even_if_unread() {
    // The pipe accepts a commit at once: from this side a bridge that died
    // before reading it looks like one that applied it and crashed.
    let dir = tempfile::tempdir().unwrap();
    let f = quick(dir.path(), "exit-after-ready");
    let store = f.store();
    let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
    let err = store.set(&mut guard, b"small").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::OutcomeUnknown, "{err}");
    assert!(f.commits().is_empty(), "{:?}", f.commits());
}

#[test]
fn a_mutation_delivered_but_unanswered_is_outcome_unknown() {
    within(Duration::from_secs(60), || {
        for faults in [
            "exit-after-commit",
            "hang-after-commit",
            "apply-then-exit",
            "garbage-response",
            "trailing-response",
            "slow-response:2000",
        ] {
            // Each operation gets a store in which it reaches its commit:
            // an empty one for set and set_if, a seeded one for delete.
            let attempt = |seeded: bool, op: &dyn Fn(&Store, &mut EntryGuard) -> Error| {
                let dir = tempfile::tempdir().unwrap();
                if seeded {
                    seed(dir.path(), b"before");
                }
                let f = quick(dir.path(), faults);
                let store = f.store();
                let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
                let err = op(&store, &mut guard);
                assert_eq!(err.kind(), ErrorKind::OutcomeUnknown, "{faults}: {err}");
                assert!(!err.kind().is_retryable(), "{faults}");
            };
            attempt(false, &|store, guard| {
                store.set(guard, b"maybe").unwrap_err()
            });
            attempt(false, &|store, guard| {
                store
                    .set_if(guard, Expected::Absent, b"maybe", Timing::Bounded)
                    .unwrap_err()
            });
            attempt(true, &|store, guard| store.delete(guard).unwrap_err());
        }
    });
}

#[test]
fn outcome_unknown_covers_writes_that_did_land() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path()).with_faults("apply-then-exit");
    let store = f.store();
    let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
    assert_eq!(
        store.set(&mut guard, b"landed").unwrap_err().kind(),
        ErrorKind::OutcomeUnknown
    );
    drop(guard);
    assert_eq!(stored_secret(dir.path()).unwrap(), b"landed");
}

#[test]
fn a_bridge_that_exits_is_seen_while_a_descendant_holds_its_pipes() {
    within(Duration::from_secs(30), || {
        let dir = tempfile::tempdir().unwrap();
        // A matching version takes the set_if below past ready to its
        // commit, so the bridge exits after applying it.
        let version = seed(dir.path(), b"s");
        // Patient calls wait without limit while the bridge runs, so only
        // the bridge's exit (plus its grace for output in transit) can end
        // these; the descendant outlives them.
        // The lower bound proves the descendant held the pipes: without it
        // the exit would close them at once.
        let ended_by_exit = |start: Instant| {
            let took = start.elapsed();
            assert!(
                took >= Duration::from_millis(1800) && took < Duration::from_secs(4),
                "{took:?}"
            );
        };
        let f = quick(dir.path(), "orphan-pipes:10000,apply-then-exit");
        let store = f.store();
        let start = Instant::now();
        let err = store
            .get(&f.binding("default"), Timing::Patient)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Bridge, "{err}");
        assert!(err.detail().contains("the bridge exited"), "{err}");
        ended_by_exit(start);
        let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
        let start = Instant::now();
        let err = store
            .set_if(
                &mut guard,
                Expected::Version(version),
                b"x",
                Timing::Patient,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::OutcomeUnknown, "{err}");
        ended_by_exit(start);
        drop(guard);

        // A complete answer is returned as it arrives: neither the open
        // pipes nor the exit grace are waited for.
        let f = quick(dir.path(), "orphan-pipes:10000");
        let start = Instant::now();
        assert_eq!(
            found(
                f.store()
                    .get(&f.binding("default"), Timing::Patient)
                    .unwrap()
            )
            .0,
            b"x"
        );
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
    });
}

#[test]
fn an_answer_in_transit_when_the_bridge_exits_is_still_read() {
    within(Duration::from_secs(30), || {
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), b"relayed");
        let f = quick(dir.path(), "relayed-response:600");
        assert_eq!(
            found(
                f.store()
                    .get(&f.binding("default"), Timing::Patient)
                    .unwrap()
            )
            .0,
            b"relayed"
        );
    });
}

#[test]
fn a_flood_on_stderr_does_not_keep_a_call_past_its_timer() {
    within(Duration::from_secs(20), || {
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), b"s");
        let f = quick(dir.path(), "stderr-flood");
        let start = Instant::now();
        let err = f
            .store()
            .get(&f.binding("default"), Timing::Bounded)
            .unwrap_err();
        assert!(err.detail().contains("the bridge timed out"), "{err}");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
    });
}

#[test]
fn a_read_that_fails_after_delivery_is_a_plain_bridge_error() {
    within(Duration::from_secs(30), || {
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), b"s");
        for (faults, detail) in [
            ("exit-after-request", "the bridge exited"),
            ("hang-after-request", "the bridge timed out"),
            ("garbage-response", "malformed bridge output"),
            ("trailing-response", "bytes after the response frame"),
            ("oversized-response", "response frame over the limit"),
        ] {
            let f = quick(dir.path(), faults);
            let err = f
                .store()
                .get(&f.binding("default"), Timing::Bounded)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Bridge, "{faults}: {err}");
            assert!(err.detail().contains(detail), "{faults}: {err}");
            assert!(err.kind().is_retryable(), "{faults}");
        }
    });
}

#[test]
fn a_failed_call_kills_its_bridge() {
    within(Duration::from_secs(30), || {
        assert!(
            alive(std::process::id()),
            "the liveness check sees a live process"
        );
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), b"s");
        let f = quick(dir.path(), "hang-after-request,record-pid");
        let err = f
            .store()
            .get(&f.binding("default"), Timing::Bounded)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Bridge, "{err}");
        let pids = f.bridge_pids();
        assert_eq!(pids.len(), 1, "{pids:?}");
        let deadline = Instant::now() + Duration::from_secs(5);
        while alive(pids[0]) {
            assert!(
                Instant::now() < deadline,
                "bridge {} still running",
                pids[0]
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    });
}

#[test]
fn a_call_unwound_by_a_panicking_warning_sink_kills_its_bridge() {
    within(Duration::from_secs(30), || {
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), b"s");
        let sink: dpapi_store::WarnSink = Arc::new(|m: &str| panic!("sink: {m}"));
        let f = FakeWsl {
            warn: Some(sink),
            ..quick(dir.path(), "hang-after-request,record-pid")
        };
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            f.store().get(&f.binding("default"), Timing::Patient)
        }));
        assert!(unwound.is_err(), "the sink's panic unwinds the call");
        let pids = f.bridge_pids();
        assert_eq!(pids.len(), 1, "{pids:?}");
        assert!(alive(std::process::id()), "the liveness check works");
        let deadline = Instant::now() + Duration::from_secs(5);
        while alive(pids[0]) {
            assert!(
                Instant::now() < deadline,
                "bridge {} still running",
                pids[0]
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    });
}

#[test]
fn a_bridge_still_working_after_success_is_left_to_finish() {
    within(Duration::from_secs(30), || {
        let dir = tempfile::tempdir().unwrap();
        let f = fake(dir.path()).with_faults("linger:300");
        let store = f.store();
        let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
        store.set(&mut guard, b"s").unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while !f.lingered() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(f.lingered(), "the bridge was stopped before it finished");
    });
}

#[test]
fn a_bridge_lingering_after_success_is_killed() {
    within(Duration::from_secs(30), || {
        let dir = tempfile::tempdir().unwrap();
        let mut f = fake(dir.path()).with_faults("linger:600000,record-pid");
        f.linger = Duration::from_millis(300);
        let store = f.store();
        let mut guard = store.lock(&f.binding("default"), LOCK_WAIT).unwrap();
        store.set(&mut guard, b"s").unwrap();
        let pids = f.bridge_pids();
        assert_eq!(pids.len(), 1, "{pids:?}");
        assert!(alive(std::process::id()), "the liveness check works");
        let until = Instant::now() + Duration::from_secs(5);
        while alive(pids[0]) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(!alive(pids[0]), "the lingering bridge is still running");
        assert!(!f.lingered());
    });
}

#[test]
fn patient_calls_outlast_both_timers_and_warn() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), b"slow");
    let (seen, sink) = warnings();
    let f = FakeWsl {
        warn: Some(sink),
        ..quick(dir.path(), "slow-handshake:900,slow-response:900")
    };
    let store = f.store();
    let binding = f.binding("default");
    assert_eq!(
        found(store.get(&binding, Timing::Patient).unwrap()).0,
        b"slow"
    );
    let seen = seen.lock().unwrap().clone();
    assert!(seen.iter().any(|w| w.contains("handshake")), "{seen:?}");
    assert!(seen.iter().any(|w| w.contains("response")), "{seen:?}");

    // The same bridge under Bounded gives up at the handshake timer.
    let start = Instant::now();
    assert_eq!(
        store.get(&binding, Timing::Bounded).unwrap_err().kind(),
        ErrorKind::BridgeLaunch
    );
    assert!(
        start.elapsed() < Duration::from_millis(850),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn bounded_calls_end_at_the_timer() {
    within(Duration::from_secs(30), || {
        let dir = tempfile::tempdir().unwrap();
        let f = quick(dir.path(), "hang-before-handshake");
        let start = Instant::now();
        let err = f
            .store()
            .get(&f.binding("default"), Timing::Bounded)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BridgeLaunch);
        assert!(err.detail().contains("timed out"), "{err}");
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(400) && took < Duration::from_secs(3),
            "{took:?}"
        );
    });
}

#[test]
fn no_plaintext_canary_leaves_the_process_except_to_the_bridge() {
    let canary = b"CANARY-7f3a9c2e-secret-token-value";
    let dir = tempfile::tempdir().unwrap();
    let (seen, sink) = warnings();
    let f = FakeWsl {
        warn: Some(sink),
        ..fake(dir.path())
    };
    let store = f.store();
    let binding = f.binding("default");
    let mut guard = store.lock(&binding, LOCK_WAIT).unwrap();
    let version = store.set(&mut guard, canary).unwrap();
    let lookup = store.get(&binding, Timing::Bounded).unwrap();
    assert_eq!(found(lookup.clone()).0, canary);

    let mut texts = vec![
        format!("{lookup:?}"),
        format!("{guard:?}"),
        version.to_hex(),
    ];
    drop(guard);
    for faults in ["exit-during-request", "garbage-response", "error:corrupt"] {
        let f = quick(dir.path(), faults);
        let store = f.store();
        let mut guard = store.lock(&binding, LOCK_WAIT).unwrap();
        let err = store.set(&mut guard, canary).unwrap_err();
        texts.push(format!("{err}"));
        texts.push(format!("{err:?}"));
    }
    texts.extend(seen.lock().unwrap().iter().cloned());
    for text in &texts {
        assert_eq!(
            canary_encodings(text.as_bytes(), canary),
            Vec::<&str>::new(),
            "{text}"
        );
    }
    // Lock files, the bridge log and the (masked) store hold no plaintext.
    for file in files_under(dir.path()).unwrap() {
        let bytes = std::fs::read(&file).unwrap();
        assert_eq!(
            canary_encodings(&bytes, canary),
            Vec::<&str>::new(),
            "{}",
            file.display()
        );
    }
}

#[test]
fn a_store_is_usable_from_several_threads() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store: Arc<Store> = Arc::new(f.store());
    let handles: Vec<_> = (0..4)
        .map(|i| {
            let store = Arc::clone(&store);
            let binding = f.binding(&format!("p{i}"));
            std::thread::spawn(move || {
                let mut guard = store.lock(&binding, LOCK_WAIT).unwrap();
                store.set(&mut guard, format!("s{i}").as_bytes()).unwrap();
                found(store.get(&binding, Timing::Bounded).unwrap()).0
            })
        })
        .collect();
    for (i, h) in handles.into_iter().enumerate() {
        assert_eq!(h.join().unwrap(), format!("s{i}").as_bytes());
    }
}
