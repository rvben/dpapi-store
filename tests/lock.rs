//! The entry lock across processes and at each step of acquisition.
#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use dpapi_store::test_support::{FakeWsl, HookPoint, binding_hex};
use dpapi_store::{Binding, ErrorKind, Store};

const HELPER: &str = env!("CARGO_BIN_EXE_dpapi-store-test-helper");

fn fake(root: &Path) -> FakeWsl {
    FakeWsl::new(HELPER, root)
}

fn lock_dir(f: &FakeWsl) -> PathBuf {
    f.home.join(".local/state/dpapi-store/locks/demo-cli")
}

fn lock_path(f: &FakeWsl, binding: &Binding) -> PathBuf {
    lock_dir(f).join(format!("{}.lock", binding.entry_id()))
}

/// A process holding `binding`'s lock until it is released.
struct Holder(Child);

impl Holder {
    fn start(home: &Path, binding: &Binding) -> Self {
        let mut child = Command::new(HELPER)
            .arg("hold-lock")
            .arg(home)
            .arg(binding_hex(binding))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "locked\n");
        Self(child)
    }

    /// Closes stdin, so the holder drops its guard and exits.
    fn release(mut self) {
        drop(self.0.stdin.take());
        assert!(self.0.wait().unwrap().success());
    }

    fn kill(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

/// Times out locking `binding`, with a message containing `why`.
fn timed_out(store: &Store, binding: &Binding, wait: Duration, why: &str) -> Duration {
    let start = Instant::now();
    let err = store.lock(binding, wait).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::LockTimeout, "{err}");
    assert!(err.detail().contains(why), "{err}");
    start.elapsed()
}

const HELD: &str = "another caller holds";
const SLOW_IO: &str = "not opened and locked in time";

#[test]
fn lock_files_are_private_and_under_the_home() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store = f.store();
    let binding = f.binding("default");
    let _guard = store.lock(&binding, Duration::from_secs(5)).unwrap();
    let file = lock_path(&f, &binding);
    assert!(file.is_file(), "{}", file.display());
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o077,
        0
    );
    for level in [
        "dpapi-store",
        "dpapi-store/locks",
        "dpapi-store/locks/demo-cli",
    ] {
        let path = f.home.join(".local/state").join(level);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o700,
            "{level}"
        );
    }
    assert_eq!(store.doctor("demo-cli").lock_dir.unwrap(), lock_dir(&f));
}

#[test]
fn an_open_or_redirected_lock_directory_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store = f.store();
    let binding = f.binding("default");
    let state = f.home.join(".local/state");
    std::fs::create_dir_all(&state).unwrap();

    let crate_dir = state.join("dpapi-store");
    std::fs::create_dir(&crate_dir).unwrap();
    std::fs::set_permissions(&crate_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let err = store.lock(&binding, Duration::from_secs(5)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Io);
    assert!(
        err.detail().contains("no group or other permissions"),
        "{err}"
    );

    std::fs::remove_dir(&crate_dir).unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&elsewhere, &crate_dir).unwrap();
    assert_eq!(
        store
            .lock(&binding, Duration::from_secs(5))
            .unwrap_err()
            .kind(),
        ErrorKind::Io
    );
    assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());
}

#[test]
fn another_process_holds_the_lock_until_it_lets_go() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store = f.store();
    let binding = f.binding("default");
    let holder = Holder::start(&f.home, &binding);

    let took = timed_out(&store, &binding, Duration::from_millis(300), HELD);
    assert!(
        took >= Duration::from_millis(300) && took < Duration::from_secs(2),
        "{took:?}"
    );
    // Another entry of the same tool is not blocked.
    store
        .lock(&f.binding("other"), Duration::from_millis(300))
        .unwrap();

    holder.release();
    store.lock(&binding, Duration::from_millis(300)).unwrap();
}

#[test]
fn a_waiter_gets_the_lock_when_the_holder_releases_it() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store = f.store();
    let binding = f.binding("default");
    let holder = Holder::start(&f.home, &binding);
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        holder.release();
    });
    let start = Instant::now();
    let guard = store.lock(&binding, Duration::from_secs(5)).unwrap();
    assert!(
        start.elapsed() >= Duration::from_millis(250),
        "{:?}",
        start.elapsed()
    );
    releaser.join().unwrap();
    drop(guard);
}

#[test]
fn a_killed_holder_leaves_the_lock_free() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store = f.store();
    let binding = f.binding("default");
    Holder::start(&f.home, &binding).kill();
    store.lock(&binding, Duration::from_millis(500)).unwrap();
}

#[test]
fn a_guard_excludes_other_callers_in_the_same_process() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store = f.store();
    let binding = f.binding("default");
    let guard = store.lock(&binding, Duration::from_secs(1)).unwrap();
    timed_out(&store, &binding, Duration::from_millis(200), HELD);
    drop(guard);
    store.lock(&binding, Duration::from_millis(200)).unwrap();
}

/// A hook that sleeps `pause` the first time it sees `at`, and reports every
/// point it sees.
fn pausing_hook(
    at: HookPoint,
    pause: Duration,
) -> (
    Arc<dyn Fn(HookPoint) + Send + Sync>,
    mpsc::Receiver<HookPoint>,
) {
    let (tx, rx) = mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    let armed = AtomicBool::new(true);
    let hook = Arc::new(move |point: HookPoint| {
        let _ = tx.lock().unwrap().send(point);
        if point == at && armed.swap(false, Ordering::SeqCst) {
            std::thread::sleep(pause);
        }
    });
    (hook, rx)
}

#[test]
fn a_hung_open_does_not_hold_the_caller_past_its_wait() {
    let dir = tempfile::tempdir().unwrap();
    let (hook, _rx) = pausing_hook(HookPoint::BeforeOpen, Duration::from_secs(2));
    let f = FakeWsl {
        hook: Some(hook),
        ..fake(dir.path())
    };
    let store = f.store();
    let binding = f.binding("default");
    let took = timed_out(&store, &binding, Duration::from_millis(300), SLOW_IO);
    assert!(took < Duration::from_secs(1), "{took:?}");
    // The worker resumes, finds itself abandoned and keeps nothing: once it
    // has had time to finish, the lock is free.
    std::thread::sleep(Duration::from_millis(2200));
    store.lock(&binding, Duration::from_millis(300)).unwrap();
}

#[test]
fn a_zero_wait_is_no_try_lock_and_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store = f.store();
    let binding = f.binding("default");
    // The lock file is opened on a worker the caller does not wait for, so
    // even a free entry is not locked within no wait at all.
    timed_out(&store, &binding, Duration::ZERO, SLOW_IO);
    store.lock(&binding, Duration::from_secs(2)).unwrap();
}

#[test]
fn a_handle_ready_after_the_deadline_is_closed_on_a_cleanup_thread() {
    let dir = tempfile::tempdir().unwrap();
    let (hook, rx) = pausing_hook(HookPoint::BeforeClaim, Duration::from_millis(600));
    let f = FakeWsl {
        hook: Some(hook),
        ..fake(dir.path())
    };
    let store = f.store();
    let binding = f.binding("default");
    timed_out(&store, &binding, Duration::from_millis(300), SLOW_IO);
    let seen: Vec<HookPoint> = rx.try_iter().collect();
    assert!(
        seen.contains(&HookPoint::CleanupClose) || {
            rx.recv_timeout(Duration::from_secs(2)) == Ok(HookPoint::CleanupClose)
        }
    );
    store.lock(&binding, Duration::from_secs(2)).unwrap();
}

#[test]
fn a_stalled_identity_read_holds_no_lock() {
    let dir = tempfile::tempdir().unwrap();
    let (hook, _rx) = pausing_hook(HookPoint::BeforeIdentity, Duration::from_secs(3));
    let f = FakeWsl {
        hook: Some(hook),
        ..fake(dir.path())
    };
    let store = f.store();
    let binding = f.binding("default");
    timed_out(&store, &binding, Duration::from_millis(300), SLOW_IO);
    // The first worker is still stalled; the file lock must be free
    // meanwhile, for another process (this one waits for its own worker).
    let started = std::time::Instant::now();
    Holder::start(&f.home, &binding).release();
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn abandonment_at_the_try_lock_and_recheck_keeps_no_handle() {
    for at in [HookPoint::BeforeTryLock, HookPoint::BeforeRecheck] {
        let dir = tempfile::tempdir().unwrap();
        let (hook, _rx) = pausing_hook(at, Duration::from_millis(600));
        let f = FakeWsl {
            hook: Some(hook),
            ..fake(dir.path())
        };
        let store = f.store();
        let binding = f.binding("default");
        timed_out(&store, &binding, Duration::from_millis(300), SLOW_IO);
        std::thread::sleep(Duration::from_millis(700));
        store
            .lock(&binding, Duration::from_millis(500))
            .unwrap_or_else(|e| panic!("{at:?}: {e}"));
    }
}

#[test]
fn a_lock_file_replaced_before_the_recheck_is_locked_afresh() {
    let dir = tempfile::tempdir().unwrap();
    let opens = Arc::new(AtomicUsize::new(0));
    let replaced = Arc::new(AtomicBool::new(false));
    let probe = fake(dir.path());
    let path = lock_path(&probe, &probe.binding("default"));
    let hook = {
        let (opens, replaced, path) = (Arc::clone(&opens), Arc::clone(&replaced), path.clone());
        Arc::new(move |point: HookPoint| match point {
            HookPoint::BeforeOpen => {
                opens.fetch_add(1, Ordering::SeqCst);
            }
            HookPoint::BeforeRecheck if !replaced.swap(true, Ordering::SeqCst) => {
                // Another process removed the (unlocked-looking) file and a
                // third created a new one: the locked handle is now stale.
                std::fs::remove_file(&path).unwrap();
                std::fs::write(&path, b"").unwrap();
            }
            _ => {}
        })
    };
    let f = FakeWsl {
        hook: Some(hook),
        ..fake(dir.path())
    };
    let store = f.store();
    let binding = f.binding("default");
    let _guard = store.lock(&binding, Duration::from_secs(5)).unwrap();
    assert_eq!(opens.load(Ordering::SeqCst), 2);
    // The guard holds the file now at the path: another process cannot take it.
    let mut child = Command::new(HELPER)
        .arg("hold-lock")
        .arg(&f.home)
        .arg(binding_hex(&binding))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let mut line = String::new();
    // The holder is still waiting: nothing printed yet. Kill it.
    assert!(child.try_wait().unwrap().is_none());
    child.kill().unwrap();
    child.wait().unwrap();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "");
}

#[test]
fn retrying_after_timeouts_waits_for_the_stalled_worker_instead_of_adding_one() {
    let dir = tempfile::tempdir().unwrap();
    let opens = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let hook = {
        let (opens, gate) = (Arc::clone(&opens), Arc::clone(&gate));
        Arc::new(move |point: HookPoint| {
            if point == HookPoint::BeforeOpen && opens.fetch_add(1, Ordering::SeqCst) == 0 {
                let mut open = gate.0.lock().unwrap();
                while !*open {
                    open = gate.1.wait(open).unwrap();
                }
            }
        })
    };
    let f = FakeWsl {
        hook: Some(hook),
        ..fake(dir.path())
    };
    let store = f.store();
    let binding = f.binding("default");
    let first = store
        .lock(&binding, Duration::from_millis(100))
        .unwrap_err();
    assert_eq!(first.kind(), ErrorKind::LockTimeout, "{first}");
    for _ in 0..3 {
        let err = store
            .lock(&binding, Duration::from_millis(100))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::LockTimeout, "{err}");
        assert!(err.detail().contains("has not finished"), "{err}");
    }
    assert_eq!(opens.load(Ordering::SeqCst), 1, "a retry started a worker");
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    // The stalled worker finds itself abandoned and ends; the next attempt
    // waits for that and then locks.
    store.lock(&binding, Duration::from_secs(5)).unwrap();
    assert_eq!(opens.load(Ordering::SeqCst), 2);
}

#[test]
fn a_wait_too_long_to_represent_has_no_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let f = fake(dir.path());
    let store = f.store();
    let binding = f.binding("default");
    store.lock(&binding, Duration::MAX).unwrap();
    // Contended, it waits until the holder releases.
    let holder = Holder::start(&f.home, &binding);
    let waiter = std::thread::spawn(move || store.lock(&binding, Duration::MAX).map(drop));
    std::thread::sleep(Duration::from_millis(300));
    assert!(!waiter.is_finished());
    holder.release();
    waiter.join().unwrap().unwrap();
}
