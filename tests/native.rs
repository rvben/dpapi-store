//! The `windows-dpapi` store with real DPAPI, real files and real locks.
#![cfg(windows)]

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use dpapi_store::test_support::{
    HookPoint, NativeTest, binding_hex, canary_encodings, files_under,
};
use dpapi_store::{
    Backend, Binding, Conditional, ErrorKind, Expected, Lookup, RefreshPolicy, Removal, SECRET_MAX,
    Store, Timing,
};

const HELPER: &str = env!("CARGO_BIN_EXE_dpapi-store-test-helper");
const WAIT: Duration = Duration::from_secs(5);

fn found(lookup: Lookup) -> (Vec<u8>, dpapi_store::Version) {
    match lookup {
        Lookup::Found { secret, version } => (secret.to_vec(), version),
        Lookup::Missing => panic!("expected an entry"),
    }
}

fn put(store: &Store, binding: &Binding, secret: &[u8]) -> dpapi_store::Version {
    let mut guard = store.lock(binding, WAIT).unwrap();
    store.set(&mut guard, secret).unwrap()
}

#[test]
fn entries_round_trip_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let t = NativeTest::new(dir.path());
    let store = t.store();
    assert_eq!(store.backend(), Backend::WindowsDpapi);
    let binding = t.binding("default");
    assert!(matches!(
        store.get(&binding, Timing::Bounded).unwrap(),
        Lookup::Missing
    ));

    let v1 = put(&store, &binding, b"first");
    let (secret, version) = found(store.get(&binding, Timing::Bounded).unwrap());
    assert_eq!((secret.as_slice(), version), (&b"first"[..], v1));

    // An overwrite publishes a new version.
    let v2 = put(&store, &binding, b"second");
    assert_ne!(v1, v2);
    assert_eq!(
        found(store.get(&binding, Timing::Bounded).unwrap()).0,
        b"second"
    );

    let mut guard = store.lock(&binding, WAIT).unwrap();
    assert_eq!(store.delete(&mut guard).unwrap(), Removal::Deleted);
    assert_eq!(store.delete(&mut guard).unwrap(), Removal::Missing);
    drop(guard);
    assert!(matches!(
        store.get(&binding, Timing::Bounded).unwrap(),
        Lookup::Missing
    ));
    assert!(!t.entry_file(&binding).exists());
}

#[test]
fn profiles_are_separate_entries() {
    let dir = tempfile::tempdir().unwrap();
    let t = NativeTest::new(dir.path());
    let store = t.store();
    put(&store, &t.binding("a"), b"secret-a");
    put(&store, &t.binding("b"), b"secret-b");
    assert_eq!(
        found(store.get(&t.binding("a"), Timing::Bounded).unwrap()).0,
        b"secret-a"
    );
    assert_eq!(
        found(store.get(&t.binding("b"), Timing::Bounded).unwrap()).0,
        b"secret-b"
    );
}

#[test]
fn conditional_writes_compare_the_version() {
    let dir = tempfile::tempdir().unwrap();
    let t = NativeTest::new(dir.path());
    let store = t.store();
    let binding = t.binding("default");
    let mut guard = store.lock(&binding, WAIT).unwrap();

    let Conditional::Stored(v1) = store
        .set_if(&mut guard, Expected::Absent, b"one", Timing::Bounded)
        .unwrap()
    else {
        panic!("an absent entry accepts Expected::Absent");
    };
    assert_eq!(
        store
            .set_if(&mut guard, Expected::Absent, b"two", Timing::Bounded)
            .unwrap(),
        Conditional::Changed
    );
    let Conditional::Stored(v2) = store
        .set_if(&mut guard, Expected::Version(v1), b"two", Timing::Bounded)
        .unwrap()
    else {
        panic!("the current version is accepted");
    };
    assert_eq!(
        store
            .set_if(&mut guard, Expected::Version(v1), b"three", Timing::Bounded)
            .unwrap(),
        Conditional::Changed
    );
    drop(guard);
    let (secret, version) = found(store.get(&binding, Timing::Bounded).unwrap());
    assert_eq!((secret.as_slice(), version), (&b"two"[..], v2));
}

#[test]
fn an_oversized_secret_is_refused_and_nothing_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let t = NativeTest::new(dir.path());
    let store = t.store();
    let binding = t.binding("default");
    let mut guard = store.lock(&binding, WAIT).unwrap();
    let err = store
        .set(&mut guard, &vec![b'x'; SECRET_MAX + 1])
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TooLarge);
    store.set(&mut guard, &vec![b'x'; SECRET_MAX]).unwrap();
    drop(guard);
    assert_eq!(
        found(store.get(&binding, Timing::Bounded).unwrap()).0.len(),
        SECRET_MAX
    );
}

#[test]
fn entry_files_hold_no_plaintext() {
    let canary = b"CANARY-5d1e8b40-native-secret";
    let dir = tempfile::tempdir().unwrap();
    let t = NativeTest::new(dir.path());
    let store = t.store();
    let binding = t.binding("default");
    put(&store, &binding, canary);
    let files = files_under(dir.path()).unwrap();
    assert!(files.contains(&t.entry_file(&binding)), "{files:?}");
    for file in files {
        let bytes = std::fs::read(&file).unwrap();
        assert_eq!(
            canary_encodings(&bytes, canary),
            Vec::<&str>::new(),
            "{}",
            file.display()
        );
    }
    // Positive control: the scan finds the canary when it is there.
    assert!(!canary_encodings(&[b"x".as_slice(), canary].concat(), canary).is_empty());
}

#[test]
fn an_altered_or_moved_entry_is_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let t = NativeTest::new(dir.path());
    let store = t.store();
    let (a, b) = (t.binding("a"), t.binding("b"));
    put(&store, &a, b"secret-a");

    // Sealed for another binding: copying a's file to b's name is refused.
    std::fs::copy(t.entry_file(&a), t.entry_file(&b)).unwrap();
    assert_eq!(
        store.get(&b, Timing::Bounded).unwrap_err().kind(),
        ErrorKind::Corrupt
    );

    let mut bytes = std::fs::read(t.entry_file(&a)).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(t.entry_file(&a), &bytes).unwrap();
    assert_eq!(
        store.get(&a, Timing::Bounded).unwrap_err().kind(),
        ErrorKind::Corrupt
    );
}

#[test]
fn doctor_reports_the_native_store() {
    let dir = tempfile::tempdir().unwrap();
    let t = NativeTest::new(dir.path());
    let doctor = t.store().doctor("demo-cli");
    assert_eq!(doctor.backend, Backend::WindowsDpapi);
    assert!(doctor.inside_guarantee);
    assert!(doctor.powershell.is_none());
    assert_eq!(
        doctor.lock_dir.unwrap(),
        t.home.join("dpapi-store").join("locks").join("demo-cli")
    );
    let probe = doctor.probe.unwrap();
    assert!(probe.posix_rename && probe.posix_delete, "{probe:?}");
    // Whether a non-administrator may flush the volume root varies; the
    // real-Windows script records it.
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

    fn release(mut self) {
        drop(self.0.stdin.take());
        assert!(self.0.wait().unwrap().success());
    }

    fn kill(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

#[test]
fn another_process_holds_the_lock_until_it_lets_go_or_dies() {
    let dir = tempfile::tempdir().unwrap();
    let t = NativeTest::new(dir.path());
    let store = t.store();
    let binding = t.binding("default");

    let holder = Holder::start(&t.home, &binding);
    let start = Instant::now();
    let err = store
        .lock(&binding, Duration::from_millis(300))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::LockTimeout);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    store
        .lock(&t.binding("other"), Duration::from_millis(300))
        .unwrap();
    holder.release();
    drop(store.lock(&binding, Duration::from_millis(300)).unwrap());

    Holder::start(&t.home, &binding).kill();
    store.lock(&binding, Duration::from_millis(500)).unwrap();
}

#[test]
fn a_guard_excludes_other_callers_in_the_same_process() {
    let dir = tempfile::tempdir().unwrap();
    let t = NativeTest::new(dir.path());
    let store = t.store();
    let binding = t.binding("default");
    let guard = store.lock(&binding, WAIT).unwrap();
    assert_eq!(
        store
            .lock(&binding, Duration::from_millis(200))
            .unwrap_err()
            .kind(),
        ErrorKind::LockTimeout
    );
    drop(guard);
    store.lock(&binding, Duration::from_millis(200)).unwrap();
}

#[test]
fn a_lock_file_replaced_before_the_recheck_is_locked_afresh() {
    let dir = tempfile::tempdir().unwrap();
    let probe = NativeTest::new(dir.path());
    let binding = probe.binding("default");
    let path = probe
        .home
        .join("dpapi-store")
        .join("locks")
        .join("demo-cli")
        .join(format!("{}.lock", binding.entry_id()));
    let opens = Arc::new(AtomicUsize::new(0));
    let replaced = Arc::new(AtomicBool::new(false));
    let hook = {
        let (opens, replaced) = (Arc::clone(&opens), Arc::clone(&replaced));
        Arc::new(move |point: HookPoint| match point {
            HookPoint::BeforeOpen => {
                opens.fetch_add(1, Ordering::SeqCst);
            }
            HookPoint::BeforeRecheck if !replaced.swap(true, Ordering::SeqCst) => {
                std::fs::remove_file(&path).unwrap();
                std::fs::write(&path, b"").unwrap();
            }
            _ => {}
        })
    };
    let t = NativeTest {
        hook: Some(hook),
        ..NativeTest::new(dir.path())
    };
    let store = t.store();
    let _guard = store.lock(&binding, WAIT).unwrap();
    assert_eq!(opens.load(Ordering::SeqCst), 2);
    let other = NativeTest::new(dir.path()).store();
    assert_eq!(
        other
            .lock(&binding, Duration::from_millis(300))
            .unwrap_err()
            .kind(),
        ErrorKind::LockTimeout
    );
}

#[test]
fn a_writer_killed_mid_write_leaves_a_whole_entry_and_the_next_write_wins() {
    let dir = tempfile::tempdir().unwrap();
    let t = NativeTest::new(dir.path());
    let store = t.store();
    let binding = t.binding("default");
    for pause in [0, 7, 23, 61] {
        let mut child = Command::new(HELPER)
            .arg("write-loop")
            .arg(dir.path())
            .arg(binding_hex(&binding))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "writing\n");
        std::thread::sleep(Duration::from_millis(pause));
        child.kill().unwrap();
        child.wait().unwrap();

        // Whatever the kill interrupted, the entry is one whole write.
        let (secret, _) = found(store.get(&binding, Timing::Bounded).unwrap());
        assert_eq!(secret.len(), 64 * 1024);
        assert!(secret[8..].iter().all(|&b| b == b'w'));

        // Another caller's sign-in takes the lock and survives.
        put(&store, &binding, b"signed-in");
        assert_eq!(
            found(store.get(&binding, Timing::Bounded).unwrap()).0,
            b"signed-in"
        );
    }
}

#[test]
fn concurrent_refreshers_exchange_once() {
    let dir = tempfile::tempdir().unwrap();
    let seed = NativeTest::new(dir.path());
    put(&seed.store(), &seed.binding("default"), b"expired-1");
    let n = Arc::new(AtomicUsize::new(0));
    let start = Arc::new(Barrier::new(4));
    let policy = RefreshPolicy {
        lock_wait: WAIT,
        save_backoff: Duration::from_millis(10),
        ..RefreshPolicy::default()
    };
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let (root, n, start, policy) = (
                dir.path().to_path_buf(),
                Arc::clone(&n),
                Arc::clone(&start),
                policy.clone(),
            );
            std::thread::spawn(move || {
                let t = NativeTest::new(&root);
                let store = t.store();
                start.wait();
                store
                    .refresh(
                        &t.binding("default"),
                        &policy,
                        |s| s.starts_with(b"fresh"),
                        |_| {
                            n.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(200));
                            Ok::<_, String>(b"fresh-2".to_vec())
                        },
                    )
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
fn a_missing_store_root_is_unavailable_and_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let t = NativeTest::new(dir.path());
    let store = t.store();
    let binding = t.binding("default");
    let mut guard = store.lock(&binding, WAIT).unwrap();
    std::fs::remove_dir(&t.store_dir).unwrap();
    assert_eq!(
        store.get(&binding, Timing::Bounded).unwrap_err().kind(),
        ErrorKind::Unavailable
    );
    assert_eq!(
        store.set(&mut guard, b"x").unwrap_err().kind(),
        ErrorKind::Unavailable
    );
    assert!(!t.store_dir.exists());
}

/// Whether `path`'s DACL is protected from inheritance, and its ACE count.
fn dacl_of(path: &Path) -> (bool, u32) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION,
        GetAclInformation, GetSecurityDescriptorControl, PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
    };
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `name` is NUL-terminated; the descriptor is freed below and
    // `dacl` points into it.
    unsafe {
        let status = GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        );
        assert_eq!(status, 0, "{}", path.display());
        assert!(!dacl.is_null(), "a null DACL grants everyone everything");
        let mut control = 0u16;
        let mut revision = 0u32;
        assert_ne!(
            GetSecurityDescriptorControl(sd, &mut control, &mut revision),
            0
        );
        let mut size = ACL_SIZE_INFORMATION {
            AceCount: 0,
            AclBytesInUse: 0,
            AclBytesFree: 0,
        };
        assert_ne!(
            GetAclInformation(
                dacl,
                (&raw mut size).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            ),
            0
        );
        LocalFree(sd);
        (control & SE_DACL_PROTECTED != 0, size.AceCount)
    }
}

#[test]
fn staged_writes_do_not_inherit_the_folder_permissions() {
    let dir = tempfile::tempdir().unwrap();
    // The folder grants everyone read access, inherited by new files.
    let granted = Command::new("icacls")
        .arg(dir.path())
        .args(["/grant", "*S-1-1-0:(OI)(CI)(R)"])
        .output()
        .unwrap();
    assert!(granted.status.success(), "{granted:?}");
    // Control: a plain write inherits the folder's ACEs, Everyone included.
    let control = dir.path().join("control.toml");
    std::fs::write(&control, b"x").unwrap();
    let (protected, aces) = dacl_of(&control);
    assert!(!protected && aces > 1, "{protected} {aces}");

    let config = dir.path().join("config.toml");
    for content in [&b"token = 1"[..], b"token = 2"] {
        dpapi_store::durable::write_atomic(&config, content).unwrap();
        assert_eq!(dacl_of(&config), (true, 1));
        assert_eq!(std::fs::read(&config).unwrap(), content);
    }
}

/// The current user's SID, from `whoami`.
fn current_sid() -> String {
    let out = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    let sid = text.trim().rsplit(',').next().unwrap().trim_matches('"');
    assert!(sid.starts_with("S-1-"), "{text}");
    sid.to_owned()
}

fn icacls(path: &Path, args: &[&str]) {
    let out = Command::new("icacls")
        .arg(path)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "icacls {path:?} {args:?}: {out:?}");
}

#[test]
fn a_credentials_folder_that_cannot_be_inspected_is_not_missing() {
    let dir = tempfile::tempdir().unwrap();
    let t = NativeTest::new(dir.path());
    let store = t.store();
    let binding = t.binding("default");
    put(&store, &binding, b"kept");
    let credentials = t.entry_file(&binding).parent().unwrap().to_owned();
    let tool = credentials.parent().unwrap().to_owned();
    let deny = format!("*{}", current_sid());
    // icacls finds a path by listing its parent, so the folder is denied
    // while its parent can still be listed, and the parent is restored first.
    icacls(&credentials, &["/deny", &format!("{deny}:(F)")]);
    icacls(&tool, &["/deny", &format!("{deny}:(RD)")]);
    let probe = std::fs::metadata(&credentials).map(|_| ());
    let mut guard = store.lock(&binding, WAIT).unwrap();
    let result = store.delete(&mut guard);
    drop(guard);
    icacls(&tool, &["/remove:d", &deny]);
    icacls(&credentials, &["/remove:d", &deny]);

    // The harness really hid the folder, or the check below proves nothing.
    assert_eq!(
        probe.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(result.unwrap_err().kind(), ErrorKind::AccessDenied);
    assert_eq!(
        found(store.get(&binding, Timing::Bounded).unwrap()).0,
        b"kept"
    );
}
