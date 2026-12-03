//! The `wsl-dpapi` store against the real bridge, Windows PowerShell and
//! DPAPI. Every test is ignored: run them inside a WSL distro with
//! `make test-real-wsl`. They use the tool name `selftest_tool` gives
//! (`dpapi-store-selftest` unless the driver sets one per run) and delete
//! every entry they write.
#![cfg(unix)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use dpapi_store::{
    Backend, Binding, BindingFields, Conditional, ErrorKind, Expected, Lookup, Origin,
    RefreshPolicy, Removal, SECRET_MAX, Store, Timing, WslIdentity, WslOptions,
};

const WAIT: Duration = Duration::from_secs(90);

fn store() -> Store {
    Store::wsl(WslOptions::default())
}

fn tool() -> String {
    dpapi_store::test_support::selftest_tool().unwrap()
}

/// A binding unique to this test run and `name`.
fn binding(store: &Store, name: &str) -> Binding {
    let fields = BindingFields {
        tool: tool(),
        profile: format!("{name}-{}", std::process::id()),
        origin: Origin {
            scheme: "https".into(),
            host: "selftest.example".into(),
            port: None,
        },
        account: None,
        kind: "token".into(),
        resource: None,
        oauth: None,
    };
    let wsl = WslIdentity {
        distro: store.distro().expect("WSL_DISTRO_NAME").to_owned(),
        guid: store.identify().expect("the bridge identifies this distro"),
        uid: store.uid(),
    };
    Binding::wsl(fields, wsl).unwrap()
}

/// Deletes the entry when dropped, so a failing test leaves nothing behind.
struct Cleanup<'a>(&'a Store, Binding);

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.0.lock(&self.1, WAIT) {
            let _ = self.0.delete(&mut guard);
        }
    }
}

fn found(lookup: Lookup) -> Vec<u8> {
    match lookup {
        Lookup::Found { secret, .. } => secret.to_vec(),
        Lookup::Missing => panic!("expected an entry"),
    }
}

#[test]
#[ignore = "needs WSL with interop"]
fn doctor_reports_the_bridge_and_the_volume() {
    let store = store();
    assert_eq!(store.backend(), Backend::WslDpapi);
    let doctor = store.doctor(&tool());
    assert!(doctor.inside_guarantee);
    assert!(doctor.lock_dir.is_ok(), "{:?}", doctor.lock_dir);
    assert!(doctor.powershell.is_some());
    assert_ne!(doctor.interop_disabled, Some(true));
    let probe = doctor.probe.expect("the probe runs");
    assert!(probe.posix_rename && probe.posix_delete, "{probe:?}");
    // Recorded, not required: a non-administrator may be refused.
    println!("volume root flush: {}", probe.root_flush);
}

#[test]
#[ignore = "needs WSL with interop"]
fn entries_round_trip_overwrite_and_delete() {
    let store = store();
    let binding = binding(&store, "round-trip");
    let _cleanup = Cleanup(&store, binding.clone());
    assert!(matches!(
        store.get(&binding, Timing::Bounded).unwrap(),
        Lookup::Missing
    ));

    let mut guard = store.lock(&binding, WAIT).unwrap();
    let v1 = store.set(&mut guard, b"first").unwrap();
    let v2 = store.set(&mut guard, b"second").unwrap();
    assert_ne!(v1, v2);
    drop(guard);
    assert_eq!(
        found(store.get(&binding, Timing::Bounded).unwrap()),
        b"second"
    );

    let mut guard = store.lock(&binding, WAIT).unwrap();
    assert_eq!(store.delete(&mut guard).unwrap(), Removal::Deleted);
    assert_eq!(store.delete(&mut guard).unwrap(), Removal::Missing);
}

#[test]
#[ignore = "needs WSL with interop"]
fn conditional_writes_compare_the_version() {
    let store = store();
    let binding = binding(&store, "set-if");
    let _cleanup = Cleanup(&store, binding.clone());
    let mut guard = store.lock(&binding, WAIT).unwrap();
    let Conditional::Stored(v1) = store
        .set_if(&mut guard, Expected::Absent, b"one", Timing::Bounded)
        .unwrap()
    else {
        panic!("an absent entry accepts Expected::Absent");
    };
    let read = || match store.get(&binding, Timing::Bounded).unwrap() {
        Lookup::Found { secret, version } => (secret.to_vec(), version),
        Lookup::Missing => panic!("expected an entry"),
    };
    assert_eq!(
        store
            .set_if(&mut guard, Expected::Absent, b"two", Timing::Bounded)
            .unwrap(),
        Conditional::Changed
    );
    assert_eq!(read(), (b"one".to_vec(), v1));
    let Conditional::Stored(v2) = store
        .set_if(&mut guard, Expected::Version(v1), b"two", Timing::Bounded)
        .unwrap()
    else {
        panic!("the current version is accepted");
    };
    assert_eq!(read(), (b"two".to_vec(), v2));
    assert_eq!(
        store
            .set_if(&mut guard, Expected::Version(v1), b"three", Timing::Bounded)
            .unwrap(),
        Conditional::Changed
    );
    // A refused write leaves the entry exactly as it was.
    assert_eq!(read(), (b"two".to_vec(), v2));
}

#[test]
#[ignore = "needs WSL with interop"]
fn the_largest_secret_round_trips_and_a_larger_one_is_refused() {
    let store = store();
    let binding = binding(&store, "large");
    let _cleanup = Cleanup(&store, binding.clone());
    let secret: Vec<u8> = (0..SECRET_MAX).map(|i| (i % 251) as u8).collect();
    let mut guard = store.lock(&binding, WAIT).unwrap();
    store.set(&mut guard, &secret).unwrap();
    let err = store.set(&mut guard, &vec![0; SECRET_MAX + 1]).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TooLarge);
    drop(guard);
    assert_eq!(found(store.get(&binding, Timing::Bounded).unwrap()), secret);
}

#[test]
#[ignore = "needs WSL with interop"]
fn parallel_writers_leave_exactly_one_value() {
    let store = store();
    let binding = binding(&store, "parallel");
    let _cleanup = Cleanup(&store, binding.clone());
    let start = Arc::new(Barrier::new(8));
    let writers: Vec<_> = (0..8u8)
        .map(|i| {
            let (binding, start) = (binding.clone(), Arc::clone(&start));
            std::thread::spawn(move || {
                let store = self::store();
                start.wait();
                let mut guard = store.lock(&binding, WAIT).unwrap();
                store.set(&mut guard, &[b'v', b'0' + i]).unwrap();
            })
        })
        .collect();
    for w in writers {
        w.join().unwrap();
    }
    let value = found(store.get(&binding, Timing::Bounded).unwrap());
    assert!(value.len() == 2 && value[0] == b'v' && (b'0'..b'8').contains(&value[1]));
}

#[test]
#[ignore = "needs WSL with interop"]
fn concurrent_refreshers_exchange_once() {
    let store = store();
    let binding = binding(&store, "refresh");
    let _cleanup = Cleanup(&store, binding.clone());
    let mut guard = store.lock(&binding, WAIT).unwrap();
    store.set(&mut guard, b"expired-1").unwrap();
    drop(guard);
    let n = Arc::new(AtomicUsize::new(0));
    let start = Arc::new(Barrier::new(2));
    let policy = RefreshPolicy {
        lock_wait: WAIT,
        ..RefreshPolicy::default()
    };
    let threads: Vec<_> = (0..2)
        .map(|_| {
            let (binding, n, start, policy) = (
                binding.clone(),
                Arc::clone(&n),
                Arc::clone(&start),
                policy.clone(),
            );
            std::thread::spawn(move || {
                let store = self::store();
                start.wait();
                store
                    .refresh(
                        &binding,
                        &policy,
                        |s| s.starts_with(b"fresh"),
                        |_| {
                            n.fetch_add(1, Ordering::SeqCst);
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
#[ignore = "needs WSL with interop"]
fn concurrent_deletes_report_one_deletion() {
    let store = store();
    let binding = binding(&store, "deletes");
    let _cleanup = Cleanup(&store, binding.clone());
    let mut guard = store.lock(&binding, WAIT).unwrap();
    store.set(&mut guard, b"doomed").unwrap();
    drop(guard);
    let start = Arc::new(Barrier::new(2));
    let deleters: Vec<_> = (0..2)
        .map(|_| {
            let (binding, start) = (binding.clone(), Arc::clone(&start));
            std::thread::spawn(move || {
                let store = self::store();
                start.wait();
                let mut guard = store.lock(&binding, WAIT).unwrap();
                store.delete(&mut guard).unwrap()
            })
        })
        .collect();
    let mut outcomes: Vec<_> = deleters.into_iter().map(|d| d.join().unwrap()).collect();
    outcomes.sort_by_key(|r| *r == Removal::Missing);
    assert_eq!(outcomes, [Removal::Deleted, Removal::Missing]);
}

/// One get and one locked refresh that exchanges, timed.
fn timed_round(store: &Store, binding: &Binding, policy: &RefreshPolicy) -> (Duration, Duration) {
    let mut guard = store.lock(binding, WAIT).unwrap();
    store.set(&mut guard, b"expired").unwrap();
    drop(guard);
    let start = Instant::now();
    found(store.get(binding, Timing::Bounded).unwrap());
    let get = start.elapsed();
    let start = Instant::now();
    let refresh = store
        .refresh(
            binding,
            policy,
            |s| s.starts_with(b"fresh"),
            |_| Ok::<_, String>(b"fresh".to_vec()),
        )
        .unwrap();
    assert!(refresh.refreshed);
    (get, start.elapsed())
}

fn spread(mut samples: Vec<Duration>) -> String {
    samples.sort();
    format!(
        "median {:?}, max {:?}",
        samples[samples.len() / 2],
        samples[samples.len() - 1]
    )
}

#[test]
#[ignore = "needs WSL with interop"]
fn latency_of_a_get_and_a_locked_refresh() {
    const N: usize = 8;
    let policy = RefreshPolicy {
        lock_wait: WAIT,
        ..RefreshPolicy::default()
    };
    let store = store();
    let binding = binding(&store, "latency");
    let _cleanup = Cleanup(&store, binding.clone());
    let (gets, refreshes): (Vec<_>, Vec<_>) = (0..N)
        .map(|_| timed_round(&store, &binding, &policy))
        .unzip();
    println!("sequential get: {}", spread(gets));
    println!("sequential locked refresh: {}", spread(refreshes));

    let start = Arc::new(Barrier::new(N));
    let workers: Vec<_> = (0..N)
        .map(|i| {
            let (start, policy) = (Arc::clone(&start), policy.clone());
            std::thread::spawn(move || {
                let store = self::store();
                let binding = self::binding(&store, &format!("latency-{i}"));
                let _cleanup = Cleanup(&store, binding.clone());
                start.wait();
                timed_round(&store, &binding, &policy)
            })
        })
        .collect();
    let (gets, refreshes): (Vec<_>, Vec<_>) =
        workers.into_iter().map(|w| w.join().unwrap()).unzip();
    println!("{N}-way parallel get: {}", spread(gets));
    println!("{N}-way parallel locked refresh: {}", spread(refreshes));
}
