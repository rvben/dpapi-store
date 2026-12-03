//! Best-effort work off the caller's thread, one thread at a time: the
//! native store's volume-root flush after a write or a delete.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Starts `run` on a new thread, or returns why it could not.
type Spawn = fn(Box<dyn FnOnce() + Send>) -> std::io::Result<()>;

fn spawn_thread(run: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("dpapi-store-background".into())
        .spawn(run)
        .map(drop)
}

struct State<T> {
    running: bool,
    pending: Option<T>,
}

fn lock<T>(state: &Mutex<State<T>>) -> MutexGuard<'_, State<T>> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs `task` off the caller's thread for submitted inputs, with at most
/// one thread at a time. An input submitted while a run is in progress
/// waits for that thread, and only the newest waiting input runs, so a
/// stalled task holds one thread instead of one per call.
pub(crate) struct Coalesced<T> {
    task: Arc<dyn Fn(T) + Send + Sync>,
    state: Arc<Mutex<State<T>>>,
    spawn: Spawn,
}

/// Ends the running state when the thread unwinds, so a panicking task
/// does not stop later submissions from starting a thread.
struct EndOnUnwind<T>(Arc<Mutex<State<T>>>);

impl<T> Drop for EndOnUnwind<T> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let mut state = lock(&self.0);
            state.running = false;
            state.pending = None;
        }
    }
}

impl<T: Send + 'static> Coalesced<T> {
    pub(crate) fn new(task: impl Fn(T) + Send + Sync + 'static) -> Self {
        Self {
            task: Arc::new(task),
            state: Arc::new(Mutex::new(State {
                running: false,
                pending: None,
            })),
            spawn: spawn_thread,
        }
    }

    /// Queues `input`. Fails only when no thread could be started; the
    /// input is then dropped, and a later call starts a thread again.
    pub(crate) fn submit(&self, input: T) -> std::io::Result<()> {
        let mut state = lock(&self.state);
        state.pending = Some(input);
        if state.running {
            return Ok(());
        }
        let task = Arc::clone(&self.task);
        let shared = Arc::clone(&self.state);
        let run = Box::new(move || {
            let _end = EndOnUnwind(Arc::clone(&shared));
            loop {
                let next = {
                    let mut state = lock(&shared);
                    match state.pending.take() {
                        Some(input) => input,
                        None => {
                            state.running = false;
                            return;
                        }
                    }
                };
                task(next);
            }
        });
        // The lock is held across the spawn, so the new thread, and any
        // other submission, waits until the outcome is recorded.
        match (self.spawn)(run) {
            Ok(()) => {
                state.running = true;
                Ok(())
            }
            Err(e) => {
                state.pending = None;
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    fn refuse(_: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
        Err(std::io::Error::other("no more threads"))
    }

    fn wait_idle<T>(c: &Coalesced<T>) {
        let start = Instant::now();
        while lock(&c.state).running {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "the thread never ended"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_thread_that_cannot_start_is_an_error_and_a_later_call_retries() {
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let mut c = Coalesced::new(move |n: u32| tx.lock().unwrap().send(n).unwrap());
        c.spawn = refuse;
        assert_eq!(c.submit(1).unwrap_err().to_string(), "no more threads");
        assert!(!lock(&c.state).running);
        assert!(lock(&c.state).pending.is_none());
        c.spawn = spawn_thread;
        c.submit(2).unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)).unwrap(), 2);
        wait_idle(&c);
        assert!(rx.try_recv().is_err(), "the refused input must not run");
    }

    static SPAWNS: AtomicUsize = AtomicUsize::new(0);

    fn counting(run: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
        SPAWNS.fetch_add(1, Ordering::SeqCst);
        spawn_thread(run)
    }

    #[test]
    fn calls_during_a_stalled_run_share_one_thread_and_the_newest_input() {
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let gate = Mutex::new(gate_rx);
        let (seen_tx, seen_rx) = mpsc::channel();
        let seen = Mutex::new(seen_tx);
        let mut c = Coalesced::new(move |n: u32| {
            seen.lock().unwrap().send(n).unwrap();
            gate.lock().unwrap().recv().unwrap();
        });
        c.spawn = counting;
        c.submit(1).unwrap();
        assert_eq!(seen_rx.recv_timeout(Duration::from_secs(10)).unwrap(), 1);
        for n in 2..=5 {
            c.submit(n).unwrap();
        }
        gate_tx.send(()).unwrap();
        assert_eq!(seen_rx.recv_timeout(Duration::from_secs(10)).unwrap(), 5);
        gate_tx.send(()).unwrap();
        wait_idle(&c);
        assert!(seen_rx.try_recv().is_err());
        assert_eq!(SPAWNS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_panicking_task_does_not_stop_later_runs() {
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let c = Coalesced::new(move |n: u32| {
            assert_ne!(n, 1, "task panics on purpose");
            tx.lock().unwrap().send(n).unwrap();
        });
        c.submit(1).unwrap();
        wait_idle(&c);
        c.submit(2).unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)).unwrap(), 2);
    }
}
