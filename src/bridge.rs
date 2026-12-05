//! The Linux side of the PowerShell bridge: one process per operation.
//!
//! Rust starts PowerShell with a small `-EncodedCommand` bootstrap, sends the
//! bridge script on stdin, waits for the handshake line, writes one request
//! frame, closes stdin and reads one response frame. A mutation keeps stdin
//! open after its request: once the bridge answers `ready`, holding the
//! entry's Windows lock, the commit frame follows, and then stdin is closed
//! (see `wire`). A single poll loop owns the child's stdin, stdout and
//! stderr, so the number of request and commit bytes the pipe accepted is
//! always known when a deadline passes.

use std::ffi::OsString;
use std::io::{ErrorKind as IoKind, Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::error::{Error, ErrorKind, Result};
use crate::limits::FRAME_MAX;
use crate::wire::{self, HANDSHAKE, Op, Request, Response};
use crate::{Timing, WarnSink};

/// The bridge script, sent on stdin after the bootstrap starts.
pub(crate) const SCRIPT: &str = include_str!("bridge.ps1");

/// Reads a length-prefixed UTF-8 script from stdin and runs it with the
/// stdin stream as its argument. It holds no secret. The reader is a
/// scriptblock called through its variable: a command name would be looked
/// up, and aliases (`r` is Invoke-History) come before functions.
const BOOTSTRAP: &str = "$ErrorActionPreference='Stop';\
$i=[Console]::OpenStandardInput();\
$rd={param($n)$b=New-Object byte[] $n;$o=0;while($o -lt $n){$r=$i.Read($b,$o,$n-$o);if($r -le 0){exit 3};$o+=$r};,$b};\
$n=[BitConverter]::ToInt32((& $rd 4),0);if($n -le 0 -or $n -gt 1048576){exit 3};\
$s=[Text.Encoding]::UTF8.GetString((& $rd $n));& ([ScriptBlock]::Create($s)) $i";

/// PowerShell's arguments before the encoded bootstrap.
const LAUNCH_ARGS: [&str; 6] = [
    "-NoLogo",
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
    "-EncodedCommand",
];

const STDERR_KEEP: usize = 2048;
/// Most bridge output accepted: the handshake and one full response frame.
const OUT_MAX: usize = HANDSHAKE.len() + 4 + FRAME_MAX;
/// One read from the bridge's stdout; `out` can pass `OUT_MAX` by at most
/// this before the limit check refuses it.
const READ_CHUNK: usize = 16 * 1024;
/// How often the poll loop checks whether the bridge process has exited.
const EXIT_TICK: Duration = Duration::from_millis(50);
/// How long output is still read after the bridge process has exited, for
/// bytes in transit to the pipe; a process that inherited the pipes can
/// keep them open far longer, and is not waited for.
const EXIT_GRACE: Duration = Duration::from_secs(2);
/// The bridge's exit codes for a commit it read no further than its own
/// checks, so applied nothing: 4, malformed or ended early; 7, not
/// received in time (bridge.ps1 lists them).
const COMMIT_NOT_APPLIED: [i32; 2] = [4, 7];

/// Bridge timers. Under `Timing::Bounded` they end the call; under
/// `Timing::Patient` they only log a warning.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timers {
    /// From the spawn returning to a complete handshake line.
    pub(crate) handshake: Duration,
    /// From the handshake to a complete response frame.
    pub(crate) response: Duration,
    /// From a successful response to killing a bridge that has not exited:
    /// it may still be doing best-effort work (the volume-root flush, which
    /// the bridge itself bounds well below this).
    pub(crate) linger: Duration,
}

impl Default for Timers {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(15),
            response: Duration::from_secs(30),
            linger: Duration::from_secs(30),
        }
    }
}

/// The PowerShell a bridge runs.
pub(crate) struct Powershell {
    pub(crate) path: PathBuf,
    /// Why the path is only a guess, when it is one. A guess is shown (in
    /// `doctor` and in the error) but never run: the bridge is handed
    /// secrets, and a file outside a mounted Windows drive is not Windows
    /// PowerShell.
    pub(crate) unverified: Option<String>,
}

impl Powershell {
    /// A path known to be the one to run.
    pub(crate) fn exact(path: PathBuf) -> Self {
        Self {
            path,
            unverified: None,
        }
    }
}

pub(crate) struct Bridge {
    pub(crate) powershell: Powershell,
    pub(crate) timers: Timers,
    pub(crate) warn: WarnSink,
    pub(crate) extra_env: Vec<(OsString, OsString)>,
}

pub(crate) fn encoded_bootstrap() -> String {
    let utf16: Vec<u8> = BOOTSTRAP
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    crate::base64::encode(&utf16)
}

fn script_payload() -> Zeroizing<Vec<u8>> {
    let mut out = (SCRIPT.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(SCRIPT.as_bytes());
    Zeroizing::new(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Writing the script; waiting for the handshake line.
    Launch,
    /// Handshake seen; writing the request frame.
    Request,
    /// A mutation's request delivered, stdin still open; reading `ready`.
    Ready,
    /// `ready` seen; writing the commit frame.
    Commit,
    /// Request (and commit) delivered and stdin closed; reading the response.
    Await,
}

fn set_nonblocking(fd: &impl AsRawFd) -> std::io::Result<()> {
    let raw = fd.as_raw_fd();
    // SAFETY: fcntl on a descriptor this process owns, with valid flags.
    unsafe {
        let flags = libc::fcntl(raw, libc::F_GETFL);
        if flags < 0 || libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Keeps a write to a pipe the bridge stopped reading from ending the host:
/// with the default disposition SIGPIPE kills the process. Linux raises it
/// on the writing thread, so it is blocked on this thread while the guard
/// lives (the write then fails with EPIPE), and the one such a write raised
/// is taken off the pending set before the mask is restored. The
/// process-wide disposition is never touched. (macOS raises it on the
/// process instead, where any thread could take it; there the descriptor
/// is marked not to raise it at all, see `no_sigpipe`.)
#[cfg(not(target_vendor = "apple"))]
struct SigpipeBlocked {
    old: libc::sigset_t,
    pending_before: bool,
    raised: bool,
}

#[cfg(not(target_vendor = "apple"))]
fn sigpipe_set() -> libc::sigset_t {
    // SAFETY: sigemptyset initialises the set it is given; sigaddset adds a
    // valid signal number to it.
    unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGPIPE);
        set
    }
}

#[cfg(not(target_vendor = "apple"))]
fn sigpipe_pending() -> bool {
    // SAFETY: sigpending fills a set this function owns.
    unsafe {
        let mut set = std::mem::zeroed();
        libc::sigpending(&mut set) == 0 && libc::sigismember(&set, libc::SIGPIPE) == 1
    }
}

#[cfg(not(target_vendor = "apple"))]
impl SigpipeBlocked {
    fn new() -> Self {
        let block = sigpipe_set();
        // SAFETY: both sets are valid; pthread_sigmask changes only this
        // thread's mask and writes the previous one into `old`.
        let old = unsafe {
            let mut old = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_BLOCK, &block, &mut old);
            old
        };
        // A SIGPIPE already pending (blocked by the host) is not ours to take.
        Self {
            old,
            pending_before: sigpipe_pending(),
            raised: false,
        }
    }

    /// A write failed with EPIPE, so it raised SIGPIPE on this thread.
    fn raised(&mut self) {
        self.raised = true;
    }
}

#[cfg(not(target_vendor = "apple"))]
impl Drop for SigpipeBlocked {
    fn drop(&mut self) {
        if self.raised && !self.pending_before && sigpipe_pending() {
            let set = sigpipe_set();
            let mut sig = 0;
            // SAFETY: SIGPIPE is blocked on this thread and pending, so
            // sigwait returns at once, consuming it.
            unsafe { libc::sigwait(&set, &mut sig) };
        }
        // SAFETY: restores the mask saved by `new` on this same thread.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.old, std::ptr::null_mut()) };
    }
}

/// Makes a write to this pipe fail with EPIPE instead of raising SIGPIPE.
#[cfg(target_vendor = "apple")]
fn no_sigpipe(fd: &impl AsRawFd) -> std::io::Result<()> {
    // SAFETY: fcntl on a descriptor this process owns.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETNOSIGPIPE, 1) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A bridge process that is released when this drops: after the call, or
/// when a warning sink panics and the caller catches the unwind. A process
/// that is not released is never killed or reaped.
struct Released {
    child: Option<Child>,
    /// How long a still running bridge may go on: zero kills it at once.
    linger: Duration,
}

impl Released {
    fn get(&mut self) -> &mut Child {
        self.child.as_mut().expect("held until drop")
    }
}

impl Drop for Released {
    fn drop(&mut self) {
        if let Some(child) = self.child.take() {
            release(child, self.linger);
        }
    }
}

/// Reaps the child off the caller's thread, killing it if it has not exited
/// within `linger`, so neither the process nor the thread outlives that. A
/// zero `linger` (a failed call) kills it here, before the caller can act on
/// the error or exit: a reaper thread may never run in a process that ends.
/// If no thread can start, the child is killed and reaped on this one.
fn release(mut child: Child, linger: Duration) {
    if linger.is_zero() {
        let _ = child.kill();
    }
    let child = Arc::new(Mutex::new(child));
    let reaper = Arc::clone(&child);
    let spawned = std::thread::Builder::new().spawn(move || {
        let deadline = Instant::now() + linger;
        let mut child = reaper.lock().unwrap_or_else(PoisonError::into_inner);
        while let Ok(None) = child.try_wait() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    if spawned.is_err() {
        let mut child = child.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = child.kill();
        let _ = child.wait();
    }
}

struct Exchange<'a> {
    bridge: &'a Bridge,
    child: &'a mut Child,
    /// When the bridge process was first seen to have exited.
    exited_at: Option<Instant>,
    /// Its exit code, once seen.
    exit_code: Option<i32>,
    op: Op,
    timing: Timing,
    phase: Phase,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    // The commit frame and the response hold secrets: every buffer they
    // pass through is wiped on drop, and `out` is allocated once at its
    // largest size so it never leaves a copy behind by growing.
    pending: Zeroizing<Vec<u8>>,
    written: usize,
    frame: Zeroizing<Vec<u8>>,
    /// A mutation's commit frame, until `ready` arrives.
    commit: Option<Zeroizing<Vec<u8>>>,
    /// Bytes of the request (or, once committing, the commit) the pipe
    /// accepted.
    frame_accepted: usize,
    out: Zeroizing<Vec<u8>>,
    err_tail: Vec<u8>,
    deadline: Option<Instant>,
}

/// How an exchange ended before a complete, valid response.
enum Failure {
    /// The child closed stdout (normally because it exited).
    Eof,
    /// A bounded timer passed.
    Timeout,
    /// The child sent bytes that are not the protocol.
    Malformed(&'static str),
    /// A local I/O failure on a pipe.
    Pipe(std::io::Error),
}

impl Bridge {
    /// Runs one operation through a fresh bridge process.
    pub(crate) fn call(
        &self,
        distro: &str,
        request: &Request<'_>,
        timing: Timing,
    ) -> Result<Response> {
        if let Some(reason) = &self.powershell.unverified {
            return Err(Error::new(
                ErrorKind::BridgeLaunch,
                format!(
                    "Windows PowerShell is on no mounted Windows drive, so the bridge was not \
                     started; it was expected at {} ({reason}). Set WslOptions::powershell to \
                     its path",
                    self.powershell.path.display()
                ),
            ));
        }
        let frame = wire::encode_request(distro, request);
        let commit = wire::encode_commit(request);
        let mut cmd = Command::new(&self.powershell.path);
        cmd.args(LAUNCH_ARGS)
            .arg(encoded_bootstrap())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in &self.extra_env {
            cmd.env(k, v);
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == IoKind::NotFound => {
                return Err(Error::new(
                    ErrorKind::BridgeLaunch,
                    format!("PowerShell not found at {}", self.powershell.path.display()),
                ));
            }
            Err(e) => {
                return Err(Error::new(
                    ErrorKind::BridgeLaunch,
                    format!("cannot start {}: {e}", self.powershell.path.display()),
                ));
            }
        };
        let (stdin, stdout, stderr) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let mut child = Released {
            child: Some(child),
            linger: Duration::ZERO,
        };
        let mut ex = Exchange {
            bridge: self,
            child: child.get(),
            exited_at: None,
            exit_code: None,
            op: request.op(),
            timing,
            phase: Phase::Launch,
            stdin,
            stdout,
            stderr,
            pending: script_payload(),
            written: 0,
            frame,
            commit,
            frame_accepted: 0,
            out: Zeroizing::new(Vec::with_capacity(OUT_MAX + READ_CHUNK)),
            err_tail: Vec::new(),
            deadline: Some(Instant::now() + self.timers.handshake),
        };
        let result = ex.run();
        // On success the bridge may still be finishing best-effort work (the
        // volume-root flush): it is not waited for, and killed only after
        // `linger`. A failed call's bridge is killed at once.
        let linger = if result.is_ok() {
            self.timers.linger
        } else {
            Duration::ZERO
        };
        let outcome = result.map_err(|f| ex.classify(f));
        drop(ex);
        child.linger = linger;
        outcome
    }
}

impl Exchange<'_> {
    fn run(&mut self) -> std::result::Result<Response, Failure> {
        for fd in [
            self.stdin.as_ref().map(|s| s.as_raw_fd()),
            self.stdout.as_ref().map(|s| s.as_raw_fd()),
            self.stderr.as_ref().map(|s| s.as_raw_fd()),
        ]
        .into_iter()
        .flatten()
        {
            set_nonblocking(&RawFd(fd)).map_err(Failure::Pipe)?;
        }
        #[cfg(target_vendor = "apple")]
        if let Some(stdin) = &self.stdin {
            no_sigpipe(stdin).map_err(Failure::Pipe)?;
        }
        loop {
            if let Some(response) = self.try_response()? {
                return Ok(response);
            }
            let now = Instant::now();
            if let Some(at) = self.deadline
                && now >= at
            {
                self.timer_fired()?;
                continue;
            }
            // The pipes close when the bridge exits, unless a process that
            // inherited them lives on: the exit itself ends the exchange.
            if self.exited_at.is_none() && self.reap() {
                self.exited_at = Some(now);
            }
            let next = match self.exited_at {
                Some(exited) if now >= exited + EXIT_GRACE => {
                    self.read_stdout()?;
                    self.read_stderr();
                    self.stdout = None;
                    self.stderr = None;
                    continue;
                }
                Some(exited) => exited + EXIT_GRACE,
                None => now + EXIT_TICK,
            };
            let next = self.deadline.map_or(next, |at| at.min(next));
            let wait = i32::try_from((next - now).as_millis().max(1)).unwrap_or(i32::MAX);
            let mut fds = Vec::with_capacity(3);
            let want_write = self.stdin.is_some() && self.written < self.pending.len();
            if let (true, Some(s)) = (want_write, &self.stdin) {
                fds.push(pollfd(s.as_raw_fd(), libc::POLLOUT));
            }
            if let Some(s) = &self.stdout {
                fds.push(pollfd(s.as_raw_fd(), libc::POLLIN));
            }
            if let Some(s) = &self.stderr {
                fds.push(pollfd(s.as_raw_fd(), libc::POLLIN));
            }
            if fds.is_empty() {
                return Err(Failure::Eof);
            }
            // SAFETY: `fds` is a valid, exclusively borrowed array of pollfd.
            let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == IoKind::Interrupted {
                    continue;
                }
                return Err(Failure::Pipe(err));
            }
            for p in &fds {
                if p.revents == 0 {
                    continue;
                }
                let fd = p.fd;
                if self.stdin.as_ref().is_some_and(|s| s.as_raw_fd() == fd) {
                    self.write_stdin()?;
                } else if self.stdout.as_ref().is_some_and(|s| s.as_raw_fd() == fd) {
                    self.read_stdout()?;
                } else if self.stderr.as_ref().is_some_and(|s| s.as_raw_fd() == fd) {
                    self.read_stderr();
                }
            }
        }
    }

    fn timer_fired(&mut self) -> std::result::Result<(), Failure> {
        let what = match self.phase {
            Phase::Launch => "the bridge handshake",
            Phase::Request | Phase::Ready | Phase::Commit | Phase::Await => "the bridge response",
        };
        match self.timing {
            Timing::Bounded => Err(Failure::Timeout),
            Timing::Patient => {
                (self.bridge.warn)(&format!(
                    "{what} is slow; still waiting because a refresh must not abandon its store call"
                ));
                self.deadline = None;
                Ok(())
            }
        }
    }

    fn write_stdin(&mut self) -> std::result::Result<(), Failure> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Ok(());
        };
        #[cfg(not(target_vendor = "apple"))]
        let mut sigpipe = SigpipeBlocked::new();
        while self.written < self.pending.len() {
            match stdin.write(&self.pending[self.written..]) {
                Ok(0) => break,
                Ok(n) => {
                    self.written += n;
                    if matches!(self.phase, Phase::Request | Phase::Commit) {
                        self.frame_accepted = self.written;
                    }
                }
                Err(e) if e.kind() == IoKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == IoKind::Interrupted => {}
                Err(e) if e.kind() == IoKind::BrokenPipe => {
                    // The child closed stdin; its stdout EOF decides the outcome.
                    #[cfg(not(target_vendor = "apple"))]
                    sigpipe.raised();
                    self.stdin = None;
                    return Ok(());
                }
                Err(e) => return Err(Failure::Pipe(e)),
            }
        }
        if self.written < self.pending.len() {
            return Ok(());
        }
        match self.phase {
            // A mutation waits for `ready` with stdin open.
            Phase::Request if self.commit.is_some() => self.phase = Phase::Ready,
            Phase::Request | Phase::Commit => {
                // Closing stdin tells the bridge the request is complete.
                self.stdin = None;
                self.phase = Phase::Await;
            }
            Phase::Launch | Phase::Ready | Phase::Await => {}
        }
        Ok(())
    }

    fn read_stdout(&mut self) -> std::result::Result<(), Failure> {
        let Some(stdout) = self.stdout.as_mut() else {
            return Ok(());
        };
        let mut buf = Zeroizing::new([0u8; READ_CHUNK]);
        loop {
            match stdout.read(&mut *buf) {
                Ok(0) => {
                    self.stdout = None;
                    return Ok(());
                }
                Ok(n) => {
                    self.out.extend_from_slice(&buf[..n]);
                    if self.out.len() > OUT_MAX {
                        return Err(Failure::Malformed("bridge output exceeds the frame limit"));
                    }
                }
                Err(e) if e.kind() == IoKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == IoKind::Interrupted => {}
                Err(e) => return Err(Failure::Pipe(e)),
            }
        }
    }

    fn read_stderr(&mut self) {
        let Some(stderr) = self.stderr.as_mut() else {
            return;
        };
        let mut buf = [0u8; 4096];
        // A bounded number of reads per wake-up, so a bridge that writes
        // stderr without pause cannot keep the loop from its timers; poll
        // reports the rest on the next pass.
        for _ in 0..16 {
            match stderr.read(&mut buf) {
                Ok(0) => {
                    self.stderr = None;
                    return;
                }
                Ok(n) => {
                    self.err_tail.extend_from_slice(&buf[..n]);
                    if self.err_tail.len() > STDERR_KEEP {
                        let cut = self.err_tail.len() - STDERR_KEEP;
                        self.err_tail.drain(..cut);
                    }
                }
                Err(e) if e.kind() == IoKind::Interrupted => {}
                Err(_) => return,
            }
        }
    }

    /// Advances the protocol on the bytes read so far.
    fn try_response(&mut self) -> std::result::Result<Option<Response>, Failure> {
        if self.phase == Phase::Launch {
            let have = self.out.len().min(HANDSHAKE.len());
            if self.out[..have] != HANDSHAKE[..have] {
                return Err(Failure::Malformed("unexpected bridge handshake"));
            }
            if self.out.len() >= HANDSHAKE.len() && self.written == self.pending.len() {
                self.out.drain(..HANDSHAKE.len());
                self.phase = Phase::Request;
                self.pending = std::mem::take(&mut self.frame);
                self.written = 0;
                self.deadline = Some(Instant::now() + self.bridge.timers.response);
            } else if self.stdout.is_none() {
                return Err(Failure::Eof);
            } else {
                return Ok(None);
            }
        }
        match self.phase {
            Phase::Request | Phase::Commit => {
                if !self.out.is_empty() {
                    return Err(Failure::Malformed(
                        "bridge answered before the request was complete",
                    ));
                }
            }
            Phase::Ready => {
                let Some(body) = self.whole_frame()? else {
                    return self.unanswered();
                };
                if wire::is_ready(self.op, body) {
                    self.out.clear();
                    self.phase = Phase::Commit;
                    self.pending = self.commit.take().expect("a mutation has a commit");
                    self.written = 0;
                    self.frame_accepted = 0;
                    return Ok(None);
                }
                // An answer before the commit can only refuse the change.
                return match wire::decode_response(self.op, body) {
                    Ok(Response::Stored(_) | Response::Deleted) => Err(Failure::Malformed(
                        "bridge reported a change before the commit",
                    )),
                    Ok(response) => Ok(Some(response)),
                    Err(m) => Err(Failure::Malformed(m.0)),
                };
            }
            Phase::Await => {
                if let Some(body) = self.whole_frame()? {
                    return wire::decode_response(self.op, body)
                        .map(Some)
                        .map_err(|m| Failure::Malformed(m.0));
                }
            }
            Phase::Launch => unreachable!("handled above"),
        }
        self.unanswered()
    }

    /// The body of the one complete frame read so far, if there is one.
    fn whole_frame(&self) -> std::result::Result<Option<&[u8]>, Failure> {
        if self.out.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_le_bytes(self.out[..4].try_into().expect("4 bytes")) as usize;
        if len > FRAME_MAX {
            return Err(Failure::Malformed("response frame over the limit"));
        }
        if self.out.len() < 4 + len {
            return Ok(None);
        }
        if self.out.len() > 4 + len {
            return Err(Failure::Malformed("bytes after the response frame"));
        }
        Ok(Some(&self.out[4..]))
    }

    /// No answer yet: an error if none can come.
    fn unanswered(&self) -> std::result::Result<Option<Response>, Failure> {
        if self.stdout.is_none() {
            return Err(Failure::Eof);
        }
        Ok(None)
    }

    fn stderr_note(&self) -> String {
        let text: String = String::from_utf8_lossy(&self.err_tail)
            .chars()
            .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
            .collect();
        let text = text.trim();
        if text.is_empty() {
            String::new()
        } else {
            format!(" (bridge stderr: {text})")
        }
    }

    /// Whether the bridge has exited, recording its exit code.
    fn reap(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(Some(status)) => {
                self.exit_code = status.code();
                true
            }
            _ => false,
        }
    }

    /// The exit code of a bridge that ended a mutation's exchange after
    /// taking its commit, waiting briefly for an exit not yet reaped. A
    /// bridge that exits on its own closes its pipes just before it can be
    /// reaped; one still running after `EXIT_GRACE` is killed and has none.
    fn awaited_exit_code(&mut self) -> Option<i32> {
        let deadline = Instant::now() + EXIT_GRACE;
        while self.exited_at.is_none() && !self.reap() && Instant::now() < deadline {
            std::thread::sleep(EXIT_TICK);
        }
        self.exit_code
    }

    fn classify(&mut self, failure: Failure) -> Error {
        let refused = if self.phase == Phase::Await
            && self.op.is_mutation()
            && matches!(failure, Failure::Eof)
        {
            self.awaited_exit_code()
                .filter(|code| COMMIT_NOT_APPLIED.contains(code))
        } else {
            None
        };
        let note = self.stderr_note();
        let reason = match &failure {
            Failure::Eof => "the bridge exited".to_owned(),
            Failure::Timeout => "the bridge timed out".to_owned(),
            Failure::Malformed(what) => format!("malformed bridge output: {what}"),
            Failure::Pipe(e) => format!("bridge pipe error: {e}"),
        };
        match self.phase {
            Phase::Launch => Error::new(
                ErrorKind::BridgeLaunch,
                format!("{reason} before its handshake{note}"),
            ),
            Phase::Request => Error::new(
                ErrorKind::Bridge,
                format!(
                    "{reason} with {} of {} request bytes delivered; nothing was changed{note}",
                    self.frame_accepted,
                    self.pending.len()
                ),
            ),
            // The bridge changes nothing until it has the whole commit and
            // the end of its input.
            Phase::Ready => Error::new(
                ErrorKind::Bridge,
                format!("{reason} before the bridge was ready; nothing was changed{note}"),
            ),
            Phase::Commit => Error::new(
                ErrorKind::Bridge,
                format!(
                    "{reason} with {} of {} commit bytes delivered; nothing was changed{note}",
                    self.frame_accepted,
                    self.pending.len()
                ),
            ),
            Phase::Await if let Some(code) = refused => Error::new(
                ErrorKind::Bridge,
                format!(
                    "{reason} with exit code {code} before applying the commit; nothing was changed{note}"
                ),
            ),
            Phase::Await if self.op.is_mutation() => Error::new(
                ErrorKind::OutcomeUnknown,
                format!(
                    "{reason} after the commit was delivered; the change may or may not have been made{note}"
                ),
            ),
            Phase::Await => Error::new(ErrorKind::Bridge, format!("{reason}{note}")),
        }
    }
}

struct RawFd(std::os::fd::RawFd);

impl AsRawFd for RawFd {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.0
    }
}

fn pollfd(fd: std::os::fd::RawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

/// Windows PowerShell's place on the C: drive.
const POWERSHELL_ON_C: &str = "Windows/System32/WindowsPowerShell/v1.0/powershell.exe";

/// The default PowerShell for this process, from the system's own sources.
pub(crate) fn system_powershell() -> Powershell {
    default_powershell(
        Path::new("/proc/self/mountinfo"),
        Path::new("/etc/wsl.conf"),
    )
}

/// The default PowerShell: Windows PowerShell where the C: drive is mounted
/// now, as the mount table shows it. Only that path is run. Failing that,
/// the path is a guess, kept for `doctor` and the error: under the
/// automount root from `/etc/wsl.conf` (default `/mnt/`), which says where
/// the next start of the distro mounts the drive. A config that exists but
/// cannot be read leaves the root unknown, and `/mnt/` is assumed.
pub(crate) fn default_powershell(mountinfo: &Path, wsl_conf: &Path) -> Powershell {
    if let Some(path) = mounted_powershell(mountinfo) {
        return Powershell::exact(path);
    }
    let (root, unverified) = match std::fs::read(wsl_conf) {
        Ok(bytes) => (
            automount_root(&String::from_utf8_lossy(&bytes)),
            "no mount of the C: drive holds it".to_owned(),
        ),
        Err(e) if e.kind() == IoKind::NotFound => {
            (None, "no mount of the C: drive holds it".to_owned())
        }
        Err(e) => (
            None,
            format!(
                "no mount of the C: drive holds it, and {} could not be read ({e}), so the \
                 automount root /mnt/ was assumed",
                wsl_conf.display()
            ),
        ),
    };
    let mut path = PathBuf::from(root.unwrap_or_else(|| "/mnt/".to_owned()));
    path.push("c");
    path.push(POWERSHELL_ON_C);
    Powershell {
        path,
        unverified: Some(unverified),
    }
}

/// PowerShell under a current mount of the C: drive, from a
/// `/proc/self/mountinfo`: the first such mount that holds it. Only the
/// kernel file systems WSL mounts drives with count (`9p`, `drvfs`,
/// `virtiofs`). An unprivileged user cannot mount those, so such an entry is
/// as trustworthy as `/etc/wsl.conf`, while a FUSE mount may name any
/// source. The drive shows as the mount source (`C:\`) or as a `path=C:\`
/// option. The mount must be of the whole drive (root `/`, not a bind
/// mount of a folder in it), and it must be the mount that shows the
/// PowerShell path: none other is stacked on its mount point or on a
/// folder between it and PowerShell. The path is not resolved further: a
/// symbolic link under `C:\Windows` takes a Windows administrator, and
/// mounts take root, and both can already read the user's DPAPI secrets.
fn mounted_powershell(mountinfo: &Path) -> Option<PathBuf> {
    let table = std::fs::read(mountinfo).ok()?;
    let mounts: Vec<Mount> = table
        .split(|&b| b == b'\n')
        .filter_map(parse_mount)
        .collect();
    mounts
        .iter()
        .enumerate()
        .filter(|(_, mount)| mount.whole_c)
        .map(|(row, mount)| (row, mount.point.join(POWERSHELL_ON_C)))
        .find(|(row, path)| shown_by(&mounts, path) == Some(*row) && path.is_file())
        .map(|(_, path)| path)
}

/// One mountinfo line: where it mounts, and whether it mounts the whole C:
/// drive with a file system WSL uses for drives.
struct Mount {
    point: PathBuf,
    whole_c: bool,
}

/// The row of the mount through which `path` is reached: the one on the
/// deepest mount point above it, and of mounts stacked on that point the
/// last, which hides the others.
fn shown_by(mounts: &[Mount], path: &Path) -> Option<usize> {
    mounts
        .iter()
        .enumerate()
        .filter(|(_, mount)| path.starts_with(&mount.point))
        .max_by_key(|(row, mount)| (mount.point.components().count(), *row))
        .map(|(row, _)| row)
}

/// One mountinfo line, parsed. The fields are the kernel's: the root of the
/// mount within its file system is the fourth, the mount point the fifth,
/// and after the optional fields a `-` precedes the file system type, the
/// source and the super options.
fn parse_mount(line: &[u8]) -> Option<Mount> {
    use std::os::unix::ffi::OsStringExt;
    let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
    let root = *fields.get(3)?;
    let point = PathBuf::from(OsString::from_vec(unescape_mountinfo(fields.get(4)?)));
    let names_c = || -> Option<bool> {
        let dash = 6 + fields.get(6..)?.iter().position(|f| *f == b"-")?;
        let fstype = *fields.get(dash + 1)?;
        let source = unescape_mountinfo(fields.get(dash + 2)?);
        let options = unescape_mountinfo(fields.get(dash + 3)?);
        if !matches!(fstype, b"9p" | b"drvfs" | b"virtiofs") {
            return Some(false);
        }
        let is_c = |s: &[u8]| s.eq_ignore_ascii_case(b"C:\\") || s.eq_ignore_ascii_case(b"C:");
        Some(
            is_c(&source)
                || options
                    .split(|&b| b == b',' || b == b';')
                    .any(|option| option.strip_prefix(b"path=").is_some_and(is_c)),
        )
    };
    Some(Mount {
        whole_c: root == b"/" && names_c() == Some(true),
        point,
    })
}

/// A mountinfo field with the kernel's `\ooo` octal escapes (for space,
/// tab, newline and backslash) decoded.
fn unescape_mountinfo(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&first, tail)) = rest.split_first() {
        let code = match tail {
            [a @ b'0'..=b'3', b @ b'0'..=b'7', c @ b'0'..=b'7', ..] if first == b'\\' => {
                Some((a - b'0') * 64 + (b - b'0') * 8 + (c - b'0'))
            }
            _ => None,
        };
        match code {
            Some(byte) => {
                out.push(byte);
                rest = &tail[3..];
            }
            None => {
                out.push(first);
                rest = tail;
            }
        }
    }
    out
}

/// `root` from the `[automount]` section of a wsl.conf, read by the rules
/// of WSL's own parser (`src/shared/configfile/configfile.cpp` in
/// microsoft/WSL): `#` starts a comment outside double quotes and `;` is
/// literal; quotes open and close anywhere in a value and are removed; `\\`,
/// `\"`, `\b`, `\n` and `\t` are escapes and a backslash before a newline
/// continues the value; a line with another escape, an unterminated quote or
/// a malformed name is ignored; trailing blanks are trimmed; section and key
/// names match case-insensitively; the first valid `root` wins. Like WSL, an
/// empty root means `/` and the result ends with `/`. A relative root gives
/// `None`.
fn automount_root(text: &str) -> Option<String> {
    let mut chars = text.chars().peekable();
    let mut key = WslKey::default();
    loop {
        skip_blanks(&mut chars);
        let c = *chars.peek()?;
        match c {
            '\n' | '\r' => {
                chars.next();
            }
            '#' => skip_line(&mut chars),
            '[' => {
                chars.next();
                if !key.section_header(&mut chars) {
                    skip_line(&mut chars);
                }
            }
            _ => {
                if let Some(value) = key.key_value(&mut chars)
                    && key.name().eq_ignore_ascii_case("automount.root")
                {
                    if value.is_empty() {
                        return Some("/".to_owned());
                    }
                    if !value.starts_with('/') {
                        return None;
                    }
                    let mut v = value;
                    if !v.ends_with('/') {
                        v.push('/');
                    }
                    return Some(v);
                }
            }
        }
    }
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn skip_blanks(chars: &mut Chars) {
    while matches!(chars.peek(), Some(' ' | '\t')) {
        chars.next();
    }
}

/// Consumes the rest of the line, its newline included.
fn skip_line(chars: &mut Chars) {
    for c in chars.by_ref() {
        if c == '\n' {
            break;
        }
    }
}

/// WSL's key buffer: the section name, then `.` and the key name. WSL keeps
/// one buffer for both, so a header that turns out malformed after its name
/// has replaced the section name while the section length stays that of the
/// last valid header; the keys that follow are named with the new name cut
/// or NUL-padded to that length.
#[derive(Default)]
struct WslKey {
    buf: String,
    section_len: usize,
}

impl WslKey {
    /// The full key name as WSL compares it: up to the first NUL.
    fn name(&self) -> &str {
        self.buf.split('\0').next().unwrap_or("")
    }

    /// Appends an ASCII letter followed by ASCII letters and digits.
    fn push_word(&mut self, chars: &mut Chars) -> bool {
        let Some(first) = chars.next_if(char::is_ascii_alphabetic) else {
            return false;
        };
        self.buf.push(first);
        while let Some(c) = chars.next_if(char::is_ascii_alphanumeric) {
            self.buf.push(c);
        }
        true
    }

    /// The rest of a `[section]` line after `[`, its trailing comment
    /// included. False, with the offending character left unread, if it is
    /// malformed.
    fn section_header(&mut self, chars: &mut Chars) -> bool {
        if !chars.peek().is_some_and(char::is_ascii_alphabetic) {
            return false;
        }
        self.buf.clear();
        self.push_word(chars);
        if chars.next_if_eq(&']').is_none() {
            return false;
        }
        skip_blanks(chars);
        match chars.peek() {
            None | Some('\n' | '\r') => {}
            Some('#') => skip_line(chars),
            Some(_) => return false,
        }
        self.section_len = self.buf.len();
        true
    }

    /// A `key = value` line, consumed up to its line end. `None` if WSL
    /// ignores it.
    fn key_value(&mut self, chars: &mut Chars) -> Option<String> {
        if !chars.peek().is_some_and(char::is_ascii_alphabetic) {
            skip_line(chars);
            return None;
        }
        // The section name is ASCII, so the length counts characters too.
        let len = self.section_len;
        self.buf.truncate(len);
        while self.buf.len() < len {
            self.buf.push('\0');
        }
        if len > 0 {
            self.buf.push('.');
        }
        self.push_word(chars);
        skip_blanks(chars);
        if chars.next_if_eq(&'=').is_none() {
            skip_line(chars);
            return None;
        }
        skip_blanks(chars);
        let mut value = String::new();
        let mut trimmed = 0;
        let mut in_quote = false;
        while let Some(c) = chars.next_if(|c| !matches!(c, '\n' | '\r')) {
            match c {
                '"' => in_quote = !in_quote,
                '\\' => match chars.next() {
                    Some(e @ ('\\' | '"')) => value.push(e),
                    Some('b') => value.push('\u{8}'),
                    Some('n') => value.push('\n'),
                    Some('t') => value.push('\t'),
                    Some('\n') => {}
                    _ => {
                        skip_line(chars);
                        return None;
                    }
                },
                '#' if !in_quote => {
                    skip_line(chars);
                    break;
                }
                c => value.push(c),
            }
            if !matches!(c, ' ' | '\t') {
                trimmed = value.len();
            }
        }
        if in_quote {
            skip_line(chars);
            return None;
        }
        value.truncate(trimmed);
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automount_root_is_read_from_its_section_only() {
        assert_eq!(
            automount_root("[automount]\nroot = /win\n"),
            Some("/win/".into())
        );
        assert_eq!(
            automount_root("[network]\nroot=/x/\n[automount]\nenabled=true\n"),
            None
        );
        assert_eq!(
            automount_root("[Automount]\n  ROOT=\"/drives/\" # custom\n"),
            Some("/drives/".into())
        );
        assert_eq!(automount_root("root = /early/\n[automount]\n"), None);
        assert_eq!(automount_root("[automount]\nroot=relative\n"), None);
    }

    /// Each case is what WSL's own parser makes of the line.
    #[test]
    fn automount_root_follows_the_wsl_parser() {
        for (conf, root) in [
            // `#` is literal inside quotes; `;` is never a comment.
            (
                "[automount]\nroot = \"/drives#local/\"\n",
                Some("/drives#local/"),
            ),
            (
                "[automount]\nroot = /drives;local/\n",
                Some("/drives;local/"),
            ),
            ("[automount]\nroot = /drives#local/\n", Some("/drives/")),
            // Quotes anywhere are removed; escapes are decoded.
            ("[automount]\nroot = /a\" b\"/\n", Some("/a b/")),
            ("[automount]\nroot = /a\\\"b\\\\c/\n", Some("/a\"b\\c/")),
            // A backslash before the newline continues the value.
            ("[automount]\nroot = /con\\\ntinued/\n", Some("/continued/")),
            // Trailing blanks are trimmed, quoted ones kept; CRLF ends a line.
            ("[automount]\nroot = /t \t\n", Some("/t/")),
            ("[automount]\nroot = \"/q \"\n", Some("/q /")),
            ("[automount]\r\nroot = /crlf/\r\n", Some("/crlf/")),
            // A header may carry a comment. After a malformed one, keys are
            // named with its name cut or padded to the last valid section's
            // length.
            ("[automount] # c\nroot = /h/\n", Some("/h/")),
            ("[automount]\n[auto mount]\nroot = /h/\n", None),
            ("[automount]\n[automount]x\nroot = /h/\n", Some("/h/")),
            ("[automount]x\nroot = /h/\n", None),
            ("[automount]\n[automountx\nroot = /h/\n", Some("/h/")),
            ("[automount]\n[1]\nroot = /h/\n", Some("/h/")),
            ("[network]\n[automountxy]z\nroot = /h/\n", None),
            ("[abcdefghi]\n[automountxy]z\nroot = /h/\n", Some("/h/")),
            // An ignored line leaves the next `root` to win; the first valid
            // one wins.
            (
                "[automount]\nroot = \"/open\nroot = /second/\n",
                Some("/second/"),
            ),
            (
                "[automount]\nroot = /bad\\q\nroot = /second/\n",
                Some("/second/"),
            ),
            (
                "[automount]\nroot = /first\nroot = /second/\n",
                Some("/first/"),
            ),
            ("[automount]\nr_oot = /x/\nroot = /y/\n", Some("/y/")),
            // An empty root is `/`.
            ("[automount]\nroot =\n", Some("/")),
        ] {
            assert_eq!(automount_root(conf).as_deref(), root, "{conf:?}");
        }
    }

    const MNT_POWERSHELL: &str = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe";

    #[test]
    fn default_powershell_uses_mnt_without_a_config() {
        let missing = default_powershell(
            Path::new("/nonexistent/mountinfo"),
            Path::new("/nonexistent/wsl.conf"),
        );
        assert_eq!(missing.path, PathBuf::from(MNT_POWERSHELL));
        assert!(missing.unverified.is_some());
    }

    #[test]
    fn default_powershell_reads_a_config_that_is_not_utf8() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("wsl.conf");
        std::fs::write(&conf, b"# caf\xe9\n[automount]\nroot = /drives/\n").unwrap();
        let found = default_powershell(Path::new("/nonexistent/mountinfo"), &conf);
        assert_eq!(
            found.path,
            PathBuf::from("/drives/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")
        );
        assert!(found.unverified.is_some());
    }

    /// Places PowerShell under `<dir>/<drive>` and returns that mount point
    /// in mountinfo's escaped form.
    fn drive_with_powershell(dir: &Path, drive: &str) -> String {
        let mount_point = dir.join(drive);
        let powershell = mount_point.join(POWERSHELL_ON_C);
        std::fs::create_dir_all(powershell.parent().unwrap()).unwrap();
        std::fs::write(&powershell, b"").unwrap();
        mount_point
            .to_str()
            .unwrap()
            .replace('\\', "\\134")
            .replace(' ', "\\040")
    }

    fn table(dir: &Path, lines: &[String]) -> PathBuf {
        let path = dir.join("mountinfo");
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        path
    }

    #[test]
    fn a_pending_root_edit_keeps_the_mounted_powershell() {
        // The distro mounted C: under "old root" and wsl.conf now names
        // another root that takes effect at the next start.
        let dir = tempfile::tempdir().unwrap();
        let old = drive_with_powershell(dir.path(), "old root/c");
        let conf = dir.path().join("wsl.conf");
        std::fs::write(&conf, "[automount]\nroot = /new/\n").unwrap();
        let mountinfo = table(
            dir.path(),
            &[
                "22 1 8:48 / / rw,relatime - ext4 /dev/sdd rw".to_owned(),
                format!(
                    "60 22 0:52 / {old} rw,noatime shared:5 - 9p C:\\134 \
                     rw,dirsync,aname=drvfs;path=C:\\134;uid=1000;gid=1000;symlinkroot=/mnt/,trans=fd"
                ),
            ],
        );
        let found = default_powershell(&mountinfo, &conf);
        assert_eq!(
            found.path,
            dir.path().join("old root/c").join(POWERSHELL_ON_C)
        );
        assert_eq!(found.unverified, None);
    }

    #[test]
    fn the_mount_table_names_c_by_source_or_path_option() {
        let dir = tempfile::tempdir().unwrap();
        let by_source = drive_with_powershell(dir.path(), "a/c");
        let by_option = drive_with_powershell(dir.path(), "b/c");
        let mountinfo = |line: String| table(dir.path(), &[line]);
        let conf = Path::new("/nonexistent/wsl.conf");

        let wsl1 = mountinfo(format!(
            "40 22 0:40 / {by_source} rw - drvfs C:\\134 rw,uid=1000"
        ));
        assert_eq!(
            default_powershell(&wsl1, conf).path,
            dir.path().join("a/c").join(POWERSHELL_ON_C)
        );
        let named = mountinfo(format!(
            "40 22 0:40 / {by_option} rw - virtiofs drvfsC rw,aname=drvfs;path=c:\\134;uid=0"
        ));
        assert_eq!(
            default_powershell(&named, conf).path,
            dir.path().join("b/c").join(POWERSHELL_ON_C)
        );
    }

    #[test]
    fn untrusted_or_empty_mounts_of_c_are_passed_over() {
        let dir = tempfile::tempdir().unwrap();
        let fuse = drive_with_powershell(dir.path(), "fuse/c");
        let other_drive = drive_with_powershell(dir.path(), "d");
        let empty = dir.path().join("empty/c");
        std::fs::create_dir_all(&empty).unwrap();
        let mountinfo = table(
            dir.path(),
            &[
                // A FUSE mount may claim any source.
                format!("50 22 0:60 / {fuse} rw - fuse.sshfs C:\\134 rw,user_id=1001"),
                format!("51 22 0:61 / {other_drive} rw - 9p D:\\134 rw,aname=drvfs;path=D:\\134"),
                format!(
                    "52 22 0:62 / {} rw - 9p C:\\134 rw,aname=drvfs;path=C:\\134",
                    empty.display()
                ),
                "truncated line".to_owned(),
            ],
        );
        let fallback = default_powershell(&mountinfo, Path::new("/nonexistent/wsl.conf"));
        assert_eq!(fallback.path, PathBuf::from(MNT_POWERSHELL));
        assert!(fallback.unverified.is_some());
    }

    #[test]
    fn only_a_whole_drive_mount_that_shows_powershell_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        let c = drive_with_powershell(dir.path(), "c");
        let conf = Path::new("/nonexistent/wsl.conf");
        let whole = |id: u32| format!("{id} 22 0:52 / {c} rw - 9p C:\\134 rw,aname=drvfs");
        let found = |lines: &[String]| default_powershell(&table(dir.path(), lines), conf);
        let expected = dir.path().join("c").join(POWERSHELL_ON_C);

        // A mount below C: that PowerShell is not under changes nothing, nor
        // does a whole-drive mount stacked on another file system.
        for lines in [
            vec![
                whole(60),
                format!("61 60 0:70 / {c}/Users rw - tmpfs tmpfs rw"),
            ],
            vec![format!("59 22 0:69 / {c} rw - tmpfs tmpfs rw"), whole(60)],
        ] {
            let taken = found(&lines);
            assert_eq!((taken.path, taken.unverified), (expected.clone(), None));
        }

        // A bind mount of a folder of C:, another file system stacked on the
        // mount, or one on a folder above PowerShell: none is taken.
        for lines in [
            vec![format!(
                "60 22 0:52 /Users/me/fake {c} rw - 9p C:\\134 rw,aname=drvfs"
            )],
            vec![whole(60), format!("61 60 0:70 / {c} rw - tmpfs tmpfs rw")],
            vec![
                whole(60),
                format!("61 60 0:70 / {c}/Windows/System32 rw - tmpfs tmpfs rw"),
            ],
        ] {
            let passed_over = found(&lines);
            assert!(passed_over.unverified.is_some(), "{lines:?}");
            assert_eq!(passed_over.path, PathBuf::from(MNT_POWERSHELL), "{lines:?}");
        }
    }

    #[test]
    fn mountinfo_escapes_are_decoded() {
        assert_eq!(unescape_mountinfo(b"/a\\040b\\134c"), b"/a b\\c");
        assert_eq!(unescape_mountinfo(b"\\9\\12\\400x\\"), b"\\9\\12\\400x\\");
    }

    #[test]
    fn an_unreadable_config_makes_the_default_a_named_guess() {
        // A directory stands in for a config the caller may not read: it
        // fails the read for root too, which a mode-000 file would not.
        let dir = tempfile::tempdir().unwrap();
        let guess = default_powershell(Path::new("/nonexistent/mountinfo"), dir.path());
        assert_eq!(guess.path, PathBuf::from(MNT_POWERSHELL));
        let reason = guess.unverified.expect("the guess is marked");
        assert!(
            reason.contains(&dir.path().display().to_string()),
            "{reason}"
        );
    }

    /// A bridge for `path`, an executable that leaves `marker` behind when
    /// it runs.
    fn marking_bridge(dir: &Path, unverified: Option<String>) -> (Bridge, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let marker = dir.join("ran");
        let path = dir.join("powershell.exe");
        std::fs::write(&path, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let bridge = Bridge {
            powershell: Powershell { path, unverified },
            timers: Timers::default(),
            warn: std::sync::Arc::new(|_: &str| {}),
            extra_env: Vec::new(),
        };
        (bridge, marker)
    }

    #[test]
    fn a_guessed_powershell_is_never_run() {
        let dir = tempfile::tempdir().unwrap();
        let (bridge, marker) = marking_bridge(dir.path(), Some("no mount holds it".into()));
        let err = bridge
            .call("Distro", &Request::Identify, Timing::Bounded)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BridgeLaunch);
        let message = err.to_string();
        for part in [
            &bridge.powershell.path.display().to_string(),
            "no mount holds it",
            "WslOptions::powershell",
        ] {
            assert!(message.contains(part), "{message}");
        }
        assert!(!marker.exists());

        // The same file, verified, is run: the marker shows a launch.
        let verified = tempfile::tempdir().unwrap();
        let (bridge, marker) = marking_bridge(verified.path(), None);
        assert!(
            bridge
                .call("Distro", &Request::Identify, Timing::Bounded)
                .is_err()
        );
        assert!(marker.exists());
    }

    /// Runs the bootstrap in real PowerShell, launched as the bridge is, and
    /// sends it a framed script. Ignored by default: `make bootstrap-test`
    /// runs it with `BOOTSTRAP_TEST_POWERSHELL` naming the PowerShell to use.
    #[test]
    #[ignore = "needs PowerShell; run by make bootstrap-test"]
    fn the_bootstrap_runs_a_framed_script_in_powershell() {
        let powershell = std::env::var_os("BOOTSTRAP_TEST_POWERSHELL")
            .expect("BOOTSTRAP_TEST_POWERSHELL names the PowerShell to run");
        // A bootstrap that never exits fails the test instead of hanging it.
        const DEADLINE: Duration = Duration::from_secs(60);
        let run = |what: &str, input: &[u8]| {
            let mut child = Command::new(&powershell)
                .args(LAUNCH_ARGS)
                .arg(encoded_bootstrap())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(input).unwrap();
            let drain = |mut pipe: Box<dyn Read + Send>| {
                std::thread::spawn(move || {
                    let mut text = String::new();
                    pipe.read_to_string(&mut text).unwrap();
                    text
                })
            };
            let stdout = drain(Box::new(child.stdout.take().unwrap()));
            let stderr = drain(Box::new(child.stderr.take().unwrap()));
            let started = Instant::now();
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if started.elapsed() > DEADLINE {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("PowerShell did not exit within {DEADLINE:?} on {what}");
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            (
                status.code(),
                stdout.join().unwrap(),
                stderr.join().unwrap(),
            )
        };
        let script = "param($stream) [Console]::Out.Write('ran:' + $stream.CanRead)";
        let mut framed = (script.len() as i32).to_le_bytes().to_vec();
        framed.extend_from_slice(script.as_bytes());
        let (code, stdout, stderr) = run("a whole frame", &framed);
        assert_eq!((code, stdout.as_str()), (Some(0), "ran:True"), "{stderr}");
        // Input that ends inside the frame stops the bootstrap with exit 3.
        let (code, stdout, stderr) = run("a truncated frame", &framed[..framed.len() - 1]);
        assert_eq!((code, stdout.as_str()), (Some(3), ""), "{stderr}");
    }

    #[test]
    fn bootstrap_fits_a_command_line_and_holds_no_placeholder() {
        // Windows limits a command line to 32,767 characters.
        assert!(encoded_bootstrap().len() < 4096);
        assert!(SCRIPT.len() < 1024 * 1024);
    }
}
