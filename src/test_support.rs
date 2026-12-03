//! Test support: a fake bridge driven by fault tokens, a process that holds
//! an entry lock, store constructors with scaled-down timers, a scanner
//! for plaintext canaries, and the in-distro steps of the real-WSL driver.
//!
//! The fake bridge speaks the real protocol and keeps entries the way the
//! PowerShell bridge does (`<store>/<tool>/credentials/<entry-id>.dpapi`,
//! published by rename, versioned by the SHA-256 of the file, mutated
//! under a per-entry lock in `credentials/locks/` that it takes before
//! `ready` and holds until the change is made), but its "DPAPI" is a fixed
//! mask: it proves the protocol and the failure classification, never the
//! at-rest guarantee. Like the real bridge it waits a bounded time for a
//! commit (3 s) and for a mutation lock (2 s, then `busy`), and it appends
//! the op of every commit it reads to `<store>/.commits`.
//!
//! The fake reads its configuration from the environment:
//! `DPAPI_FAKE_STORE` (the store root), `DPAPI_FAKE_DISTRO` and
//! `DPAPI_FAKE_GUID` (the one registered distro), `DPAPI_FAKE_LOG` (a file
//! that receives one line per request op) and `DPAPI_FAKE_FAULT`, a
//! comma-separated list of tokens:
//!
//! | token                    | effect                                                   |
//! |--------------------------|----------------------------------------------------------|
//! | `exit-before-handshake`  | exits after reading the script                           |
//! | `hang-before-handshake`  | never sends the handshake                                |
//! | `slow-handshake:<ms>`    | sleeps before the handshake                              |
//! | `bad-handshake`          | sends a different first line                             |
//! | `stderr-noise`           | writes 64 KiB to stderr before the handshake             |
//! | `exit-during-request`    | exits after reading 4 request bytes                      |
//! | `stall-request`          | stops reading after 4 request bytes                      |
//! | `exit-after-request`     | exits after reading the request, doing nothing           |
//! | `hang-after-request`     | never answers, doing nothing                             |
//! | `slow-lock:<ms>`         | sleeps before taking a mutation's lock                   |
//! | `exit-after-ready`       | sends `ready`, exits 300 ms later without reading the commit |
//! | `exit-during-commit`     | sends `ready`, exits after reading 4 commit bytes        |
//! | `commit-timeout`         | sends `ready`, exits 300 ms later as if the commit timed out (code 7), not reading it |
//! | `commit-malformed`       | sends `ready`, exits 300 ms later as if the commit were malformed (code 4), not reading it |
//! | `exit-after-commit`      | reads the commit, then exits, doing nothing              |
//! | `hang-after-commit`      | reads the commit, then never answers, doing nothing      |
//! | `oversized-response`     | answers with a length over the frame limit, then hangs   |
//! | `apply-then-exit`        | performs the operation, then exits without answering     |
//! | `slow-apply:<ms>`        | sleeps before performing the op (a mutation: its commit read, under the lock) |
//! | `stderr-flood`           | after the request, writes stderr without end; no answer  |
//! | `orphan-pipes:<ms>`      | leaves a process holding stdout and stderr for that long |
//! | `relayed-response:<ms>`  | exits, leaving a process to send the answer that late    |
//! | `slow-response:<ms>`     | performs the operation, then sleeps before answering     |
//! | `garbage-response`       | answers with bytes that are not a response               |
//! | `trailing-response`      | answers with a byte after the frame                      |
//! | `error:<kind>`           | answers with that error status (`busy`, `corrupt`, ...)  |
//! | `busy-times:<n>`         | answers `busy` to the first `n` requests in this store   |
//! | `race-write`             | before a `set_if`, another writer replaces the entry     |
//! | `race-after-write`       | after a `set_if` stores, another writer replaces it      |
//! | `foreign-envelope`       | a `get` returns an envelope sealed for another binding   |
//! | `no-root-flush`          | `probe` reports that the volume root cannot be flushed   |
//! | `record-pid`             | appends its process id to `<store>/.bridge-pids`         |
//! | `linger:<ms>`            | answers, sleeps, then creates `<store>/.lingered`        |
//!
//! A token written `<op>=<token>` (for example `set_if=apply-then-exit`)
//! applies only to requests for that op (`identify`, `get`, `get_locked`,
//! `set`, `set_if`, `delete`, `probe`); tokens that act before the request is read ignore the
//! scope.
//!
//! A token written `<token>@<n>` (for example `exit-before-handshake@2`)
//! applies only to the `n`-th bridge launch in the store, counting from 0.

use std::path::{Path, PathBuf};

pub use crate::lock::HookPoint;

/// Every encoding of `canary` found in `haystack`: raw bytes, UTF-16LE,
/// JSON-escaped, hex (either case), a `Debug`-formatted byte list, and
/// Base64 at each of the three byte alignments.
pub fn canary_encodings(haystack: &[u8], canary: &[u8]) -> Vec<&'static str> {
    let mut scan = CanaryScan::new(canary);
    scan.feed(haystack);
    scan.finish()
}

/// [`canary_encodings`] over `input` read in bounded chunks, for files too
/// large to hold in memory, such as a distro's disk image. It finds what
/// the whole-buffer scan finds, matches across chunk boundaries included.
pub fn canary_encodings_in(
    mut input: impl std::io::Read,
    canary: &[u8],
) -> std::io::Result<Vec<&'static str>> {
    let mut scan = CanaryScan::new(canary);
    let mut chunk = vec![0; SCAN_CHUNK];
    loop {
        match input.read(&mut chunk) {
            Ok(0) => return Ok(scan.finish()),
            Ok(n) => scan.feed(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

const SCAN_CHUNK: usize = 1 << 20;

/// The most input one JSON escape spans: a surrogate pair, `\uXXXX\uXXXX`.
const ESCAPE_MAX: usize = 12;

/// The canary search over input that arrives in pieces. Each piece is
/// searched together with the end of the one before, kept one byte shorter
/// than the longest needle, so no match across a boundary is missed; the
/// JSON decoding holds back an escape that may continue in the next piece,
/// so it decodes exactly as it would the whole input at once.
struct CanaryScan {
    canary: Vec<u8>,
    /// Each encoding's name, its bytes and whether it was found.
    needles: Vec<(&'static str, Vec<u8>, bool)>,
    tail: Vec<u8>,
    /// Input from an escape that may continue in the next piece.
    pending: Vec<u8>,
    /// The end of the decoded input, one byte shorter than the canary.
    decoded_tail: Vec<u8>,
    json: bool,
}

impl CanaryScan {
    fn new(canary: &[u8]) -> Self {
        const BASE64: [&str; 3] = [
            "base64 (offset 0)",
            "base64 (offset 1)",
            "base64 (offset 2)",
        ];
        let utf16: Vec<u8> = String::from_utf8_lossy(canary)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let hex = crate::binding::hex(canary);
        let upper = hex.to_ascii_uppercase();
        let list = format!("{canary:?}");
        let mut needles = vec![
            ("raw", canary.to_vec()),
            ("utf-16le", utf16),
            ("hex", hex.into_bytes()),
            ("hex (upper case)", upper.into_bytes()),
            ("debug byte list", list.trim_matches(['[', ']']).into()),
        ];
        for (skip, name) in BASE64.iter().enumerate() {
            // The canary bytes from `skip` on start a 3-byte group whenever
            // the canary itself starts at offset (3 - skip) % 3 of the
            // encoded data, so their whole groups encode the same way in
            // every such context.
            let tail = canary.get(skip..).unwrap_or_default();
            let whole = &tail[..tail.len() / 3 * 3];
            needles.push((name, crate::base64::encode(whole).into_bytes()));
        }
        Self {
            canary: canary.to_vec(),
            needles: needles
                .into_iter()
                .filter(|(_, needle)| !needle.is_empty())
                .map(|(name, needle)| (name, needle, false))
                .collect(),
            tail: Vec::new(),
            pending: Vec::new(),
            decoded_tail: Vec::new(),
            json: false,
        }
    }

    fn feed(&mut self, piece: &[u8]) {
        let window = [self.tail.as_slice(), piece].concat();
        for (_, needle, found) in &mut self.needles {
            *found = *found || contains(&window, needle);
        }
        let longest = self.needles.iter().map(|(_, n, _)| n.len()).max();
        let keep = longest.unwrap_or(1) - 1;
        self.tail = window[window.len().saturating_sub(keep)..].to_vec();
        let input = [std::mem::take(&mut self.pending).as_slice(), piece].concat();
        self.decode(&input, false);
    }

    fn decode(&mut self, input: &[u8], last: bool) {
        let mut out = std::mem::take(&mut self.decoded_tail);
        let used = unescape_into(input, last, &mut out);
        self.pending = input[used..].to_vec();
        self.json = self.json || contains(&out, &self.canary);
        let keep = self.canary.len().saturating_sub(1);
        self.decoded_tail = out[out.len().saturating_sub(keep)..].to_vec();
    }

    fn finish(mut self) -> Vec<&'static str> {
        let pending = std::mem::take(&mut self.pending);
        self.decode(&pending, true);
        let mut found: Vec<&'static str> = self
            .needles
            .iter()
            .filter(|(_, _, found)| *found)
            .map(|(name, _, _)| *name)
            .collect();
        if self.json && !found.contains(&"raw") {
            found.push("json-escaped");
        }
        found
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|w| w[0] == needle[0] && w == needle)
}

/// The whole of `haystack` decoded as `unescape_into` decodes it.
#[cfg(test)]
fn json_unescape(haystack: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    unescape_into(haystack, true, &mut out);
    out
}

/// Appends `haystack` to `out` with every JSON string escape decoded,
/// whichever form an encoder chose (`\b` or `\u0008`, either hex case, `\/`,
/// a surrogate pair for a character outside the BMP); other bytes are kept
/// as they are. Returns how much of `haystack` it used: unless `last`, it
/// stops at a backslash too close to the end for the longest escape, which
/// the caller passes again with the next input.
fn unescape_into(haystack: &[u8], last: bool, out: &mut Vec<u8>) -> usize {
    fn unit(bytes: &[u8]) -> Option<u32> {
        let digits = std::str::from_utf8(bytes.get(..4)?).ok()?;
        u32::from_str_radix(digits, 16).ok()
    }
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i] == b'\\' && !last && haystack.len() - i < ESCAPE_MAX {
            return i;
        }
        if haystack[i] != b'\\' || i + 1 == haystack.len() {
            out.push(haystack[i]);
            i += 1;
            continue;
        }
        let short = match haystack[i + 1] {
            b'"' => Some(b'"'),
            b'\\' => Some(b'\\'),
            b'/' => Some(b'/'),
            b'b' => Some(0x08),
            b'f' => Some(0x0c),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            _ => None,
        };
        if let Some(b) = short {
            out.push(b);
            i += 2;
            continue;
        }
        let rest = &haystack[i + 2..];
        let decoded = match (haystack[i + 1], unit(rest)) {
            (b'u', Some(high @ 0xd800..=0xdbff)) => match rest.get(4..6) {
                Some(b"\\u") => unit(&rest[6..])
                    .filter(|low| (0xdc00..=0xdfff).contains(low))
                    .and_then(|low| {
                        char::from_u32(0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00))
                    })
                    .map(|c| (c, 12)),
                _ => None,
            },
            (b'u', Some(code)) => char::from_u32(code).map(|c| (c, 6)),
            _ => None,
        };
        match decoded {
            Some((c, len)) => {
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                i += len;
            }
            None => {
                out.push(b'\\');
                i += 1;
            }
        }
    }
    haystack.len()
}

/// Every file under `root`, recursively, for canary scans. Fails on anything
/// it cannot list, so a scan never passes over a part it did not see.
pub fn files_under(root: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let context = |path: &Path, e: std::io::Error| {
        std::io::Error::new(e.kind(), format!("{}: {e}", path.display()))
    };
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| context(&dir, e))? {
            let entry = entry.map_err(|e| context(&dir, e))?;
            let path = entry.path();
            if entry.file_type().map_err(|e| context(&path, e))?.is_dir() {
                stack.push(path);
            } else {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

/// The canonical binding bytes as hex, for the `hold-lock` helper.
pub fn binding_hex(binding: &crate::Binding) -> String {
    crate::binding::hex(binding.canonical())
}

fn binding_from_hex(text: &str) -> Option<crate::Binding> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect();
    crate::Binding::decode(&bytes?).ok()
}

/// `hold-lock <home> <binding hex>`: takes the entry lock with `<home>` as
/// the lock root, prints `locked`, and holds it until stdin closes.
pub fn hold_lock_main(args: &[String]) -> i32 {
    use std::io::{Read, Write};
    let [home, hex] = args else {
        eprintln!("usage: hold-lock <home> <binding hex>");
        return 2;
    };
    let Some(binding) = binding_from_hex(hex) else {
        eprintln!("invalid binding");
        return 2;
    };
    let space = crate::lock::LockSpace {
        root_override: Some(home.into()),
        hook: crate::lock::no_hook(),
    };
    let guard = match space.acquire(&binding, std::time::Duration::from_secs(10)) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let mut out = std::io::stdout();
    if out
        .write_all(b"locked\n")
        .and_then(|()| out.flush())
        .is_err()
    {
        return 1;
    }
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
    drop(guard);
    0
}

/// The binding fields of `profile` of the tool `demo-cli`.
fn fields(profile: &str) -> crate::BindingFields {
    crate::BindingFields {
        tool: "demo-cli".into(),
        profile: profile.into(),
        origin: crate::Origin {
            scheme: "https".into(),
            host: "service.example".into(),
            port: None,
        },
        account: Some("user@example.com".into()),
        kind: "oauth-bundle".into(),
        resource: None,
        oauth: None,
    }
}

#[cfg(unix)]
mod selftest;
#[cfg(unix)]
pub use selftest::{selftest_main, selftest_tool};

#[cfg(windows)]
pub use native::{NativeTest, write_loop_main};

#[cfg(windows)]
mod native {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use crate::lock::{HookPoint, LockSpace};
    use crate::{Binding, Store, WarnSink};

    /// A `windows-dpapi` store with its credential and lock roots under a
    /// test directory instead of the local application data folder.
    pub struct NativeTest {
        /// The credential root (`<root>\<tool>\credentials\<entry-id>.dpapi`).
        pub store_dir: PathBuf,
        /// The lock root (`<home>\dpapi-store\locks\<tool>`).
        pub home: PathBuf,
        pub hook: Option<Arc<dyn Fn(HookPoint) + Send + Sync>>,
        pub warn: Option<WarnSink>,
    }

    impl NativeTest {
        pub fn new(root: &Path) -> Self {
            Self {
                store_dir: root.join("store"),
                home: root.join("home"),
                hook: None,
                warn: None,
            }
        }

        /// A binding for `profile` of the tool `demo-cli`.
        pub fn binding(&self, profile: &str) -> Binding {
            Binding::windows(super::fields(profile)).expect("valid test binding")
        }

        /// The file that holds `binding`'s entry.
        pub fn entry_file(&self, binding: &Binding) -> PathBuf {
            self.store_dir
                .join(binding.tool())
                .join("credentials")
                .join(format!("{}.dpapi", binding.entry_id()))
        }

        pub fn store(&self) -> Store {
            std::fs::create_dir_all(&self.store_dir).expect("create the store root");
            std::fs::create_dir_all(&self.home).expect("create the lock root");
            Store::windows_from_parts(
                Some(self.store_dir.clone().into()),
                LockSpace {
                    root_override: Some(self.home.clone().into()),
                    hook: self.hook.clone().unwrap_or_else(crate::lock::no_hook),
                },
                self.warn.clone().unwrap_or_else(|| Arc::new(|_| {})),
            )
        }
    }

    /// `write-loop <root> <binding hex>`: overwrites the binding's entry in a
    /// [`NativeTest`] store under `<root>` with 64 KiB secrets, taking the
    /// entry lock for each write, until the process is killed. Prints
    /// `writing` after the first write.
    pub fn write_loop_main(args: &[String]) -> i32 {
        use std::io::Write;
        let [root, hex] = args else {
            eprintln!("usage: write-loop <root> <binding hex>");
            return 2;
        };
        let Some(binding) = super::binding_from_hex(hex) else {
            eprintln!("invalid binding");
            return 2;
        };
        let store = NativeTest::new(Path::new(root)).store();
        let mut secret = vec![b'w'; 64 * 1024];
        for round in 0u64.. {
            secret[..8].copy_from_slice(&round.to_le_bytes());
            let written = store
                .lock(&binding, std::time::Duration::from_secs(10))
                .and_then(|mut guard| store.set(&mut guard, &secret));
            if let Err(e) = written {
                eprintln!("{e}");
                return 1;
            }
            if round == 0 {
                let mut out = std::io::stdout();
                if out
                    .write_all(b"writing\n")
                    .and_then(|()| out.flush())
                    .is_err()
                {
                    return 1;
                }
            }
        }
        0
    }
}

#[cfg(unix)]
pub use unix::{FakeWsl, entry_file, fake_bridge_main};

#[cfg(unix)]
mod unix {
    use std::ffi::OsString;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use sha2::{Digest, Sha256};

    use crate::binding::{Backend, Binding, DistroGuid, WslIdentity};
    use crate::entry::{Expected, ProbeReport, Version};
    use crate::error::ErrorKind;
    use crate::limits::{FILE_MAX, FRAME_MAX};
    use crate::lock::{HookPoint, LockSpace};
    use crate::wire::bridge_side::{
        OwnedRequest, decode_commit, decode_request, encode_ready, encode_response,
    };
    use crate::wire::{HANDSHAKE, Op, Response};
    use crate::{Store, WarnSink};

    const FAKE_MAGIC: &[u8] = b"FAKEDPAPI";
    const MASK: u8 = 0x5a;
    const LOCK_WAIT: Duration = Duration::from_secs(2);
    const COMMIT_WAIT: Duration = Duration::from_secs(3);

    /// A `wsl-dpapi` store whose bridge is the test helper.
    pub struct FakeWsl {
        /// The test helper binary (`CARGO_BIN_EXE_dpapi-store-test-helper`).
        pub helper: PathBuf,
        /// Where the fake bridge keeps entries.
        pub store_dir: PathBuf,
        /// The lock root (stands in for the passwd home).
        pub home: PathBuf,
        /// This process's `WSL_DISTRO_NAME`, as the store sees it.
        pub distro: Option<String>,
        pub uid: u32,
        /// The distro the fake bridge knows, and its GUID.
        pub registered_distro: String,
        pub guid: String,
        /// `DPAPI_FAKE_FAULT`.
        pub faults: String,
        /// `DPAPI_FAKE_LOG`.
        pub log: Option<PathBuf>,
        pub handshake: Duration,
        pub response: Duration,
        pub linger: Duration,
        pub hook: Option<Arc<dyn Fn(HookPoint) + Send + Sync>>,
        pub warn: Option<WarnSink>,
    }

    impl FakeWsl {
        /// A store under `root` with the distro `Ubuntu`, this process's uid
        /// and short timers (handshake 3 s, response 3 s, linger 3 s).
        pub fn new(helper: impl Into<PathBuf>, root: &Path) -> Self {
            Self {
                helper: helper.into(),
                store_dir: root.join("store"),
                home: root.join("home"),
                distro: Some("Ubuntu".into()),
                // SAFETY: getuid has no preconditions.
                uid: unsafe { libc::getuid() },
                registered_distro: "Ubuntu".into(),
                guid: "0e2c9bd4-5c55-4a0e-9a85-3f8f62c3b0d1".into(),
                faults: String::new(),
                log: Some(root.join("bridge.log")),
                handshake: Duration::from_secs(3),
                response: Duration::from_secs(3),
                linger: Duration::from_secs(3),
                hook: None,
                warn: None,
            }
        }

        pub fn with_faults(mut self, faults: &str) -> Self {
            self.faults = faults.into();
            self
        }

        /// The identity a binding made in this environment carries.
        pub fn identity(&self) -> WslIdentity {
            WslIdentity {
                distro: self
                    .distro
                    .clone()
                    .unwrap_or_else(|| self.registered_distro.clone()),
                guid: DistroGuid::parse(&self.guid).expect("valid test GUID"),
                uid: self.uid,
            }
        }

        /// A binding for `profile` of the tool `demo-cli`.
        pub fn binding(&self, profile: &str) -> Binding {
            Binding::wsl(super::fields(profile), self.identity()).expect("valid test binding")
        }

        /// Whether a bridge started with `linger` finished.
        pub fn lingered(&self) -> bool {
            self.store_dir.join(".lingered").exists()
        }

        /// The process ids of the fake bridges started with `record-pid`.
        pub fn bridge_pids(&self) -> Vec<u32> {
            std::fs::read_to_string(self.store_dir.join(".bridge-pids"))
                .map(|t| t.lines().map(|l| l.parse().expect("a pid")).collect())
                .unwrap_or_default()
        }

        /// The ops of the commits the fake bridges have read, in order.
        pub fn commits(&self) -> Vec<String> {
            std::fs::read_to_string(self.store_dir.join(".commits"))
                .map(|t| t.lines().map(str::to_owned).collect())
                .unwrap_or_default()
        }

        /// The ops the fake bridge has received, in order.
        pub fn ops(&self) -> Vec<String> {
            self.log
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .map(|t| t.lines().map(str::to_owned).collect())
                .unwrap_or_default()
        }

        pub fn store(&self) -> Store {
            std::fs::create_dir_all(&self.store_dir).expect("create the fake store");
            std::fs::create_dir_all(&self.home).expect("create the lock home");
            let mut env: Vec<(OsString, OsString)> = vec![
                ("DPAPI_FAKE_STORE".into(), self.store_dir.clone().into()),
                (
                    "DPAPI_FAKE_DISTRO".into(),
                    self.registered_distro.clone().into(),
                ),
                ("DPAPI_FAKE_GUID".into(), self.guid.clone().into()),
                ("DPAPI_FAKE_FAULT".into(), self.faults.clone().into()),
            ];
            if let Some(log) = &self.log {
                env.push(("DPAPI_FAKE_LOG".into(), log.clone().into()));
            }
            Store::wsl_from_parts(
                crate::bridge::Powershell::exact(self.helper.clone()),
                crate::bridge::Timers {
                    handshake: self.handshake,
                    response: self.response,
                    linger: self.linger,
                },
                crate::store::WslEnvironment {
                    distro: self.distro.clone(),
                    uid: self.uid,
                },
                env,
                LockSpace {
                    root_override: Some(self.home.clone().into()),
                    hook: self.hook.clone().unwrap_or_else(crate::lock::no_hook),
                },
                self.warn.clone().unwrap_or_else(|| Arc::new(|_| {})),
            )
        }
    }

    /// The file the fake bridge keeps `binding`'s entry in.
    pub fn entry_file(store_dir: &Path, binding: &Binding) -> PathBuf {
        store_dir
            .join(binding.tool())
            .join("credentials")
            .join(format!("{}.dpapi", binding.entry_id()))
    }

    struct Faults(Vec<String>);

    impl Faults {
        /// Every token, with any `<op>=` scope removed.
        fn all(spec: &str) -> Self {
            Self(
                spec.split(',')
                    .map(|t| t.trim())
                    .filter(|t| !t.is_empty())
                    .map(|t| t.split_once('=').map_or(t, |(_, token)| token).to_owned())
                    .collect(),
            )
        }

        /// The unscoped tokens and those scoped to `op`.
        fn for_op(spec: &str, op: Op) -> Self {
            Self(
                spec.split(',')
                    .map(|t| t.trim())
                    .filter(|t| !t.is_empty())
                    .filter_map(|t| match t.split_once('=') {
                        None => Some(t),
                        Some((scope, token)) => (scope == op_name(op)).then_some(token),
                    })
                    .map(str::to_owned)
                    .collect(),
            )
        }

        fn has(&self, token: &str) -> bool {
            self.0.iter().any(|t| t == token)
        }

        fn value(&self, token: &str) -> Option<&str> {
            self.0
                .iter()
                .find_map(|t| t.strip_prefix(token)?.strip_prefix(':'))
        }

        fn millis(&self, token: &str) -> Option<Duration> {
            self.value(token)?.parse().ok().map(Duration::from_millis)
        }
    }

    fn read_prefixed(input: &mut impl Read, max: usize) -> Option<Vec<u8>> {
        let mut len = [0u8; 4];
        input.read_exact(&mut len).ok()?;
        let len = u32::from_le_bytes(len) as usize;
        if len > max {
            return None;
        }
        let mut body = vec![0u8; len];
        input.read_exact(&mut body).ok()?;
        Some(body)
    }

    fn hang() -> ! {
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }

    fn op_name(op: Op) -> &'static str {
        match op {
            Op::Identify => "identify",
            Op::Get => "get",
            Op::GetLocked => "get_locked",
            Op::Set => "set",
            Op::SetIf => "set_if",
            Op::Delete => "delete",
            Op::Probe => "probe",
        }
    }

    fn error_kind(name: &str) -> Option<ErrorKind> {
        Some(match name {
            "unavailable" => ErrorKind::Unavailable,
            "locked" => ErrorKind::Locked,
            "access-denied" => ErrorKind::AccessDenied,
            "io" => ErrorKind::Io,
            "corrupt" => ErrorKind::Corrupt,
            "too-large" => ErrorKind::TooLarge,
            "busy" => ErrorKind::Busy,
            "wrong-environment" => ErrorKind::WrongEnvironment,
            _ => return None,
        })
    }

    /// The fake bridge's entry point: the test helper runs it when invoked
    /// with the bridge's PowerShell arguments.
    pub fn fake_bridge_main() -> i32 {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let expected = [
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
        ];
        if args.len() != 7 || args[..6] != expected {
            eprintln!("fake bridge: unexpected arguments");
            return 2;
        }
        let spec = launch_scoped(&std::env::var("DPAPI_FAKE_FAULT").unwrap_or_default());
        let faults = Faults::all(&spec);
        if faults.has("record-pid") {
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(store_root().join(".bridge-pids"))
                .and_then(|mut f| writeln!(f, "{}", std::process::id()));
        }
        // Unbuffered, like the real bridge's exact reads: a buffered reader
        // would take request bytes the faults say were never read.
        // SAFETY: fd 0 is this process's stdin, open for its whole life; the
        // ManuallyDrop never closes it.
        let stdin_file = std::mem::ManuallyDrop::new(unsafe {
            <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(0)
        });
        let mut stdin: &std::fs::File = &stdin_file;
        let mut stdout = std::io::stdout().lock();

        let Some(script) = read_prefixed(&mut stdin, 1 << 20) else {
            return 3;
        };
        if script != crate::bridge::SCRIPT.as_bytes() {
            eprintln!("fake bridge: the script payload is not the bridge script");
            return 3;
        }
        if faults.has("stderr-noise") {
            let noise = vec![b'n'; 64 * 1024];
            let _ = std::io::stderr().write_all(&noise);
        }
        if faults.has("exit-before-handshake") {
            eprintln!("System.Management.Automation.ParseException");
            return 4;
        }
        if faults.has("hang-before-handshake") {
            hang();
        }
        if let Some(d) = faults.millis("slow-handshake") {
            std::thread::sleep(d);
        }
        let first: &[u8] = if faults.has("bad-handshake") {
            b"Windows PowerShell\n"
        } else {
            HANDSHAKE
        };
        if stdout
            .write_all(first)
            .and_then(|()| stdout.flush())
            .is_err()
        {
            return 5;
        }

        if faults.has("exit-during-request") || faults.has("stall-request") {
            let mut four = [0u8; 4];
            let _ = stdin.read_exact(&mut four);
            if faults.has("stall-request") {
                hang();
            }
            return 6;
        }
        let Some(body) = read_prefixed(&mut stdin, FRAME_MAX) else {
            return 3;
        };
        let Ok(request) = decode_request(&body) else {
            eprintln!("fake bridge: malformed request");
            return 3;
        };
        if let Ok(log) = std::env::var("DPAPI_FAKE_LOG") {
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log)
                .and_then(|mut f| writeln!(f, "{}", op_name(request.op)));
        }
        let faults = Faults::for_op(&spec, request.op);
        if faults.has("exit-after-request") {
            return 7;
        }
        if faults.has("stderr-flood") {
            for _ in 0..4 {
                std::thread::spawn(|| {
                    let noise = vec![b'n'; 64 * 1024];
                    let mut err = std::io::stderr();
                    while err.write_all(&noise).is_ok() {}
                });
            }
            hang();
        }
        if faults.has("hang-after-request") {
            hang();
        }
        if faults.has("oversized-response") {
            let len = u32::try_from(FRAME_MAX + 1).expect("the frame limit fits a u32");
            let _ = stdout
                .write_all(&len.to_le_bytes())
                .and_then(|()| stdout.flush());
            hang();
        }

        if let Some(d) = faults.millis("orphan-pipes") {
            // A descendant inheriting the bridge's pipes, as a wrapper
            // script's child would: they stay open after the bridge exits.
            let _ = std::process::Command::new("sleep")
                .arg(format!("{:.3}", d.as_secs_f64()))
                .stdin(std::process::Stdio::null())
                .spawn();
        }
        let response = if request.op.is_mutation() {
            match mutate(&request, &faults, &mut stdin, &mut stdout) {
                Ok(response) => response,
                Err(code) => return code,
            }
        } else {
            if let Some(d) = faults.millis("slow-apply") {
                std::thread::sleep(d);
            }
            handle(&request, &faults)
        };
        if faults.has("apply-then-exit") {
            return 8;
        }
        if let Some(d) = faults.millis("slow-response") {
            std::thread::sleep(d);
        }
        let mut frame = encode_response(request.op, &response);
        if faults.has("garbage-response") {
            frame = zeroize::Zeroizing::new(b"\x03\x00\x00\x00abc".to_vec());
        }
        if faults.has("trailing-response") {
            frame.push(0);
        }
        if let Some(d) = faults.millis("relayed-response") {
            // The answer reaches the pipe after the bridge has exited, as
            // through a relay process.
            let relay = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("sleep {:.3}; cat", d.as_secs_f64()))
                .stdin(std::process::Stdio::piped())
                .spawn();
            let Ok(mut relay) = relay else { return 9 };
            let mut input = relay.stdin.take().expect("piped");
            return if input.write_all(&frame).is_ok() {
                0
            } else {
                9
            };
        }
        if stdout
            .write_all(&frame)
            .and_then(|()| stdout.flush())
            .is_err()
        {
            return 9;
        }
        if let Some(d) = faults.millis("linger") {
            std::thread::sleep(d);
            let _ = std::fs::write(store_root().join(".lingered"), b"");
        }
        0
    }

    /// Resolves each `<token>@<n>` to `<token>` on the `n`-th launch in this
    /// store and drops it on every other launch.
    fn launch_scoped(spec: &str) -> String {
        if !spec.contains('@') {
            return spec.to_owned();
        }
        let launch = count("launch");
        spec.split(',')
            .map(str::trim)
            .filter_map(|t| match t.rsplit_once('@') {
                None => Some(t.to_owned()),
                Some((token, n)) => {
                    let n: u32 = n.parse().expect("a launch index after @");
                    (n == launch).then(|| token.to_owned())
                }
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    fn store_root() -> PathBuf {
        PathBuf::from(std::env::var_os("DPAPI_FAKE_STORE").expect("DPAPI_FAKE_STORE"))
    }

    /// How many requests in this store counted `name` before this one.
    fn count(name: &str) -> u32 {
        let counter = store_root().join(format!(".{name}-count"));
        let seen: u32 = std::fs::read_to_string(&counter)
            .ok()
            .and_then(|t| t.trim().parse().ok())
            .unwrap_or(0);
        std::fs::write(&counter, (seen + 1).to_string()).expect("write a fault counter");
        seen
    }

    fn busy_now(faults: &Faults) -> bool {
        faults
            .value("busy-times")
            .and_then(|v| v.parse::<u32>().ok())
            .is_some_and(|limit| count("busy") < limit)
    }

    fn mask(bytes: &[u8]) -> Vec<u8> {
        let mut out = FAKE_MAGIC.to_vec();
        out.extend(bytes.iter().map(|b| b ^ MASK));
        out
    }

    fn unmask(bytes: &[u8]) -> Option<Vec<u8>> {
        let body = bytes.strip_prefix(FAKE_MAGIC)?;
        Some(body.iter().map(|b| b ^ MASK).collect())
    }

    fn version_of(file: &[u8]) -> Version {
        Version(Sha256::digest(file).into())
    }

    fn publish(path: &Path, binding: &Binding, secret: &[u8]) -> Result<Version, ErrorKind> {
        let sealed = crate::envelope::seal(binding, secret).map_err(|e| e.kind())?;
        let file = mask(&sealed);
        let dir = path.parent().expect("entry files have a parent");
        std::fs::create_dir_all(dir).map_err(|_| ErrorKind::Io)?;
        let tmp = dir.join(format!("{}.fake.tmp", binding.entry_id()));
        std::fs::write(&tmp, &file).map_err(|_| ErrorKind::Io)?;
        std::fs::rename(&tmp, path).map_err(|_| ErrorKind::Io)?;
        Ok(version_of(&file))
    }

    fn handle(request: &OwnedRequest, faults: &Faults) -> Response {
        respond(request, faults).unwrap_or_else(Response::Error)
    }

    /// The checks every request passes first.
    fn admit(request: &OwnedRequest, faults: &Faults) -> Result<(), ErrorKind> {
        if let Some(kind) = faults.value("error").and_then(error_kind) {
            return Err(kind);
        }
        if busy_now(faults) {
            return Err(ErrorKind::Busy);
        }
        let registered = std::env::var("DPAPI_FAKE_DISTRO").unwrap_or_default();
        if request.distro != registered {
            return Err(ErrorKind::WrongEnvironment);
        }
        Ok(())
    }

    /// The request's binding, checked against this environment, and the
    /// file that holds its entry.
    fn target(request: &OwnedRequest) -> Result<(Binding, PathBuf), ErrorKind> {
        let guid = std::env::var("DPAPI_FAKE_GUID").unwrap_or_default();
        let bytes = request.binding.as_deref().ok_or(ErrorKind::Corrupt)?;
        let binding = Binding::decode(bytes).map_err(|_| ErrorKind::Corrupt)?;
        let wsl = binding.wsl_identity().ok_or(ErrorKind::WrongEnvironment)?;
        if binding.backend() != Backend::WslDpapi
            || wsl.distro != request.distro
            || !wsl.guid.as_str().eq_ignore_ascii_case(&guid)
        {
            return Err(ErrorKind::WrongEnvironment);
        }
        let path = entry_file(&store_root(), &binding);
        Ok((binding, path))
    }

    fn read_current(path: &Path) -> Result<Option<Vec<u8>>, ErrorKind> {
        match std::fs::read(path) {
            Ok(b) if b.len() > FILE_MAX => Err(ErrorKind::TooLarge),
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(ErrorKind::Io),
        }
    }

    /// Identify, probe and both gets.
    fn respond(request: &OwnedRequest, faults: &Faults) -> Result<Response, ErrorKind> {
        admit(request, faults)?;
        match request.op {
            Op::Identify => {
                let guid = std::env::var("DPAPI_FAKE_GUID").unwrap_or_default();
                Ok(Response::Identified(guid))
            }
            Op::Probe => {
                let tool = request.tool.as_deref().unwrap_or_default();
                if !crate::binding::valid_tool_name(tool) {
                    return Err(ErrorKind::Corrupt);
                }
                Ok(Response::Probed(ProbeReport {
                    posix_rename: true,
                    posix_delete: true,
                    root_flush: !faults.has("no-root-flush"),
                }))
            }
            Op::Get | Op::GetLocked => {
                let (binding, path) = target(request)?;
                // As the real bridge: no directory, so no mutation pending.
                let _lock = if request.op == Op::GetLocked {
                    if !path.parent().expect("a parent").exists() {
                        return Ok(Response::Missing);
                    }
                    Some(EntryLock::take(&path)?)
                } else {
                    None
                };
                let Some(file) = read_current(&path)? else {
                    return Ok(Response::Missing);
                };
                let envelope = zeroize::Zeroizing::new(unmask(&file).ok_or(ErrorKind::Corrupt)?);
                let secret =
                    crate::envelope::open(&binding, &envelope).map_err(|_| ErrorKind::Corrupt)?;
                let envelope = if faults.has("foreign-envelope") {
                    let wsl = binding.wsl_identity().ok_or(ErrorKind::WrongEnvironment)?;
                    let mut other = binding.fields().clone();
                    other.profile.push_str("-other");
                    let other = Binding::wsl(other, wsl.clone()).map_err(|e| e.kind())?;
                    crate::envelope::seal(&other, &secret).map_err(|e| e.kind())?
                } else {
                    envelope
                };
                Ok(Response::Found {
                    envelope,
                    version: version_of(&file),
                })
            }
            Op::Set | Op::SetIf | Op::Delete => unreachable!("mutations go through mutate"),
        }
    }

    /// An entry's mutation lock, released when dropped.
    struct EntryLock(std::fs::File);

    impl Drop for EntryLock {
        fn drop(&mut self) {
            // SAFETY: flock on a descriptor this lock owns.
            unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
        }
    }

    impl EntryLock {
        /// Takes the lock for `path`'s entry. As the real bridge, it waits
        /// out an orphan that holds the lock for its whole commit wait.
        fn take(path: &Path) -> Result<Self, ErrorKind> {
            let dir = path.parent().expect("entry files have a parent");
            let locks = dir.join("locks");
            std::fs::create_dir_all(&locks).map_err(|_| ErrorKind::Io)?;
            let name = path.file_stem().expect("entry files have a name");
            let file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(locks.join(name).with_extension("lock"))
                .map_err(|_| ErrorKind::Io)?;
            let deadline = Instant::now() + COMMIT_WAIT + LOCK_WAIT;
            loop {
                // SAFETY: flock on a descriptor `file` owns.
                if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                    return Ok(Self(file));
                }
                if Instant::now() >= deadline {
                    return Err(ErrorKind::Busy);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// Reads a commit frame for `op` and the end of the input, exiting the
    /// process if they have not arrived within `COMMIT_WAIT`. `None` when
    /// the input ended early or the frame is malformed.
    fn read_commit(stdin: &mut &std::fs::File, op: Op) -> Option<Option<Vec<u8>>> {
        let done = Arc::new(AtomicBool::new(false));
        let watched = Arc::clone(&done);
        std::thread::spawn(move || {
            std::thread::sleep(COMMIT_WAIT);
            if !watched.load(Ordering::SeqCst) {
                eprintln!("CommitTimeout");
                std::process::exit(7);
            }
        });
        let body = read_prefixed(stdin, FRAME_MAX)?;
        let ended = matches!(stdin.read(&mut [0u8; 1]), Ok(0));
        done.store(true, Ordering::SeqCst);
        if !ended {
            return None;
        }
        decode_commit(op, &body).ok()
    }

    /// A mutation's two steps: the checks and the lock, then `ready`; the
    /// commit, then the change, still under the lock. `Err` is the exit
    /// code of a bridge that ends without answering.
    fn mutate(
        request: &OwnedRequest,
        faults: &Faults,
        stdin: &mut &std::fs::File,
        stdout: &mut impl Write,
    ) -> Result<Response, i32> {
        let checked = admit(request, faults).and_then(|()| target(request));
        let (binding, path) = match checked {
            Ok(t) => t,
            Err(kind) => return Ok(Response::Error(kind)),
        };
        if request.op == Op::Delete && !path.parent().expect("a parent").exists() {
            return Ok(Response::Missing);
        }
        if let Some(d) = faults.millis("slow-lock") {
            std::thread::sleep(d);
        }
        let _lock = match EntryLock::take(&path) {
            Ok(lock) => lock,
            Err(kind) => return Ok(Response::Error(kind)),
        };
        if request.op == Op::SetIf {
            let current = if faults.has("race-write") {
                publish(&path, &binding, b"raced-by-another-writer").map(|_| ())
            } else {
                Ok(())
            }
            .and_then(|()| read_current(&path));
            let current = match current {
                Ok(c) => c,
                Err(kind) => return Ok(Response::Error(kind)),
            };
            let matches = match (request.expected, &current) {
                (Some(Expected::Absent), None) => true,
                (Some(Expected::Version(v)), Some(file)) => version_of(file) == v,
                _ => false,
            };
            if !matches {
                return Ok(Response::Changed);
            }
        }
        // Through WSL's interop relay, `ready` may be accepted after the
        // caller is gone; carry on as if it had arrived, so only the missing
        // commit stops an orphan.
        let _ = stdout
            .write_all(&encode_ready(request.op))
            .and_then(|()| stdout.flush());
        if faults.has("exit-during-commit") {
            let mut four = [0u8; 4];
            let _ = stdin.read_exact(&mut four);
            return Err(10);
        }
        // As `exit-after-ready`, with the real bridge's exit codes for a
        // commit it did not apply.
        for (fault, name, code) in [
            ("commit-timeout", "CommitTimeout", 7),
            ("commit-malformed", "MalformedRequest", 4),
        ] {
            if faults.has(fault) {
                std::thread::sleep(Duration::from_millis(300));
                eprintln!("{name}");
                return Err(code);
            }
        }
        if faults.has("exit-after-ready") {
            // Long enough for the caller to hand the commit to the pipe.
            std::thread::sleep(Duration::from_millis(300));
            return Err(10);
        }
        let Some(secret) = read_commit(stdin, request.op) else {
            eprintln!("MalformedRequest");
            return Err(4);
        };
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(store_root().join(".commits"))
            .and_then(|mut f| writeln!(f, "{}", op_name(request.op)));
        if faults.has("exit-after-commit") {
            // The real bridge's code for an unexpected failure.
            return Err(5);
        }
        if faults.has("hang-after-commit") {
            hang();
        }
        if let Some(d) = faults.millis("slow-apply") {
            std::thread::sleep(d);
        }
        Ok(
            apply(request.op, &binding, &path, secret.as_deref(), faults)
                .unwrap_or_else(Response::Error),
        )
    }

    fn apply(
        op: Op,
        binding: &Binding,
        path: &Path,
        secret: Option<&[u8]>,
        faults: &Faults,
    ) -> Result<Response, ErrorKind> {
        match op {
            Op::Set | Op::SetIf => {
                let version = publish(path, binding, secret.ok_or(ErrorKind::Corrupt)?)?;
                if op == Op::SetIf && faults.has("race-after-write") {
                    publish(path, binding, b"raced-by-another-writer")?;
                }
                Ok(Response::Stored(version))
            }
            Op::Delete => match std::fs::remove_file(path) {
                Ok(()) => Ok(Response::Deleted),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Response::Missing),
                Err(_) => Err(ErrorKind::Io),
            },
            Op::Identify | Op::Get | Op::GetLocked | Op::Probe => unreachable!("not a mutation"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANARY: &[u8] = b"canary-\"q\"-7f3a9c";

    fn embed(prefix: usize, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![b'#'; prefix];
        out.extend_from_slice(payload);
        out.extend_from_slice(b"#####");
        out
    }

    #[test]
    fn every_encoding_is_found_in_context() {
        assert_eq!(canary_encodings(&embed(3, CANARY), CANARY), vec!["raw"]);
        let utf16: Vec<u8> = String::from_utf8_lossy(CANARY)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            canary_encodings(&embed(1, &utf16), CANARY),
            vec!["utf-16le"]
        );
        assert_eq!(
            canary_encodings(br#"{"token":"canary-\"q\"-7f3a9c"}"#, CANARY),
            vec!["json-escaped"]
        );
        let hex = crate::binding::hex(CANARY);
        assert_eq!(
            canary_encodings(&embed(2, hex.as_bytes()), CANARY),
            vec!["hex"]
        );
        assert_eq!(
            canary_encodings(&embed(2, hex.to_uppercase().as_bytes()), CANARY),
            vec!["hex (upper case)"]
        );
        let debug = format!("Found {{ secret: Zeroizing({:?}) }}", CANARY.to_vec());
        assert_eq!(
            canary_encodings(debug.as_bytes(), CANARY),
            vec!["debug byte list"]
        );
        for offset in 0..3 {
            // A canary at byte `offset` of the encoded data, inside Base64.
            let mut data = vec![b'x'; offset];
            data.extend_from_slice(CANARY);
            data.extend_from_slice(b"yy");
            let encoded = crate::base64::encode(&data);
            let found = canary_encodings(encoded.as_bytes(), CANARY);
            assert!(
                found.iter().any(|f| f.starts_with("base64")),
                "offset {offset}: {found:?}"
            );
        }
    }

    /// Hands out at most `.1` bytes per read.
    struct Trickle<'a>(&'a [u8], usize);

    impl std::io::Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.1).min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn a_scan_in_pieces_finds_what_the_whole_scan_finds_at_every_boundary() {
        let json_canary = "tok\u{8}\u{c}/\"\\é\u{1F600}\u{1}-7f3a".as_bytes();
        let hex = crate::binding::hex(CANARY);
        let utf16: Vec<u8> = String::from_utf8_lossy(CANARY)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        // The longest needle, so it alone tests the full overlap.
        let debug = format!("Found {{ secret: Zeroizing({:?}) }}", CANARY.to_vec());
        let mut cases: Vec<(Vec<u8>, &[u8], Vec<&str>)> = vec![
            (embed(3, CANARY), CANARY, vec!["raw"]),
            (embed(1, &utf16), CANARY, vec!["utf-16le"]),
            (embed(2, hex.as_bytes()), CANARY, vec!["hex"]),
            (
                embed(2, hex.to_uppercase().as_bytes()),
                CANARY,
                vec!["hex (upper case)"],
            ),
            (debug.into_bytes(), CANARY, vec!["debug byte list"]),
            (
                br#"{"token":"canary-\"q\"-7f3a9c"}"#.to_vec(),
                CANARY,
                vec!["json-escaped"],
            ),
            (
                br#""tok\u0008\u000C\/\u0022\u005C\u00E9\uD83D\uDE00\u0001-7f3a""#.to_vec(),
                json_canary,
                vec!["json-escaped"],
            ),
            // An escaped backslash followed by an escaped quote.
            (
                br#"xa\\\"b"#.to_vec(),
                br#"a\"b"#.as_slice(),
                vec!["json-escaped"],
            ),
            (b"nothing to see here".to_vec(), CANARY, vec![]),
        ];
        for offset in 0..3 {
            let mut data = vec![b'x'; offset];
            data.extend_from_slice(CANARY);
            let encoded = crate::base64::encode(&data).into_bytes();
            let whole = canary_encodings(&encoded, CANARY);
            assert!(whole.iter().any(|f| f.starts_with("base64")), "{whole:?}");
            cases.push((encoded, CANARY, whole));
        }
        for (input, canary, expected) in &cases {
            assert_eq!(&canary_encodings(input, canary), expected);
            for piece in 1..=input.len() {
                assert_eq!(
                    &canary_encodings_in(Trickle(input, piece), canary).unwrap(),
                    expected,
                    "{} in pieces of {piece}",
                    String::from_utf8_lossy(input)
                );
            }
        }
    }

    #[test]
    fn a_file_is_scanned_in_chunks_with_matches_across_them() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("image");
        let mut data = vec![0u8; 3 * SCAN_CHUNK];
        data[SCAN_CHUNK - 5..][..CANARY.len()].copy_from_slice(CANARY);
        let json = br#"canary-\"q\"-7f3a9c"#;
        data[2 * SCAN_CHUNK - 9..][..json.len()].copy_from_slice(json);
        std::fs::write(&file, &data).unwrap();
        let found = canary_encodings_in(std::fs::File::open(&file).unwrap(), CANARY).unwrap();
        // json-escaped is reported only when the raw form is absent.
        assert_eq!(found, vec!["raw"]);
        data[SCAN_CHUNK - 5..][..CANARY.len()].fill(0);
        std::fs::write(&file, &data).unwrap();
        let found = canary_encodings_in(std::fs::File::open(&file).unwrap(), CANARY).unwrap();
        assert_eq!(found, vec!["json-escaped"]);
    }

    #[test]
    fn every_json_encoder_form_is_found() {
        let canary = "tok\u{8}\u{c}/\"\\é\u{1F600}\u{1}-7f3a".as_bytes();
        for json in [
            // Python's json.dumps, ASCII only and not.
            r#""tok\b\f/\"\\\u00e9\ud83d\ude00\u0001-7f3a""#,
            r#""tok\b\f/\"\\é😀\u0001-7f3a""#,
            // Long forms, upper-case hex and an escaped solidus.
            r#""tok\u0008\u000C\/\u0022\u005C\u00E9\uD83D\uDE00\u0001-7f3a""#,
        ] {
            assert_eq!(
                canary_encodings(json.as_bytes(), canary),
                vec!["json-escaped"],
                "{json}"
            );
        }
        // A lone or broken surrogate, or a short \u, stays as it is; a valid
        // escape after it is still decoded.
        for (input, decoded) in [
            (r"\ud83d-7f3a", r"\ud83d-7f3a"),
            (r"\ud83d\u0041", r"\ud83dA"),
            (r"\udc00", r"\udc00"),
            (r"\u12", r"\u12"),
            (r"x\", r"x\"),
        ] {
            assert_eq!(
                json_unescape(input.as_bytes()),
                decoded.as_bytes(),
                "{input}"
            );
        }
    }

    #[test]
    fn files_under_lists_nested_files_and_fails_on_an_unreadable_folder() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        std::fs::write(dir.path().join("top"), b"").unwrap();
        std::fs::write(dir.path().join("a/b/deep"), b"").unwrap();
        assert_eq!(
            files_under(dir.path()).unwrap(),
            vec![dir.path().join("a/b/deep"), dir.path().join("top")]
        );
        assert!(files_under(&dir.path().join("absent")).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked = dir.path().join("a");
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
            let result = files_under(dir.path());
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
            // Root reads every folder; only an unprivileged run sees the refusal.
            // SAFETY: geteuid has no preconditions.
            if unsafe { libc::geteuid() } != 0 {
                assert!(result.is_err(), "{result:?}");
            }
        }
    }

    #[test]
    fn unrelated_bytes_and_masked_canaries_are_not_reported() {
        assert!(canary_encodings(b"nothing to see here", CANARY).is_empty());
        let masked: Vec<u8> = CANARY.iter().map(|b| b ^ 0x5a).collect();
        assert!(canary_encodings(&embed(2, &masked), CANARY).is_empty());
    }

    #[test]
    fn binding_hex_round_trips() {
        let b = crate::Binding::wsl(
            crate::binding::tests::fields(),
            crate::binding::tests::identity(),
        )
        .unwrap();
        assert_eq!(binding_from_hex(&binding_hex(&b)), Some(b));
        assert_eq!(binding_from_hex("abc"), None);
    }
}
