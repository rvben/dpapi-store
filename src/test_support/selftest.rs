//! `selftest <command>`: the steps of the real-WSL driver
//! (`tools/real-wsl/run.ps1`) that run inside a distro, against the real
//! bridge, PowerShell and DPAPI.
//!
//! Every entry belongs to the tool [`selftest_tool`] names, which the driver
//! makes unique per run, so a run removes only the folder it wrote. An enrollment
//! record is a file holding the binding as hex, the way a tool keeps its
//! binding in its own record. A value written by `put` is a tagged pattern
//! of `SECRET_MAX` bytes, so a torn or mixed write never reads back as a
//! tag. Canaries are generated here and written only to files the driver
//! names (on the Windows side, outside the distro's disk), so the driver
//! never handles one.
//!
//! Store outcomes are printed as one line on stdout and exit 0: `stored`,
//! `changed`, `found <tag>`, `malformed`, `missing`, `deleted`,
//! `error <ErrorKind>`. A failure of the step itself exits 1.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::{
    Binding, BindingFields, Conditional, Expected, Lookup, Origin, Removal, SECRET_MAX, Store,
    Timing, WslIdentity, WslOptions,
};

const TOOL: &str = "dpapi-store-selftest";
const TOOL_VAR: &str = "DPAPI_STORE_SELFTEST_TOOL";
const WAIT: Duration = Duration::from_secs(90);
const TAG_PREFIX: &[u8] = b"dpapi-selftest:";

type Step = std::result::Result<(), String>;

/// Runs one selftest command; see the module documentation.
pub fn selftest_main(args: &[String]) -> i32 {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["enroll", profile, record] => enroll(profile, Path::new(record)),
        ["put", record, tag] => put(Path::new(record), tag),
        ["put-if", record, tag] => put_if(Path::new(record), tag),
        ["get", record] => get(Path::new(record)),
        ["raw-get", record] => raw_get(Path::new(record)),
        ["delete", record] => delete(Path::new(record)),
        ["doctor"] => doctor(),
        ["bridge-marker"] => {
            println!("{}", crate::bridge::encoded_bootstrap());
            Ok(())
        }
        ["kill-race", record, rounds] => match rounds.parse() {
            Ok(n) => kill_race(Path::new(record), n),
            Err(_) => Err(format!("invalid round count {rounds}")),
        },
        ["canary", record, out] => canary(Path::new(record), Path::new(out)),
        ["canary-set", record, out] => canary_set(Path::new(record), Path::new(out)),
        ["canary-get", record, canary] => canary_get(Path::new(record), Path::new(canary)),
        ["canary-delete", record] => canary_delete(Path::new(record)),
        ["plant", file, out] => plant(Path::new(file), Path::new(out)),
        ["control-script", script, out] => control_script(Path::new(script), Path::new(out)),
        ["scan", canary, files @ ..] if !files.is_empty() => scan(Path::new(canary), files),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => 0,
        Err(msg) => {
            eprintln!("selftest: {msg}");
            1
        }
    }
}

const USAGE: &str = "usage: selftest enroll <profile> <record> | put <record> <tag> | \
put-if <record> <tag> | get <record> | raw-get <record> | delete <record> | doctor | bridge-marker | \
kill-race <record> <rounds> | canary <record> <out> | canary-set <record> <out> | \
canary-get <record> <canary file> | canary-delete <record> | plant <file> <out> | \
control-script <script> <out> | scan <canary file> <file>...";

fn store() -> Store {
    Store::wsl(WslOptions::default())
}

/// The tool name of `selftest` and the real-WSL suite: the value of
/// `DPAPI_STORE_SELFTEST_TOOL` (the driver sets one per run), or
/// `dpapi-store-selftest` when it is unset. A set value must be
/// `dpapi-store-selftest-` and a suffix, so a run cannot write to, and the
/// driver never removes, another tool's folder.
pub fn selftest_tool() -> std::result::Result<String, String> {
    tool_from(std::env::var(TOOL_VAR).ok().as_deref())
}

fn tool_from(value: Option<&str>) -> std::result::Result<String, String> {
    let Some(value) = value else {
        return Ok(TOOL.into());
    };
    let suffix = value.strip_prefix(TOOL).and_then(|s| s.strip_prefix('-'));
    if suffix.is_some_and(|s| !s.is_empty()) && crate::binding::valid_tool_name(value) {
        Ok(value.into())
    } else {
        Err(format!(
            "{TOOL_VAR}={value:?} is not {TOOL}-<suffix> (lowercase letters, digits and '-', at most 64)"
        ))
    }
}

fn fields(profile: &str) -> std::result::Result<BindingFields, String> {
    Ok(BindingFields {
        tool: selftest_tool()?,
        profile: profile.into(),
        origin: Origin {
            scheme: "https".into(),
            host: "selftest.example".into(),
            port: None,
        },
        account: None,
        kind: "token".into(),
        resource: None,
        oauth: None,
    })
}

/// Prints the outcome of a store call that failed.
fn report(e: &crate::Error) {
    println!("error {:?}", e.kind());
}

fn load(record: &Path) -> std::result::Result<Binding, String> {
    let text = std::fs::read_to_string(record)
        .map_err(|e| format!("cannot read {}: {e}", record.display()))?;
    super::binding_from_hex(text.trim())
        .ok_or_else(|| format!("{} holds no binding", record.display()))
}

fn enroll(profile: &str, record: &Path) -> Step {
    let store = store();
    let distro = store.distro().ok_or("WSL_DISTRO_NAME is not set")?;
    let guid = store
        .identify()
        .map_err(|e| format!("identify failed: {e}"))?;
    let wsl = WslIdentity {
        distro: distro.to_owned(),
        guid: guid.clone(),
        uid: store.uid(),
    };
    let binding = Binding::wsl(fields(profile)?, wsl).map_err(|e| e.to_string())?;
    std::fs::write(record, super::binding_hex(&binding))
        .map_err(|e| format!("cannot write {}: {e}", record.display()))?;
    println!("enrolled {} {}", binding.entry_id().as_str(), guid.as_str());
    Ok(())
}

/// The `SECRET_MAX`-byte value for `tag`: a header naming the tag, then
/// `<tag>;` repeated, so a value spliced from two writes matches neither.
fn tagged(tag: &str) -> std::result::Result<Vec<u8>, String> {
    if tag.is_empty() || tag.contains([':', ';']) || tag.len() > 64 {
        return Err(format!("invalid tag {tag:?}"));
    }
    let mut value = TAG_PREFIX.to_vec();
    value.extend_from_slice(tag.as_bytes());
    value.push(b':');
    let unit = format!("{tag};");
    value.extend(unit.bytes().cycle().take(SECRET_MAX - value.len()));
    Ok(value)
}

/// The tag of a whole tagged value; `None` for anything else.
fn tag_of(value: &[u8]) -> Option<&str> {
    let rest = value.strip_prefix(TAG_PREFIX)?;
    let end = rest.iter().position(|&b| b == b':')?;
    let tag = std::str::from_utf8(&rest[..end]).ok()?;
    (tagged(tag).ok()? == value).then_some(tag)
}

fn put(record: &Path, tag: &str) -> Step {
    let (binding, value) = (load(record)?, tagged(tag)?);
    let store = store();
    let outcome = store
        .lock(&binding, WAIT)
        .and_then(|mut guard| store.set(&mut guard, &value));
    match outcome {
        Ok(_) => println!("stored"),
        Err(e) => report(&e),
    }
    Ok(())
}

/// Reads the version, then writes with `set_if` against it.
fn put_if(record: &Path, tag: &str) -> Step {
    let (binding, value) = (load(record)?, tagged(tag)?);
    let store = store();
    match conditional_write(&store, &binding, &value) {
        Ok(Conditional::Stored(_)) => println!("stored"),
        Ok(Conditional::Changed) => println!("changed"),
        Err(e) => report(&e),
    }
    Ok(())
}

fn conditional_write(store: &Store, binding: &Binding, value: &[u8]) -> crate::Result<Conditional> {
    let mut guard = store.lock(binding, WAIT)?;
    let expected = match store.get(binding, Timing::Bounded)? {
        Lookup::Found { version, .. } => Expected::Version(version),
        Lookup::Missing => Expected::Absent,
    };
    store.set_if(&mut guard, expected, value, Timing::Bounded)
}

/// The current state of the entry, as `get` prints it.
fn state(store: &Store, binding: &Binding) -> String {
    match store.get(binding, Timing::Bounded) {
        Ok(Lookup::Found { secret, .. }) => match tag_of(&secret) {
            Some(tag) => format!("found {tag}"),
            None => "malformed".into(),
        },
        Ok(Lookup::Missing) => "missing".into(),
        Err(e) => format!("error {:?}", e.kind()),
    }
}

fn get(record: &Path) -> Step {
    let binding = load(record)?;
    println!("{}", state(&store(), &binding));
    Ok(())
}

/// A `get` sent straight to the bridge, without the store's own envelope
/// check, so the bridge's answer shows: `found`, `missing` or
/// `error <ErrorKind>`.
fn raw_get(record: &Path) -> Step {
    use crate::bridge::{Bridge, Timers, system_powershell};
    use crate::wire::{Request, Response};
    let binding = load(record)?;
    let distro = binding
        .wsl_identity()
        .map(|w| w.distro.clone())
        .ok_or("the record has no WSL identity")?;
    let bridge = Bridge {
        powershell: system_powershell(),
        timers: Timers::default(),
        warn: std::sync::Arc::new(|w: &str| eprintln!("{w}")),
        extra_env: Vec::new(),
    };
    let request = Request::Get {
        binding: binding.canonical(),
        locked: false,
    };
    match bridge.call(&distro, &request, Timing::Bounded) {
        Ok(Response::Found { .. }) => println!("found"),
        Ok(Response::Missing) => println!("missing"),
        Ok(Response::Error(kind)) => println!("error {kind:?}"),
        Ok(other) => return Err(format!("unexpected response {other:?}")),
        Err(e) => report(&e),
    }
    Ok(())
}

fn delete(record: &Path) -> Step {
    let binding = load(record)?;
    let store = store();
    let outcome = store
        .lock(&binding, WAIT)
        .and_then(|mut guard| store.delete(&mut guard));
    match outcome {
        Ok(Removal::Deleted) => println!("deleted"),
        Ok(Removal::Missing) => println!("missing"),
        Err(e) => report(&e),
    }
    Ok(())
}

fn doctor() -> Step {
    let d = store().doctor(&selftest_tool()?);
    println!("backend {}", d.backend.name());
    match &d.powershell {
        Some(p) => println!("powershell {}", p.display()),
        None => println!("powershell none"),
    }
    match d.interop_disabled {
        Some(v) => println!("interop_disabled {v}"),
        None => println!("interop_disabled unknown"),
    }
    match &d.lock_dir {
        Ok(p) => println!("lock_dir {}", p.display()),
        Err(e) => println!("lock_dir error {:?}", e.kind()),
    }
    match &d.probe {
        Ok(p) => println!(
            "probe posix_rename={} posix_delete={} root_flush={}",
            p.posix_rename, p.posix_delete, p.root_flush
        ),
        Err(e) => println!("probe error {:?}", e.kind()),
    }
    Ok(())
}

fn random_hex(bytes: usize) -> std::result::Result<String, String> {
    let mut buf = vec![0; bytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| format!("cannot read /dev/urandom: {e}"))?;
    Ok(crate::binding::hex(&buf))
}

/// `rounds` times: start `put-if` in a child process, kill the child at a
/// random point (possibly after its bridge received the `set_if`), write
/// with `get` + `set_if` from this process while the orphaned bridge may
/// still be running, then check the entry holds the whole value of the
/// writer the racer's outcome names.
fn kill_race(record: &Path, rounds: u32) -> Step {
    let binding = load(record)?;
    let store = store();
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let (mut victim_won, mut racer_won) = (0, 0);
    for round in 0..rounds {
        let delay_ms = u64::from_str_radix(&random_hex(2)?, 16).unwrap_or(0) % 2000;
        let victim_tag = format!("victim-{round}");
        let racer_tag = format!("racer-{round}");
        let mut child = Command::new(&exe)
            .args(["selftest", "put-if"])
            .arg(record)
            .arg(&victim_tag)
            .stdout(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start the victim: {e}"))?;
        std::thread::sleep(Duration::from_millis(delay_ms));
        let _ = child.kill();
        let _ = child.wait();
        let racer = match conditional_write(&store, &binding, &tagged(&racer_tag)?) {
            Ok(Conditional::Stored(_)) => "stored",
            Ok(Conditional::Changed) => "changed",
            Err(e) => return Err(format!("round {round}: the racer failed: {e}")),
        };
        // An orphaned bridge finishes within its own timers; wait it out.
        let settle = Instant::now();
        let mut last = state(&store, &binding);
        while settle.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_secs(2));
            let now = state(&store, &binding);
            if now == last {
                break;
            }
            last = now;
        }
        println!("round {round}: killed after {delay_ms} ms, racer {racer}, entry {last}");
        // The victim's bridge compares against a version read before the
        // racer started. If the racer stored, the Windows mutation lock must
        // have made a still-running victim see `Changed`, so the racer's
        // value stays; if the racer saw `Changed`, the victim's value landed.
        let expected = if racer == "stored" {
            &racer_tag
        } else {
            &victim_tag
        };
        if last != format!("found {expected}") {
            return Err(format!(
                "round {round}: racer {racer}, but the entry is {last} (expected {expected})"
            ));
        }
        if racer == "stored" {
            racer_won += 1;
        } else {
            victim_won += 1;
        }
    }
    println!("ok victim {victim_won} racer {racer_won}");
    Ok(())
}

fn write_canary(out: &Path, canary: &str) -> Step {
    std::fs::write(out, canary).map_err(|e| format!("cannot write {}: {e}", out.display()))
}

/// Stores a fresh canary with `set`, reads it back with `get`, deletes it,
/// and writes the canary to `out` for a later `scan`.
fn canary(record: &Path, out: &Path) -> Step {
    let binding = load(record)?;
    let canary = store_canary(&binding)?;
    read_canary(&binding, &canary)?;
    delete_canary(&binding)?;
    write_canary(out, &canary)?;
    println!("ok");
    Ok(())
}

/// The `set` of [`canary`] alone (one bridge), writing the canary to `out`;
/// with `canary-get` and `canary-delete` the driver can tell which bridge
/// left what in a log.
fn canary_set(record: &Path, out: &Path) -> Step {
    let canary = store_canary(&load(record)?)?;
    write_canary(out, &canary)?;
    println!("ok");
    Ok(())
}

/// The `get` of [`canary`] alone (one bridge), for the canary `canary-set`
/// wrote to `file`.
fn canary_get(record: &Path, file: &Path) -> Step {
    let canary = std::fs::read_to_string(file)
        .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
    read_canary(&load(record)?, &canary)?;
    println!("ok");
    Ok(())
}

/// The `delete` of [`canary`] alone (one bridge).
fn canary_delete(record: &Path) -> Step {
    delete_canary(&load(record)?)?;
    println!("ok");
    Ok(())
}

fn store_canary(binding: &Binding) -> std::result::Result<String, String> {
    let canary = format!("dpapi-canary-{}", random_hex(16)?);
    let store = store();
    let mut guard = store.lock(binding, WAIT).map_err(|e| e.to_string())?;
    store
        .set(&mut guard, canary.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(canary)
}

fn read_canary(binding: &Binding, canary: &str) -> Step {
    match store().get(binding, Timing::Bounded) {
        Ok(Lookup::Found { secret, .. }) if secret[..] == *canary.as_bytes() => Ok(()),
        other => Err(format!("the canary did not read back: {other:?}")),
    }
}

fn delete_canary(binding: &Binding) -> Step {
    let store = store();
    let mut guard = store.lock(binding, WAIT).map_err(|e| e.to_string())?;
    match store.delete(&mut guard).map_err(|e| e.to_string())? {
        Removal::Deleted => Ok(()),
        Removal::Missing => Err("the canary was already gone".to_owned()),
    }
}

/// Writes a fresh canary in plaintext to `file` and flushes it, the
/// positive control of a disk image scan.
fn plant(file: &Path, out: &Path) -> Step {
    let canary = format!("dpapi-plain-{}", random_hex(16)?);
    let mut f = std::fs::File::create(file)
        .map_err(|e| format!("cannot create {}: {e}", file.display()))?;
    f.write_all(canary.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", file.display()))?;
    write_canary(out, &canary)?;
    println!("ok");
    Ok(())
}

/// Writes a PowerShell script that embeds a fresh canary in its text and
/// passes a Base64 copy made at run time to a cmdlet: the positive control
/// of each PowerShell logging channel.
fn control_script(script: &Path, out: &Path) -> Step {
    let canary = format!("dpapi-control-{}", random_hex(16)?);
    let text = format!(
        "$control = '{canary}'\r\n\
         $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($control))\r\n\
         Write-Output $encoded\r\n"
    );
    std::fs::write(script, text).map_err(|e| format!("cannot write {}: {e}", script.display()))?;
    write_canary(out, &canary)?;
    println!("ok");
    Ok(())
}

/// Prints, for each file, the encodings of the canary it holds, or `none`.
fn scan(canary_file: &Path, files: &[&str]) -> Step {
    let canary = std::fs::read_to_string(canary_file)
        .map_err(|e| format!("cannot read {}: {e}", canary_file.display()))?;
    let canary = canary.trim();
    if canary.is_empty() {
        return Err(format!("{} is empty", canary_file.display()));
    }
    for file in files {
        let found = std::fs::File::open(file)
            .and_then(|f| super::canary_encodings_in(f, canary.as_bytes()))
            .map_err(|e| format!("cannot read {file}: {e}"))?;
        if found.is_empty() {
            println!("{file}\tnone");
        } else {
            println!("{file}\t{}", found.join(","));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_whole_tagged_value_reads_back_its_tag() {
        let value = tagged("victim-3").unwrap();
        assert_eq!(value.len(), SECRET_MAX);
        assert_eq!(tag_of(&value), Some("victim-3"));
    }

    #[test]
    fn a_torn_or_mixed_value_has_no_tag() {
        let value = tagged("racer-1").unwrap();
        assert_eq!(tag_of(&value[..SECRET_MAX - 1]), None);
        let mut flipped = value.clone();
        flipped[SECRET_MAX / 2] ^= 1;
        assert_eq!(tag_of(&flipped), None);
        // Tags of equal length, so only the content tells the halves apart.
        for (head, tail) in [("racer-12", "racer-13"), ("victim-1", "racer-1")] {
            let mut spliced = tagged(head).unwrap();
            spliced.truncate(SECRET_MAX / 2);
            spliced.extend_from_slice(&tagged(tail).unwrap()[SECRET_MAX / 2..]);
            assert_eq!(tag_of(&spliced), None, "{head} + {tail}");
        }
        assert_eq!(tag_of(b"dpapi-selftest::"), None);
    }

    #[test]
    fn the_tool_name_is_the_default_or_a_suffixed_selftest_name() {
        assert_eq!(tool_from(None).unwrap(), "dpapi-store-selftest");
        assert_eq!(
            tool_from(Some("dpapi-store-selftest-0a1b2c3d")).unwrap(),
            "dpapi-store-selftest-0a1b2c3d"
        );
        for bad in [
            "",
            "dpapi-store-selftest",
            "dpapi-store-selftest-",
            "dpapi-store-selftestx",
            "demo-cli",
            "n8nc",
            "dpapi-store-selftest-UPPER",
            "dpapi-store-selftest-../x",
            &format!("dpapi-store-selftest-{}", "a".repeat(44)),
        ] {
            assert!(tool_from(Some(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn tags_that_cannot_round_trip_are_refused() {
        assert!(tagged("").is_err());
        assert!(tagged("a:b").is_err());
        assert!(tagged("a;b").is_err());
        assert!(tagged(&"t".repeat(65)).is_err());
    }

    #[test]
    fn the_control_script_holds_its_canary() {
        let dir = tempfile::tempdir().unwrap();
        let (script, out) = (dir.path().join("control.ps1"), dir.path().join("canary"));
        control_script(&script, &out).unwrap();
        let canary = std::fs::read_to_string(&out).unwrap();
        assert!(canary.starts_with("dpapi-control-") && canary.len() == 14 + 32);
        let text = std::fs::read(&script).unwrap();
        assert!(super::super::canary_encodings(&text, canary.as_bytes()).contains(&"raw"));
    }
}
