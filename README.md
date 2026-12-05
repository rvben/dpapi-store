# dpapi-store

Credential files encrypted with Windows DPAPI, written from native Windows in
process and from WSL through a PowerShell bridge.

A command-line tool running in WSL usually has nowhere good to put a token:
there is no Secret Service, and a plaintext file in the distro ends up in the
`ext4.vhdx` disk image, in its backups and under `\\wsl$`. This crate stores
the secret on the Windows side, encrypted with the Windows user's DPAPI keys,
and gives a tool the same store on native Windows.

## What it guarantees

A credential file written by this crate cannot be decrypted from the WSL disk
image, its backups or `\\wsl$` without the Windows user's DPAPI keys.

Not covered: malware running as the same user (it can call DPAPI too), process
memory and therefore swap and core dumps, and copies of a secret that existed
before it entered the store (a tool migrating from a plaintext file keeps that
file until the user removes it).

## Backends

| backend         | where            | how                                                         |
|-----------------|------------------|-------------------------------------------------------------|
| `wsl-dpapi`     | inside WSL       | one short-lived Windows PowerShell 5.1 process per call     |
| `windows-dpapi` | native Windows   | in process                                                  |

Both keep an entry at
`%LOCALAPPDATA%\<tool>\credentials\<entry-id>.dpapi`, published by an atomic
rename and flushed to disk. The entry id is the SHA-256 of a canonical
*binding* (tool, profile, origin, account, kind, resource, OAuth authority
and client id, and on WSL the distro GUID and Linux uid), and the encrypted envelope repeats the binding, so a file
copied to another entry, distro or user is rejected as `Corrupt` or
`WrongEnvironment`.

The crate never falls back to another backend. A tool that also supports
pass, the macOS Keychain, Secret Service or a plaintext file keeps that code
itself.

## Use

Every mutation takes an `EntryGuard`, the entry lock for one binding, so two
processes never interleave a sign-in, a refresh and a logout. On WSL the
bridge also holds the entry's Windows lock from before the secret is sent
until the change is made, so a caller killed mid-call either changes nothing
or has its change applied before the next caller's. The reads `refresh` and
`migrate_profile` make under the guard wait for that lock too, so they see
such a change rather than the entry from before it.

```rust,no_run
# #[cfg(unix)]
use std::time::Duration;
# #[cfg(unix)]
use dpapi_store::{Binding, BindingFields, Lookup, Origin, Store, Timing, WslIdentity, WslOptions};

# #[cfg(unix)]
# fn main() -> dpapi_store::Result<()> {
let store = Store::wsl(WslOptions::default());
let fields = BindingFields {
    tool: "demo-cli".into(),
    profile: "default".into(),
    origin: Origin { scheme: "https".into(), host: "service.example".into(), port: None },
    account: Some("user@example.com".into()),
    kind: "token".into(),
    resource: None,
    oauth: None,
};
let wsl = WslIdentity {
    distro: store.distro().unwrap_or_default().to_owned(),
    guid: store.identify()?,
    uid: store.uid(),
};
let binding = Binding::wsl(fields, wsl)?;

let mut guard = store.lock(&binding, Duration::from_secs(90))?;
store.set(&mut guard, b"secret-token")?;
drop(guard);

if let Lookup::Found { secret, .. } = store.get(&binding, Timing::Bounded)? {
    // use &secret[..]; it is zeroed when dropped
}
# Ok(())
# }
# #[cfg(not(unix))]
# fn main() {}
```

`Store::wsl` and `WslOptions` exist only on Unix targets, `Store::windows`
and `WindowsOptions` only on Windows. A tool built for native Windows makes
its store and binding like this, with no WSL identity, and locks, writes and
reads as above:

```rust,no_run
# #[cfg(windows)]
use dpapi_store::{Binding, Store, WindowsOptions};

# #[cfg(windows)]
# fn main() -> dpapi_store::Result<()> {
# use dpapi_store::{BindingFields, Origin};
# let fields = BindingFields {
#     tool: "demo-cli".into(),
#     profile: "default".into(),
#     origin: Origin { scheme: "https".into(), host: "service.example".into(), port: None },
#     account: Some("user@example.com".into()),
#     kind: "token".into(),
#     resource: None,
#     oauth: None,
# };
let store = Store::windows(WindowsOptions::default());
let binding = Binding::windows(fields)?;
# let _ = (store, binding);
# Ok(())
# }
# #[cfg(not(windows))]
# fn main() {}
```

The example obtains the WSL identity at sign-in. The tool saves the fields
and that identity in its own enrollment record and builds every later
`Binding` from the record, never from current configuration or overrides.
Before it uses a stored secret it compares the effective origin, account,
kind, resource, OAuth authority and client id with the binding's, and does
not use the secret when any of them differs. An OAuth refresh goes to the
authority and client id saved in the binding, never to ones from current
configuration.

Beyond `get`, `set` and `delete`:

- `set_if` writes only if the entry still has an expected version.
- `refresh` is a single-flight refresh of an expiring bundle such as an OAuth
  token pair. One process exchanges it, the others wait for the lock and
  read the result; a stale result is reported as `StillExpired`, never
  exchanged again by the waiting callers. The read under the lock before the
  exchange keeps the usual bridge time limits, so a hung bridge ends the
  refresh with a retryable error and frees the lock. Once the provider has
  answered, no store call is abandoned for lack of time, a save that certainly did not
  land is retried, and a save whose outcome is unknown is read back and, if
  it landed, written again until it is confirmed on disk. One limit:
  on WSL the bridge holds the Windows lock for at most 10 s while it waits for
  the caller to send the new bundle, so a caller stalled that long on every
  save attempt (stopped with Ctrl-Z, say) gets `SaveFailed`. A provider
  whose bundles live shorter than the caller's freshness margin gets
  `ExpiredOnReceipt` rather than an endless retry.
- `migrate_profile` moves a secret from a tool's legacy location into the
  store. It commits the tool's enrollment only after the store holds exactly
  that secret, and it never clears the source. One limit: a migration cut
  off after its store write is finished by the next one only while the
  source still holds the same secret. Once the source has changed, the
  store's copy cannot be told apart from anyone else's, so the migration
  reports `Conflict` rather than replace it, and signing in again resolves
  it. The tool's `LegacySource` reports its own failures as `Error`s
  (`Error::new` with the kind that says what to do next, or `?` on an I/O
  error), which `migrate_profile` returns unchanged.
- `doctor` reports the backend, the lock directory, the PowerShell used and a
  probe of the store volume.

Errors carry an `ErrorKind`. `Busy`, `BridgeLaunch`, `Bridge` and
`LockTimeout` mean nothing was changed and the call may be retried.
`OutcomeUnknown` means a mutation's commit was delivered and may or may not
have taken effect, and if it did, it is not known to be on disk (a failed
flush ends this way too). Read the entry with `get_locked` under the entry's
guard before acting on it: on WSL the bridge may still be applying the
change, and a plain `get` can return the entry from before it. Finding the
change proves it was published; writing it again confirms it is on disk.

## Requirements

- WSL with interop enabled, and Windows PowerShell 5.1 on the Windows side
  (`powershell.exe`, present on every supported Windows). PowerShell 7 is not
  used unless `WslOptions` names it. The default is the one on a mounted
  C: drive, as the mount table shows it: a mount of the whole drive, with
  nothing mounted over the path to PowerShell. When C: is not mounted that
  way (or the system drive is another letter), `WslOptions::powershell`
  must name it, since a path the mount table does not place on a Windows
  drive is never run. This discovery trusts root in the distro (who
  controls the mounts) and Windows administrators (who control
  `C:\Windows`, symbolic links included), as DPAPI does: either one can
  already read the user's DPAPI secrets.
- `%LOCALAPPDATA%` on an NTFS volume with POSIX rename and delete semantics;
  `doctor` probes for both.
- Rust 1.100 or later.

## Development

The targets need GNU Make and `rustup`; the bridge checks also need `dotnet`.
Windows has no Make of its own: install it with `choco install make`, as the
native CI job does.

| target               | what it runs                                                                 |
|----------------------|------------------------------------------------------------------------------|
| `make toolchain`     | installs the Rust toolchain, components and target `rust-toolchain.toml` pins |
| `make check`         | format check, clippy for the host and Windows, the tests, both bridge checks |
| `make test`          | Unix: fake-bridge, lock, refresh and migration suites. Windows: native suite |
| `make bridge-check`  | compiles the bridge's C# under C# 5 and .NET Framework 4.8 (needs `dotnet`)  |
| `make bridge-test`   | runs the bridge's response writer and name rules on any host (needs `dotnet`) |
| `make bootstrap-test` | runs the bridge's bootstrap in real PowerShell (needs `pwsh`, or `BOOTSTRAP_TEST_POWERSHELL`) |
| `make test-real-wsl` | inside WSL: the store against the real bridge, PowerShell and DPAPI          |
| `make real-wsl`      | x64 Windows with WSL 2: the full real-WSL check in two throwaway Alpine distros |

The fake bridge (`test-support` feature) speaks the real protocol and injects
faults at every step of a call (launch, handshake, request, ready, commit,
response). It
proves the protocol and the failure handling, not the encryption; `native`
and `test-real-wsl` use real DPAPI.

`make real-wsl` (`tools/real-wsl/run.ps1`, from a normal window) builds the
selftest binaries in your default distro (which needs Rust and a C linker),
imports two throwaway distros, and checks what only a real machine shows:
restarts, killed callers and bridges, readers holding an entry open, denied
access, interop turned off, a custom automount root (also one edited into
`wsl.conf` while the distro runs), copied and re-imported
distros, and that the distro's disk image never holds a stored secret. It
writes `results.md` to the work folder and unregisters both distros.
`tools/real-wsl/logging.ps1`, from an elevated window, turns on PowerShell
script block, module and transcription logging for one run and checks that
no stored secret reaches those logs; it restores the previous policy.

## License

MIT
