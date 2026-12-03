//! Durable replacement of small tool files (enrollment records, config), and
//! the staged copies those writes leave behind when a writer is killed.
//!
//! A writer stages `<file name>.<random>.tmp` next to the file, syncs it,
//! renames it over the file and syncs the directory. A copy staged under
//! another spelling of the name that the directory resolves to the same file
//! (case or Unicode normal form) is found too. Callers hold the tool's
//! config lock, so a staged copy older than ten minutes belongs to a killed
//! writer and can be removed. A file name is at most [`NAME_MAX`] units
//! (bytes, or UTF-16 code units on Windows), so that its staged name stays
//! within the 255 that file systems allow; a longer one is `TooLarge`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::error::{Error, ErrorKind, Result};
use crate::migrate::Commit;

/// Staged copies older than this belong to killed writers.
pub const STALE_AFTER: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Faults {
    pub(crate) fail_file_sync: bool,
    pub(crate) fail_dir_sync: bool,
    pub(crate) stop_before_rename: bool,
    /// The staging suffix's random bytes, to make a name collide.
    pub(crate) staging_random: Option<[u8; 8]>,
}

/// The longest file name these functions take: 255, the file system limit,
/// less the staging suffix `.<16 hex digits>.tmp`.
pub const NAME_MAX: usize = 255 - STAGING_SUFFIX_LEN;

const STAGING_SUFFIX_LEN: usize = 1 + 16 + 4;

fn split(path: &Path) -> Result<(&Path, &str)> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        Error::new(
            ErrorKind::Io,
            format!("{} has no UTF-8 file name", path.display()),
        )
    })?;
    #[cfg(windows)]
    let units = name.encode_utf16().count();
    #[cfg(not(windows))]
    let units = name.len();
    if units > NAME_MAX {
        return Err(Error::new(
            ErrorKind::TooLarge,
            format!(
                "the file name of {} is {units} units long; a staged copy beside it needs \
                 {STAGING_SUFFIX_LEN} more, and file names stop at 255",
                path.display()
            ),
        ));
    }
    Ok((dir, name))
}

/// The random part of a name shaped like a staged copy,
/// `<prefix>.<16 hex digits>.tmp`, with the prefix.
fn staged_parts(candidate: &str) -> Option<(&str, &str)> {
    let (prefix, random) = candidate.strip_suffix(".tmp")?.rsplit_once('.')?;
    (!prefix.is_empty() && random.len() == 16 && random.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some((prefix, random))
}

/// Whether two paths name the same file, not following symlinks. A missing
/// path names no file.
fn same_file(a: &Path, b: &Path) -> Result<bool> {
    match (identity(a)?, identity(b)?) {
        (Some(a), Some(b)) => Ok(a == b),
        _ => Ok(false),
    }
}

#[cfg(unix)]
fn identity(path: &Path) -> Result<Option<(u64, u64)>> {
    use std::os::unix::fs::MetadataExt;
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some((m.dev(), m.ino()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::io(
            format_args!("cannot stat {}", path.display()),
            &e,
        )),
    }
}

#[cfg(windows)]
fn identity(path: &Path) -> Result<Option<(u64, [u8; 16])>> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    // A metadata-only open (no read or write access).
    let opened = OpenOptions::new()
        .access_mode(0)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path);
    match opened {
        Ok(f) => crate::lock::file_identity(&f)
            .map(Some)
            .map_err(|e| Error::io(format_args!("cannot stat {}", path.display()), &e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::io(
            format_args!("cannot open {}", path.display()),
            &e,
        )),
    }
}

/// Replaces `path` with `bytes` durably.
///
/// A failure before the rename leaves the old file and returns the error. A
/// sync failure after the rename returns `Commit::NotConfirmed`: the new file
/// is in place but not known to be on disk.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<Commit> {
    write_atomic_inner(path, bytes, Faults::default())
}

pub(crate) fn write_atomic_inner(path: &Path, bytes: &[u8], faults: Faults) -> Result<Commit> {
    let (dir, name) = split(path)?;
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|e| {
        Error::new(
            ErrorKind::Io,
            format!("no randomness for a staged copy: {e}"),
        )
    })?;
    if let Some(fixed) = faults.staging_random {
        random = fixed;
    }
    let tmp = dir.join(format!("{name}.{}.tmp", crate::binding::hex(&random)));
    let io =
        |what: &str, e: std::io::Error| Error::io(format_args!("{what} {}", tmp.display()), &e);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::access_mode(
        &mut options,
        windows_sys::Win32::Foundation::GENERIC_WRITE
            | windows_sys::Win32::Storage::FileSystem::WRITE_DAC,
    );
    // Created exclusively before any cleanup can run: a name that is taken
    // belongs to another writer, and its file is left alone.
    let mut file = options.open(&tmp).map_err(|e| io("cannot create", e))?;
    let staged = (|| {
        // The staged copy may hold credentials: private before any byte lands,
        // whatever the folder would let it inherit.
        #[cfg(windows)]
        crate::windows::restrict_to_current_user(&file)
            .map_err(|e| io("cannot restrict access to", e))?;
        file.write_all(bytes).map_err(|e| io("cannot write", e))?;
        if faults.fail_file_sync {
            return Err(Error::new(
                ErrorKind::Io,
                format!("injected sync failure on {}", tmp.display()),
            ));
        }
        file.sync_all().map_err(|e| io("cannot sync", e))
    })();
    if let Err(e) = staged {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if faults.stop_before_rename {
        // Simulates a writer killed between staging and the rename.
        return Err(Error::new(ErrorKind::Io, "injected stop before rename"));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(Error::io(
            format_args!("cannot replace {}", path.display()),
            &e,
        ));
    }
    if faults.fail_dir_sync {
        return Ok(Commit::NotConfirmed);
    }
    Ok(sync_after_rename(dir, path))
}

#[cfg(unix)]
fn sync_after_rename(dir: &Path, _path: &Path) -> Commit {
    match fs::File::open(dir).and_then(|d| d.sync_all()) {
        Ok(()) => Commit::Confirmed,
        Err(_) => Commit::NotConfirmed,
    }
}

/// On Windows the renamed file is flushed again; the namespace flush is
/// best effort and not part of the result (see the crate's accepted limits).
#[cfg(windows)]
fn sync_after_rename(_dir: &Path, path: &Path) -> Commit {
    match OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|f| f.sync_all())
    {
        Ok(()) => Commit::Confirmed,
        Err(_) => Commit::NotConfirmed,
    }
}

/// Every staged copy of `path` left in its directory.
pub fn staged_copies(path: &Path) -> Result<Vec<PathBuf>> {
    let (dir, name) = split(path)?;
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::io(format_args!("cannot list {}", dir.display()), &e)),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|e| Error::io(format_args!("cannot list {}", dir.display()), &e))?;
        let file_name = entry.file_name();
        let Some((prefix, random)) = file_name.to_str().and_then(staged_parts) else {
            continue;
        };
        // A prefix spelled differently is the same file name when the file
        // system resolves this file's staged name to this very file (a
        // case-insensitive or normalizing directory). Comparing identities
        // leaves the folding to the file system and never joins two distinct
        // files of a case-sensitive one.
        if prefix == name || same_file(&dir.join(format!("{name}.{random}.tmp")), &entry.path())? {
            out.push(entry.path());
        }
    }
    out.sort();
    Ok(out)
}

/// Removes staged copies of `path` older than [`STALE_AFTER`]. Call it under
/// the config lock, before writing. Returns the copies that remain.
pub fn remove_stale_staged(path: &Path) -> Result<Vec<PathBuf>> {
    let now = SystemTime::now();
    let mut remaining = Vec::new();
    for copy in staged_copies(path)? {
        let old = fs::symlink_metadata(&copy)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age > STALE_AFTER);
        if !(old && fs::remove_file(&copy).is_ok()) {
            remaining.push(copy);
        }
    }
    Ok(remaining)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_and_confirms() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("enrollment.toml");
        fs::write(&path, b"old").unwrap();
        assert_eq!(write_atomic(&path, b"new").unwrap(), Commit::Confirmed);
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert!(staged_copies(&path).unwrap().is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn a_name_is_taken_up_to_the_length_its_staged_copy_allows() {
        let dir = tempfile::tempdir().unwrap();
        // An unrelated staged copy makes discovery stat this name's staged
        // spelling, which is 255 bytes long at the limit.
        fs::write(dir.path().join("other.toml.0123456789abcdef.tmp"), b"x").unwrap();
        let longest = dir.path().join("n".repeat(NAME_MAX));
        assert_eq!(write_atomic(&longest, b"new").unwrap(), Commit::Confirmed);
        assert_eq!(fs::read(&longest).unwrap(), b"new");
        assert!(staged_copies(&longest).unwrap().is_empty());
        assert!(remove_stale_staged(&longest).unwrap().is_empty());

        let over = dir.path().join("n".repeat(NAME_MAX + 1));
        for result in [
            write_atomic(&over, b"new").map(|_| ()),
            staged_copies(&over).map(|_| ()),
            remove_stale_staged(&over).map(|_| ()),
        ] {
            let e = result.unwrap_err();
            assert_eq!(e.kind(), ErrorKind::TooLarge, "{e}");
            assert!(e.detail().contains(&(NAME_MAX + 1).to_string()), "{e}");
        }
        let mut names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().len())
            .collect();
        names.sort();
        assert_eq!(names, [31, NAME_MAX]);
    }

    #[test]
    fn a_sync_failure_before_the_rename_keeps_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("enrollment.toml");
        fs::write(&path, b"old").unwrap();
        let faults = Faults {
            fail_file_sync: true,
            ..Faults::default()
        };
        assert_eq!(
            write_atomic_inner(&path, b"new", faults)
                .unwrap_err()
                .kind(),
            ErrorKind::Io
        );
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert!(staged_copies(&path).unwrap().is_empty());
    }

    #[test]
    fn a_staging_name_that_is_taken_is_left_to_its_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("enrollment.toml");
        fs::write(&path, b"old").unwrap();
        let random = [0xab; 8];
        let theirs = dir.path().join("enrollment.toml.abababababababab.tmp");
        fs::write(&theirs, b"another writer's copy").unwrap();
        let faults = Faults {
            staging_random: Some(random),
            ..Faults::default()
        };
        let err = write_atomic_inner(&path, b"new", faults).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Io);
        assert!(err.to_string().contains("cannot create"), "{err}");
        assert_eq!(fs::read(&theirs).unwrap(), b"another writer's copy");
        assert_eq!(fs::read(&path).unwrap(), b"old");
    }

    #[test]
    fn a_directory_sync_failure_is_not_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("enrollment.toml");
        let faults = Faults {
            fail_dir_sync: true,
            ..Faults::default()
        };
        assert_eq!(
            write_atomic_inner(&path, b"new", faults).unwrap(),
            Commit::NotConfirmed
        );
        assert_eq!(fs::read(&path).unwrap(), b"new");
    }

    /// The real directory flush failing, not an injected one: a directory
    /// the writer may create and rename in but not open.
    #[cfg(unix)]
    #[test]
    fn a_directory_that_cannot_be_flushed_is_not_confirmed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("enrollment.toml");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o300)).unwrap();
        let unreadable = fs::File::open(dir.path()).is_err();
        let result = write_atomic(&path, b"new");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        if !unreadable {
            eprintln!("skipped: this process opens directories without read permission");
            return;
        }
        assert_eq!(result.unwrap(), Commit::NotConfirmed);
        assert_eq!(fs::read(&path).unwrap(), b"new");
    }

    #[test]
    fn a_writer_stopped_before_the_rename_leaves_a_staged_copy_that_cleanup_finds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, b"old").unwrap();
        let faults = Faults {
            stop_before_rename: true,
            ..Faults::default()
        };
        assert!(write_atomic_inner(&path, b"new", faults).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        let staged = staged_copies(&path).unwrap();
        assert_eq!(staged.len(), 1);
        assert_eq!(fs::read(&staged[0]).unwrap(), b"new");

        // A fresh copy may belong to a live writer and stays; once stale it
        // goes.
        assert_eq!(remove_stale_staged(&path).unwrap(), staged);
        let past = SystemTime::now() - STALE_AFTER - Duration::from_secs(5);
        fs::File::options()
            .write(true)
            .open(&staged[0])
            .unwrap()
            .set_modified(past)
            .unwrap();
        assert!(remove_stale_staged(&path).unwrap().is_empty());
        assert!(staged_copies(&path).unwrap().is_empty());
    }

    #[test]
    fn staged_copies_match_only_the_fixed_pattern() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        for name in [
            "config.toml.0123456789abcdef.tmp",
            "config.toml.0123456789abcde.tmp",
            "config.toml.0123456789abcdeg.tmp",
            "config.toml.tmp",
            "other.toml.0123456789abcdef.tmp",
            "other.toml.fedcba9876543210.tmp",
        ] {
            fs::write(dir.path().join(name), b"x").unwrap();
        }
        let found = staged_copies(&path).unwrap();
        assert_eq!(
            found,
            vec![dir.path().join("config.toml.0123456789abcdef.tmp")]
        );
    }

    /// Stages a copy of `staged_as` as a writer killed before its rename
    /// leaves it, and returns its path.
    fn leave_staged(staged_as: &Path) -> PathBuf {
        let faults = Faults {
            stop_before_rename: true,
            ..Faults::default()
        };
        assert!(write_atomic_inner(staged_as, b"secret", faults).is_err());
        let found = fs::read_dir(staged_as.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "tmp"))
            .collect::<Vec<_>>();
        assert_eq!(found.len(), 1);
        found.into_iter().next().unwrap()
    }

    /// Whether `dir` resolves `a` to the file named `b`.
    fn resolves_alias(dir: &Path, a: &str, b: &str) -> bool {
        fs::write(dir.join(b), b"probe").unwrap();
        let aliased = dir.join(a).exists();
        fs::remove_file(dir.join(b)).unwrap();
        aliased
    }

    #[test]
    fn a_staged_copy_spelled_in_another_case_is_found_only_where_it_is_the_same_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let staged = leave_staged(&dir.path().join("Config.toml"));
        if resolves_alias(dir.path(), "config.toml.probe", "Config.toml.probe") {
            // Case-insensitive: the copy is this file's, under either
            // spelling, and is reported as it is spelled on disk.
            assert_eq!(staged_copies(&path).unwrap(), vec![staged.clone()]);
            let past = SystemTime::now() - STALE_AFTER - Duration::from_secs(5);
            fs::File::options()
                .write(true)
                .open(&staged)
                .unwrap()
                .set_modified(past)
                .unwrap();
            assert!(remove_stale_staged(&path).unwrap().is_empty());
            assert!(!staged.exists());
        } else {
            // Case-sensitive: `Config.toml` is another file, and so is its
            // staged copy, even next to one of ours with the same random part.
            assert!(staged_copies(&path).unwrap().is_empty());
            let random = staged.file_name().unwrap().to_str().unwrap();
            let ours = dir.path().join(random.replacen("Config", "config", 1));
            fs::write(&ours, b"x").unwrap();
            assert_eq!(staged_copies(&path).unwrap(), vec![ours]);
        }
    }

    #[test]
    fn a_staged_copy_spelled_in_another_unicode_normal_form_is_found_where_it_is_the_same_file() {
        let (composed, decomposed) = ("caf\u{e9}.toml", "cafe\u{301}.toml");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(composed);
        let staged = leave_staged(&dir.path().join(decomposed));
        let expected = if resolves_alias(dir.path(), composed, decomposed) {
            vec![staged]
        } else {
            Vec::new()
        };
        assert_eq!(staged_copies(&path).unwrap(), expected);
    }

    #[test]
    fn only_old_staged_copies_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let old = dir.path().join("config.toml.aaaaaaaaaaaaaaaa.tmp");
        let new = dir.path().join("config.toml.bbbbbbbbbbbbbbbb.tmp");
        fs::write(&old, b"x").unwrap();
        fs::write(&new, b"x").unwrap();
        let past = SystemTime::now() - STALE_AFTER - Duration::from_secs(5);
        fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(past)
            .unwrap();
        assert_eq!(remove_stale_staged(&path).unwrap(), vec![new.clone()]);
        assert!(!old.exists());
        assert!(new.exists());
    }
}
