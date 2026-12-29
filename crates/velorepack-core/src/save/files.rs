//! Creating, publishing and deleting the files of a save.

use std::cell::Cell;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tempfile::TempPath;

use super::{Existing, IfExists};
use crate::Error;
use crate::base::hex;
use crate::platform::{create_locked, is_antivirus, is_in_use, open_unwritable, rename_new};

/// A new file, deleted on drop. Its name does not end in `.exe`, so that nobody starts it before
/// it is complete.
pub(super) fn create_temp(folder: &Path) -> io::Result<(File, TempPath)> {
    let temp = tempfile::Builder::new()
        .prefix("velorepack-unfinished-")
        .suffix(".partial")
        .make_in(folder, create_locked)?;
    Ok(temp.into_parts())
}

pub(super) fn write_flushed(mut file: File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()
}

/// Gives the finished file at `temp` its final name and runs `check` on it. A file that it
/// replaces is kept beside it until `check` has passed, and put back if anything fails or if it is
/// not the file that may be replaced. Returns where that file still is if it can't be deleted in
/// the end.
///
/// `link` makes a hard link; tests stand in for file systems that have none.
pub(super) fn publish(
    temp: &Path,
    dest: &Path,
    if_exists: IfExists,
    link: impl Fn(&Path, &Path) -> io::Result<()>,
    check: impl FnOnce() -> Result<(), Error>,
) -> Result<Option<PathBuf>, Error> {
    let explain = |e: io::Error| match e.kind() {
        // Windows says this instead of a sharing violation if `dest` is in use.
        ErrorKind::PermissionDenied => Error::OutputLocked { path: dest.into() },
        ErrorKind::AlreadyExists => Error::OutputExists { path: dest.into() },
        _ => explain(e, dest),
    };
    // As unique as the name of the temp file.
    let previous = temp.with_extension("previous");
    let aside = match if_exists {
        IfExists::Refuse => Aside::Nothing,
        IfExists::Replace(_) => set_aside(dest, &previous, link).map_err(explain)?,
    };
    // Looked at under its second name, which no other program uses. A program that has the file
    // open can still write to it, so this is asked again before the file is deleted.
    let is_agreed_at = |path: &Path| match if_exists {
        IfExists::Replace(agreed) => Existing::at(path) == Some(agreed),
        IfExists::Refuse => true,
    };
    let is_agreed = || is_agreed_at(&previous);
    let was_changed = Cell::new(false);
    let changed = || Error::OutputChanged { path: dest.into() };
    if !matches!(aside, Aside::Nothing) && !is_agreed() {
        return Err(match aside {
            Aside::Moved => match patiently(|| rename_new(&previous, dest)) {
                Ok(()) => changed(),
                Err(_) => not_restored(previous, dest, changed()),
            },
            _ => drop_second_name(previous, dest, changed()),
        });
    }
    let moved = match aside {
        // Replaces `dest` in one step, so that there is a complete file at every moment. A file
        // that another program puts there right between the look and the renaming is lost, so
        // each attempt looks again.
        Aside::Linked => patiently(|| {
            if !is_agreed_at(dest) {
                was_changed.set(true);
                return Err(ErrorKind::Other.into());
            }
            fs::rename(temp, dest)
        }),
        Aside::Moved | Aside::Nothing => patiently(|| rename_new(temp, dest)),
    };
    if let Err(e) = moved {
        let cause = if was_changed.get() {
            changed()
        } else {
            explain(e)
        };
        return Err(match aside {
            Aside::Nothing => cause,
            // `dest` was not touched.
            Aside::Linked => drop_second_name(previous, dest, cause),
            Aside::Moved => match patiently(|| rename_new(&previous, dest)) {
                Ok(()) => cause,
                Err(_) => not_restored(previous, dest, cause),
            },
        });
    }
    let checked = check().and_then(|()| match aside {
        Aside::Linked | Aside::Moved if !is_agreed() => Err(changed()),
        _ => Ok(()),
    });
    match (checked, aside) {
        (Err(cause), Aside::Nothing) => Err(unconfirmed(dest, cause)),
        (Err(cause), _) => Err(match patiently(|| fs::rename(&previous, dest)) {
            Ok(()) => Error::Restored {
                path: dest.into(),
                cause: Box::new(cause),
            },
            Err(_) => not_restored(previous, dest, unconfirmed(dest, cause)),
        }),
        (Ok(()), Aside::Nothing) => Ok(None),
        (Ok(()), _) => {
            // While this is open nobody can write to the file. If somebody still can, it stays.
            // macOS can't tell, so there only a change that has already been made counts.
            let locked = patiently(|| open_unwritable(&previous));
            let is_final = locked.is_ok() && is_agreed();
            if !is_final && fs::symlink_metadata(&previous).is_ok() {
                return Ok(Some(previous));
            }
            let gone = match patiently(|| fs::remove_file(&previous)) {
                Ok(()) => true,
                Err(e) => e.kind() == ErrorKind::NotFound,
            };
            Ok((!gone).then_some(previous))
        }
    }
}

/// How the file at the destination is kept while it is being replaced.
#[derive(Clone, Copy)]
enum Aside {
    /// There was none.
    Nothing,
    /// A second name for it; it is still at the destination too.
    Linked,
    /// Renamed, on file systems without hard links.
    Moved,
}

fn set_aside(
    dest: &Path,
    previous: &Path,
    link: impl Fn(&Path, &Path) -> io::Result<()>,
) -> io::Result<Aside> {
    if link(dest, previous).is_ok() {
        return Ok(Aside::Linked);
    }
    match patiently(|| rename_new(dest, previous)) {
        Ok(()) => Ok(Aside::Moved),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Aside::Nothing),
        Err(e) => Err(e),
    }
}

/// Removes the second name of the file at `dest`, which was not touched. If another file is there
/// by now, the second name is the only one left, and stays.
fn drop_second_name(previous: PathBuf, dest: &Path, cause: Error) -> Error {
    // Each attempt looks again.
    let removed = patiently(|| {
        // Says so if it is gone. Any other failure is no reason to delete it.
        fs::symlink_metadata(&previous)?;
        let file = Existing::at(&previous);
        if file.is_none() || file != Existing::at(dest) {
            return Err(ErrorKind::Other.into());
        }
        fs::remove_file(&previous)
    });
    if removed.map_or_else(|e| e.kind() == ErrorKind::NotFound, |()| true) {
        return cause;
    }
    Error::SecondName {
        path: dest.into(),
        previous,
        cause: Box::new(cause),
    }
}

fn not_restored(previous: PathBuf, dest: &Path, cause: Error) -> Error {
    Error::NotRestored {
        path: dest.into(),
        previous,
        cause: Box::new(cause),
    }
}

/// Adds to the failure of the last check that the new file is still at `dest`, unless it is
/// certainly gone. It is not deleted: it may be another program's by now.
fn unconfirmed(dest: &Path, cause: Error) -> Error {
    match fs::symlink_metadata(dest) {
        Err(e) if e.kind() == ErrorKind::NotFound => cause,
        _ => Error::Unconfirmed {
            path: dest.into(),
            cause: Box::new(cause),
        },
    }
}

/// Checks that the saved file is there, as antivirus may act only once it has its final name.
pub(super) fn confirm(path: &Path, sha256: &str) -> Result<(), Error> {
    let saved = patiently(|| fs::read(path)).map_err(|e| match explain(e, path) {
        removed @ Error::OutputRemoved { .. } => removed,
        // The others would say that nothing was saved yet.
        _ => Error::UnreadableAfterSave { path: path.into() },
    })?;
    if hex(&Sha256::digest(&saved)) != sha256 {
        return Err(Error::ChangedAfterSave { path: path.into() });
    }
    Ok(())
}

/// Deletes the unfinished file, which can hold passwords, and says so if that is not possible.
pub(super) fn discard(temp: &Path, cause: Error) -> Error {
    match patiently(|| fs::remove_file(temp)) {
        Err(e) if e.kind() != ErrorKind::NotFound => Error::Leftover {
            path: temp.into(),
            cause: Box::new(cause),
        },
        _ => cause,
    }
}

/// Says what a file error means for the output, which is or will be at `path`.
pub(super) fn explain(e: io::Error, path: &Path) -> Error {
    let path = path.to_owned();
    match e {
        e if is_antivirus(&e) => Error::OutputRemoved { path },
        e if is_in_use(&e) => Error::OutputLocked { path },
        // The file or its folder was there a moment ago.
        e if e.kind() == ErrorKind::NotFound => Error::OutputRemoved { path },
        // On a Mac this is about privacy or rights, and its own text helps nobody.
        e if cfg!(target_os = "macos") && e.kind() == ErrorKind::PermissionDenied => {
            Error::OutputLocked { path }
        }
        e => e.into(),
    }
}

/// Virus scanners briefly lock new files, so this tries for up to two seconds.
pub(super) fn patiently<T>(mut attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 1..20 {
        match attempt() {
            Err(e) if e.kind() == ErrorKind::PermissionDenied || is_in_use(&e) => {
                thread::sleep(Duration::from_millis(100));
            }
            done => return done,
        }
    }
    attempt()
}
