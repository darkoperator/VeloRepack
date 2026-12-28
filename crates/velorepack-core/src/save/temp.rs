//! The unfinished file of a save, and those that a killed save left behind.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;

use tempfile::TempPath;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;

use super::guard::same_file;
use crate::base::FILE_SHARE_READ;

// The name does not end in `.exe`, so that nobody starts the file before it is complete.
const PREFIX: &str = "velorepack-unfinished-";
const SUFFIX: &str = ".partial";
const RANDOM_LEN: usize = 6;

/// A new file, deleted when `path` is dropped.
pub(super) struct Temp {
    pub(super) writer: File,
    /// Shows other saves that the file is in use. Everybody may still read, rename and delete it.
    /// To be kept until the file has its final name.
    pub(super) in_use: File,
    pub(super) path: TempPath,
}

pub(super) fn create(folder: &Path) -> io::Result<Temp> {
    let (writer, path) = tempfile::Builder::new()
        .prefix(PREFIX)
        .suffix(SUFFIX)
        .rand_bytes(RANDOM_LEN)
        .make_in(folder, |path| {
            File::options()
                .write(true)
                .create_new(true)
                .share_mode(FILE_SHARE_READ)
                .open(path)
        })?
        .into_parts();
    // Opened while `writer` is, so that the file is never without an open handle.
    let in_use = File::open(&path)?;
    Ok(Temp {
        writer,
        in_use,
        path,
    })
}

/// Deletes the unfinished files that killed saves left in `folder`, because they can hold
/// passwords. Whatever may be something else stays, as do the files in `keep`. Errors are
/// ignored: they must not stop the save that comes next.
pub(super) fn remove_leftovers(folder: &Path, keep: &[&Path]) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let path = entry.path();
        // False for links as well as folders.
        let is_file = entry.file_type().is_ok_and(|kind| kind.is_file());
        if is_file
            && has_our_name(&entry.file_name())
            && keep
                .iter()
                .all(|k| matches!(same_file(&path, k), Ok(false)))
        {
            let _ = remove_if_abandoned(&path);
        }
    }
}

fn has_our_name(name: &OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX))
        .is_some_and(|random| {
            random.len() == RANDOM_LEN && random.bytes().all(|b| b.is_ascii_alphanumeric())
        })
}

fn remove_if_abandoned(path: &Path) -> io::Result<()> {
    // Not sharing reads or writes makes this fail if anybody has the file open, as a running
    // save does.
    let file = File::options()
        .read(true)
        .share_mode(FILE_SHARE_DELETE)
        .open(path)?;
    let mut start = Vec::new();
    (&file).take(2).read_to_end(&mut start)?;
    // An exe, or one cut off before its second byte.
    if b"MZ".starts_with(&start) {
        fs::remove_file(path)?;
    }
    Ok(())
}
