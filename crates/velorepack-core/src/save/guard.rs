//! Keeps a save away from the files it must not replace.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;

use super::files::explain;
use crate::Error;
use crate::platform::same_file;

/// Refuses a `dest` that is the opened collector, a copy of the base exe or anywhere in the
/// base store's folder, whatever way its path is written.
pub(super) fn check_destination(
    dest: &Path,
    source: &Path,
    base: &[u8],
    store: Option<&Path>,
) -> Result<(), Error> {
    let dest = std::path::absolute(dest)?;
    if dest.is_dir() {
        return Err(io::Error::from(ErrorKind::IsADirectory).into());
    }
    if same_file(&dest, source)? {
        return Err(Error::ReplacesSource);
    }
    // A path without a parent is a folder, so this never falls back.
    let folder = dest.parent().unwrap_or(&dest);
    let folder = match fs::canonicalize(folder) {
        Ok(found) if found.is_dir() => found,
        Err(e) if !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            return Err(e.into());
        }
        _ => {
            return Err(Error::NoFolder {
                path: folder.into(),
            });
        }
    };
    if let Some(store) = store {
        for ancestor in folder.ancestors() {
            if same_file(ancestor, store)? {
                return Err(Error::ReplacesBase);
            }
        }
    }
    // Only a file of the same length is worth reading.
    if fs::metadata(&dest).is_ok_and(|found| found.len() == base.len() as u64)
        && fs::read(&dest).map_err(|e| explain(e, &dest))? == base
    {
        return Err(Error::ReplacesBase);
    }
    Ok(())
}
