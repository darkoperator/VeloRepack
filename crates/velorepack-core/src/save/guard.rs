//! Keeps a save away from the files it must not replace.

use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
};

use super::files::explain;
use crate::Error;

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
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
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

/// Whether both paths lead to one file or folder. False if either does not exist.
fn same_file(a: &Path, b: &Path) -> io::Result<bool> {
    let (a, b) = match (Identity::of(a), Identity::of(b)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) if e.kind() == ErrorKind::NotFound => return Ok(false),
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    Ok(a.path == b.path || (a.id.is_some() && a.id == b.id))
}

struct Identity {
    /// Without links and short names, in lower case.
    path: String,
    /// Volume and file id, the same for all hard links to a file. `None` on file systems without
    /// such ids, which have no hard links either.
    id: Option<(u64, [u8; 16])>,
}

impl Identity {
    fn of(path: &Path) -> io::Result<Self> {
        const SHARE_ALL: u32 = 7;
        // Asks for no access to the contents, so that a file in use can be opened as well.
        let file = File::options()
            .access_mode(0)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        let mut info = FILE_ID_INFO::default();
        // SAFETY: the handle is open for the whole call, and the pointer and size describe `info`,
        // which is the structure that `FileIdInfo` asks for.
        let known = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileIdInfo,
                (&raw mut info).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        } != 0;
        Ok(Self {
            path: fs::canonicalize(path)?.to_string_lossy().to_lowercase(),
            id: known.then_some((info.VolumeSerialNumber, info.FileId.Identifier)),
        })
    }
}
