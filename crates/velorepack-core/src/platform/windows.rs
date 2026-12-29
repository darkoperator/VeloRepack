use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FileIdInfo,
    GetFileInformationByHandleEx, MoveFileExW,
};

use super::authenticode::signer_organisation;

/// What messages call the system.
pub const SYSTEM: &str = "Windows";

/// `%LOCALAPPDATA%`
pub(crate) fn app_data_root() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
}

/// Opens a file so that nobody can write, rename or delete it until it is closed.
pub(crate) fn open_locked(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

/// Creates a file that others may only read until it is closed.
pub(crate) fn create_locked(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

/// Deletes a file from `create_locked`, unless the program that made it still has it open.
pub(crate) fn remove_unused(path: &Path) -> io::Result<()> {
    fs::remove_file(path)
}

/// Opens a file so that nobody can write to it until it is closed. Fails if somebody already can.
pub(crate) fn open_unwritable(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .open(path)
}

/// Whether the error says that another program has the file open.
pub(crate) fn is_in_use(error: &io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    error.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
}

/// Whether the error says that a virus scanner blocked or removed the file.
pub(crate) fn is_antivirus(error: &io::Error) -> bool {
    const ERROR_VIRUS_INFECTED: i32 = 225;
    const ERROR_VIRUS_DELETED: i32 = 226;
    matches!(
        error.raw_os_error(),
        Some(ERROR_VIRUS_INFECTED | ERROR_VIRUS_DELETED)
    )
}

/// Lets the file be run as a program. On Windows its name decides that.
pub(crate) fn make_runnable(_: &File) -> io::Result<()> {
    Ok(())
}

/// Keeps a console program from opening a window.
pub(crate) fn prepare(command: &mut Command) {
    /// Win32 `CREATE_NO_WINDOW`.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW);
}

/// Whether the file has a valid signature of that organisation. `None` if this system can't tell.
/// `path` must name `file`, which needs read access.
pub(crate) fn signed_by(organisation: &str, file: &File, path: &Path) -> Option<bool> {
    Some(signer_organisation(file, path).as_deref() == Some(organisation))
}

/// Whether reading the file makes Windows fetch it first, as with files kept in iCloud.
pub fn needs_download(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|file| is_online_only(file.file_attributes()))
}

fn is_online_only(attributes: u32) -> bool {
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    attributes & (OFFLINE | RECALL_ON_DATA_ACCESS) != 0
}

/// Renames a file in one step, and fails if `to` exists. `fs::rename` would replace it.
pub(crate) fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = (wide(from)?, wide(to)?);
    // SAFETY: both strings end in a zero and live until the call returns.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The path for a Windows call, in the `\\?\` form that has no length limit.
fn wide(path: &Path) -> io::Result<Vec<u16>> {
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(ErrorKind::InvalidInput.into());
    };
    let path = fs::canonicalize(folder)?.join(name);
    Ok(path.as_os_str().encode_wide().chain([0]).collect())
}

/// Whether both paths lead to one file or folder. False if either does not exist.
pub(crate) fn same_file(a: &Path, b: &Path) -> io::Result<bool> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_that_must_be_downloaded_are_recognised() {
        // Archive; archive and offline; archive, sparse, reparse point and recall.
        for (attributes, online_only) in [(0x20, false), (0x1020, true), (0x40_0620, true)] {
            assert_eq!(is_online_only(attributes), online_only, "{attributes:x}");
        }
    }
}
