use std::ffi::{CString, c_int, c_uint, c_void};
use std::fs::{self, File, Metadata, Permissions};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::macos::fs::MetadataExt as _;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt as _, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

/// What messages call the system.
pub const SYSTEM: &str = "macOS";

/// `~/Library/Application Support`
pub(crate) fn app_data_root() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    Some(home.join("Library").join("Application Support"))
}

/// Opens a file to read it. macOS has no lock that every program respects, so whoever relies on
/// the contents has to check them again afterwards.
pub(crate) fn open_locked(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Creates a file that no other user can read, as it may be about to hold passwords. Disks without
/// rights for single files, such as those with exFAT, can't keep others out.
///
/// The file takes shape in a folder of its own. In `path`'s folder it could be born with rights for
/// others, and whoever opened it before those are removed could go on reading.
pub(crate) fn create_locked(path: &Path) -> io::Result<File> {
    let mut folder = path.as_os_str().to_owned();
    folder.push(".new");
    let folder = PathBuf::from(folder);
    fs::DirBuilder::new().mode(0o700).create(&folder)?;
    let inside = folder.join("file");
    let file = create_inside(&folder, &inside).and_then(|file| {
        rename_new(&inside, path)?;
        Ok(file)
    });
    if file.is_err() {
        // It is empty, and nobody asked for it.
        let _ = fs::remove_file(&inside);
    }
    let _ = fs::remove_dir(&folder);
    file
}

fn create_inside(folder: &Path, path: &Path) -> io::Result<File> {
    drop_inherited_rights(&File::open(folder)?)?;
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    // Only for `remove_unused`. Not every disk can do it.
    let _ = file.try_lock();
    Ok(file)
}

/// Removes the access control list that something new can get from its folder, and that can let
/// others in whatever its mode says.
fn drop_inherited_rights(file: &File) -> io::Result<()> {
    const ACL_TYPE_EXTENDED: c_uint = 0x100;
    // SAFETY: these are the declarations of `sys/acl.h`, where `acl_t` is a pointer.
    unsafe extern "C" {
        fn acl_init(count: c_int) -> *mut c_void;
        fn acl_set_fd_np(fd: c_int, acl: *mut c_void, kind: c_uint) -> c_int;
        fn acl_free(object: *mut c_void) -> c_int;
    }
    // SAFETY: the list is used only between its creation and its release, and the file is open.
    let done = unsafe {
        let empty = acl_init(1);
        if empty.is_null() {
            return Err(io::Error::last_os_error());
        }
        let done = match acl_set_fd_np(file.as_raw_fd(), empty, ACL_TYPE_EXTENDED) {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        };
        acl_free(empty);
        done
    };
    match done {
        // The disk has no such lists.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTSUP | libc::EINVAL)) => Ok(()),
        done => done,
    }
}

/// Deletes a file from `create_locked`, unless the program that made it still has it open. On a disk
/// that can't lock nobody knows, so there the file stays.
pub(crate) fn remove_unused(path: &Path) -> io::Result<()> {
    let file = File::open(path)?;
    file.try_lock()?;
    fs::remove_file(path)
}

/// Opens a file to read it. Whether somebody else can write to it is not known on macOS.
pub(crate) fn open_unwritable(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// macOS lets files that are in use be replaced and deleted.
pub(crate) fn is_in_use(_: &io::Error) -> bool {
    false
}

/// macOS has no error for this.
pub(crate) fn is_antivirus(_: &io::Error) -> bool {
    false
}

/// Lets the user, and nobody else, run the file as a program.
pub(crate) fn make_runnable(file: &File) -> io::Result<()> {
    file.set_permissions(Permissions::from_mode(0o700))
}

/// There is no window to keep a program from opening.
pub(crate) fn prepare(_: &mut Command) {}

/// Always `None`: macOS can't check the signature of a Windows exe.
pub(crate) fn signed_by(_: &str, _: &File, _: &Path) -> Option<bool> {
    None
}

/// Whether reading the file makes macOS fetch it first, as with files kept in iCloud.
pub fn needs_download(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|file| is_dataless(file.st_flags()))
}

fn is_dataless(flags: u32) -> bool {
    const SF_DATALESS: u32 = 0x4000_0000;
    flags & SF_DATALESS != 0
}

/// Renames a file, and fails if `to` exists. This is one step, except on disks that can't do that.
pub(crate) fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    let zero_ended = |path: &Path| CString::new(path.as_os_str().as_bytes());
    let (from_c, to_c) = (zero_ended(from)?, zero_ended(to)?);
    // SAFETY: both strings end in a zero and live until the call returns.
    if unsafe { libc::renamex_np(from_c.as_ptr(), to_c.as_ptr(), libc::RENAME_EXCL) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ENOTSUP | libc::EINVAL) => rename_looking(from, to),
        _ => Err(error),
    }
}

/// For disks without exclusive renames. A file that another program puts at `to` between the look
/// and the renaming is lost.
fn rename_looking(from: &Path, to: &Path) -> io::Result<()> {
    match fs::symlink_metadata(to) {
        Ok(_) => Err(ErrorKind::AlreadyExists.into()),
        Err(e) if e.kind() == ErrorKind::NotFound => fs::rename(from, to),
        Err(e) => Err(e),
    }
}

/// Whether both paths lead to one file or folder. False if either does not exist.
pub(crate) fn same_file(a: &Path, b: &Path) -> io::Result<bool> {
    let found = |path: &Path| match fs::metadata(path) {
        Ok(file) => Ok(Some(identity(&file))),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(e) => Err(e),
    };
    let (a, b) = (found(a)?, found(b)?);
    Ok(a.is_some() && a == b)
}

/// Device and inode, the same for all hard links to a file.
fn identity(file: &Metadata) -> (u64, u64) {
    (file.dev(), file.ino())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_files_are_private() {
        let dir = tempfile::tempdir().unwrap();
        let file = create_locked(&dir.path().join("a")).unwrap();
        let mode = file.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // Nothing is left of the folder that it was made in.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);

        let error = create_locked(&dir.path().join("a")).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn new_files_take_no_rights_from_their_folder() {
        let dir = tempfile::tempdir().unwrap();
        let rule = "everyone allow read,file_inherit,directory_inherit";
        let run = |program: &str, args: &[&str], path: &Path| {
            let done = Command::new(program).args(args).arg(path).output().unwrap();
            assert!(done.status.success(), "{done:?}");
            String::from_utf8(done.stdout).unwrap()
        };
        run("/bin/chmod", &["+a", rule], dir.path());
        let (ordinary, private) = (dir.path().join("ordinary"), dir.path().join("private"));
        fs::write(&ordinary, "").unwrap();
        create_locked(&private).unwrap();
        // Shows that the rule is passed on, so that the other result means something.
        assert!(run("/bin/ls", &["-le"], &ordinary).contains("allow read"));
        assert!(!run("/bin/ls", &["-le"], &private).contains("allow"));
    }

    #[test]
    fn renames_without_support_look_first() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("from"), dir.path().join("to"));
        fs::write(&from, "new").unwrap();
        fs::write(&to, "old").unwrap();
        let error = rename_looking(&from, &to).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&from).unwrap(), b"new");
        assert_eq!(fs::read(&to).unwrap(), b"old");

        fs::remove_file(&to).unwrap();
        rename_looking(&from, &to).unwrap();
        assert_eq!(fs::read(&to).unwrap(), b"new");
        assert!(!from.exists());
    }

    #[test]
    fn files_that_must_be_downloaded_are_recognised() {
        assert!(is_dataless(0x4000_0020));
        // Compressed and hidden.
        assert!(!is_dataless(0x8020));
    }
}
