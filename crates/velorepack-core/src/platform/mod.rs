//! What Windows and macOS do differently. Both files have the same functions.

#[cfg(windows)]
mod authenticode;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(not(any(
    all(windows, target_arch = "x86_64"),
    all(target_os = "macos", target_arch = "aarch64")
)))]
compile_error!("VeloRepack is for 64-bit Windows (x86-64) and for Macs with Apple silicon.");

#[cfg(target_os = "macos")]
use macos as system;
#[cfg(windows)]
use windows as system;

pub use system::{SYSTEM, needs_download};
pub(crate) use system::{
    app_data_root, create_locked, is_antivirus, is_in_use, make_runnable, open_locked,
    open_unwritable, prepare, remove_unused, rename_new, same_file, signed_by,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::ErrorKind;

    #[test]
    fn rename_new_keeps_what_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("from"), dir.path().join("to"));
        fs::write(&from, "new").unwrap();
        fs::write(&to, "old").unwrap();
        let error = rename_new(&from, &to).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&from).unwrap(), b"new");
        assert_eq!(fs::read(&to).unwrap(), b"old");
    }

    #[test]
    fn rename_new_gives_the_name() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("from"), dir.path().join("to"));
        fs::write(&from, "new").unwrap();
        rename_new(&from, &to).unwrap();
        assert_eq!(fs::read(&to).unwrap(), b"new");
        assert!(!from.exists());
        let error = rename_new(&from, &dir.path().join("other")).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn same_file_sees_through_links() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        fs::write(path("a"), "same").unwrap();
        fs::write(path("copy"), "same").unwrap();
        fs::hard_link(path("a"), path("link")).unwrap();
        assert!(same_file(&path("a"), &path("link")).unwrap());
        assert!(!same_file(&path("a"), &path("copy")).unwrap());
        assert!(!same_file(&path("a"), &path("none")).unwrap());
        assert!(!same_file(&path("none"), &path("none")).unwrap());
        // A file where a folder should be.
        assert!(!same_file(&path("a"), &path("a").join("b")).unwrap());
    }

    #[test]
    fn a_new_file_takes_no_name_that_is_in_use() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        fs::write(&path, "old").unwrap();
        let error = create_locked(&path).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), b"old");
    }

    #[test]
    fn only_unused_files_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        let file = create_locked(&path).unwrap();
        assert!(remove_unused(&path).is_err());
        assert!(path.exists());
        drop(file);
        remove_unused(&path).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_file_on_this_disk_needs_no_download() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        fs::write(&path, "here").unwrap();
        assert!(!needs_download(&path));
        assert!(!needs_download(&dir.path().join("none")));
    }
}
