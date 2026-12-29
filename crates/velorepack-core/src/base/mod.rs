//! The clean, official Velociraptor exe that every save goes onto: getting it,
//! proving it is genuine, and using it to read a collector's settings back.

mod authenticode;
mod download;
mod run;

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, ErrorKind, Read, Seek, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use tempfile::TempPath;

use crate::Error;

/// The one release this version of the app accepts.
pub struct Pin {
    pub url: &'static str,
    pub gz_sha256: &'static str,
    pub exe_sha256: &'static str,
    pub exe_len: u64,
}

pub const PIN: Pin = Pin {
    url: "https://github.com/Velocidex/velociraptor/releases/download/v0.77.6/velociraptor-v0.77.6-windows-amd64.exe.gz",
    gz_sha256: "851ea6880337a2a62b76abe43d5ce72bdbbbbf26c421db5c1e4253d70c31b1b6",
    exe_sha256: "7b7e345f920fdb5cce6929f65be94e581d292d6f9d834d9c65b9cacbad732863",
    exe_len: 76_038_184,
};

const SIGNER: &str = "Rapid7 LLC";
const EXE_NAME: &str = "velociraptor-v0.77.6-windows-amd64.exe";
const TEMP_PREFIX: &str = "partial-";
const TEMP_SUFFIX: &str = ".tmp";
/// Win32 `FILE_SHARE_READ`: others may read the open file, not write, rename or delete it.
pub(crate) const FILE_SHARE_READ: u32 = 1;
/// Unused temp files older than this were left by a run that crashed.
const LEFTOVER_AGE: Duration = Duration::from_secs(60 * 60);

/// The folder that holds the base exe.
pub struct BaseStore {
    dir: PathBuf,
}

/// A stored base exe that passed the hash check.
#[derive(Debug)]
pub struct BaseExe {
    path: PathBuf,
}

/// A file in the store that is deleted on drop unless it is moved into place.
struct Temp {
    // Declared first so that it is closed before `path` deletes the file.
    file: File,
    path: TempPath,
}

/// For an import, which can't be cancelled.
static NEVER: AtomicBool = AtomicBool::new(false);

/// `%LOCALAPPDATA%\VeloRepack`
pub fn app_folder() -> Result<PathBuf, Error> {
    app_folder_in(std::env::var_os("LOCALAPPDATA"))
}

fn app_folder_in(local_app_data: Option<OsString>) -> Result<PathBuf, Error> {
    let root = local_app_data
        .map(PathBuf::from)
        .filter(|root| root.is_absolute())
        .ok_or(Error::NoAppData)?;
    Ok(root.join("VeloRepack"))
}

impl BaseStore {
    /// `%LOCALAPPDATA%\VeloRepack\base`
    pub fn default_location() -> Result<Self, Error> {
        Self::under(std::env::var_os("LOCALAPPDATA"))
    }

    fn under(local_app_data: Option<OsString>) -> Result<Self, Error> {
        Ok(Self::at(app_folder_in(local_app_data)?.join("base")))
    }

    pub fn at(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// The stored exe, or `None` if there is none yet. Rehashes the file.
    pub fn ready(&self) -> Result<Option<BaseExe>, Error> {
        let path = self.dir.join(EXE_NAME);
        match open_verified(&path) {
            Ok(_) => Ok(Some(BaseExe { path })),
            Err(Error::Io(e)) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Stores a copy of the official exe, given as the `.exe` or the `.exe.gz`.
    pub fn import(&self, path: &Path) -> Result<BaseExe, Error> {
        let mut file = open_locked(path)?;
        let mut magic = Vec::new();
        (&mut file).take(2).read_to_end(&mut magic)?;
        file.rewind()?;
        match magic[..] {
            [b'M', b'Z'] => self.install(file, &PIN, &NEVER),
            [0x1f, 0x8b] => self.install_gz(&file, &PIN, &NEVER),
            _ => Err(Error::NotOfficialBase),
        }
    }

    /// Downloads the official release. `progress` gets the bytes received so far and the
    /// total if known. `cancel` is looked at between chunks and before the exe gets its place.
    pub fn download(
        &self,
        progress: &dyn Fn(u64, Option<u64>),
        cancel: &AtomicBool,
    ) -> Result<BaseExe, Error> {
        let gz = self.download_gz(&download::agent(), PIN.url, &PIN, progress, cancel)?;
        self.install_gz(&gz.file, &PIN, cancel)
    }

    /// Downloads a `.gz` with the pinned hash into a temp file. `url` stands in for the
    /// pinned one in tests.
    fn download_gz(
        &self,
        agent: &ureq::Agent,
        url: &str,
        pin: &Pin,
        progress: &dyn Fn(u64, Option<u64>),
        cancel: &AtomicBool,
    ) -> Result<Temp, Error> {
        let mut gz = self.temp()?;
        // The compressed release is smaller than the exe, so that length is limit enough.
        download::fetch(
            agent,
            url,
            pin.gz_sha256,
            pin.exe_len,
            &mut gz.file,
            progress,
            cancel,
        )?;
        Ok(gz)
    }

    fn install_gz(&self, mut gz: &File, pin: &Pin, cancel: &AtomicBool) -> Result<BaseExe, Error> {
        gz.rewind()?;
        if copy_hashed(gz.take(pin.exe_len + 1), &mut io::sink())? != pin.gz_sha256 {
            return Err(Error::NotOfficialBase);
        }
        gz.rewind()?;
        self.install(GzDecoder::new(BufReader::new(gz)), pin, cancel)
    }

    /// Copies `exe` into the store and moves it into place once it has passed every check.
    fn install(&self, exe: impl Read, pin: &Pin, cancel: &AtomicBool) -> Result<BaseExe, Error> {
        let mut temp = self.temp()?;
        if copy_hashed(exe.take(pin.exe_len + 1), &mut temp.file)? != pin.exe_sha256 {
            return Err(Error::NotOfficialBase);
        }
        let signer = authenticode::signer_organisation(&temp.file, &temp.path);
        if signer.as_deref() != Some(SIGNER) {
            return Err(Error::BaseSignature);
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        let Temp { file, path } = temp;
        drop(file);
        let moved = move_into_place(path, &self.dir.join(EXE_NAME));
        // The hash is checked again because the file was unlocked for the move. If the move
        // failed, another instance may be using a good copy, which serves just as well.
        match (self.ready(), moved) {
            (Ok(Some(base)), _) => Ok(base),
            (_, Err(e)) => Err(e.into()),
            (Err(e), Ok(())) => Err(e),
            (Ok(None), Ok(())) => Err(Error::BaseTampered),
        }
    }

    /// A new, uniquely named temp file that others can't change or delete while it is open.
    fn temp(&self) -> Result<Temp, Error> {
        fs::create_dir_all(&self.dir)?;
        self.clean_leftovers();
        let (file, path) = tempfile::Builder::new()
            .prefix(TEMP_PREFIX)
            .suffix(TEMP_SUFFIX)
            .make_in(&self.dir, |path| {
                File::options()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .share_mode(FILE_SHARE_READ)
                    .open(path)
            })?
            .into_parts();
        Ok(Temp { file, path })
    }

    /// Deletes temp files that a crashed run left behind. One that is in use is either
    /// locked, which makes the deletion fail, or about to be moved, and so not old.
    fn clean_leftovers(&self) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let old = entry
                .metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > LEFTOVER_AGE));
            if old && name.starts_with(TEMP_PREFIX) && name.ends_with(TEMP_SUFFIX) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

impl BaseExe {
    /// The whole exe, rehashed.
    pub fn bytes(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::with_capacity(PIN.exe_len as usize);
        let file = open_stored(&self.path)?;
        if copy_hashed(file.take(PIN.exe_len + 1), &mut bytes)? != PIN.exe_sha256 {
            return Err(Error::BaseTampered);
        }
        Ok(bytes)
    }

    /// The settings inside `collector` as the official exe reads them. The collector is
    /// never run. The result may contain passwords.
    pub fn show_config(&self, collector: &Path) -> Result<Vec<u8>, Error> {
        // Held until the process has ended, so that what runs is what was hashed.
        let _lock = open_verified(&self.path)?;
        run::show_config(&self.path, collector)
    }
}

/// Opens a file so that nobody can write, rename or delete it until it is closed.
fn open_locked(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

/// Opens and locks the stored exe. A rename gives a file its new name a moment before it closes
/// its own handle, which has the right to delete the file. Until then a lock that forbids
/// deletion is refused, so if another import has just put the exe in place, this waits for that
/// handle, for up to two seconds.
fn open_stored(path: &Path) -> io::Result<File> {
    let start = Instant::now();
    loop {
        match open_locked(path) {
            Err(e) if is_sharing_violation(&e) && start.elapsed() < Duration::from_secs(2) => {
                thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
}

/// Opens and locks a stored exe, provided that it has the pinned hash.
fn open_verified(path: &Path) -> Result<File, Error> {
    let file = open_stored(path)?;
    if copy_hashed((&file).take(PIN.exe_len + 1), &mut io::sink())? != PIN.exe_sha256 {
        return Err(Error::BaseTampered);
    }
    Ok(file)
}

fn is_sharing_violation(error: &io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    error.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
}

/// Copies everything and returns the SHA-256 of what was copied.
fn copy_hashed(mut from: impl Read, to: &mut impl Write) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut chunk = vec![0; 256 * 1024];
    loop {
        match from.read(&mut chunk) {
            Ok(0) => return Ok(hex(&hasher.finalize())),
            Ok(n) => {
                hasher.update(&chunk[..n]);
                to.write_all(&chunk[..n])?;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Moves the temp file over `target`. Virus scanners briefly lock new files, so this
/// tries for up to two seconds.
fn move_into_place(mut temp: TempPath, target: &Path) -> io::Result<()> {
    let mut tries = 0;
    loop {
        let failed = match temp.persist(target) {
            Ok(()) => return Ok(()),
            Err(failed) => failed,
        };
        let locked = failed.error.kind() == ErrorKind::PermissionDenied
            || is_sharing_violation(&failed.error);
        tries += 1;
        if !locked || tries == 20 {
            return Err(failed.error);
        }
        temp = failed.path;
        thread::sleep(Duration::from_millis(100));
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
