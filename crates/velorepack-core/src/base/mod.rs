//! The clean, official Velociraptor exe that every save goes onto: getting it,
//! proving it is genuine, and using it to read a collector's settings back.

mod download;
mod run;

use std::fs::{self, File};
use std::io::{self, BufReader, ErrorKind, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use tempfile::TempPath;

use crate::Error;
use crate::platform::{
    app_data_root, create_locked, is_in_use, make_runnable, open_locked, remove_unused, signed_by,
};

/// An official file that this version of the app accepts.
#[derive(Clone, Copy, Debug)]
pub struct Pin {
    pub url: &'static str,
    /// What it is called in the store.
    pub file_name: &'static str,
    pub gz_sha256: &'static str,
    pub gz_len: u64,
    pub exe_sha256: &'static str,
    pub exe_len: u64,
    /// Who has signed it, if Windows can check that.
    pub signer: Option<&'static str>,
}

impl Pin {
    /// What the file is called where it is downloaded.
    pub fn download_name(&self) -> &'static str {
        self.url.rsplit('/').next().unwrap_or_default()
    }
}

/// What every save goes onto.
pub const PIN: Pin = Pin {
    url: "https://github.com/Velocidex/velociraptor/releases/download/v0.77.6/velociraptor-v0.77.6-windows-amd64.exe.gz",
    file_name: "velociraptor-v0.77.6-windows-amd64.exe",
    gz_sha256: "851ea6880337a2a62b76abe43d5ce72bdbbbbf26c421db5c1e4253d70c31b1b6",
    gz_len: 29_062_004,
    exe_sha256: "7b7e345f920fdb5cce6929f65be94e581d292d6f9d834d9c65b9cacbad732863",
    exe_len: 76_038_184,
    signer: Some("Rapid7 LLC"),
};

/// What reads a saved collector back on a Mac, which can't run `PIN`.
pub const MAC_READER: Pin = Pin {
    url: "https://github.com/Velocidex/velociraptor/releases/download/v0.77.6/velociraptor-v0.77.6-darwin-arm64.gz",
    file_name: "velociraptor-v0.77.6-darwin-arm64",
    gz_sha256: "7ba49e9a08eed1977616a63552bc419b6476f5ff1553c2c459af1c48bd90df64",
    gz_len: 26_257_207,
    exe_sha256: "a9cf975c825df11881392b05ccf0795d3d56a8185a341dc4e674d121281f7199",
    exe_len: 69_520_192,
    signer: None,
};

/// The official files that this system needs: first what saves go onto, last what reads the result.
pub fn needed() -> &'static [Pin] {
    if cfg!(windows) {
        &[PIN]
    } else {
        &[PIN, MAC_READER]
    }
}

const TEMP_PREFIX: &str = "partial-";
const TEMP_SUFFIX: &str = ".tmp";
/// Unused temp files older than this were left by a run that crashed.
const LEFTOVER_AGE: Duration = Duration::from_secs(60 * 60);

/// The folder that holds the official files.
pub struct BaseStore {
    dir: PathBuf,
    /// `needed`, except in tests.
    pins: &'static [Pin],
}

/// A stored official file that had the pinned hash when it was last looked at.
#[derive(Debug)]
struct Stored {
    path: PathBuf,
    pin: &'static Pin,
}

/// The stored files, all of which passed the hash check.
#[derive(Debug)]
pub struct BaseExe {
    exe: Stored,
    /// The same file on Windows.
    reader: Stored,
}

/// A file in the store that is deleted on drop unless it is moved into place.
struct Temp {
    // Declared first so that it is closed before `path` deletes the file.
    file: File,
    path: TempPath,
}

/// For an import, which can't be cancelled.
static NEVER: AtomicBool = AtomicBool::new(false);

/// `%LOCALAPPDATA%\VeloRepack`, or `~/Library/Application Support/VeloRepack` on macOS.
pub fn app_folder() -> Result<PathBuf, Error> {
    app_folder_in(app_data_root())
}

fn app_folder_in(root: Option<PathBuf>) -> Result<PathBuf, Error> {
    let root = root
        .filter(|root| root.is_absolute())
        .ok_or(Error::NoAppData)?;
    Ok(root.join("VeloRepack"))
}

impl BaseStore {
    /// The folder `base` in `app_folder`.
    pub fn default_location() -> Result<Self, Error> {
        Self::under(app_data_root())
    }

    fn under(root: Option<PathBuf>) -> Result<Self, Error> {
        Ok(Self::at(app_folder_in(root)?.join("base")))
    }

    pub fn at(dir: PathBuf) -> Self {
        Self {
            dir,
            pins: needed(),
        }
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    fn stored(&self, pin: &'static Pin) -> Stored {
        let path = self.dir.join(pin.file_name);
        Stored { path, pin }
    }

    /// The stored files, or `None` if one is not there yet. Rehashes them.
    pub fn ready(&self) -> Result<Option<BaseExe>, Error> {
        let mut all_there = true;
        // Looks at each, so that a damaged one is reported even if another is not there.
        for pin in self.pins {
            all_there &= self.stored(pin).is_there()?;
        }
        if !all_there {
            return Ok(None);
        }
        let (Some(exe), Some(reader)) = (self.pins.first(), self.pins.last()) else {
            return Ok(None);
        };
        Ok(Some(BaseExe {
            exe: self.stored(exe),
            reader: self.stored(reader),
        }))
    }

    /// The files that are not there, or that can't be used as they are. Rehashes the others.
    pub fn missing(&self) -> Vec<&'static Pin> {
        let is_missing = |pin: &&'static Pin| !matches!(self.stored(pin).is_there(), Ok(true));
        self.pins.iter().filter(is_missing).collect()
    }

    /// Stores a copy of an official file, given unpacked or as the `.gz`. `None` if another one is
    /// still missing.
    pub fn import(&self, path: &Path) -> Result<Option<BaseExe>, Error> {
        let mut file = open_locked(path)?;
        let longest = self
            .pins
            .iter()
            .map(|pin| pin.exe_len.max(pin.gz_len))
            .max();
        let limit = longest.unwrap_or_default() + 1;
        let hash = copy_hashed((&file).take(limit), &mut io::sink())?;
        let is_it = |pin: &&Pin| hash == pin.exe_sha256 || hash == pin.gz_sha256;
        let pin = self.pins.iter().find(is_it).ok_or(Error::NotOfficialBase)?;
        if hash == pin.gz_sha256 {
            self.install_gz(&file, pin, &NEVER)?;
        } else {
            file.rewind()?;
            self.install(file, pin, &NEVER)?;
        }
        match self.missing()[..] {
            [] => self.ready(),
            _ => Ok(None),
        }
    }

    /// Downloads the official files that are missing. `progress` gets the bytes received so far and
    /// the total, both for all of them. `cancel` is looked at between chunks and before a file gets
    /// its place. Files that got theirs stay, whatever happens to the next.
    pub fn download(
        &self,
        progress: &dyn Fn(u64, Option<u64>),
        cancel: &AtomicBool,
    ) -> Result<BaseExe, Error> {
        self.download_with(&download::agent(), progress, cancel)
    }

    fn download_with(
        &self,
        agent: &ureq::Agent,
        progress: &dyn Fn(u64, Option<u64>),
        cancel: &AtomicBool,
    ) -> Result<BaseExe, Error> {
        let missing = self.missing();
        let total = missing.iter().map(|pin| pin.gz_len).sum();
        let mut before = 0;
        for pin in missing {
            let of_all = |done, _| progress(before + done, Some(total));
            let gz = self.download_gz(agent, pin, &of_all, cancel)?;
            self.install_gz(&gz.file, pin, cancel)?;
            before += pin.gz_len;
        }
        self.ready()?.ok_or(Error::BaseMissing)
    }

    /// Downloads a `.gz` with the pinned hash into a temp file.
    fn download_gz(
        &self,
        agent: &ureq::Agent,
        pin: &Pin,
        progress: &dyn Fn(u64, Option<u64>),
        cancel: &AtomicBool,
    ) -> Result<Temp, Error> {
        let mut gz = self.temp()?;
        download::fetch(
            agent,
            pin.url,
            pin.gz_sha256,
            pin.gz_len,
            &mut gz.file,
            progress,
            cancel,
        )?;
        Ok(gz)
    }

    fn install_gz(
        &self,
        mut gz: &File,
        pin: &'static Pin,
        cancel: &AtomicBool,
    ) -> Result<(), Error> {
        gz.rewind()?;
        if copy_hashed(gz.take(pin.gz_len + 1), &mut io::sink())? != pin.gz_sha256 {
            return Err(Error::NotOfficialBase);
        }
        gz.rewind()?;
        self.install(GzDecoder::new(BufReader::new(gz)), pin, cancel)
    }

    /// Copies `exe` into the store and moves it into place once it has passed every check.
    fn install(&self, exe: impl Read, pin: &'static Pin, cancel: &AtomicBool) -> Result<(), Error> {
        let mut temp = self.temp()?;
        if copy_hashed(exe.take(pin.exe_len + 1), &mut temp.file)? != pin.exe_sha256 {
            return Err(Error::NotOfficialBase);
        }
        // Where the system can't check it, the pinned hash alone has to do.
        if let Some(signer) = pin.signer
            && signed_by(signer, &temp.file, &temp.path) == Some(false)
        {
            return Err(Error::BaseSignature);
        }
        // Only what reads the result is ever run.
        if self
            .pins
            .last()
            .is_some_and(|last| last.file_name == pin.file_name)
        {
            make_runnable(&temp.file)?;
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        let Temp { file, path } = temp;
        drop(file);
        let stored = self.stored(pin);
        let moved = move_into_place(path, &stored.path);
        // The hash is checked again because the file was unlocked for the move. If the move
        // failed, another instance may be using a good copy, which serves just as well.
        match (stored.is_there(), moved) {
            (Ok(true), _) => Ok(()),
            (_, Err(e)) => Err(e.into()),
            (Err(e), Ok(())) => Err(e),
            (Ok(false), Ok(())) => Err(Error::BaseTampered),
        }
    }

    /// A new, uniquely named temp file that others can't change or delete while it is open.
    fn temp(&self) -> Result<Temp, Error> {
        fs::create_dir_all(&self.dir)?;
        self.clean_leftovers();
        let (file, path) = tempfile::Builder::new()
            .prefix(TEMP_PREFIX)
            .suffix(TEMP_SUFFIX)
            .make_in(&self.dir, create_locked)?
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
                let _ = remove_unused(&entry.path());
            }
        }
    }
}

impl Stored {
    /// Whether the file is there. One that is, but isn't the pinned one, is an error.
    fn is_there(&self) -> Result<bool, Error> {
        match self.open_verified() {
            Ok(_) => Ok(true),
            Err(Error::Io(e)) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Opens and locks the file, provided that it has the pinned hash.
    fn open_verified(&self) -> Result<File, Error> {
        let file = open_stored(&self.path)?;
        let hash = copy_hashed((&file).take(self.pin.exe_len + 1), &mut io::sink())?;
        if hash != self.pin.exe_sha256 {
            return Err(Error::BaseTampered);
        }
        Ok(file)
    }
}

impl BaseExe {
    /// The whole exe that saves go onto, rehashed.
    pub fn bytes(&self) -> Result<Vec<u8>, Error> {
        let pin = self.exe.pin;
        let mut bytes = Vec::with_capacity(pin.exe_len as usize);
        let file = open_stored(&self.exe.path)?;
        if copy_hashed(file.take(pin.exe_len + 1), &mut bytes)? != pin.exe_sha256 {
            return Err(Error::BaseTampered);
        }
        Ok(bytes)
    }

    /// The settings inside `collector` as the official Velociraptor reads them. The collector is
    /// never run. The result may contain passwords.
    pub fn show_config(&self, collector: &Path) -> Result<Vec<u8>, Error> {
        // Held until the process has ended, so that what runs is what was hashed.
        let _lock = self.reader.open_verified()?;
        let shown = run::show_config(&self.reader.path, collector);
        if !cfg!(windows) {
            // There are no such locks, so what was hashed may not be what ran.
            drop(self.reader.open_verified()?);
        }
        shown
    }
}

/// Opens and locks the stored exe. A rename gives a file its new name a moment before it closes
/// its own handle, which has the right to delete the file. Until then a lock that forbids
/// deletion is refused, so if another import has just put the exe in place, this waits for that
/// handle, for up to two seconds.
fn open_stored(path: &Path) -> io::Result<File> {
    let start = Instant::now();
    loop {
        match open_locked(path) {
            Err(e) if is_in_use(&e) && start.elapsed() < Duration::from_secs(2) => {
                thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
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
        let locked = failed.error.kind() == ErrorKind::PermissionDenied || is_in_use(&failed.error);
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
