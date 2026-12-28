//! Saving a collector onto the clean base exe. The new file appears under its name only after
//! our reader and the official exe have both read the intended settings back from it.

mod guard;

#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tempfile::TempPath;

use crate::Error;
use crate::base::{BaseExe, BaseStore, FILE_SHARE_READ, hex};
use crate::catalog::Catalog;
use crate::config::{CollectorConfig, semantically_equal};
use crate::container::{Slot, compress, find_slot, read_block, write_block};
use crate::settings::{Field, Settings};
use crate::upgrade::{Note, Severity, open_path};

pub struct SaveRequest<'a> {
    /// The settings as opened and upgraded, without the user's edits.
    pub config: &'a CollectorConfig,
    /// The user's edits.
    pub settings: &'a Settings,
    pub notes: &'a [Note],
    /// The ids of the notes that the user has ticked.
    pub acknowledged: &'a BTreeSet<String>,
    /// The opened collector. It is read again, to refuse one that can only be viewed.
    pub source: &'a Path,
    /// Replaced if it exists; the caller has asked the user.
    pub dest: &'a Path,
}

#[derive(Debug)]
pub struct Saved {
    pub path: PathBuf,
    pub sha256: String,
    /// Bytes that the compressed settings take up.
    pub used: usize,
    /// Bytes available for them.
    pub capacity: usize,
}

/// Reads a collector's settings independently of this app.
pub trait Verifier {
    /// The settings as printed text. They may contain passwords.
    fn show_config(&self, collector: &Path) -> Result<Vec<u8>, Error>;
}

impl Verifier for BaseExe {
    fn show_config(&self, collector: &Path) -> Result<Vec<u8>, Error> {
        BaseExe::show_config(self, collector)
    }
}

/// The bytes that `save` would use and those available; the latter is 0 if `base` has no place
/// for settings.
pub fn estimate(
    base: &[u8],
    config: &CollectorConfig,
    settings: &Settings,
    cat: &Catalog,
) -> (usize, usize) {
    let used = compress(&edited(config, settings, cat).to_bytes()).len();
    (used, find_slot(base).map_or(0, |slot| slot.capacity))
}

/// The embedded artifacts with their compressed sizes, largest first.
pub fn largest_definitions(config: &CollectorConfig) -> Vec<(String, usize)> {
    let mut sizes: Vec<(String, usize)> = config
        .definition_names()
        .into_iter()
        .filter_map(|name| {
            let size = compress(config.definition(&name)?.to_string().as_bytes()).len();
            Some((name, size))
        })
        .collect();
    sizes.sort_by_key(|(_, size)| std::cmp::Reverse(*size));
    sizes
}

/// Writes a new collector to `req.dest`. `base` is the clean exe, as `BaseExe::bytes` returns it
/// after checking its hash. If this fails, nothing is left behind and an existing file at
/// `req.dest` stays as it was.
pub fn save(
    base: &[u8],
    verifier: &dyn Verifier,
    cat: &Catalog,
    req: SaveRequest,
) -> Result<Saved, Error> {
    let intended = edited(req.config, req.settings, cat);
    check_request(&req, &intended, cat)?;
    let plain = intended.to_bytes();
    // So that nothing is saved that could not be opened again.
    semantically_equal(&intended, &CollectorConfig::parse(&plain)?).map_err(Error::Mismatch)?;
    let slot = find_slot(base)?;
    let output = write_block(base, &plain)?;
    let sha256 = hex(&Sha256::digest(&output));

    let dest = std::path::absolute(req.dest)?;
    let store = BaseStore::default_location().ok();
    let store = store.as_ref().map(BaseStore::dir);
    guard::check_destination(&dest, req.source, base, store)?;

    let (file, temp) = create_temp(&dest)?;
    let attempt = || {
        write_flushed(file, &output).map_err(|e| explain(e, &dest))?;
        verify(&temp, &dest, &output, base, slot, &intended, verifier)?;
        patiently(|| fs::rename(&temp, &dest)).map_err(|e| match e.kind() {
            // Windows says this instead of a sharing violation if `dest` is in use.
            ErrorKind::PermissionDenied => Error::OutputLocked { path: dest.clone() },
            _ => explain(e, &dest),
        })?;
        confirm(&dest, &sha256)
    };
    attempt().map_err(|cause| discard(&temp, cause))?;
    Ok(Saved {
        path: dest,
        sha256,
        used: compress(&plain).len(),
        capacity: slot.capacity,
    })
}

/// `<stem>-<yyyyMMdd-HHmm>.exe`, in place of an earlier suffix of that form. `now` is the year,
/// month, day, hour and minute.
pub fn suggested_name(source: &Path, now: (i32, u8, u8, u8, u8)) -> String {
    let stem = source.file_stem().unwrap_or_default().to_string_lossy();
    // A name that is only an extension counts as a stem.
    let stem = if stem.eq_ignore_ascii_case(".exe") {
        ""
    } else {
        &stem
    };
    let stem = match without_timestamp(stem) {
        "" => "Collector",
        stem => stem,
    };
    let (year, month, day, hour, minute) = now;
    format!("{stem}-{year:04}{month:02}{day:02}-{hour:02}{minute:02}.exe")
}

fn without_timestamp(stem: &str) -> &str {
    let digits = |s: &str, len| s.len() == len && s.bytes().all(|b| b.is_ascii_digit());
    stem.rsplit_once('-')
        .filter(|(_, time)| digits(time, 4))
        .and_then(|(rest, _)| rest.rsplit_once('-'))
        .filter(|(_, date)| digits(date, 8))
        .map_or(stem, |(name, _)| name)
}

/// The config with the user's edits.
fn edited(config: &CollectorConfig, settings: &Settings, cat: &Catalog) -> CollectorConfig {
    let mut config = config.clone();
    settings.apply(&mut config, cat);
    config
}

/// Refuses whatever the user has to deal with first.
fn check_request(
    req: &SaveRequest,
    intended: &CollectorConfig,
    cat: &Catalog,
) -> Result<(), Error> {
    // Such a collector has no notes, so the file itself is asked.
    let opened = open_path(req.source, cat).map_err(|e| match e {
        Error::Io(e) => Error::SourceUnreadable(e),
        other => other,
    })?;
    if let Some(reason) = opened.view_only {
        return Err(Error::ViewOnly(reason));
    }

    let mut invalid = Vec::new();
    let mut problems = req.settings.validate();
    problems.extend(Settings::read(intended, cat).validate());
    for problem in problems.iter().filter(|p| p.blocking) {
        let name = field_name(problem.field);
        if !invalid.contains(&name) {
            invalid.push(name);
        }
    }
    if !invalid.is_empty() {
        return Err(Error::InvalidSettings(invalid));
    }

    let texts = |matches: &dyn Fn(&Note) -> bool| -> Vec<String> {
        let notes = req.notes.iter().filter(|note| matches(note));
        notes.map(|note| note.text.clone()).collect()
    };
    let blocking = texts(&|note| note.severity == Severity::Block);
    if !blocking.is_empty() {
        return Err(Error::Blocked(blocking));
    }
    let open = texts(&|note| {
        note.severity == Severity::Acknowledge && !req.acknowledged.contains(&note.id)
    });
    if !open.is_empty() {
        return Err(Error::NotAcknowledged(open));
    }
    Ok(())
}

/// What an error calls a setting. The texts of problems are not used, as they can quote one.
fn field_name(field: Field) -> String {
    match field {
        Field::Output => "output folder",
        Field::Temp => "temp folder",
        Field::Protection => "zip protection",
        Field::Drives => "drives",
        Field::ExtraPath(i) => return format!("extra path {}", i + 1),
        Field::Artifacts => "artifacts",
        Field::Limits => "limits and format",
    }
    .into()
}

/// A new file next to `dest`, deleted on drop. Its name does not end in `.exe`, so that nobody
/// starts it before it is complete.
fn create_temp(dest: &Path) -> Result<(File, TempPath), Error> {
    let folder = dest.parent().unwrap_or(dest);
    let temp = tempfile::Builder::new()
        .prefix("velorepack-")
        .suffix(".partial")
        .make_in(folder, |path| {
            File::options()
                .write(true)
                .create_new(true)
                .share_mode(FILE_SHARE_READ)
                .open(path)
        })
        .map_err(|e| explain(e, dest))?;
    Ok(temp.into_parts())
}

fn write_flushed(mut file: File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()
}

/// Checks the file at `temp`, which is to become `dest`: `output`, with nothing but the settings
/// `slot` differing from `base`, and with settings that both readers find to be as intended.
fn verify(
    temp: &Path,
    dest: &Path,
    output: &[u8],
    base: &[u8],
    slot: Slot,
    intended: &CollectorConfig,
    verifier: &dyn Verifier,
) -> Result<(), Error> {
    let mismatch = |text: &str| Error::Mismatch(text.into());
    let readback = verifier.show_config(temp);
    // Read after the official exe has, so that a change made meanwhile is found. This comes
    // before its result: if the file is gone, that is what the user needs to know.
    let written = patiently(|| fs::read(temp)).map_err(|e| explain(e, dest))?;
    let readback = readback?;

    let end = slot.start + slot.capacity;
    if written.len() != base.len()
        || written[..slot.start] != base[..slot.start]
        || written[end..] != base[end..]
    {
        return Err(mismatch("the program part differs from the official exe"));
    }
    if written != output {
        return Err(mismatch("the file does not hold what was written to it"));
    }
    let ours = read_block(&written).and_then(|plain| CollectorConfig::parse(&plain))?;
    semantically_equal(intended, &ours).map_err(Error::Mismatch)?;
    // The parser's error could quote what the official exe printed.
    let official = parse_readback(&readback)
        .ok_or_else(|| mismatch("Velociraptor did not print readable settings"))?;
    semantically_equal(intended, &official).map_err(Error::Mismatch)
}

/// The settings that the official exe printed. It prints an error line ahead of them if it can't
/// write to the event log; if the whole is not readable, whatever is before the first `autoexec:`
/// line is skipped. No other top-level key matters, as only that section is compared.
fn parse_readback(stdout: &[u8]) -> Option<CollectorConfig> {
    const START: &[u8] = b"autoexec:";
    let settings = || {
        let mut rest = stdout;
        while !rest.starts_with(START) {
            let line_end = rest.iter().position(|&b| b == b'\n')?;
            rest = &rest[line_end + 1..];
        }
        CollectorConfig::parse(rest).ok()
    };
    CollectorConfig::parse(stdout).ok().or_else(settings)
}

/// Checks that the saved file is there, as antivirus may act only once it has its final name.
fn confirm(path: &Path, sha256: &str) -> Result<(), Error> {
    let saved = patiently(|| fs::read(path)).map_err(|e| explain(e, path))?;
    if hex(&Sha256::digest(&saved)) != sha256 {
        return Err(Error::ChangedAfterSave { path: path.into() });
    }
    Ok(())
}

/// Deletes the unfinished file, which can hold passwords, and says so if that is not possible.
fn discard(temp: &Path, cause: Error) -> Error {
    match patiently(|| fs::remove_file(temp)) {
        Err(e) if e.kind() != ErrorKind::NotFound => Error::Leftover {
            path: temp.into(),
            cause: Box::new(cause),
        },
        _ => cause,
    }
}

const ERROR_SHARING_VIOLATION: i32 = 32;

/// Says what a file error means for the output, which is or will be at `path`.
fn explain(e: io::Error, path: &Path) -> Error {
    const ERROR_VIRUS_INFECTED: i32 = 225;
    const ERROR_VIRUS_DELETED: i32 = 226;
    let path = path.to_owned();
    match e.raw_os_error() {
        Some(ERROR_VIRUS_INFECTED | ERROR_VIRUS_DELETED) => Error::OutputRemoved { path },
        Some(ERROR_SHARING_VIOLATION) => Error::OutputLocked { path },
        // The file or its folder was there a moment ago.
        _ if e.kind() == ErrorKind::NotFound => Error::OutputRemoved { path },
        _ => e.into(),
    }
}

/// Virus scanners briefly lock new files, so this tries for up to two seconds.
fn patiently<T>(mut attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 1..20 {
        match attempt() {
            Err(e)
                if e.kind() == ErrorKind::PermissionDenied
                    || e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) =>
            {
                thread::sleep(Duration::from_millis(100));
            }
            done => return done,
        }
    }
    attempt()
}
