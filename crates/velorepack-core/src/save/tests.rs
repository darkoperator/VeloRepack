#[cfg(windows)]
use std::cell::RefCell;
use std::fs::{self, File};
use std::io;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
#[cfg(windows)]
use std::process::Command;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use super::files::create_temp;
#[cfg(windows)]
use super::files::explain;
use super::guard::check_destination;
use super::*;
use crate::base::hex;
use crate::catalog::TRIAGE;
use crate::container::tests::noise;
use crate::container::{compress, find_slot, read_block};
use crate::settings::Protection;
use crate::test_support::{fake_base, fake_collector, sample};
use crate::upgrade::{Severity, open_path};

const AMD64: u16 = 0x8664;
const OLD: Option<(u16, u16, u16)> = Some((0, 74, 5));
/// Part of every password here, and looked for in every error.
const SECRET: &str = "hunter2";

struct Fake<F>(F);

impl<F: Fn(&Path) -> Result<Vec<u8>, Error>> Verifier for Fake<F> {
    fn show_config(&self, collector: &Path) -> Result<Vec<u8>, Error> {
        (self.0)(collector)
    }
}

/// Reads the file as the official exe would.
fn honest(collector: &Path) -> Result<Vec<u8>, Error> {
    read_block(&fs::read(collector)?)
}

/// Reports settings other than those in the file.
fn wrong(collector: &Path) -> Result<Vec<u8>, Error> {
    let mut config = CollectorConfig::parse(&honest(collector)?)?;
    config.set_param("OutputPrefix", json!(format!(r"D:\{SECRET}")));
    Ok(config.to_bytes())
}

fn cat() -> &'static Catalog {
    Catalog::builtin()
}

/// What to do about the file that is at `dest` now.
fn agreed(dest: &Path, may_replace: bool) -> IfExists {
    Existing::at(dest)
        .filter(|_| may_replace)
        .map_or(IfExists::Refuse, IfExists::Replace)
}

/// An opened collector with a password set, and an empty folder to save it in.
struct Case {
    dir: TempDir,
    base: Vec<u8>,
    source: PathBuf,
    dest: PathBuf,
    config: CollectorConfig,
    settings: Settings,
    notes: Vec<Note>,
    acknowledged: BTreeSet<String>,
    /// Whether the user has agreed to replace the file that is at `dest` when the save starts.
    may_replace: bool,
}

impl Case {
    fn new() -> Self {
        Self::opened("Opened collector.exe", OLD)
    }

    fn opened(name: &str, version: Option<(u16, u16, u16)>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("in").join(name);
        fs::create_dir(dir.path().join("in")).unwrap();
        fs::create_dir(dir.path().join("out")).unwrap();
        let exe = fake_collector(AMD64, version, &sample().to_bytes());
        fs::write(&source, exe).unwrap();
        let opened = open_path(&source, cat()).unwrap_or_else(|e| panic!("{e}"));
        let mut settings = Settings::read(&opened.config, cat());
        settings.protection = Protection::Password(format!("{SECRET} \"w, ü ").as_str().into());
        Self {
            dest: dir.path().join("out").join("new.exe"),
            dir,
            base: fake_base(79_560),
            source,
            config: opened.config,
            settings,
            notes: opened.notes,
            acknowledged: BTreeSet::new(),
            may_replace: true,
        }
    }

    fn request(&self) -> SaveRequest<'_> {
        SaveRequest {
            config: &self.config,
            settings: &self.settings,
            notes: &self.notes,
            acknowledged: &self.acknowledged,
            source: &self.source,
            dest: &self.dest,
            if_exists: agreed(&self.dest, self.may_replace),
        }
    }

    fn save_with(&self, verifier: &dyn Verifier) -> Result<Saved, Error> {
        save_onto(&self.base, None, verifier, cat(), self.request())
    }

    fn save(&self) -> Saved {
        self.save_with(&Fake(honest))
            .unwrap_or_else(|e| panic!("{e}"))
    }

    /// The error of a save that must fail, leave the output folder and the opened file as they
    /// were, and tell nothing secret.
    fn refusal(&self, verifier: &dyn Verifier) -> Error {
        let before = (self.output(), fs::read(&self.source).unwrap());
        let error = self.save_with(verifier).expect_err("saved");
        assert!(before == (self.output(), fs::read(&self.source).unwrap()));
        assert!(!format!("{error} {error:?}").contains(SECRET), "{error}");
        error
    }

    /// Like `refusal`, for checks that come before anything is written.
    fn early_refusal(&self) -> Error {
        self.refusal(&Fake(|_: &Path| panic!("a file was written")))
    }

    /// Names and contents in the output folder.
    fn output(&self) -> Vec<(String, Vec<u8>)> {
        fs::read_dir(self.dir.path().join("out"))
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let name = entry.file_name().into_string().unwrap();
                (name, fs::read(entry.path()).unwrap())
            })
            .collect()
    }

    fn intended(&self) -> CollectorConfig {
        let mut config = self.config.clone();
        self.settings.apply(&mut config, cat());
        config
    }
}

fn note(severity: Severity) -> Note {
    Note {
        id: "some-note".into(),
        severity,
        text: "Custom.Thing needs a look.".into(),
    }
}

#[test]
fn saves_and_reports_hash() {
    let case = Case::new();
    let opened = fs::read(&case.source).unwrap();
    let saved = case.save();

    assert_eq!(saved.path, case.dest);
    let [(name, written)] = &case.output()[..] else {
        panic!("not exactly one file");
    };
    assert_eq!(name, "new.exe");
    assert_eq!(saved.sha256, hex(&Sha256::digest(written)));
    assert!(read_block(written).unwrap() == case.intended().to_bytes());
    let slot = find_slot(&case.base).unwrap();
    let end = slot.start + slot.capacity;
    assert_eq!(written.len(), case.base.len());
    assert_eq!(written[..slot.start], case.base[..slot.start]);
    assert_eq!(written[end..], case.base[end..]);
    assert!(fs::read(&case.source).unwrap() == opened);
}

#[test]
fn replaces_an_existing_file() {
    let case = Case::new();
    fs::write(&case.dest, "old").unwrap();
    let saved = case.save();
    let output = case.output();
    assert_eq!(output.len(), 1);
    assert_eq!(saved.undeleted_previous, None);
    assert_eq!(saved.sha256, hex(&Sha256::digest(&output[0].1)));
}

#[test]
fn the_unfinished_file_has_a_neutral_name() {
    let case = Case::new();
    case.save_with(&Fake(|path: &Path| {
        assert_eq!(path.parent(), case.dest.parent());
        assert_eq!(path.extension().unwrap(), "partial");
        assert!(!path.to_string_lossy().contains(SECRET));
        assert!(!case.dest.exists());
        honest(path)
    }))
    .unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn blocked_by_problem_or_note() {
    let mut case = Case::new();
    case.settings.temp_folder = SECRET.into();
    case.settings.extra_paths = vec![r"D:\ok\**".into(), SECRET.into()];
    let error = case.early_refusal();
    assert!(matches!(error, Error::InvalidSettings(_)));
    let text = error.to_string();
    assert!(text.contains("temp folder") && text.contains("extra path 2"));
    assert!(!text.contains("extra path 1"), "{text}");

    let mut case = Case::new();
    case.settings.protection = Protection::Unsupported(SECRET.into());
    let text = case.early_refusal().to_string();
    assert!(text.contains("zip protection"), "{text}");

    let mut case = Case::new();
    case.notes.push(note(Severity::Block));
    // Ticking a blocking note changes nothing.
    case.acknowledged.insert("some-note".into());
    let error = case.early_refusal();
    assert!(matches!(error, Error::Blocked(_)));
    assert!(error.to_string().contains("Custom.Thing"));

    let mut case = Case::new();
    case.notes.push(note(Severity::Acknowledge));
    case.acknowledged.insert("another-note".into());
    let error = case.early_refusal();
    assert!(matches!(error, Error::NotAcknowledged(_)));
    assert!(error.to_string().contains("Custom.Thing"));
    case.acknowledged.insert("some-note".into());
    case.save();
}

#[test]
fn view_only_collectors_are_refused() {
    for (name, version, reason) in [
        ("newer.exe", Some((0, 78, 0)), "downgrade"),
        ("collector-legacy.exe", OLD, "legacy"),
    ] {
        let case = Case::opened(name, version);
        assert_eq!(case.notes, []);
        let error = case.early_refusal();
        assert!(matches!(error, Error::ViewOnly(_)), "{error}");
        assert!(error.to_string().contains(reason), "{error}");
    }
}

#[test]
fn a_missing_source_is_refused() {
    let case = Case::new();
    fs::remove_file(&case.source).unwrap();
    let error = case.save_with(&Fake(honest)).expect_err("saved");
    assert!(matches!(error, Error::SourceUnreadable(_)), "{error}");
    assert_eq!(case.output(), []);
}

#[test]
fn too_large_settings_are_refused() {
    let mut case = Case::new();
    case.base = fake_base(4096);
    let (used, capacity) = estimate(&case.base, &case.config, &case.settings, cat());
    match case.early_refusal() {
        Error::TooLarge {
            used: u,
            capacity: c,
        } => assert_eq!((u, c), (used, capacity)),
        other => panic!("{other}"),
    }
}

#[cfg(windows)]
fn short_name(path: &Path) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
    let long: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut short = [0u16; 1024];
    // SAFETY: `long` ends in a zero and the length passed is that of `short`.
    let len = unsafe { GetShortPathNameW(long.as_ptr(), short.as_mut_ptr(), 1024) };
    assert!((1..1024).contains(&len));
    std::ffi::OsString::from_wide(&short[..len as usize]).into()
}

/// Makes a second way to a folder.
#[cfg(target_os = "macos")]
fn junction(link: &Path, target: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
}

/// Makes a second way to a folder that needs no special rights.
#[cfg(windows)]
fn junction(link: &Path, target: &Path) {
    let made = Command::new("cmd")
        .args(["/d", "/c", "mklink", "/J"])
        .args([link, target])
        .output()
        .unwrap();
    assert!(made.status.success());
}

#[test]
fn refuses_source_and_base() {
    let mut case = Case::new();
    let root = case.dir.path().to_owned();
    let folder = root.join("in");
    let name = case.source.file_name().unwrap().to_owned();
    let hard_link = root.join("out").join("hard link.exe");
    fs::hard_link(&case.source, &hard_link).unwrap();
    junction(&root.join("junction"), &folder);

    let mut others = vec![
        case.source.clone(),
        folder.join("..").join("in").join(&name),
        case.source.canonicalize().unwrap(),
        hard_link,
        root.join("junction").join(&name),
    ];
    let upper = PathBuf::from(case.source.to_string_lossy().to_uppercase());
    // Some disks of a Mac tell them apart.
    if cfg!(windows) || upper.exists() {
        others.push(upper);
    }
    let symlink = root.join("symlink.exe");
    #[cfg(windows)]
    {
        // The same as the long name where Windows makes no short names.
        others.push(short_name(&case.source));
        // Needs developer mode or administrator rights.
        if std::os::windows::fs::symlink_file(&case.source, &symlink).is_ok() {
            others.push(symlink);
        }
        // A share of this drive, which only administrators can open.
        let text = case.source.to_string_lossy().into_owned();
        let share = PathBuf::from(format!(r"\\localhost\{}${}", &text[..1], &text[2..]));
        if share.exists() {
            others.push(share);
        }
    }
    #[cfg(target_os = "macos")]
    {
        std::os::unix::fs::symlink(&case.source, &symlink).unwrap();
        others.push(symlink);
    }
    for dest in others {
        case.dest = dest;
        let error = case.early_refusal();
        assert!(matches!(error, Error::ReplacesSource), "{:?}", case.dest);
    }

    // A copy of the base, wherever it is.
    case.dest = root.join("out").join("velociraptor.exe");
    fs::write(&case.dest, &case.base).unwrap();
    assert!(matches!(case.early_refusal(), Error::ReplacesBase));
}

#[test]
fn relative_paths_are_the_same_file() {
    // The tests run in the crate's folder.
    let source = Path::new("Cargo.toml");
    let absolute = std::path::absolute(source).unwrap();
    for (dest, source) in [(source, absolute.as_path()), (&absolute, source)] {
        let result = check_destination(dest, source, b"", None);
        assert!(matches!(result, Err(Error::ReplacesSource)));
    }
}

#[test]
fn the_base_folder_is_off_limits() {
    let case = Case::new();
    let store = case.dir.path().join("Store");
    let inner = store.join("inner");
    fs::create_dir_all(&inner).unwrap();
    let link = case.dir.path().join("link");
    junction(&link, &store);
    let check =
        |folder: &Path| check_destination(&folder.join("new.exe"), &case.source, b"", Some(&store));
    let mut folders = vec![store.clone(), inner.clone(), link, inner.join("..")];
    let other_case = case.dir.path().join("sTORE");
    // Some disks of a Mac tell them apart.
    if cfg!(windows) || other_case.exists() {
        folders.push(other_case);
    }
    for folder in folders {
        assert!(
            matches!(check(&folder), Err(Error::ReplacesBase)),
            "{folder:?}"
        );
    }
    assert!(check(&case.dir.path().join("out")).is_ok());
    let unused = case.dir.path().join("no store yet");
    assert!(check_destination(&case.dest, &case.source, b"", Some(&unused)).is_ok());
}

#[cfg(target_os = "macos")]
#[test]
fn a_saved_collector_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let case = Case::new();
    let saved = case.save();
    let mode = fs::metadata(saved.path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn failed_verification_cleans_up() {
    let case = Case::new();
    let error = case.refusal(&Fake(wrong));
    assert!(matches!(error, Error::Mismatch(_)));
    assert!(
        error.to_string().contains("Collector.OutputPrefix"),
        "{error}"
    );
    assert_eq!(case.output(), []);

    let error = case.refusal(&Fake(|_: &Path| Err(Error::ShowConfigFailed(1))));
    assert!(matches!(error, Error::ShowConfigFailed(1)));
    // Settings that can't be parsed, with the secret where a key or an unknown field would be.
    for garbage in [
        format!("{SECRET}: [1"),
        format!("{SECRET}: 1"),
        String::new(),
    ] {
        let error = case.refusal(&Fake(|_: &Path| Ok(garbage.clone().into())));
        assert!(matches!(error, Error::Mismatch(_)), "{error}");
    }
    assert_eq!(case.output(), []);
}

#[test]
fn existing_dest_survives_failure() {
    let case = Case::new();
    fs::write(&case.dest, "old").unwrap();
    case.refusal(&Fake(wrong));
    assert_eq!(case.output(), [("new.exe".into(), b"old".to_vec())]);
}

#[test]
fn a_file_changed_during_verification_is_refused() {
    let case = Case::new();
    let slot = find_slot(&case.base).unwrap();
    // Before the slot, after it, and in the filler that follows the settings.
    for at in [0, case.base.len() - 1, slot.start + slot.capacity - 2] {
        let error = case.refusal(&Fake(|path: &Path| {
            let readback = honest(path);
            let mut bytes = fs::read(path)?;
            bytes[at] ^= 1;
            fs::write(path, bytes)?;
            readback
        }));
        assert!(matches!(error, Error::Mismatch(_)), "{at}: {error}");
    }
}

#[test]
fn output_vanishing_is_explained() {
    let case = Case::new();
    for verifier_notices in [false, true] {
        let error = case.refusal(&Fake(|path: &Path| {
            let readback = honest(path);
            fs::remove_file(path)?;
            if verifier_notices {
                return Err(Error::ShowConfigFailed(1));
            }
            readback
        }));
        assert!(matches!(error, Error::OutputRemoved { .. }), "{error}");
        let text = error.to_string();
        assert!(text.contains("antivirus"), "{text}");
        assert!(text.contains(&*case.dest.to_string_lossy()), "{text}");
    }
}
#[cfg(windows)]
#[test]
fn antivirus_errors_are_recognised() {
    let path = Path::new(r"C:\out\new.exe");
    for code in [225, 226, 2] {
        let error = explain(io::Error::from_raw_os_error(code), path);
        assert!(matches!(error, Error::OutputRemoved { .. }), "{code}");
    }
    let error = explain(io::Error::from_raw_os_error(32), path);
    assert!(matches!(error, Error::OutputLocked { .. }));
    assert!(!error.to_string().contains("antivirus"));
    // ERROR_DISK_FULL
    let error = explain(io::Error::from_raw_os_error(112), path);
    assert!(matches!(error, Error::Io(_)));
}

#[test]
fn the_saved_file_is_checked_once_more() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("new.exe");
    let hash = hex(&Sha256::digest(b"content"));
    assert!(matches!(
        confirm(&path, &hash),
        Err(Error::OutputRemoved { .. })
    ));
    fs::write(&path, "content").unwrap();
    assert!(confirm(&path, &hash).is_ok());
    fs::write(&path, "changed").unwrap();
    assert!(matches!(
        confirm(&path, &hash),
        Err(Error::ChangedAfterSave { .. })
    ));
}
#[cfg(windows)]
#[test]
fn a_dest_in_use_is_left_alone() {
    let case = Case::new();
    fs::write(&case.dest, "old").unwrap();
    // Others may read it, not replace it.
    let _open = File::options()
        .read(true)
        .share_mode(1)
        .open(&case.dest)
        .unwrap();
    let error = case.refusal(&Fake(honest));
    assert!(matches!(error, Error::OutputLocked { .. }), "{error}");
    assert!(error.to_string().contains("another program"));

    // One that can't even be read, and is as long as the base, so that it may be a copy of it.
    drop(_open);
    fs::write(&case.dest, vec![0; case.base.len()]).unwrap();
    let _open = File::options()
        .read(true)
        .share_mode(0)
        .open(&case.dest)
        .unwrap();
    let error = case.save_with(&Fake(honest)).expect_err("saved");
    assert!(matches!(error, Error::OutputLocked { .. }), "{error}");
}
#[cfg(windows)]
#[test]
fn an_unfinished_file_that_stays_behind_is_named() {
    let case = Case::new();
    let held = RefCell::new(None);
    let result = case.save_with(&Fake(|path: &Path| {
        let file = File::options().read(true).share_mode(1).open(path)?;
        *held.borrow_mut() = Some((file, path.to_owned()));
        wrong(path)
    }));
    let error = result.expect_err("saved");
    let (file, path) = held.take().unwrap();
    drop(file);
    let text = error.to_string();
    assert!(matches!(error, Error::Leftover { .. }), "{text}");
    assert!(text.contains(&*path.to_string_lossy()));
    assert!(text.contains("OutputPrefix"), "{text}");
    assert!(!format!("{text} {error:?}").contains(SECRET));
}

#[test]
fn unusable_destinations_are_errors() {
    let mut case = Case::new();
    case.dest = case.dir.path().join("none").join("new.exe");
    let missing = case.dest.parent().unwrap().to_owned();
    let error = case.early_refusal();
    assert!(matches!(error, Error::NoFolder { .. }), "{error}");
    let text = error.to_string();
    assert!(
        text.contains(&format!("{} doesn't exist", missing.display())),
        "{text}"
    );
    // A file where the folder should be.
    case.dest = case.source.join("new.exe");
    assert!(matches!(case.early_refusal(), Error::NoFolder { .. }));
    case.dest = case.dir.path().join("out");
    assert!(
        matches!(case.early_refusal(), Error::Io(e) if e.kind() == io::ErrorKind::IsADirectory)
    );
}

/// The settings as the official exe prints them.
fn yaml(collector: &Path) -> Result<String, Error> {
    let value: Value = serde_json::from_slice(&honest(collector)?).unwrap();
    Ok(serde_yaml_ng::to_string(&value).unwrap())
}

#[test]
fn lines_before_the_readback_are_skipped() {
    const NOISE: &str = "[ERROR] 2026-12-28T09:05:00Z event log: Access is denied: 5\n\
                         error: a: b\n";
    let case = Case::new();
    case.save_with(&Fake(|p: &Path| Ok(format!("{NOISE}{}", yaml(p)?).into())))
        .unwrap_or_else(|e| panic!("{e}"));

    // The comparison is as strict as without them.
    fs::remove_file(&case.dest).unwrap();
    let error = case.refusal(&Fake(|p: &Path| {
        let changed = yaml(p)?.replace("KapeTriage", "KapeTriage2");
        Ok(format!("{NOISE}{changed}").into())
    }));
    assert!(matches!(error, Error::Mismatch(_)));
    // Only leading lines are skipped.
    let error = case.refusal(&Fake(|p: &Path| Ok(format!("{}{NOISE}", yaml(p)?).into())));
    assert!(matches!(error, Error::Mismatch(_)));
}

#[test]
fn estimate_is_what_save_uses() {
    let mut case = Case::new();
    case.settings.extra_paths = vec![r"E:\Logs, old\'x'\*.log".into()];
    let expected = estimate(&case.base, &case.config, &case.settings, cat());
    let saved = case.save();
    assert_eq!((saved.used, saved.capacity), expected);
    assert_eq!(expected.1, 79_560);
    let written = read_block(&case.output()[0].1).unwrap();
    assert_eq!(saved.used, compress(&written).len());
}

#[test]
fn estimate_and_largest_definitions_accept_odd_input() {
    let case = Case::new();
    let (used, capacity) = estimate(b"not an exe", &case.config, &case.settings, cat());
    assert!(used > 0);
    assert_eq!(capacity, 0);
    let bare = CollectorConfig::parse(br#"{"autoexec": {}}"#).unwrap_or_else(|e| panic!("{e}"));
    assert!(largest_definitions(&bare).is_empty());
}

#[test]
fn largest_definitions_by_compressed_size() {
    let mut config = Case::new().config;
    // Longer than any other as text, but it compresses to almost nothing.
    config.put_definition(json!({"name": "Repetitive", "description": "x".repeat(500_000)}));
    let hard: String = noise(100_000).iter().map(|b| format!("{b:02x}")).collect();
    config.put_definition(json!({"name": "Dense", "description": hard}));
    let sizes = largest_definitions(&config);
    assert_eq!(sizes.len(), config.definition_names().len());
    assert_eq!(sizes[0].0, "Dense");
    assert_eq!(sizes[1].0, TRIAGE);
    assert!(sizes.is_sorted_by(|a, b| a.1 >= b.1));
}

#[test]
fn suggested_names() {
    // Only Windows takes these apart.
    let (in_folder, root) = if cfg!(windows) {
        (r"D:\cases\Collector-20251231-2359.exe", r"C:\")
    } else {
        ("/cases/Collector-20251231-2359.exe", "/")
    };
    for (source, expected) in [
        ("Collector-TSIR.exe", "Collector-TSIR-20261228-0905.exe"),
        (in_folder, "Collector-20261228-0905.exe"),
        (
            "Collector-20251231.exe",
            "Collector-20251231-20261228-0905.exe",
        ),
        (
            "Collector-2025123x-2359.exe",
            "Collector-2025123x-2359-20261228-0905.exe",
        ),
        ("Fälle 1.2.EXE", "Fälle 1.2-20261228-0905.exe"),
        ("collector", "collector-20261228-0905.exe"),
        ("", "Collector-20261228-0905.exe"),
        (".exe", "Collector-20261228-0905.exe"),
        ("-20251231-2359.exe", "Collector-20261228-0905.exe"),
        (root, "Collector-20261228-0905.exe"),
    ] {
        let name = suggested_name(Path::new(source), (2026, 12, 28, 9, 5));
        assert_eq!(name, expected, "{source}");
    }
}

#[test]
fn a_collector_velociraptor_cannot_read_is_explained() {
    let case = Case::new();
    let error = case.refusal(&Fake(|_: &Path| Err(Error::ShowConfigFailed(1))));
    let text = error.to_string();
    assert!(text.contains("Nothing was saved"), "{text}");
    assert!(
        text.contains("Velociraptor itself could not read the new collector"),
        "{text}"
    );
}

#[test]
fn only_the_official_exe_is_accepted_as_the_base() {
    let case = Case::new();
    let verifier = Fake(|_: &Path| panic!("a file was written"));
    let error = save(&case.base, &verifier, cat(), case.request()).expect_err("saved");
    assert!(matches!(error, Error::BaseTampered), "{error}");
    assert_eq!(case.output(), []);
}

#[test]
fn an_existing_file_is_refused_unless_it_may_be_replaced() {
    let mut case = Case::new();
    case.may_replace = false;
    case.save();
    let error = case.early_refusal();
    assert!(matches!(error, Error::OutputExists { .. }), "{error}");
    assert!(error.to_string().contains(&*case.dest.to_string_lossy()));
}

#[test]
fn a_file_that_appears_during_the_save_survives() {
    let mut case = Case::new();
    case.may_replace = false;
    let error = case
        .save_with(&Fake(|path: &Path| {
            fs::write(&case.dest, "theirs")?;
            honest(path)
        }))
        .expect_err("saved");
    assert!(matches!(error, Error::OutputExists { .. }), "{error}");
    assert_eq!(case.output(), [("new.exe".into(), b"theirs".to_vec())]);
}

#[test]
fn a_file_that_changes_during_the_save_is_not_replaced() {
    let case = Case::new();
    fs::write(&case.dest, "old").unwrap();
    let error = case
        .save_with(&Fake(|path: &Path| {
            fs::write(&case.dest, "newer")?;
            honest(path)
        }))
        .expect_err("saved");
    assert!(matches!(error, Error::OutputChanged { .. }), "{error}");
    assert_eq!(case.output(), [("new.exe".into(), b"newer".to_vec())]);
}

#[test]
fn only_the_agreed_file_is_replaced() {
    for link in LINKS {
        let (dir, temp, dest) = ready_to_publish();
        let old = agreed(&dest, true);
        fs::write(&dest, "newer").unwrap();
        let check = || panic!("it was published");
        let error = publish(&temp, &dest, old, link, check).expect_err("saved");
        assert!(matches!(error, Error::OutputChanged { .. }), "{error}");
        assert_eq!(fs::read(&dest).unwrap(), b"newer");
        // The temp file is left to the caller.
        assert_eq!(count(&dir), 2);
    }
}

/// A program that has the old file open can write to it while it is being replaced.
#[test]
fn a_file_that_changes_while_it_is_set_aside_comes_back() {
    for link in LINKS {
        let (dir, temp, dest) = ready_to_publish();
        let mut writer = File::options().append(true).open(&dest).unwrap();
        let old = agreed(&dest, true);
        let check = || Ok(io::Write::write_all(&mut writer, b" and more")?);
        let error = publish(&temp, &dest, old, link, check).expect_err("saved");
        drop(writer);
        let text = error.to_string();
        assert!(text.contains("has changed since you agreed"), "{text}");
        assert!(text.contains("was put back"), "{text}");
        assert_eq!(fs::read(&dest).unwrap(), b"old and more");
        assert_eq!(count(&dir), 1);
    }
}

#[test]
fn other_unfinished_files_are_left_alone() {
    let case = Case::new();
    let other = case
        .dest
        .with_file_name("velorepack-unfinished-aB3dE6.partial");
    fs::write(&other, "MZ").unwrap();
    case.save();
    assert_eq!(fs::read(&other).unwrap(), b"MZ");
}

/// Stands for a file system without hard links, such as exFAT.
fn no_links(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

type Link = fn(&Path, &Path) -> io::Result<()>;
const LINKS: [Link; 2] = [|a, b| fs::hard_link(a, b), no_links];

/// A folder with a finished temp file that holds "new" and a file `new.exe` that holds "old".
fn ready_to_publish() -> (TempDir, tempfile::TempPath, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let (file, temp) = create_temp(dir.path()).unwrap();
    write_flushed(file, b"new").unwrap();
    let dest = dir.path().join("new.exe");
    fs::write(&dest, "old").unwrap();
    (dir, temp, dest)
}

fn count(dir: &TempDir) -> usize {
    fs::read_dir(dir.path()).unwrap().count()
}

#[test]
fn publishing_replaces_the_previous_file() {
    for link in LINKS {
        let (dir, temp, dest) = ready_to_publish();
        let check = || {
            // Until the check is done, the previous file is still somewhere.
            assert_eq!(count(&dir), 2);
            confirm(&dest, &hex(&Sha256::digest(b"new")))
        };
        let kept = publish(&temp, &dest, agreed(&dest, true), link, check);
        assert_eq!(kept.unwrap_or_else(|e| panic!("{e}")), None);
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert_eq!(count(&dir), 1);
    }
}

/// What happens to the new file between getting its name and the last check.
#[derive(Clone, Copy, Debug)]
enum Mishap {
    Changed,
    Unreadable,
    Gone,
}

/// Until the file that this returns is closed.
#[cfg(windows)]
fn make_unreadable(path: &Path) -> io::Result<File> {
    File::options().read(true).share_mode(0).open(path)
}

#[cfg(target_os = "macos")]
fn make_unreadable(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::PermissionsExt;
    let file = File::open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o0))?;
    Ok(file)
}

/// Publishes over "old", or as a new file if there is no `link`, and has the last check fail.
fn mishap(what: Mishap, link: Option<Link>) -> (TempDir, PathBuf, Error) {
    let (dir, temp, dest) = ready_to_publish();
    let if_exists = if link.is_some() {
        agreed(&dest, true)
    } else {
        fs::remove_file(&dest).unwrap();
        IfExists::Refuse
    };
    let mut held = None;
    let check = || {
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        match what {
            Mishap::Changed => fs::write(&dest, "changed")?,
            Mishap::Unreadable => {
                held = Some(make_unreadable(&dest)?);
            }
            Mishap::Gone => fs::remove_file(&dest)?,
        }
        confirm(&dest, &hex(&Sha256::digest(b"new")))
    };
    let link = link.unwrap_or(LINKS[0]);
    let error = publish(&temp, &dest, if_exists, link, check).expect_err("saved");
    drop(held);
    (dir, dest, error)
}

/// Whether the error says what to know about a new file that may still be there.
fn warns_of_the_new_file(text: &str, dest: &Path) -> bool {
    let warning = format!("The new collector may still be at {}.", dest.display());
    let found = text.contains(&warning);
    assert_eq!(found, text.contains("Don't use it"), "{text}");
    assert_eq!(
        found,
        text.contains("may contain the zip password"),
        "{text}"
    );
    found
}

#[test]
fn a_new_file_that_fails_the_last_check_is_disclosed() {
    for (what, reason, left) in [
        (Mishap::Changed, "Another program changed", true),
        (Mishap::Unreadable, "could not be read", true),
        (Mishap::Gone, "antivirus", false),
    ] {
        let (_dir, dest, error) = mishap(what, None);
        let text = error.to_string();
        assert!(text.contains(reason), "{text}");
        assert!(!text.contains("can't be saved"), "{text}");
        assert!(!text.contains("put back"), "{text}");
        assert_eq!(warns_of_the_new_file(&text, &dest), left, "{text}");
        assert_eq!(dest.exists(), left);
    }
}

#[test]
fn the_previous_file_comes_back_if_the_last_check_fails() {
    for link in LINKS {
        for (what, reason) in [
            (Mishap::Changed, "Another program changed"),
            (Mishap::Gone, "antivirus"),
        ] {
            let (dir, dest, error) = mishap(what, Some(link));
            assert_eq!(fs::read(&dest).unwrap(), b"old");
            assert_eq!(count(&dir), 1);
            let text = error.to_string();
            assert!(text.contains(reason), "{text}");
            let restored = format!("at {} before was put back.", dest.display());
            assert!(text.contains(&restored), "{text}");
            assert!(!warns_of_the_new_file(&text, &dest), "{text}");
        }
    }
}
#[cfg(windows)]
#[test]
fn a_previous_file_that_cannot_be_put_back_is_named() {
    let (_dir, dest, error) = mishap(Mishap::Unreadable, Some(LINKS[0]));
    let text = error.to_string();
    let Error::NotRestored { previous, .. } = error else {
        panic!("{text}");
    };
    assert_eq!(fs::read(&previous).unwrap(), b"old");
    assert!(text.contains("could not be put back"), "{text}");
    assert!(text.contains(&*previous.to_string_lossy()), "{text}");
    assert!(!text.contains("was put back"), "{text}");
    assert!(warns_of_the_new_file(&text, &dest), "{text}");
}

#[test]
fn a_failed_move_leaves_the_previous_file() {
    for link in LINKS {
        let (dir, temp, dest) = ready_to_publish();
        fs::remove_file(&temp).unwrap();
        let check = || panic!("nothing was published");
        let error = publish(&temp, &dest, agreed(&dest, true), link, check).expect_err("saved");
        assert!(matches!(error, Error::OutputRemoved { .. }), "{error}");
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        assert_eq!(count(&dir), 1);
    }
}
#[cfg(windows)]
#[test]
fn a_previous_file_that_cannot_be_deleted_is_reported() {
    let (_dir, temp, dest) = ready_to_publish();
    let mut held = None;
    let check = || {
        let folder = dest.parent().unwrap();
        let previous = fs::read_dir(folder)?.map(|e| e.unwrap().path());
        let previous = previous.into_iter().find(|p| *p != dest).unwrap();
        held = Some(File::options().read(true).share_mode(1).open(previous)?);
        Ok(())
    };
    let kept = publish(&temp, &dest, agreed(&dest, true), LINKS[0], check);
    let kept = kept.unwrap_or_else(|e| panic!("{e}")).unwrap();
    drop(held);
    assert_eq!(fs::read(kept).unwrap(), b"old");
    assert_eq!(fs::read(&dest).unwrap(), b"new");
}

/// Another program puts its own file in the place of the agreed one at the worst moment.
#[test]
fn a_file_that_takes_the_place_of_the_agreed_one_survives() {
    let (dir, temp, dest) = ready_to_publish();
    let link = |from: &Path, to: &Path| {
        fs::hard_link(from, to)?;
        fs::remove_file(from)?;
        fs::write(from, "theirs")
    };
    let check = || panic!("it was published");
    let error = publish(&temp, &dest, agreed(&dest, true), link, check).expect_err("saved");
    let text = error.to_string();
    let Error::SecondName {
        previous, cause, ..
    } = error
    else {
        panic!("{text}");
    };
    assert!(matches!(*cause, Error::OutputChanged { .. }), "{text}");
    assert_eq!(fs::read(&dest).unwrap(), b"theirs");
    assert_eq!(fs::read(&previous).unwrap(), b"old");
    assert_eq!(count(&dir), 3);
}

/// It could be written to at any moment, also right before it is deleted.
#[cfg(windows)]
#[test]
fn a_previous_file_that_is_open_for_writing_is_kept() {
    for link in LINKS {
        let (_dir, temp, dest) = ready_to_publish();
        let mut writer = File::options()
            .append(true)
            .share_mode(7)
            .open(&dest)
            .unwrap();
        let kept = publish(&temp, &dest, agreed(&dest, true), link, || Ok(()));
        let kept = kept.unwrap_or_else(|e| panic!("{e}")).unwrap();
        io::Write::write_all(&mut writer, b" and more").unwrap();
        assert_eq!(fs::read(kept).unwrap(), b"old and more");
        assert_eq!(fs::read(&dest).unwrap(), b"new");
    }
}
#[cfg(windows)]
#[test]
fn a_write_protected_dest_is_left_alone() {
    let case = Case::new();
    fs::write(&case.dest, "old").unwrap();
    let protect = |on| {
        let mut permissions = fs::metadata(&case.dest).unwrap().permissions();
        permissions.set_readonly(on);
        fs::set_permissions(&case.dest, permissions).unwrap();
    };
    protect(true);
    let error = case.refusal(&Fake(honest));
    protect(false);
    assert!(matches!(error, Error::OutputLocked { .. }), "{error}");
}

/// Windows lets a running program's file be replaced while it has a second name, but not deleted.
#[cfg(windows)]
#[test]
fn a_running_previous_file_is_reported() {
    let (dir, temp, dest) = ready_to_publish();
    // A harmless program of Windows itself.
    let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
    fs::copy(system.join("PING.EXE"), &dest).unwrap();
    let before = fs::read(&dest).unwrap();
    let mut ping = Command::new(&dest)
        .args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let result = publish(&temp, &dest, agreed(&dest, true), LINKS[0], || Ok(()));
    let files = count(&dir);
    ping.kill().unwrap();
    ping.wait().unwrap();
    let previous = result.unwrap_or_else(|e| panic!("{e}")).unwrap();
    assert!(fs::read(previous).unwrap() == before);
    assert_eq!(fs::read(&dest).unwrap(), b"new");
    assert_eq!(files, 2);
}
