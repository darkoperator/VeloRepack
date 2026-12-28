use std::cell::RefCell;
use std::fs::{self, File};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::process::Command;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use super::guard::check_destination;
use super::*;
use crate::base::hex;
use crate::catalog::TRIAGE;
use crate::container::tests::{fake_base, fake_collector, noise};
use crate::container::{compress, find_slot, read_block};
use crate::settings::Protection;
use crate::test_support::sample;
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
        }
    }

    fn save_with(&self, verifier: &dyn Verifier) -> Result<Saved, Error> {
        save(
            &self.base,
            verifier,
            cat(),
            SaveRequest {
                config: &self.config,
                settings: &self.settings,
                notes: &self.notes,
                acknowledged: &self.acknowledged,
                source: &self.source,
                dest: &self.dest,
            },
        )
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

fn short_name(path: &Path) -> PathBuf {
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
    let long: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut short = [0u16; 1024];
    // SAFETY: `long` ends in a zero and the length passed is that of `short`.
    let len = unsafe { GetShortPathNameW(long.as_ptr(), short.as_mut_ptr(), 1024) };
    assert!((1..1024).contains(&len));
    std::ffi::OsString::from_wide(&short[..len as usize]).into()
}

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
        case.source.to_string_lossy().to_uppercase().into(),
        folder.join("..").join("in").join(&name),
        case.source.canonicalize().unwrap(),
        // The same as the long name where Windows makes no short names.
        short_name(&case.source),
        hard_link,
        root.join("junction").join(&name),
    ];
    let symlink = root.join("symlink.exe");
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
    for folder in [
        &store,
        &inner,
        &link,
        &case.dir.path().join("sTORE"),
        &inner.join(".."),
    ] {
        assert!(
            matches!(check(folder), Err(Error::ReplacesBase)),
            "{folder:?}"
        );
    }
    assert!(check(&case.dir.path().join("out")).is_ok());
    let unused = case.dir.path().join("no store yet");
    assert!(check_destination(&case.dest, &case.source, b"", Some(&unused)).is_ok());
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
    assert!(matches!(case.early_refusal(), Error::Io(e) if e.kind() == io::ErrorKind::NotFound));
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
    for (source, expected) in [
        ("Collector-TSIR.exe", "Collector-TSIR-20261228-0905.exe"),
        (
            r"D:\cases\Collector-20251231-2359.exe",
            "Collector-20261228-0905.exe",
        ),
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
        (r"C:\", "Collector-20261228-0905.exe"),
    ] {
        let name = suggested_name(Path::new(source), (2026, 12, 28, 9, 5));
        assert_eq!(name, expected, "{source}");
    }
}

/// A name of the form that `temp::create` gives.
const UNFINISHED: &str = "velorepack-unfinished-aB3dE6.partial";

/// A case whose base starts like a real exe, as only such files are taken for leftovers.
fn exe_case() -> Case {
    let mut case = Case::new();
    case.base.splice(..0, *b"MZ");
    case
}

fn names(case: &Case) -> Vec<String> {
    case.output().into_iter().map(|(name, _)| name).collect()
}

#[test]
fn leftovers_of_a_killed_save_are_removed() {
    let case = exe_case();
    let leftover = case.dest.with_file_name(UNFINISHED);
    // Killed when done, midway, after one byte and before the first.
    for len in [case.base.len(), 5000, 2, 1, 0] {
        fs::write(&leftover, &case.base[..len]).unwrap();
        case.save();
        assert_eq!(names(&case), ["new.exe"], "{len}");
    }

    // Also if the save then fails.
    fs::write(&leftover, &case.base).unwrap();
    case.save_with(&Fake(wrong)).expect_err("saved");
    assert_eq!(names(&case), ["new.exe"]);
}

#[test]
fn the_names_of_unfinished_files_are_recognised() {
    let case = exe_case();
    let name = RefCell::new(PathBuf::new());
    case.save_with(&Fake(|path: &Path| {
        *name.borrow_mut() = path.to_owned();
        honest(path)
    }))
    .unwrap_or_else(|e| panic!("{e}"));
    // What a save killed at that moment would have left.
    fs::write(&*name.borrow(), &case.base).unwrap();
    case.save();
    assert_eq!(names(&case), ["new.exe"]);
}

#[test]
fn files_that_may_not_be_leftovers_are_kept() {
    let case = exe_case();
    let out = case.dest.parent().unwrap();
    let mut kept = Vec::new();
    for name in [
        "velorepack-unfinished-aB3dE.partial",
        "velorepack-unfinished-aB3dE67.partial",
        "velorepack-unfinished-aB3-E6.partial",
        "velorepack-unfinished-aB3dE6.partial.exe",
        "velorepack-unfinished-aB3dE6",
        "my velorepack-unfinished-aB3dE6.partial",
        "velorepack-aB3dE6.partial",
    ] {
        fs::write(out.join(name), &case.base).unwrap();
        kept.push(name);
    }
    // The right name, but not the content.
    for (name, content) in [
        ("velorepack-unfinished-text01.partial", "Meeting notes"),
        ("velorepack-unfinished-text02.partial", "Z"),
    ] {
        fs::write(out.join(name), content).unwrap();
        kept.push(name);
    }
    for name in &kept {
        assert!(out.join(name).exists());
    }

    // Folders and links, in a folder of their own because `output` reads files only.
    let case_dest = case.dir.path().join("links").join("new.exe");
    let links = case_dest.parent().unwrap();
    let target = case.dir.path().join("target");
    fs::create_dir_all(links.join("velorepack-unfinished-folder.partial")).unwrap();
    fs::create_dir(&target).unwrap();
    let inside = target.join(UNFINISHED);
    fs::write(&inside, &case.base).unwrap();
    junction(&links.join("velorepack-unfinished-link01.partial"), &target);
    // Needs developer mode or administrator rights.
    let _ = std::os::windows::fs::symlink_file(
        &inside,
        links.join("velorepack-unfinished-link02.partial"),
    );
    let before = fs::read_dir(links).unwrap().count();

    case.save();
    for name in &kept {
        assert!(out.join(name).exists(), "{name}");
    }
    let mut case = case;
    case.dest = case_dest.clone();
    case.save();
    assert_eq!(fs::read_dir(links).unwrap().count(), before + 1);
    assert!(inside.exists());
}

/// A user may open a leftover to rescue it, or save over one.
#[test]
fn the_opened_file_and_the_dest_are_never_leftovers() {
    let mut case = exe_case();
    let folder = case.dest.parent().unwrap().to_owned();
    let opened = folder.join(UNFINISHED);
    fs::copy(&case.source, &opened).unwrap();
    case.source = opened;
    case.dest = folder.join("velorepack-unfinished-dest01.partial");
    fs::write(&case.dest, b"MZ old").unwrap();
    // `refusal` checks that both are as they were.
    let error = case.refusal(&Fake(wrong));
    assert!(matches!(error, Error::Mismatch(_)));
}

#[test]
fn a_leftover_that_cannot_be_deleted_does_not_matter() {
    let case = exe_case();
    let leftover = case.dest.with_file_name(UNFINISHED);
    fs::write(&leftover, &case.base).unwrap();
    let _open = File::options()
        .read(true)
        .share_mode(1)
        .open(&leftover)
        .unwrap();
    case.save();
    assert!(leftover.exists());
}

#[test]
fn a_running_save_keeps_its_unfinished_file() {
    let case = exe_case();
    let mut other = exe_case();
    other.dest = case.dest.with_file_name("other.exe");
    // The whole second save happens while the first one is being verified.
    case.save_with(&Fake(|path: &Path| {
        other.save();
        assert!(path.exists());
        honest(path)
    }))
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(names(&case), ["new.exe", "other.exe"]);
}

#[test]
fn simultaneous_saves_to_one_folder_both_succeed() {
    let case = exe_case();
    let mut other = exe_case();
    other.dest = case.dest.with_file_name("other.exe");
    std::thread::scope(|scope| {
        for case in [&case, &other] {
            scope.spawn(move || {
                for _ in 0..10 {
                    case.save();
                }
            });
        }
    });
    assert_eq!(names(&case), ["new.exe", "other.exe"]);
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
