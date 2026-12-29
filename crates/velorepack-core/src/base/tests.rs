use super::download::tests::{local_agent, ok, serve};
use super::*;
use crate::config::CollectorConfig;

use flate2::Compression;
use flate2::write::GzEncoder;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::sync::atomic::Ordering;
use std::time::SystemTime;
use tempfile::TempDir;

/// A store in a folder that does not exist yet, and a place for other files.
fn store() -> (TempDir, BaseStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = BaseStore::at(dir.path().join("VeloRepack").join("base"));
    (dir, store)
}

fn assert_empty(store: &BaseStore) {
    assert_eq!(names(store), [""; 0]);
}

fn names(store: &BaseStore) -> Vec<String> {
    fs::read_dir(&store.dir)
        .map(|entries| {
            entries
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        })
        .unwrap_or_default()
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// A pin for made-up content. Such an exe has no signature, so it is never accepted.
fn pin_for(gz: &[u8], exe: &[u8]) -> &'static Pin {
    leak(Pin {
        url: "",
        file_name: "stand-in",
        gz_sha256: hex(&Sha256::digest(gz)).leak(),
        gz_len: gz.len() as u64,
        exe_sha256: hex(&Sha256::digest(exe)).leak(),
        exe_len: exe.len() as u64,
        signer: PIN.signer,
    })
}

fn leak(pin: Pin) -> &'static Pin {
    Box::leak(Box::new(pin))
}

const FIRST: &[u8] = b"MZ what saves go onto";
const SECOND: &[u8] = b"what reads the result";

/// A store that needs two small files, which nobody has to have signed.
fn store_for_two() -> (TempDir, BaseStore) {
    let (dir, mut store) = store();
    let pin = |file_name, exe| Pin {
        file_name,
        signer: None,
        ..*pin_for(&gzip(exe), exe)
    };
    store.pins = Box::leak(Box::new([pin("first", FIRST), pin("second", SECOND)]));
    (dir, store)
}

/// The base at `path` as if it had been checked.
fn base_at(path: &Path) -> BaseExe {
    let stored = || Stored {
        path: path.into(),
        pin: &PIN,
    };
    BaseExe {
        exe: stored(),
        reader: stored(),
    }
}

/// Imports the real file named by `var`, and on a Mac the one that reads the result.
fn import_real(store: &BaseStore, var: &str) -> BaseExe {
    let mut base = store.import(&real(var)).unwrap();
    if !cfg!(windows) {
        base = store.import(&real("VELOREPACK_READER")).unwrap();
    }
    base.unwrap()
}

/// The names of what the store holds in the end.
fn needed_names() -> Vec<&'static str> {
    let mut names: Vec<_> = needed().iter().map(|pin| pin.file_name).collect();
    names.sort();
    names
}

fn stored_names(store: &BaseStore) -> Vec<String> {
    let mut names = names(store);
    names.sort();
    names
}

fn real(var: &str) -> PathBuf {
    std::env::var_os(var).expect(var).into()
}

#[test]
fn ready_is_none_when_empty() {
    let (_dir, store) = store();
    assert!(store.ready().unwrap().is_none());
    fs::create_dir_all(&store.dir).unwrap();
    assert!(store.ready().unwrap().is_none());
}

#[test]
fn ready_detects_tampering() {
    let (_dir, store) = store();
    fs::create_dir_all(&store.dir).unwrap();
    fs::write(store.dir.join(PIN.file_name), b"MZ changed").unwrap();
    assert!(matches!(store.ready(), Err(Error::BaseTampered)));
}

/// Opens a file the way a rename does: others may do anything, but not refuse its deletion.
#[cfg(windows)]
fn open_like_a_rename(path: &Path) -> File {
    const DELETE: u32 = 0x0001_0000;
    const SHARE_ALL: u32 = 7;
    let mut options = File::options();
    options.access_mode(DELETE).share_mode(SHARE_ALL);
    options.open(path).unwrap()
}
#[cfg(windows)]
#[test]
fn the_end_of_a_move_is_waited_for() {
    let (_dir, store) = store();
    fs::create_dir_all(&store.dir).unwrap();
    let path = store.dir.join(PIN.file_name);
    fs::write(&path, b"MZ changed").unwrap();
    let base = base_at(&path);
    let checks: [&dyn Fn() -> Result<(), Error>; 2] =
        [&|| store.ready().map(drop), &|| base.bytes().map(drop)];
    for check in checks {
        let moving = open_like_a_rename(&path);
        let result = thread::scope(|scope| {
            scope.spawn(move || {
                thread::sleep(Duration::from_millis(200));
                drop(moving);
            });
            check()
        });
        // It was read in the end, and what it holds still counts.
        assert!(matches!(result, Err(Error::BaseTampered)), "{result:?}");
    }
}
#[cfg(windows)]
#[test]
fn a_base_that_stays_locked_is_an_error() {
    let (_dir, store) = store();
    fs::create_dir_all(&store.dir).unwrap();
    let path = store.dir.join(PIN.file_name);
    fs::write(&path, b"MZ changed").unwrap();
    let _moving = open_like_a_rename(&path);
    let result = store.ready();
    assert!(
        matches!(&result, Err(Error::Io(e)) if is_in_use(e)),
        "{result:?}"
    );
}

#[test]
fn default_location_needs_local_app_data() {
    for missing in [None, Some(PathBuf::new()), Some("relative".into())] {
        assert!(matches!(BaseStore::under(missing), Err(Error::NoAppData)));
    }
    let root = std::env::temp_dir();
    let store = BaseStore::under(Some(root.clone())).unwrap();
    assert_eq!(store.dir, root.join("VeloRepack").join("base"));
}

#[test]
fn import_rejects_wrong_hash() {
    let (dir, store) = store();
    let path = dir.path().join("velociraptor.exe");
    fs::write(&path, b"MZ some other program").unwrap();
    let error = store.import(&path).unwrap_err();
    assert!(matches!(error, Error::NotOfficialBase));
    #[cfg(windows)]
    assert!(error.to_string().contains("0.77.6 Windows amd64"));
    #[cfg(not(windows))]
    assert!(
        error
            .to_string()
            .contains("two official Velociraptor 0.77.6 files")
    );
    assert_empty(&store);
}

#[test]
fn import_rejects_wrong_gz_hash() {
    let (dir, store) = store();
    // Named .exe: the content decides, not the extension.
    let path = dir.path().join("velociraptor.exe");
    fs::write(&path, gzip(b"MZ some other program")).unwrap();
    assert!(matches!(store.import(&path), Err(Error::NotOfficialBase)));
    assert_empty(&store);
}

#[test]
fn import_rejects_files_of_other_kinds() {
    let (dir, store) = store();
    let path = dir.path().join("velociraptor.exe");
    for content in [&b""[..], b"M", b"PK\x03\x04", b"\x1f\x8b"] {
        fs::write(&path, content).unwrap();
        assert!(matches!(store.import(&path), Err(Error::NotOfficialBase)));
    }
    assert_empty(&store);
}

#[test]
fn import_reports_missing_and_locked_files() {
    let (dir, store) = store();
    let path = dir.path().join("velociraptor.exe");
    assert!(matches!(store.import(&path), Err(Error::Io(_))));
    #[cfg(windows)]
    let _writer = File::create(&path).unwrap();
    #[cfg(windows)]
    match store.import(&path) {
        // ERROR_SHARING_VIOLATION; the message itself is in the language of Windows.
        Err(Error::Io(e)) => assert_eq!(e.raw_os_error(), Some(32)),
        other => panic!("expected an I/O error, got {other:?}"),
    }
}
#[cfg(windows)]
#[test]
fn the_right_hash_is_not_enough_without_a_signature() {
    let (_dir, store) = store();
    let exe = b"MZ unsigned";
    let result = store.install(&exe[..], pin_for(b"", exe), &NEVER);
    assert!(matches!(result, Err(Error::BaseSignature)));
    assert_empty(&store);
}

#[test]
fn unpacking_stops_one_byte_past_the_pinned_length() {
    /// Counts what is read from a source that never ends.
    struct Endless(u64);
    impl Read for &mut Endless {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0 += buf.len() as u64;
            Ok(buf.len())
        }
    }
    let (_dir, store) = store();
    let mut endless = Endless(0);
    let result = store.install(&mut endless, pin_for(b"", b"MZ short"), &NEVER);
    assert!(matches!(result, Err(Error::NotOfficialBase)));
    assert_eq!(endless.0, b"MZ short".len() as u64 + 1);
    assert_empty(&store);
}

#[test]
fn downloads_go_through_every_check() {
    let (_dir, store) = store();
    let exe = b"MZ unsigned";
    let gz = gzip(exe);
    let (address, _server) = serve(ok(&gz));
    let pin = leak(Pin {
        url: format!("http://{address}/").leak(),
        ..*pin_for(&gz, exe)
    });
    let temp = store
        .download_gz(&local_agent(), pin, &|_, _| (), &NEVER)
        .unwrap();
    assert_eq!(names(&store).len(), 1);
    let result = store.install_gz(&temp.file, pin, &NEVER);
    if cfg!(windows) {
        assert!(matches!(result, Err(Error::BaseSignature)));
        drop(temp);
        assert_empty(&store);
    } else {
        result.unwrap();
        drop(temp);
        assert_eq!(names(&store), [pin.file_name]);
        let store = BaseStore {
            dir: store.dir.clone(),
            pins: std::slice::from_ref(pin),
        };
        let base = store.ready().unwrap().unwrap();
        assert_eq!(fs::read(&base.exe.path).unwrap(), exe);
    }
}

#[test]
fn failed_and_cancelled_downloads_leave_nothing() {
    let (_dir, store) = store();
    let pin_at = |address: String| Pin {
        url: format!("http://{address}/").leak(),
        ..*pin_for(b"expected", b"")
    };
    let (address, _server) = serve(ok(b"other"));
    let result = store.download_gz(&local_agent(), &pin_at(address), &|_, _| (), &NEVER);
    assert!(matches!(result, Err(Error::Download(_))));
    assert_empty(&store);

    let (address, _server) = serve(ok(b"expected"));
    let cancel = AtomicBool::new(false);
    let result = store.download_gz(
        &local_agent(),
        &pin_at(address),
        &|_, _| cancel.store(true, Ordering::Relaxed),
        &cancel,
    );
    assert!(matches!(result, Err(Error::Cancelled)));
    assert_empty(&store);

    // Already cancelled: the real address is never contacted.
    let result = store.download(&|_, _| (), &AtomicBool::new(true));
    assert!(matches!(result, Err(Error::Cancelled)));
    assert_empty(&store);
}

fn missing(store: &BaseStore) -> Vec<&str> {
    store.missing().iter().map(|pin| pin.file_name).collect()
}

#[test]
fn one_of_two_files_is_not_ready() {
    let (dir, store) = store_for_two();
    assert_eq!(missing(&store), ["first", "second"]);
    let path = dir.path().join("file");
    fs::write(&path, SECOND).unwrap();
    assert!(store.import(&path).unwrap().is_none());
    assert!(store.ready().unwrap().is_none());
    assert_eq!(missing(&store), ["first"]);

    // A damaged one counts as missing for a download, but is not passed over in silence.
    fs::write(store.dir.join("first"), "changed").unwrap();
    assert!(matches!(store.ready(), Err(Error::BaseTampered)));
    assert_eq!(missing(&store), ["first"]);
    assert!(store.import(&path).unwrap().is_none());

    // The same with the last one, while the first is not there at all.
    fs::remove_file(store.dir.join("first")).unwrap();
    fs::write(store.dir.join("second"), "changed").unwrap();
    assert!(matches!(store.ready(), Err(Error::BaseTampered)));
    assert_eq!(missing(&store), ["first", "second"]);
}

#[test]
fn import_finds_out_which_file_it_got() {
    for files in [
        [FIRST.to_vec(), SECOND.to_vec()],
        [SECOND.to_vec(), FIRST.to_vec()],
        [gzip(FIRST), SECOND.to_vec()],
        [gzip(SECOND), gzip(FIRST)],
    ] {
        let (dir, store) = store_for_two();
        let path = dir.path().join("file");
        fs::write(&path, &files[0]).unwrap();
        assert!(store.import(&path).unwrap().is_none());
        fs::write(&path, &files[1]).unwrap();
        let base = store.import(&path).unwrap().unwrap();
        assert_eq!(base.bytes().unwrap(), FIRST);
        assert_eq!(fs::read(&base.reader.path).unwrap(), SECOND);
        fs::write(&path, "another file").unwrap();
        assert!(matches!(store.import(&path), Err(Error::NotOfficialBase)));
        assert!(store.ready().unwrap().is_some());
    }
}

/// `store_for_two` with both files on local servers.
fn store_with_servers() -> (TempDir, BaseStore, [std::thread::JoinHandle<String>; 2]) {
    let (dir, mut store) = store_for_two();
    let (first, first_server) = serve(ok(&gzip(FIRST)));
    let (second, second_server) = serve(ok(&gzip(SECOND)));
    let pins = [(first, store.pins[0]), (second, store.pins[1])].map(|(address, pin)| Pin {
        url: format!("http://{address}/").leak(),
        ..pin
    });
    store.pins = Box::leak(Box::new(pins));
    (dir, store, [first_server, second_server])
}

#[test]
fn download_gets_only_what_is_missing() {
    let (dir, store, [first, second]) = store_with_servers();
    let path = dir.path().join("file");
    fs::write(&path, FIRST).unwrap();
    store.import(&path).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let progress = |done, total| seen.borrow_mut().push((done, total));
    let base = store.download_with(&local_agent(), &progress, &NEVER);
    assert_eq!(base.unwrap().bytes().unwrap(), FIRST);
    second.join().unwrap();
    assert!(!first.is_finished(), "the first was asked for again");
    let len = gzip(SECOND).len() as u64;
    assert_eq!(seen.borrow().last(), Some(&(len, Some(len))));
}

#[test]
fn progress_counts_both_files() {
    let (_dir, store, _servers) = store_with_servers();
    let seen = std::cell::RefCell::new(Vec::new());
    let progress = |done, total| seen.borrow_mut().push((done, total));
    store
        .download_with(&local_agent(), &progress, &NEVER)
        .unwrap();
    let total = (gzip(FIRST).len() + gzip(SECOND).len()) as u64;
    let seen = seen.into_inner();
    assert!(seen.is_sorted());
    assert!(seen.iter().all(|(_, of)| *of == Some(total)));
    assert_eq!(seen.first().unwrap().0, 0);
    assert_eq!(seen.last().unwrap().0, total);
    let mut stored = names(&store);
    stored.sort();
    assert_eq!(stored, ["first", "second"]);
}

/// Stands for the official one: a script that prints, and in the second case changes itself.
#[cfg(target_os = "macos")]
#[test]
fn a_reader_changed_while_it_runs_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let collector = dir.path().join("collector.exe");
    fs::write(&collector, "MZ").unwrap();
    for (script, is_honest) in [
        ("#!/bin/sh\necho settings\n", true),
        ("#!/bin/sh\necho settings\necho '#' >> \"$0\"\n", false),
    ] {
        let (_dir, mut store) = store_for_two();
        let pin = Pin {
            file_name: "second",
            signer: None,
            ..*pin_for(&gzip(script.as_bytes()), script.as_bytes())
        };
        store.pins = Box::leak(Box::new([store.pins[0], pin]));
        let path = dir.path().join("file");
        fs::write(&path, FIRST).unwrap();
        store.import(&path).unwrap();
        fs::write(&path, script).unwrap();
        let base = store.import(&path).unwrap().unwrap();
        match base.show_config(&collector) {
            Ok(shown) => assert!(is_honest && shown == b"settings\n"),
            Err(error) => assert!(
                !is_honest && matches!(error, Error::BaseTampered),
                "{error}"
            ),
        }
    }
}

#[test]
fn cleans_only_old_unused_leftovers() {
    let (_dir, store) = store();
    let in_use = store.temp().unwrap();
    let old = SystemTime::now() - 2 * LEFTOVER_AGE;
    in_use.file.set_modified(old).unwrap();
    for (name, modified) in [
        ("partial-old.tmp", old),
        ("partial-new.tmp", SystemTime::now()),
        ("other.tmp", old),
    ] {
        let file = File::create(store.dir.join(name)).unwrap();
        file.set_modified(modified).unwrap();
    }
    store.clean_leftovers();
    let mut left = names(&store);
    left.retain(|name| !in_use.path.ends_with(name));
    left.sort();
    assert_eq!(left, ["other.tmp", "partial-new.tmp"]);
    assert!(in_use.path.exists());
}
#[cfg(windows)]
#[test]
fn a_locked_file_cannot_be_changed_or_swapped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("base.exe");
    fs::write(&path, b"MZ").unwrap();
    let lock = open_locked(&path).unwrap();
    assert!(File::options().write(true).open(&path).is_err());
    assert!(fs::remove_file(&path).is_err());
    assert!(fs::rename(&path, dir.path().join("moved.exe")).is_err());
    assert!(fs::rename(dir.path(), dir.path().with_extension("moved")).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"MZ");
    drop(lock);
    fs::remove_file(&path).unwrap();
}

#[test]
fn a_changed_base_is_neither_read_nor_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(PIN.file_name);
    fs::write(&path, b"MZ changed").unwrap();
    let base = base_at(&path);
    assert!(matches!(base.bytes(), Err(Error::BaseTampered)));
    let result = base.show_config(Path::new("collector.exe"));
    assert!(matches!(result, Err(Error::BaseTampered)));
}

#[test]
#[ignore = "needs VELOREPACK_BASE_EXE"]
fn import_real_base() {
    let source = real("VELOREPACK_BASE_EXE");
    let (_dir, store) = store();
    let base = import_real(&store, "VELOREPACK_BASE_EXE");
    assert_eq!(base.bytes().unwrap(), fs::read(&source).unwrap());
    assert!(store.ready().unwrap().is_some());

    // Importing again repairs a changed copy.
    let path = store.dir.join(PIN.file_name);
    let mut bytes = fs::read(&path).unwrap();
    bytes[1_000_000] ^= 1;
    fs::write(&path, bytes).unwrap();
    assert!(matches!(store.ready(), Err(Error::BaseTampered)));
    store.import(&source).unwrap();
    assert!(store.ready().unwrap().is_some());

    // A failed import leaves the good copy alone.
    let other = store.dir.with_file_name("other.exe");
    fs::write(&other, b"MZ other").unwrap();
    assert!(store.import(&other).is_err());
    assert!(store.ready().unwrap().is_some());
    assert_eq!(stored_names(&store), needed_names());
}

#[test]
#[ignore = "needs VELOREPACK_BASE_GZ"]
fn a_cancel_while_the_exe_is_unpacked_stores_nothing() {
    let (_dir, store) = store();
    let gz = File::open(real("VELOREPACK_BASE_GZ")).unwrap();
    let result = store.install_gz(&gz, &PIN, &AtomicBool::new(true));
    assert!(matches!(result, Err(Error::Cancelled)));
    assert_empty(&store);
}

#[test]
#[ignore = "needs VELOREPACK_BASE_GZ"]
fn import_real_gz() {
    let (_dir, store) = store();
    import_real(&store, "VELOREPACK_BASE_GZ");
    assert!(store.ready().unwrap().is_some());
    assert_eq!(stored_names(&store), needed_names());
}

#[test]
#[ignore = "needs VELOREPACK_BASE_EXE"]
fn simultaneous_imports_leave_one_good_base() {
    let source = real("VELOREPACK_BASE_EXE");
    let (_dir, store) = store();
    fs::create_dir_all(&store.dir).unwrap();
    fs::write(store.dir.join(PIN.file_name), b"MZ changed").unwrap();
    if !cfg!(windows) {
        store.import(&real("VELOREPACK_READER")).unwrap();
    }
    thread::scope(|scope| {
        let imports: Vec<_> = (0..4)
            .map(|_| scope.spawn(|| store.import(&source).map(drop)))
            .collect();
        for import in imports {
            import.join().unwrap().unwrap();
        }
    });
    assert!(store.ready().unwrap().is_some());
    assert_eq!(stored_names(&store), needed_names());
}

#[test]
#[ignore = "needs VELOREPACK_BASE_EXE"]
fn show_config_on_unpacked_base_is_error() {
    let source = real("VELOREPACK_BASE_EXE");
    let (_dir, store) = store();
    let base = import_real(&store, "VELOREPACK_BASE_EXE");
    let result = base.show_config(&source);
    assert!(matches!(result, Err(Error::ShowConfigFailed(_))));
    let result = base.show_config(Path::new("no such collector.exe"));
    assert!(matches!(result, Err(Error::Io(_))));
}

#[test]
#[ignore = "needs VELOREPACK_BASE_EXE and VELOREPACK_SAMPLE"]
fn show_config_reads_a_real_collector() {
    let (_dir, store) = store();
    let base = import_real(&store, "VELOREPACK_BASE_EXE");
    let shown = base.show_config(&real("VELOREPACK_SAMPLE")).unwrap();
    assert!(CollectorConfig::parse(&shown).is_ok());
}

#[test]
#[ignore = "needs internet"]
fn downloads_the_real_release() {
    let (_dir, store) = store();
    let last = std::cell::Cell::new((0, None));
    store
        .download(&|done, total| last.set((done, total)), &NEVER)
        .unwrap();
    assert_eq!(Some(last.get().0), last.get().1);
    assert!(store.ready().unwrap().is_some());
    assert_eq!(stored_names(&store), needed_names());
}
