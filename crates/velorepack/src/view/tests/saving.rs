//! Saving a new collector and getting the base exe, with stand-ins for the store, the download
//! and the official exe.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use gpui_kit::VisualTestContext;
use tempfile::TempDir;
use velorepack_core::base::BaseStore;
use velorepack_core::catalog::Destination;
use velorepack_core::config::CollectorConfig;
use velorepack_core::container::read_block;
use velorepack_core::save::{IfExists, Saved, Verifier, estimate};
use velorepack_core::test_support::{fake_base, save_onto};
use velorepack_core::upgrade::{Note, Severity};

use super::*;
use crate::backend::{Backend, Job, Official, OnProgress, Order};
use crate::legal::LegalText;
use crate::state::base::Status;
use crate::state::saving::{CREDENTIAL_WARNING, Dialog, PASSWORD_WARNING, QUERY_WARNING};

const SECRET: &str = "hunter2-secret";
const ROOM: usize = 79_560;
const SIGNATURE: &str = "Repacking breaks Rapid7's signature on the exe. Antivirus or application \
                         control may warn about the new collector or block it.";
const TAMPERED: &str =
    "The stored Velociraptor exe is damaged or was changed. Import or download it again.";

#[derive(Clone, Copy, PartialEq)]
enum Stored {
    Good,
    Nothing,
    Tampered,
}

/// The world outside the window. Saves are real ones onto a small stand-in for the exe.
#[derive(Clone)]
struct World(Arc<Mutex<Parts>>);

struct Parts {
    stored: Stored,
    room: usize,
    /// What the next save, download or import fails with.
    error: Option<Error>,
    /// Holds back saves, downloads and imports.
    gate: Option<PendingRead>,
    /// Hold back the checks, one each. What a check finds is settled when it starts.
    slow_checks: Vec<PendingRead>,
    /// Holds back the estimates, one each.
    slow_estimates: Vec<PendingRead>,
    estimates: usize,
    saves: Vec<(PathBuf, IfExists)>,
    downloads: usize,
    imports: Vec<PathBuf>,
    /// What the next import leaves missing.
    still_missing: Vec<&'static str>,
}

/// Reads the settings back as the official exe would.
struct Honest;

impl Verifier for Honest {
    fn show_config(&self, collector: &Path) -> Result<Vec<u8>, Error> {
        read_block(&fs::read(collector)?)
    }
}

impl World {
    fn with(stored: Stored) -> Self {
        Self(Arc::new(Mutex::new(Parts {
            stored,
            room: ROOM,
            error: None,
            gate: None,
            slow_checks: Vec::new(),
            slow_estimates: Vec::new(),
            estimates: 0,
            saves: Vec::new(),
            downloads: 0,
            imports: Vec::new(),
            still_missing: Vec::new(),
        })))
    }

    fn set<R>(&self, change: impl FnOnce(&mut Parts) -> R) -> R {
        change(&mut self.0.lock().unwrap())
    }

    /// Makes the next jobs wait.
    fn hold(&self) -> PendingRead {
        let gate = PendingRead::default();
        self.set(|parts| parts.gate = Some(gate.clone()));
        gate
    }

    /// Makes the next check wait.
    fn hold_check(&self) -> PendingRead {
        let gate = PendingRead::default();
        self.set(|parts| parts.slow_checks.push(gate.clone()));
        gate
    }

    async fn turn(&self) -> Result<(), Error> {
        let gate = self.set(|parts| parts.gate.clone());
        if let Some(gate) = gate {
            gate.released().await;
        }
        self.set(|parts| parts.error.take()).map_or(Ok(()), Err)
    }
}

impl Backend for World {
    fn ready(&self) -> Job<bool> {
        let (stored, slow) = self.set(|parts| {
            let slow = (!parts.slow_checks.is_empty()).then(|| parts.slow_checks.remove(0));
            (parts.stored, slow)
        });
        Box::pin(async move {
            if let Some(slow) = slow {
                slow.released().await;
            }
            match stored {
                Stored::Good => Ok(true),
                Stored::Nothing => Ok(false),
                Stored::Tampered => Err(Error::BaseTampered),
            }
        })
    }

    fn import(&self, file: PathBuf) -> Job<Vec<&'static str>> {
        let world = self.clone();
        Box::pin(async move {
            world.set(|parts| parts.imports.push(file));
            world.turn().await?;
            let missing = world.set(|parts| std::mem::take(&mut parts.still_missing));
            if missing.is_empty() {
                world.set(|parts| parts.stored = Stored::Good);
            }
            Ok(missing)
        })
    }

    fn download(&self, progress: OnProgress, cancel: Arc<AtomicBool>) -> Job<()> {
        let world = self.clone();
        Box::pin(async move {
            world.set(|parts| parts.downloads += 1);
            progress(7_300_000, Some(29_000_000));
            world.turn().await?;
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            world.set(|parts| parts.stored = Stored::Good);
            Ok(())
        })
    }

    fn estimate(&self, config: CollectorConfig, settings: Settings) -> Job<(usize, usize)> {
        let world = self.clone();
        Box::pin(async move {
            let slow = world.set(|parts| {
                parts.estimates += 1;
                (!parts.slow_estimates.is_empty()).then(|| parts.slow_estimates.remove(0))
            });
            if let Some(slow) = slow {
                slow.released().await;
            }
            let base = fake_base(world.set(|parts| parts.room));
            Ok(estimate(&base, &config, &settings, Catalog::builtin()))
        })
    }

    fn legal_file(&self, text: LegalText) -> Job<PathBuf> {
        let world = self.clone();
        Box::pin(async move {
            world.turn().await?;
            Ok(text.file_name().into())
        })
    }

    fn save(&self, order: Order) -> Job<Saved> {
        let world = self.clone();
        Box::pin(async move {
            world.set(|parts| parts.saves.push((order.dest.clone(), order.if_exists)));
            world.turn().await?;
            let base = fake_base(world.set(|parts| parts.room));
            save_onto(&base, &Honest, order.request())
        })
    }
}

/// A folder with a collector to open, which tests also save in.
struct Folder(TempDir);

impl Folder {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let exe = fake_collector(AMD64, Some((0, 74, 5)), &sample().to_bytes());
        write(&dir, "collector.exe", &exe);
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn names(&self) -> Vec<String> {
        let entries = fs::read_dir(self.0.path()).unwrap();
        let mut names: Vec<String> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

fn note(id: &str, severity: Severity, text: &str) -> Note {
    Note {
        id: id.into(),
        severity,
        text: text.into(),
    }
}

impl<'a> Ui<'a> {
    fn started(cx: &'a mut TestAppContext, world: &World) -> Self {
        let mut ui = Self::showing(cx, 760., AppState::new(Arc::new(world.clone())));
        ui.app.update(ui.cx, |app, cx| app.check_base(cx));
        ui.settle();
        ui
    }

    fn with_open(cx: &'a mut TestAppContext, world: &World, folder: &Folder) -> Self {
        let mut ui = Self::started(cx, world);
        ui.open(folder.path("collector.exe"));
        ui
    }

    fn open(&mut self, path: PathBuf) {
        self.app.update(self.cx, |app, cx| app.open(path, cx));
        self.settle();
    }

    /// Lets everything finish that waits for a moment before it starts.
    fn settle(&mut self) {
        for _ in 0..3 {
            self.frame(|_, _| ());
            self.cx.executor().advance_clock(Duration::from_secs(1));
        }
        self.frame(|_, _| ());
    }

    fn edit_temp(&mut self, folder: &str) {
        self.state(|app| {
            app.set_temp_folder(folder.into());
            app.form = None;
        });
        self.settle();
    }

    fn notes(&mut self, notes: Vec<Note>) {
        self.state(|app| app.doc.as_mut().unwrap().opened.notes = notes);
    }

    /// Goes through the dialogs, choosing this file.
    fn save_as(&mut self, path: &Path) {
        self.click("save");
        self.click("save-confirm");
        self.cx
            .simulate_new_path_selection(|_| Some(path.to_owned()));
        self.settle();
    }

    fn there(&mut self, id: impl Into<ElementId>) -> bool {
        self.frame(|window, _| window.try_find(id).is_some_and(|found| found.visible()))
    }

    fn unsaved(&mut self) -> bool {
        self.app.read_with(self.cx, |app, _| app.dirty())
    }

    /// Everything that the window tells tests and assistive technology.
    fn everything(&mut self) -> String {
        self.frame(|window, _| format!("{:?} {:?}", window.elements(), texts(window)))
    }

    fn close(&mut self) -> bool {
        let closes = VisualTestContext::from_window(self.window, self.cx).simulate_close();
        self.settle();
        closes
    }

    fn words(&mut self, id: impl Into<ElementId>) -> String {
        self.frame(|window, _| window.find(id).label().unwrap_or_default().to_owned())
    }
}

#[gpui_kit::test]
fn about_shows_the_licence_texts(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::started(cx, &world);
    for has_collector in [false, true] {
        if has_collector {
            ui.open(folder.path("collector.exe"));
        }
        ui.click("about");
        assert!(ui.words("about-licence").contains("without any warranty"));
        assert!(ui.words("about-others").contains("Rapid7"));
        ui.click("about-show-licence");
        assert_eq!(ui.cx.opened_path(), Some("LICENSE.txt".into()));
        assert_eq!(ui.words("about-text"), "The text is in LICENSE.txt.");
        ui.click("about-show-others");
        assert_eq!(ui.cx.opened_path(), Some("THIRD-PARTY-NOTICES.txt".into()));
        ui.click("dialog-close");
        assert!(!ui.there("dialog"));
    }

    ui.click("about");
    world.set(|parts| parts.error = Some(Error::NoAppData));
    ui.click("about-show-licence");
    let error = format!("The text can't be shown: {}", Error::NoAppData);
    assert_eq!(ui.words("about-text"), error);
    ui.click("about-show-licence");
    assert_eq!(ui.words("about-text"), "The text is in LICENSE.txt.");
    ui.frame(|window, cx| window.press("escape", cx));
    assert!(!ui.there("dialog"));
}

impl Ui<'_> {
    /// What choosing the item in the menu bar does.
    fn menu(&mut self, item: impl gpui_kit::Action) {
        self.cx.dispatch_action(self.window, item);
        self.settle();
    }
}

#[gpui_kit::test]
fn quit_asks_about_unsaved_changes(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.edit_temp("E:\\Temp");
    ui.menu(menu::Quit);
    assert!(ui.there("unsaved-discard"));
    ui.click("unsaved-cancel");
    assert!(!ui.there("dialog") && ui.unsaved());
    ui.menu(menu::Quit);
    ui.cx
        .update_window(ui.window, |_, window, cx| {
            window.click("unsaved-discard", cx)
        })
        .unwrap();
    ui.cx.run_until_parked();
    assert!(ui.cx.windows().is_empty());
}

#[gpui_kit::test]
fn quit_waits_for_a_save(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.edit_temp("E:\\Temp");
    let gate = world.hold();
    ui.save_as(&folder.path("new.exe"));
    ui.menu(menu::Quit);
    assert!(!ui.there("unsaved-discard"));
    ui.finish(&gate);
    ui.settle();
    assert!(ui.there("saved-path"));
    ui.cx.dispatch_action(ui.window, menu::Quit);
    ui.cx.run_until_parked();
    assert!(ui.cx.windows().is_empty());
}

#[gpui_kit::test]
fn quit_without_changes_ends_the_app(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let ui = Ui::with_open(cx, &world, &folder);
    ui.cx.dispatch_action(ui.window, menu::Quit);
    ui.cx.run_until_parked();
    assert!(ui.cx.windows().is_empty());
}

#[gpui_kit::test]
fn the_menu_opens_collectors_and_about(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::started(cx, &world);
    ui.menu(menu::About);
    assert!(ui.there("about-licence"));
    // Not on top of a dialog.
    ui.menu(menu::OpenCollector);
    assert!(!ui.cx.did_prompt_for_paths());
    ui.click("dialog-close");
    ui.menu(menu::OpenCollector);
    let path = folder.path("collector.exe");
    ui.cx
        .simulate_path_prompt_response(|_| Some(vec![path.clone()]));
    ui.settle();
    assert_eq!(ui.file(), Some(path));
}

#[gpui_kit::test]
fn footer_counts_changes_and_space(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    let usage = |ui: &mut Ui| {
        let doc = ui.app.read_with(ui.cx, |app, _| {
            let doc = app.doc.as_ref().unwrap();
            (doc.opened.config.clone(), doc.now.clone())
        });
        let base = fake_base(ROOM);
        let (used, capacity) = estimate(&base, &doc.0, &doc.1, Catalog::builtin());
        (used * 100).div_ceil(capacity)
    };
    ui.notes(vec![
        note("a", Severity::Info, "First."),
        note("b", Severity::Info, "Second."),
    ]);
    let percent = usage(&mut ui);
    assert!((50..90).contains(&percent), "{percent}");
    assert_eq!(
        ui.words("footer-status"),
        format!("No changes · 2 upgrade notes · {percent}% of the space used")
    );
    assert!(!ui.disabled("save"));

    ui.click("drive-E");
    ui.edit_temp("E:\\Temp");
    ui.notes(vec![note("a", Severity::Info, "First.")]);
    let percent = usage(&mut ui);
    assert_eq!(
        ui.words("footer-status"),
        format!("2 changes · 1 upgrade note · {percent}% of the space used")
    );
}

#[gpui_kit::test]
fn dialog_lists_changes_notes_and_signature_warning(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.notes(vec![
        note("a", Severity::Info, "Try the new collector first."),
        note("b", Severity::Acknowledge, "Custom.Thing is dropped."),
    ]);
    ui.edit_temp("E:\\Temp");
    ui.click("drive-E");
    ui.settle();
    assert!(!ui.there("dialog"));
    ui.click("save");
    assert!(ui.there("dialog"));
    assert!(ui.shows("Temp folder: system temp folder to E:\\Temp"));
    assert!(ui.shows("Drives: C:, D: to C:, D:, E:"));
    assert!(ui.shows("Try the new collector first."));
    assert!(ui.shows("Custom.Thing is dropped."));
    assert!(ui.shows(SIGNATURE));

    ui.click("save-cancel");
    assert!(!ui.there("dialog"));
    assert_eq!(ui.settings().temp_folder, "E:\\Temp");
    ui.click("save");
    ui.frame(|window, cx| window.press("escape", cx));
    assert!(!ui.there("dialog"));
}

#[gpui_kit::test]
fn dialog_repeats_the_warnings_of_the_sections(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.click("save");
    let none = ui.app.read_with(ui.cx, |app, _| app.warnings());
    assert_eq!(ui.shows("Warnings about these settings"), !none.is_empty());
    ui.click("save-cancel");

    ui.state(|app| {
        app.set_temp_folder("E:\\Temp".into());
        let now = &mut app.doc.as_mut().unwrap().now;
        now.extra_paths = vec![r"D:\{Finance,Legal}\**".into()];
        app.form = None;
    });
    ui.settle();
    ui.click("save");
    let warnings = ui.app.read_with(ui.cx, |app, _| app.warnings());
    for start in [
        "Temp folder: This folder must already exist",
        "Extra path 1: [abc] stands for",
    ] {
        assert!(
            warnings.iter().any(|w| w.starts_with(start)),
            "{warnings:?}"
        );
    }
    for warning in warnings {
        assert!(ui.shows(&warning), "{warning}");
    }
    assert!(!ui.disabled("save-confirm"), "a warning prevents nothing");
}

#[gpui_kit::test]
fn dialog_repeats_the_warnings_about_secrets_and_the_main_query(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    let has = |ui: &mut Ui, text: &str| {
        let warnings = ui.app.read_with(ui.cx, |app, _| app.warnings());
        warnings.iter().any(|warning| warning.contains(text))
    };
    for text in [PASSWORD_WARNING, CREDENTIAL_WARNING, QUERY_WARNING] {
        assert!(!has(&mut ui, text), "{text}");
    }
    ui.state(|app| {
        let doc = app.doc.as_mut().unwrap();
        doc.now.protection = Protection::Password("SECRET1".into());
        app.set_destination(Some(Destination::S3));
        app.doc.as_mut().unwrap().before.upload = None;
        app.form = None;
    });
    for text in [PASSWORD_WARNING, CREDENTIAL_WARNING, QUERY_WARNING] {
        assert!(has(&mut ui, text), "{text}");
    }
    assert!(!has(&mut ui, "SECRET1"));
}

/// The old file changes when the new one already has its name.
#[gpui_kit::test]
fn a_changed_file_that_was_put_back_is_asked_about_again(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    let old = write(&folder.0, "old.exe", b"old");
    asked_about(&mut ui, &old);
    let path = old.clone();
    world.set(|parts| {
        let cause = Box::new(Error::OutputChanged { path: path.clone() });
        parts.error = Some(Error::Restored { path, cause });
    });
    ui.click("replace-confirm");
    ui.settle();
    assert!(ui.there("replace-changed") && !ui.there("save-error"));
    assert_eq!(ui.words("replace-path"), old.display().to_string());
}

#[gpui_kit::test]
fn save_needs_acknowledgements(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.notes(vec![
        note("info", Severity::Info, "Nothing to tick."),
        note("one", Severity::Acknowledge, "First."),
        note("two", Severity::Acknowledge, "Second."),
    ]);
    ui.click("save");
    let checkboxes = ui.frame(|window, _| {
        let elements = window.elements();
        let boxes = elements.iter().filter(|e| e.checked().is_some());
        let label = |e: &gpui_kit::base::test_support::ElementSnapshot| {
            e.label().unwrap_or_default().to_owned()
        };
        boxes.map(label).filter(|l| l.ends_with('.')).count()
    });
    assert_eq!(checkboxes, 2);
    assert!(ui.disabled("save-confirm"));
    assert!(ui.shows("Tick the notes that need your confirmation."));
    ui.click("ack:one");
    assert_eq!(ui.checked("ack:one"), Some(true));
    assert!(ui.disabled("save-confirm"));
    ui.click("ack:two");
    assert!(!ui.disabled("save-confirm"));
    ui.click("ack:one");
    assert!(ui.disabled("save-confirm"));

    // Nor without the window.
    ui.app.update(ui.cx, |app, cx| app.choose_destination(cx));
    assert!(!ui.cx.did_prompt_for_new_path());
}

#[gpui_kit::test]
fn block_note_disables_save(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    assert!(!ui.disabled("save"));
    ui.notes(vec![note("a", Severity::Block, "It carries WinPmem.")]);
    assert!(ui.disabled("save"));
    assert!(ui.shows("It carries WinPmem."));
    assert!(ui.shows("This collector can't be saved. The reason is above the settings."));
    ui.state(|app| app.review());
    assert!(!ui.there("dialog"));
}

#[gpui_kit::test]
fn too_large_lists_biggest_definitions(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    world.set(|parts| parts.room = 4096);
    let mut ui = Ui::with_open(cx, &world, &folder);
    assert!(ui.disabled("save"));
    let largest = ui.app.read_with(ui.cx, |app, _| {
        let usage = app.space.usage.as_ref().unwrap();
        assert_eq!(usage.capacity, 4096);
        assert!(usage.used > 4096);
        assert!(usage.largest.is_sorted_by(|a, b| a.1 >= b.1));
        usage.largest.clone()
    });
    assert!(largest.iter().any(|(n, _)| n == "Windows.Triage.Targets"));
    assert!(ui.words("too-large").contains("4,096 bytes"));
    let first = ui.words("largest");
    assert!(first.contains(&largest[0].0), "{first}");
    assert!(first.contains(&largest[1].0), "{first}");
}

#[gpui_kit::test]
fn password_absent_from_dialog(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.state(|app| {
        app.set_protection(ProtectionKind::Password);
        app.set_password(SECRET.into());
        app.form = None;
    });
    ui.settle();
    ui.click("save");
    assert!(ui.shows("Zip password: set"));
    assert!(!ui.everything().contains(SECRET));

    world.set(|parts| parts.error = Some(Error::ShowConfigFailed(1)));
    ui.click("save-confirm");
    let path = folder.path("new.exe");
    ui.cx.simulate_new_path_selection(|_| Some(path.clone()));
    ui.settle();
    assert!(ui.there("save-error"));
    assert!(!ui.everything().contains(SECRET));
    ui.click("dialog-close");

    ui.save_as(&path);
    assert!(ui.there("saved-path"));
    assert!(!ui.everything().contains(SECRET));
}

/// The dialog says where the results go, changed or not, but never with which credentials.
#[gpui_kit::test]
fn destination_in_save_dialog(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.click("save");
    assert_eq!(ui.words("review-destination"), "Local zip");
    ui.click("save-cancel");
    ui.state(|app| {
        app.set_destination(Some(Destination::WebDav));
        app.set_upload_arg("url", "https://dav.example.com/in");
        app.set_upload_arg("basic_auth_password", SECRET);
    });
    ui.settle();
    ui.click("save");
    assert_eq!(ui.words("review-destination"), "WebDAV");
    assert!(ui.shows("Upload destination: Local zip to WebDAV"));
    assert!(ui.shows("Upload: URL: set to https://dav.example.com/in"));
    assert!(ui.shows("Upload: Password: set"));
    assert!(!ui.everything().contains(SECRET));
}

#[gpui_kit::test]
fn open_with_unsaved_changes_asks(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    let other = folder.path("other.exe");
    fs::copy(folder.path("collector.exe"), &other).unwrap();
    ui.edit_temp("E:\\Temp");

    ui.click("open");
    ui.cx
        .simulate_path_prompt_response(|_| Some(vec![other.clone()]));
    ui.settle();
    assert!(ui.there("unsaved-discard"));
    ui.click("unsaved-cancel");
    assert!(!ui.there("dialog"));
    assert_eq!(ui.settings().temp_folder, "E:\\Temp");
    assert_eq!(ui.file(), Some(folder.path("collector.exe")));

    ui.open(other.clone());
    ui.click("unsaved-discard");
    ui.settle();
    assert!(!ui.there("dialog"));
    assert_eq!(ui.settings().temp_folder, "");
    assert_eq!(ui.file(), Some(other));

    // Without changes there is nothing to ask.
    ui.open(folder.path("collector.exe"));
    assert_eq!(ui.file(), Some(folder.path("collector.exe")));
}

#[gpui_kit::test]
fn discarded_changes_survive_a_file_that_does_not_open(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.edit_temp("E:\\Temp");
    ui.open(folder.path("missing.exe"));
    ui.click("unsaved-discard");
    ui.settle();
    assert_eq!(ui.settings().temp_folder, "E:\\Temp");
    assert!(ui.unsaved());
}

#[gpui_kit::test]
fn closing_with_unsaved_changes_asks(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    assert!(ui.close(), "asked although nothing changed");
    ui.edit_temp("E:\\Temp");
    assert!(!ui.close());
    assert!(ui.there("unsaved-discard"));
    ui.click("unsaved-cancel");
    assert_eq!(ui.settings().temp_folder, "E:\\Temp");

    assert!(!ui.close());
    let window = ui.window;
    // The window is gone afterwards, so this can't use `click`, which looks at it again.
    ui.cx
        .update_window(window, |_, window, cx| {
            window.render_frame(cx);
            window.click("unsaved-discard", cx);
        })
        .unwrap();
    ui.cx.run_until_parked();
    assert!(ui.cx.update_window(window, |_, _, _| ()).is_err());
}

#[gpui_kit::test]
fn base_missing_shows_setup(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Nothing), Folder::new());
    let mut ui = Ui::started(cx, &world);
    assert!(ui.there("download") && ui.there("import"));
    let all = ui.everything();
    assert!(all.contains("v0.77.6"));
    assert!(all.contains("Velociraptor's releases on GitHub"));

    // It is no obstacle to looking at a collector.
    ui.click("base-back");
    assert!(ui.there("open") && !ui.there("download"));
    ui.open(folder.path("collector.exe"));
    assert!(ui.there("drive-C"));
    assert!(ui.disabled("save"));
    ui.click("base-setup");
    assert!(ui.there("download") && ui.there("import"));
    ui.click("base-back");
    assert!(ui.there("drive-C"));
    assert_eq!(world.set(|parts| parts.downloads), 0);
}

/// The smallest window that the app allows, with a long reason on top.
#[gpui_kit::test]
fn the_way_out_of_the_setup_is_in_view_in_a_small_window(cx: &mut TestAppContext) {
    let world = World::with(Stored::Tampered);
    let mut ui = Ui::showing(cx, 600., AppState::new(Arc::new(world.clone())));
    ui.app.update(ui.cx, |app, cx| app.check_base(cx));
    ui.settle();
    for id in ["base-back", "base-check"] {
        let bottom = ui.frame(|window, _| window.find(id).bounds().bottom());
        assert!(bottom <= px(600.), "{id} ends at {bottom:?}");
    }
    assert!(ui.there("base-reason"));
    ui.click("base-back");
    assert!(ui.there("open"));
}

/// With room to spare they follow the text, and don't move to the bottom of the window.
#[gpui_kit::test]
fn the_buttons_of_the_setup_stay_with_its_text(cx: &mut TestAppContext) {
    let world = World::with(Stored::Nothing);
    let mut ui = Ui::showing(cx, 1200., AppState::new(Arc::new(world.clone())));
    ui.app.update(ui.cx, |app, cx| app.check_base(cx));
    ui.settle();
    let bottom = ui.frame(|window, _| window.find("base-back").bounds().bottom());
    assert!(bottom < px(800.), "{bottom:?}");
}

#[gpui_kit::test]
fn a_present_base_is_not_asked_for(cx: &mut TestAppContext) {
    let mut ui = Ui::started(cx, &World::with(Stored::Good));
    assert!(ui.there("open") && !ui.there("download") && !ui.there("base-setup"));
}

#[gpui_kit::test]
fn a_download_shows_its_progress_and_ends_the_setup(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Nothing), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.click("base-setup");
    let gate = world.hold();
    ui.click("download");
    ui.settle();
    assert!(ui.shows("7.3 of 29.0 MB"));
    assert!(ui.disabled("download") && ui.disabled("import"));
    // The collector can be viewed meanwhile.
    ui.click("base-back");
    assert!(ui.there("drive-C"));
    assert!(ui.shows("Downloading Velociraptor v0.77.6… 25%"));
    ui.app.update(ui.cx, |app, cx| app.download_base(cx));
    ui.click("base-setup");
    ui.finish(&gate);
    ui.settle();
    assert!(!ui.there("download"));
    assert!(ui.there("drive-C") && !ui.disabled("save"));
    assert_eq!(world.set(|parts| parts.downloads), 1);
}

#[gpui_kit::test]
fn a_download_can_be_cancelled(cx: &mut TestAppContext) {
    let world = World::with(Stored::Nothing);
    let mut ui = Ui::started(cx, &world);
    let gate = world.hold();
    ui.click("download");
    ui.click("download-cancel");
    // Without waiting for the connection.
    assert!(!ui.there("download-cancel") && !ui.there("base-progress"));
    assert!(!ui.disabled("download") && !ui.disabled("import"));
    ui.finish(&gate);
    ui.settle();
    assert!(!ui.there("download-cancel") && !ui.disabled("download"));
    // The user knows why.
    assert!(!ui.there("base-error"));
    assert!(
        ui.app
            .read_with(ui.cx, |app, _| app.base.status == Status::Missing(None))
    );

    ui.click("download");
    ui.settle();
    assert!(
        ui.app
            .read_with(ui.cx, |app, _| app.base.status == Status::Ready)
    );
}

/// The check that a download takes the place of is made up for if the download is cancelled.
#[gpui_kit::test]
fn a_cancelled_download_leaves_no_check_undone(cx: &mut TestAppContext) {
    let world = World::with(Stored::Nothing);
    let mut ui = Ui::started(cx, &world);
    let check = world.hold_check();
    ui.app.update(ui.cx, |app, cx| app.check_base(cx));
    ui.settle();
    world.hold();
    ui.click("download");
    world.set(|parts| parts.stored = Stored::Good);
    ui.click("download-cancel");
    ui.settle();
    assert!(
        ui.app
            .read_with(ui.cx, |app, _| app.base.status == Status::Ready)
    );
    drop(check);
}

#[gpui_kit::test]
fn a_failed_download_is_explained(cx: &mut TestAppContext) {
    let world = World::with(Stored::Nothing);
    let mut ui = Ui::started(cx, &world);
    for (error, words) in [
        (Error::DownloadStatus(407), "proxy"),
        (Error::DownloadStatus(403), "refused"),
        (Error::DownloadStatus(404), "not found"),
        (Error::DownloadStatus(503), "later"),
        (Error::DownloadStatus(418), "HTTP status 418"),
        (Error::Download("the connection timed out"), "timed out"),
    ] {
        world.set(|parts| parts.error = Some(error));
        ui.click("download");
        ui.settle();
        let shown = ui.words("base-error");
        assert!(shown.contains(words), "{shown}");
        assert!(!ui.disabled("download") && !ui.disabled("import"));
    }
}

#[gpui_kit::test]
fn a_base_can_be_imported(cx: &mut TestAppContext) {
    let world = World::with(Stored::Nothing);
    let mut ui = Ui::started(cx, &world);
    let import = |ui: &mut Ui| {
        ui.click("import");
        ui.cx
            .simulate_path_prompt_response(|_| Some(vec!["velociraptor.exe.gz".into()]));
        ui.settle();
    };
    world.set(|parts| parts.error = Some(Error::NotOfficialBase));
    import(&mut ui);
    #[cfg(windows)]
    let text = "This isn't the official Velociraptor 0.77.6 Windows amd64 exe.";
    #[cfg(not(windows))]
    let text = "This isn't one of the two official Velociraptor 0.77.6 files that are needed.";
    assert_eq!(ui.words("base-error"), text);
    import(&mut ui);
    assert!(ui.there("open") && !ui.there("import"));
    assert_eq!(world.set(|parts| parts.imports.len()), 2);
    assert_eq!(world.set(|parts| parts.downloads), 0);
}

#[gpui_kit::test]
fn an_import_says_which_file_is_still_missing(cx: &mut TestAppContext) {
    let world = World::with(Stored::Nothing);
    let mut ui = Ui::started(cx, &world);
    let import = |ui: &mut Ui| {
        ui.click("import");
        ui.cx
            .simulate_path_prompt_response(|_| Some(vec!["velociraptor.gz".into()]));
        ui.settle();
    };
    world.set(|parts| parts.still_missing = vec!["other.gz"]);
    import(&mut ui);
    assert_eq!(ui.words("base-note"), "Stored. Still missing: other.gz.");
    assert!(!ui.there("base-error") && !ui.disabled("import") && !ui.disabled("download"));
    assert!(
        ui.app
            .read_with(ui.cx, |app, _| app.base.status == Status::Missing(None))
    );
    // It goes away once it no longer holds.
    world.set(|parts| parts.error = Some(Error::NotOfficialBase));
    import(&mut ui);
    assert!(ui.there("base-error") && !ui.there("base-note"));
    import(&mut ui);
    assert!(ui.there("open") && !ui.there("base-note"));
}

#[gpui_kit::test]
fn success_shows_path_and_hash(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.edit_temp("E:\\Temp");
    let path = folder.path("new.exe");
    ui.save_as(&path);

    assert_eq!(ui.words("saved-path"), path.display().to_string());
    let hash = ui.words("saved-hash");
    assert!(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
    ui.click("saved-copy");
    let copied = ui.cx.read_from_clipboard().and_then(|item| item.text());
    assert_eq!(copied, Some(hash));
    assert!(ui.shows(
        "Test this collector before you rely on it. Don't run it on this computer unless you \
         want to collect from it."
    ));
    assert!(ui.there("saved-show"));
    let elements = ui.frame(|window, _| {
        let labels = window.elements();
        let labels = labels.iter().filter_map(|e| e.label().map(str::to_owned));
        labels.collect::<Vec<_>>()
    });
    assert!(!elements.iter().any(|label| label.starts_with("Run")));

    let written = CollectorConfig::parse(&read_block(&fs::read(&path).unwrap()).unwrap()).unwrap();
    let settings = ui.settings();
    assert!(Settings::read(&written, Catalog::builtin()) == settings);

    // It counts as saved until the next edit.
    ui.click("dialog-close");
    assert!(!ui.there("dialog"));
    assert!(!ui.unsaved() && ui.close());
    assert!(ui.words("footer-status").starts_with("1 change, saved · "));
    ui.edit_temp("");
    assert!(
        ui.unsaved() && !ui.close(),
        "the saved one has a temp folder"
    );
    ui.click("unsaved-cancel");
    ui.edit_temp("E:\\Temp");
    assert!(!ui.unsaved());
}

#[gpui_kit::test]
fn a_replaced_file_that_is_still_there_is_named(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.state(|app| {
        app.dialog = Some(Dialog::Saved(Saved {
            path: "D:\\new.exe".into(),
            sha256: "ab".repeat(32),
            used: 1,
            capacity: 2,
            undeleted_previous: Some("D:\\old.previous".into()),
        }));
    });
    assert!(ui.words("saved-previous").contains("D:\\old.previous"));
}

/// Goes through the Windows dialog with this file, which must exist, and ends at the question.
fn asked_about(ui: &mut Ui, path: &Path) {
    ui.save_as(path);
    assert_eq!(ui.words("replace-path"), path.display().to_string());
}

#[gpui_kit::test]
fn an_existing_file_is_replaced_only_after_the_apps_own_question(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.edit_temp("E:\\Temp");
    let old = write(&folder.0, "old.exe", &[7; 1234]);
    asked_about(&mut ui, &old);
    let facts = ui.words("replace-facts");
    assert!(facts.starts_with("1,234 bytes, changed 20"), "{facts}");
    assert_eq!(
        world.set(|parts| parts.saves.len()),
        0,
        "saved before asking"
    );
    // Pressing Enter without looking replaces nothing.
    ui.frame(|window, _| assert_eq!(window.find("replace-other").focused(), Some(true)));
    ui.frame(|window, cx| window.press("enter", cx));
    ui.settle();
    assert_eq!(fs::read(&old).unwrap(), [7; 1234]);
    assert!(ui.cx.did_prompt_for_new_path(), "Enter means another name");
    ui.cx.simulate_new_path_selection(|_| None);
    ui.settle();
    ui.click("save-cancel");

    asked_about(&mut ui, &old);
    ui.click("replace-confirm");
    ui.settle();
    assert_eq!(ui.words("saved-path"), old.display().to_string());
    assert!(fs::read(&old).unwrap() != [7; 1234]);
    ui.click("dialog-close");

    // The answer was for that one attempt.
    asked_about(&mut ui, &old);
    let saves = world.set(|parts| parts.saves.clone());
    assert!(
        matches!(&saves[..], [(path, IfExists::Replace(file))] if *path == old && file.size == 1234),
        "{saves:?}"
    );
}

/// Windows found the name unused, so it asked nothing.
#[gpui_kit::test]
fn a_file_created_right_after_the_windows_dialog_is_not_replaced(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    let path = folder.path("new.exe");
    ui.click("save");
    ui.click("save-confirm");
    ui.cx.simulate_new_path_selection(|_| Some(path.clone()));
    // Nothing has run since the answer.
    fs::write(&path, "theirs").unwrap();
    ui.settle();
    assert_eq!(fs::read(&path).unwrap(), b"theirs");
    assert!(ui.there("replace-confirm"));
    assert_eq!(world.set(|parts| parts.saves.len()), 0);
}

#[gpui_kit::test]
fn a_file_that_appears_during_the_save_is_asked_about(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.edit_temp("E:\\Temp");
    ui.notes(vec![note("one", Severity::Acknowledge, "First.")]);
    ui.state(|app| app.acknowledge("one", true));
    let gate = world.hold();
    let late = folder.path("late.exe");
    ui.save_as(&late);
    fs::write(&late, "late").unwrap();
    ui.finish(&gate);
    ui.settle();
    assert_eq!(fs::read(&late).unwrap(), b"late");
    assert_eq!(ui.words("replace-path"), late.display().to_string());
    assert!(ui.unsaved());

    ui.click("replace-confirm");
    ui.settle();
    assert!(ui.there("saved-path") && !ui.unsaved());
    let saves = world.set(|parts| parts.saves.clone());
    assert!(
        matches!(
            &saves[..],
            [(first, IfExists::Refuse), (second, IfExists::Replace(file))]
                if *first == late && *second == late && file.size == 4
        ),
        "{saves:?}"
    );
}

#[gpui_kit::test]
fn a_file_that_changes_during_the_save_is_asked_about_again(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    let old = write(&folder.0, "old.exe", b"old");
    asked_about(&mut ui, &old);
    let gate = world.hold();
    ui.click("replace-confirm");
    ui.settle();
    assert_eq!(
        world.set(|parts| parts.saves.len()),
        1,
        "the save has begun"
    );
    fs::write(&old, "newer").unwrap();
    ui.finish(&gate);
    ui.settle();
    assert_eq!(fs::read(&old).unwrap(), b"newer");
    assert!(ui.there("replace-changed"));
    assert!(ui.words("replace-facts").starts_with("5 bytes, "));
    assert_eq!(folder.names(), ["collector.exe", "old.exe"]);

    ui.click("replace-confirm");
    ui.settle();
    assert!(ui.there("saved-path"));
}

#[gpui_kit::test]
fn a_file_that_changed_since_the_question_is_asked_about_again(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    let old = write(&folder.0, "old.exe", b"old");
    asked_about(&mut ui, &old);
    assert!(!ui.there("replace-changed"));
    fs::write(&old, "newer").unwrap();
    ui.click("replace-confirm");
    ui.settle();
    assert!(ui.words("replace-facts").starts_with("5 bytes, "));
    assert!(ui.there("replace-changed"));

    // The same size, but another time.
    let file = fs::File::options().write(true).open(&old).unwrap();
    let hour_ago = std::time::SystemTime::now() - Duration::from_secs(3600);
    file.set_modified(hour_ago).unwrap();
    drop(file);
    ui.click("replace-confirm");
    ui.settle();
    assert!(ui.there("replace-confirm"));
    assert_eq!(fs::read(&old).unwrap(), b"newer");
    assert_eq!(world.set(|parts| parts.saves.len()), 0);

    // Without the file there is nothing to replace, and nothing that may be replaced.
    fs::remove_file(&old).unwrap();
    ui.click("replace-confirm");
    ui.settle();
    assert!(ui.there("saved-path"));
    assert_eq!(
        world.set(|parts| parts.saves.clone()),
        [(old, IfExists::Refuse)]
    );
}

#[gpui_kit::test]
fn another_name_can_be_chosen_instead_of_replacing(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.edit_temp("E:\\Temp");
    ui.notes(vec![note("one", Severity::Acknowledge, "First.")]);
    ui.state(|app| app.acknowledge("one", true));
    // Windows asked about `old`, and the app adds `.exe`.
    let old = write(&folder.0, "old.exe", b"old");
    ui.save_as(&folder.path("old"));
    assert_eq!(ui.words("replace-path"), old.display().to_string());

    // Escape goes back to the overview.
    ui.frame(|window, cx| window.press("escape", cx));
    assert_eq!(ui.checked("ack:one"), Some(true));
    assert!(!ui.disabled("save-confirm"));
    ui.click("save-cancel");

    ui.save_as(&old);
    ui.click("replace-other");
    let new = folder.path("new.exe");
    ui.cx.simulate_new_path_selection(|_| Some(new.clone()));
    ui.settle();
    assert_eq!(ui.words("saved-path"), new.display().to_string());
    assert_eq!(ui.settings().temp_folder, "E:\\Temp");
    assert_eq!(fs::read(&old).unwrap(), b"old");
    assert_eq!(
        world.set(|parts| parts.saves.clone()),
        [(new, IfExists::Refuse)]
    );
}

#[gpui_kit::test]
fn an_old_check_does_not_undo_an_import(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Tampered), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.click("base-setup");
    let old = world.hold_check();
    ui.click("base-check");
    ui.click("import");
    ui.cx
        .simulate_path_prompt_response(|_| Some(vec!["velociraptor.exe".into()]));
    ui.settle();
    assert!(!ui.disabled("save"));
    let usage = ui.words("footer-status");
    ui.finish(&old);
    ui.settle();
    assert!(!ui.there("download") && !ui.disabled("save"));
    assert_eq!(ui.words("footer-status"), usage);
}

/// What a check would have found counts again if the import that replaced it fails.
#[gpui_kit::test]
fn a_failed_import_checks_again_if_it_interrupted_a_check(cx: &mut TestAppContext) {
    let world = World::with(Stored::Tampered);
    let mut ui = Ui::started(cx, &world);
    world.set(|parts| parts.stored = Stored::Good);
    let _never = world.hold_check();
    ui.click("base-check");
    world.set(|parts| parts.error = Some(Error::NotOfficialBase));
    ui.click("import");
    ui.cx
        .simulate_path_prompt_response(|_| Some(vec!["other.exe".into()]));
    ui.settle();
    assert!(
        ui.app
            .read_with(ui.cx, |app, _| app.base.status == Status::Ready)
    );
}

#[gpui_kit::test]
fn the_latest_check_counts(cx: &mut TestAppContext) {
    let world = World::with(Stored::Tampered);
    let mut ui = Ui::started(cx, &world);
    let old = world.hold_check();
    ui.click("base-check");
    world.set(|parts| parts.stored = Stored::Good);
    ui.click("base-check");
    ui.settle();
    assert!(ui.there("open") && !ui.there("download"));
    ui.finish(&old);
    ui.settle();
    assert!(ui.there("open") && !ui.there("download"));
}

/// The base was found damaged while an older check that had found it good was still under way.
#[gpui_kit::test]
fn an_old_check_does_not_hide_later_damage(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    let old = world.hold_check();
    ui.app.update(ui.cx, |app, cx| app.check_base(cx));
    ui.settle();
    world.set(|parts| {
        parts.stored = Stored::Tampered;
        parts.error = Some(Error::BaseTampered);
    });
    ui.save_as(&folder.path("new.exe"));
    assert_eq!(ui.words("base-reason"), TAMPERED);
    ui.finish(&old);
    ui.settle();
    assert_eq!(ui.words("base-reason"), TAMPERED);
}

#[gpui_kit::test]
fn the_opened_collector_is_not_replaced(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let source = folder.path("collector.exe");
    let before = fs::read(&source).unwrap();
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.save_as(&source);
    assert_eq!(
        ui.words("save-error"),
        "The new collector can't replace the one that was opened. Choose another name."
    );
    assert!(fs::read(&source).unwrap() == before);
    assert_eq!(folder.names(), ["collector.exe"]);
}

#[gpui_kit::test]
fn a_failed_save_keeps_the_edits_and_says_everything(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.edit_temp("E:\\Temp");
    let path = folder.path("new.exe");
    let mismatch = || Box::new(Error::Mismatch("the parameter Foo differs".into()));
    let errors: [fn(PathBuf, Box<Error>) -> Error; 4] = [
        |path, cause| Error::Unconfirmed { path, cause },
        |path, cause| Error::Restored { path, cause },
        |path, cause| Error::Leftover { path, cause },
        |path, cause| Error::NotRestored {
            previous: path.with_extension("previous"),
            path,
            cause,
        },
    ];
    for error in errors {
        let whole = error(path.clone(), mismatch()).to_string();
        assert!(whole.contains("the parameter Foo differs"));
        world.set(|parts| parts.error = Some(error(path.clone(), mismatch())));
        ui.save_as(&path);
        assert_eq!(ui.words("save-error"), whole);
        ui.click("dialog-close");
        assert_eq!(ui.settings().temp_folder, "E:\\Temp");
        assert!(ui.unsaved() && !ui.disabled("save"));
    }
    ui.save_as(&path);
    assert!(ui.there("saved-path"));
}

#[gpui_kit::test]
fn a_tampered_base_returns_to_the_setup(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.edit_temp("E:\\Temp");
    world.set(|parts| {
        parts.stored = Stored::Tampered;
        parts.error = Some(Error::BaseTampered);
    });
    let path = folder.path("new.exe");
    ui.save_as(&path);
    assert!(!ui.there("dialog"));
    assert!(ui.there("download"));
    assert_eq!(ui.words("base-reason"), TAMPERED);
    ui.click("base-back");
    assert_eq!(ui.settings().temp_folder, "E:\\Temp");
    assert!(ui.unsaved() && ui.disabled("save"));

    // The same if the failure only shows itself wrapped in another.
    world.set(|parts| parts.stored = Stored::Good);
    ui.click("base-setup");
    ui.click("download");
    ui.settle();
    world.set(|parts| {
        parts.stored = Stored::Tampered;
        parts.error = Some(Error::Leftover {
            path: path.clone(),
            cause: Box::new(Error::BaseTampered),
        });
    });
    ui.save_as(&path);
    assert!(ui.words("save-error").contains("delete it yourself"));
    ui.click("dialog-close");
    assert_eq!(ui.words("base-reason"), TAMPERED);
}

#[gpui_kit::test]
fn a_tampered_base_is_noticed_at_the_start(cx: &mut TestAppContext) {
    let world = World::with(Stored::Tampered);
    let mut ui = Ui::started(cx, &world);
    assert!(ui.there("download"));
    assert_eq!(ui.words("base-reason"), TAMPERED);

    // The user may have put the right file back.
    world.set(|parts| parts.stored = Stored::Good);
    ui.click("base-check");
    ui.settle();
    assert!(ui.there("open") && !ui.there("download"));
}

#[gpui_kit::test]
fn nothing_interferes_with_a_running_save(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    let gate = world.hold();
    let path = folder.path("new.exe");
    ui.save_as(&path);
    assert!(ui.there("saving"));
    ui.open(folder.path("other.exe"));
    assert!(!ui.is_loading() && ui.there("saving"));
    assert!(!ui.close() && ui.there("saving"));
    ui.app.update(ui.cx, |app, cx| {
        app.close_dialog();
        app.review();
        app.choose_destination(cx);
    });
    assert!(ui.there("saving"));
    assert!(!ui.cx.did_prompt_for_new_path());
    ui.finish(&gate);
    ui.settle();
    assert_eq!(ui.words("saved-path"), path.display().to_string());
    assert_eq!(world.set(|parts| parts.saves.len()), 1);
}

#[gpui_kit::test]
fn nothing_changes_while_windows_asks_for_the_name(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    ui.click("save");
    ui.click("save-confirm");
    ui.open(folder.path("other.exe"));
    assert!(!ui.is_loading());
    ui.app.update(ui.cx, |app, cx| {
        app.close_dialog();
        app.choose_destination(cx);
    });
    assert!(!ui.close());
    ui.cx.simulate_new_path_selection(|folder_offered| {
        assert_eq!(folder_offered, folder.0.path());
        None
    });
    assert!(!ui.cx.did_prompt_for_new_path(), "asked twice");
    // Back where the user was.
    assert!(ui.there("save-confirm") && !ui.disabled("save-confirm"));
    assert_eq!(world.set(|parts| parts.saves.len()), 0);
    assert_eq!(folder.names(), ["collector.exe"]);
}

#[gpui_kit::test]
fn the_latest_measurement_counts(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let mut ui = Ui::with_open(cx, &world, &folder);
    let used = |ui: &mut Ui| {
        let app = ui.app.clone();
        app.read_with(ui.cx, |app, _| app.space.usage.as_ref().unwrap().used)
    };
    let before = used(&mut ui);
    let slow = PendingRead::default();
    world.set(|parts| parts.slow_estimates.push(slow.clone()));
    ui.edit_temp("E:\\A rather long name for a temporary folder, which takes up space");
    ui.click("save");
    assert!(ui.disabled("save-confirm"), "the size is not known yet");
    assert!(ui.shows("Measuring the settings…"));
    ui.click("save-cancel");
    ui.edit_temp("");
    assert_eq!(used(&mut ui), before);
    ui.finish(&slow);
    ui.settle();
    assert_eq!(used(&mut ui), before);

    // Typing measures once, not for every character.
    let count = world.set(|parts| parts.estimates);
    ui.type_into("temp", "E:\\T");
    ui.frame(|window, cx| window.input("emp", cx));
    ui.settle();
    assert_eq!(world.set(|parts| parts.estimates), count + 1);
}

#[gpui_kit::test]
fn a_collector_that_can_only_be_viewed_is_not_saved(cx: &mut TestAppContext) {
    let (world, folder) = (World::with(Stored::Good), Folder::new());
    let exe = fake_collector(AMD64, Some((0, 78, 0)), &sample().to_bytes());
    let newer = write(&folder.0, "newer.exe", &exe);
    let mut ui = Ui::started(cx, &world);
    ui.open(newer);
    assert!(ui.disabled("save"));
    assert!(ui.shows("View only"));
    let why = "This collector uses Velociraptor 0.78.0, which is newer than 0.77.6. You can view \
               it but not save it, because that would be a downgrade.";
    assert!(ui.shows(why));
    ui.state(|app| app.review());
    assert!(!ui.there("dialog"));
}

/// The whole way with the official exe, which only prints settings. The new collector is never run.
#[gpui_kit::test]
#[ignore = "needs VELOREPACK_BASE_EXE and VELOREPACK_SAMPLE"]
fn a_real_save_reads_back_as_intended(cx: &mut TestAppContext) {
    let file = |name| PathBuf::from(std::env::var_os(name).expect(name));
    let (exe, source) = (file("VELOREPACK_BASE_EXE"), file("VELOREPACK_SAMPLE"));
    let folder = tempfile::tempdir().unwrap();
    let store = || BaseStore::at(folder.path().join("base"));
    let app = AppState::new(Arc::new(Official::new(Some(store()))));
    let mut ui = Ui::showing(cx, 760., app);
    ui.app.update(ui.cx, |app, cx| app.check_base(cx));
    ui.settle();
    ui.click("import");
    ui.cx.simulate_path_prompt_response(|_| Some(vec![exe]));
    ui.settle();
    if !cfg!(windows) {
        let reader = file("VELOREPACK_READER");
        ui.click("import");
        ui.cx.simulate_path_prompt_response(|_| Some(vec![reader]));
        ui.settle();
    }
    ui.open(source);
    ui.state(|app| {
        app.set_temp_folder("E:\\Temp".into());
        app.set_protection(ProtectionKind::Password);
        app.set_password("p\"w, ü ".into());
        app.set_drive("E:", true);
        app.add_extra_path();
        app.set_extra_path(0, "D:\\Shares\\Finance\\**".into());
        app.form = None;
    });
    ui.settle();
    let settings = ui.settings();
    let path = folder.path().join("new.exe");
    ui.save_as(&path);
    assert_eq!(ui.words("saved-path"), path.display().to_string());
    let hash = ui.words("saved-hash");

    let base = store().ready().unwrap().unwrap();
    let printed = base.show_config(&path).unwrap();
    let Ok(readback) = CollectorConfig::parse(&printed) else {
        panic!("the settings that were read back can't be parsed");
    };
    assert!(Settings::read(&readback, Catalog::builtin()) == settings);
    println!("saved and read back, SHA-256 {hash}");
}
