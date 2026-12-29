//! The window, driven without a screen.

mod detail;
mod saving;
mod upload;

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use std::time::Duration;

use gpui_kit::base::Root;
use gpui_kit::base::test_support::texts;
use gpui_kit::test::{TestAppContextExt, TestQueryExt, TestWindowExt};
use gpui_kit::{
    AnyWindowHandle, App, AppContext as _, ElementId, Entity, ExternalPaths, FileDropEvent,
    InputEvent as _, Role, TestAppContext, Window, point, px, size,
};
use velorepack_core::Error;
use velorepack_core::catalog::Catalog;
use velorepack_core::settings::{FilePolicy, IisState, Protection, Settings};
use velorepack_core::test_support::{
    AMD64, EC_CERTIFICATE, RSA_CERTIFICATE, fake_collector, sample,
};
use velorepack_core::upgrade::{Opened, open_bytes};

use super::{guard_closing, menu};
use crate::state::{AppState, ProtectionKind, Screen};

const PASSWORD_WARNING: &str = "Anyone holding this collector can recover this password.";
const TEMP_WARNING: &str = "This folder must already exist on the target, on an NTFS drive, with \
                            free space for the target's RAM. Otherwise Velociraptor uses the \
                            system temp folder.";

/// Something that takes as long as a test wants, such as reading a collector.
#[derive(Clone, Default)]
struct PendingRead(Arc<Mutex<ReadState>>);

#[derive(Default)]
struct ReadState {
    released: bool,
    done: bool,
    waker: Option<Waker>,
}

impl PendingRead {
    /// Waits until the test calls `release`.
    async fn released(&self) {
        std::future::poll_fn(|cx| {
            let mut state = self.0.lock().unwrap();
            if state.released {
                return Poll::Ready(());
            }
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await;
        self.0.lock().unwrap().done = true;
    }

    async fn result(self) -> Result<Opened, Error> {
        self.released().await;
        let exe = fake_collector(AMD64, Some((0, 74, 5)), &sample().to_bytes());
        open_bytes(&exe, Catalog::builtin())
    }

    fn release(&self) {
        let mut state = self.0.lock().unwrap();
        state.released = true;
        if let Some(waker) = state.waker.take() {
            drop(state);
            waker.wake();
        }
    }

    fn done(&self) -> bool {
        self.0.lock().unwrap().done
    }
}

struct Ui<'a> {
    window: AnyWindowHandle,
    app: Entity<AppState>,
    cx: &'a mut TestAppContext,
}

impl<'a> Ui<'a> {
    fn new(cx: &'a mut TestAppContext) -> Self {
        Self::of_height(cx, 760.)
    }

    fn of_height(cx: &'a mut TestAppContext, height: f32) -> Self {
        Self::showing(cx, height, AppState::default())
    }

    fn showing(cx: &'a mut TestAppContext, height: f32, state: AppState) -> Self {
        cx.update(gpui_kit::init);
        let mut app = None;
        let window = cx.open_window(size(px(1100.), px(height)), |window, cx| {
            let view = cx.new(|_| state);
            guard_closing(&view, window, cx);
            menu::install(&view, window, cx);
            app = Some(view.clone());
            Root::new(view, window, cx)
        });
        let mut ui = Self {
            window: window.into(),
            app: app.unwrap(),
            cx,
        };
        // Fields only notice that they lose the focus in an active window.
        ui.frame(|window, _| window.activate_window());
        ui
    }

    /// With a collector of this version open.
    fn with_version(cx: &'a mut TestAppContext, version: (u16, u16, u16)) -> Self {
        let mut ui = Self::new(cx);
        let exe = fake_collector(AMD64, Some(version), &sample().to_bytes());
        ui.state(|app| {
            app.open_result("collector.exe".into(), open_bytes(&exe, Catalog::builtin()));
        });
        ui
    }

    fn with_sample(cx: &'a mut TestAppContext) -> Self {
        Self::with_version(cx, (0, 74, 5))
    }

    fn state<R>(&mut self, change: impl FnOnce(&mut AppState) -> R) -> R {
        let result = self.app.update(self.cx, |app, cx| {
            cx.notify();
            change(app)
        });
        self.frame(|_, _| ());
        result
    }

    /// Looks at, or acts on, the window as it is now.
    fn frame<R>(&mut self, f: impl FnOnce(&mut Window, &mut App) -> R) -> R {
        self.cx.run_until_parked();
        let result = self
            .cx
            .update_window(self.window, |_, window, cx| {
                window.render_frame(cx);
                f(window, cx)
            })
            .unwrap();
        self.cx.run_until_parked();
        result
    }

    /// Starts loading a collector that is not read before the test says so.
    fn start_loading(&mut self, name: &'static str) -> PendingRead {
        let read = PendingRead::default();
        let load = read.clone().result();
        self.app
            .update(self.cx, |app, cx| app.load(name.into(), load, cx));
        self.frame(|_, _| ());
        assert!(self.is_loading());
        read
    }

    /// Lets the read finish, and everything that follows from it.
    fn finish(&mut self, read: &PendingRead) {
        read.release();
        self.frame(|_, _| ());
    }

    fn file(&mut self) -> Option<PathBuf> {
        self.app.read_with(self.cx, |app, _| {
            app.doc.as_ref().map(|doc| doc.path.clone())
        })
    }

    fn is_loading(&mut self) -> bool {
        self.app
            .read_with(self.cx, |app, _| matches!(app.screen, Screen::Loading(_)))
    }

    fn click(&mut self, id: impl Into<ElementId>) {
        self.frame(|window, cx| window.click(id, cx));
    }

    fn type_into(&mut self, id: impl Into<ElementId>, text: &str) {
        self.frame(|window, cx| {
            window.click(id, cx);
            window.input(text, cx);
        });
    }

    fn settings(&mut self) -> Settings {
        self.app
            .read_with(self.cx, |app, _| app.doc.as_ref().unwrap().now.clone())
    }

    fn drives(&mut self) -> Vec<String> {
        self.settings().triage.unwrap().drives
    }

    fn checked(&mut self, id: impl Into<ElementId>) -> Option<bool> {
        self.frame(|window, _| window.find(id).checked())
    }

    fn disabled(&mut self, id: impl Into<ElementId>) -> bool {
        self.frame(|window, _| window.find(id).disabled() == Some(true))
    }

    /// Whether a message with exactly this text can be seen.
    fn shows(&mut self, text: &str) -> bool {
        self.frame(|window, _| {
            window
                .find_all_by_label(text)
                .iter()
                .any(|found| found.visible())
        })
    }

    async fn choose_protection(&mut self, kind: ProtectionKind) {
        let steps = ProtectionKind::ALL.iter().position(|k| *k == kind).unwrap();
        self.frame(|window, cx| {
            window.within("protect").click("input", cx);
            window.press("home", cx);
            for _ in 0..steps {
                window.press("down", cx);
            }
            window.press("enter", cx);
        });
        self.cx
            .wait_for(self.window, Duration::from_millis(200), |window, _| {
                window.find("protect").value() == Some(kind.title())
            })
            .await;
    }
}

fn write(folder: &tempfile::TempDir, name: &str, content: &[u8]) -> PathBuf {
    let path = folder.path().join(name);
    fs::write(&path, content).unwrap();
    path
}

#[gpui_kit::test]
fn welcome_offers_open(cx: &mut TestAppContext) {
    let folder = tempfile::tempdir().unwrap();
    let exe = fake_collector(AMD64, Some((0, 74, 5)), &sample().to_bytes());
    let path = write(&folder, "collector.exe", &exe);
    let mut ui = Ui::new(cx);
    ui.frame(|window, _| {
        assert!(window.find("open").visible());
        assert!(window.try_find("save").is_none());
    });

    ui.click("open");
    ui.cx.simulate_path_prompt_response(|options| {
        assert!(options.files && !options.directories && !options.multiple);
        Some(vec![path.clone()])
    });
    ui.frame(|window, _| {
        assert_eq!(window.find("save").disabled(), Some(true));
        assert!(window.find("open").visible());
    });
    assert!(ui.app.read_with(ui.cx, |app, _| {
        matches!(app.screen, Screen::Editing) && app.doc.as_ref().unwrap().path == path
    }));
}

#[gpui_kit::test]
fn a_dropped_file_opens(cx: &mut TestAppContext) {
    let folder = tempfile::tempdir().unwrap();
    let exe = fake_collector(AMD64, Some((0, 74, 5)), &sample().to_bytes());
    let path = write(&folder, "collector.exe", &exe);
    let mut ui = Ui::new(cx);
    ui.frame(|window, cx| {
        let position = point(px(300.), px(300.));
        let paths = ExternalPaths([path].into_iter().collect());
        for event in [
            FileDropEvent::Entered { position, paths },
            FileDropEvent::Pending { position },
            FileDropEvent::Submit { position },
        ] {
            window.dispatch_event(event.to_platform_input(), cx);
            window.render_frame(cx);
        }
    });
    ui.frame(|window, _| assert!(window.find("save").visible()));
}

#[gpui_kit::test]
fn closing_the_file_dialog_changes_nothing(cx: &mut TestAppContext) {
    let mut ui = Ui::new(cx);
    ui.click("open");
    ui.cx.simulate_path_prompt_response(|_| None);
    ui.frame(|window, _| assert!(window.find("open").visible()));
    assert!(ui.app.read_with(ui.cx, |app, _| app.error.is_none()));
}

#[gpui_kit::test]
fn sample_shows_current_values(cx: &mut TestAppContext) {
    let mut ui = Ui::with_sample(cx);
    for (id, on) in [("drive-C", true), ("drive-D", true), ("drive-E", false)] {
        assert_eq!(ui.checked(id), Some(on), "{id}");
        assert!(!ui.disabled(id), "{id}");
    }
    assert_eq!(ui.checked("iis"), Some(true));
    assert!(ui.disabled("iis"));
    assert!(ui.shows("Included by ServerTriage"));
    ui.frame(|window, _| {
        assert_eq!(window.find("protect").value(), Some("None"));
        assert_eq!(window.find("output").value(), Some(""));
        assert_eq!(window.find("temp").value(), Some(""));
        assert!(window.try_find("password").is_none());
        assert!(window.try_find("extra-0").is_none());
    });
}

#[gpui_kit::test]
fn ticking_drive_changes_settings(cx: &mut TestAppContext) {
    let mut ui = Ui::with_sample(cx);
    ui.click("drive-E");
    assert_eq!(ui.drives(), ["C:", "D:", "E:"]);
    assert_eq!(ui.checked("drive-E"), Some(true));
    ui.click("drive-C");
    assert_eq!(ui.drives(), ["D:", "E:"]);

    ui.type_into("drive-new", "x");
    ui.click("drive-add");
    assert_eq!(ui.drives(), ["D:", "E:", "X:"]);
    assert_eq!(ui.checked("drive-X"), Some(true));
    ui.frame(|window, _| assert_eq!(window.find("drive-new").value(), Some("")));

    ui.type_into("drive-new", "xy");
    ui.click("drive-add");
    assert!(ui.shows("Enter one drive letter, such as F."));
    ui.frame(|window, _| assert_eq!(window.find("drive-new").value(), Some("xy")));
}

#[gpui_kit::test]
fn folders_are_kept_as_typed(cx: &mut TestAppContext) {
    let mut ui = Ui::with_sample(cx);
    ui.type_into("output", "\\\\server\\share\\Ünï ");
    ui.type_into("temp", "%SystemDrive%\\Temp");
    let settings = ui.settings();
    assert_eq!(settings.output_folder, "\\\\server\\share\\Ünï ");
    assert_eq!(settings.temp_folder, "%SystemDrive%\\Temp");

    ui.type_into("output", "*");
    assert!(
        ui.shows("Remove the characters \" < > | * ? and any line breaks or tabs from the folder.")
    );
}

#[gpui_kit::test]
async fn password_warning_visible(cx: &mut TestAppContext) {
    let mut ui = Ui::with_sample(cx);
    assert!(!ui.shows(PASSWORD_WARNING));
    ui.choose_protection(ProtectionKind::Password).await;
    assert!(ui.shows(PASSWORD_WARNING));
    assert!(ui.shows("Enter a password for the zip."));
    ui.type_into("password", "a \"b\", ü ");
    assert_eq!(
        ui.settings().protection,
        Protection::Password("a \"b\", ü ".into())
    );
    assert!(ui.shows(PASSWORD_WARNING));
    assert!(!ui.shows("Enter a password for the zip."));
    ui.choose_protection(ProtectionKind::None).await;
    assert!(!ui.shows(PASSWORD_WARNING));
}

#[gpui_kit::test]
fn password_masked_until_shown(cx: &mut TestAppContext) {
    const SECRET: &str = "hunter2-secret";
    let mut ui = Ui::with_sample(cx);
    ui.state(|app| app.set_protection(ProtectionKind::Password));
    ui.type_into("password", SECRET);

    let masked = |ui: &mut Ui| {
        ui.app.read_with(ui.cx, |app, cx| {
            let input = app.form.as_ref().unwrap().password().read(cx);
            input.presentation().is_masked()
        })
    };
    let leaks = |ui: &mut Ui| {
        ui.frame(|window, _| {
            format!("{:?} {:?}", window.elements(), texts(window)).contains(SECRET)
        })
    };
    assert!(masked(&mut ui) && !leaks(&mut ui));
    ui.frame(|window, _| {
        assert_eq!(window.find("password").role(), Some(Role::PasswordInput));
        assert_eq!(window.find("password-show").label(), Some("Show"));
    });

    ui.click("password-show");
    assert!(!masked(&mut ui));
    // Screen readers and tests still get no text.
    assert!(!leaks(&mut ui));
    ui.frame(|window, _| assert_eq!(window.find("password-show").label(), Some("Hide")));
    ui.click("password-show");
    assert!(masked(&mut ui));
}

#[gpui_kit::test]
fn the_saved_password_is_loaded_but_hidden(cx: &mut TestAppContext) {
    let mut config = sample();
    config.set_param("encryption_scheme", "Password".into());
    config.set_param("encryption_args", r#"{"password":"hunter2-secret"}"#.into());
    let exe = fake_collector(AMD64, Some((0, 74, 5)), &config.to_bytes());
    let mut ui = Ui::new(cx);
    ui.state(|app| {
        app.open_result("collector.exe".into(), open_bytes(&exe, Catalog::builtin()));
    });
    assert_eq!(
        ui.settings().protection,
        Protection::Password("hunter2-secret".into())
    );
    ui.type_into("password", "!");
    assert_eq!(
        ui.settings().protection,
        Protection::Password("hunter2-secret!".into())
    );
    ui.frame(|window, _| {
        let all = format!("{:?} {:?}", window.elements(), texts(window));
        assert!(!all.contains("hunter2"));
    });
}

#[gpui_kit::test]
async fn certificate_comes_from_a_file(cx: &mut TestAppContext) {
    let folder = tempfile::tempdir().unwrap();
    let path = write(&folder, "zip.pem", RSA_CERTIFICATE.as_bytes());
    let mut ui = Ui::with_sample(cx);
    ui.choose_protection(ProtectionKind::Certificate).await;
    assert!(ui.shows("No certificate chosen"));
    ui.click("certificate");
    ui.cx.simulate_path_prompt_response(|_| Some(vec![path]));
    assert!(ui.shows("zip.pem"));
    assert_eq!(
        ui.settings().protection,
        Protection::Certificate(RSA_CERTIFICATE.into())
    );
}

#[gpui_kit::test]
fn a_certificate_that_velociraptor_cannot_use_is_named(cx: &mut TestAppContext) {
    const NO_RSA: &str = "This certificate has no RSA key, and Velociraptor can only encrypt for \
                          RSA. Nobody could open the zip. Choose a certificate with an RSA key of \
                          at least 2048 bits.";
    let mut ui = Ui::with_sample(cx);
    ui.state(|app| {
        app.set_protection(ProtectionKind::Certificate);
        app.set_certificate("ec.pem".into(), Ok(EC_CERTIFICATE.into()));
    });
    assert!(ui.shows(NO_RSA) && !ui.can_save());
    // One with a byte order mark is as good as without.
    ui.state(|app| {
        app.set_certificate("rsa.pem".into(), Ok(format!("\u{feff}{RSA_CERTIFICATE}")));
    });
    assert!(!ui.shows(NO_RSA) && ui.can_save());
    assert_eq!(
        ui.settings().protection,
        Protection::Certificate(RSA_CERTIFICATE.into())
    );
}

#[gpui_kit::test]
fn hashes_only_is_said_at_the_iis_logs_and_targets(cx: &mut TestAppContext) {
    const IIS: &str = "With the file policy \"Hashes only\", these logs are only listed with their \
                       hashes. The files are not collected.";
    const KAPE: &str = "With the file policy \"Hashes only\", the files that the KAPE targets match \
                        are only listed with their hashes, not collected. Extra paths are still \
                        collected.";
    let mut ui = Ui::with_sample(cx);
    assert!(!ui.shows(IIS) && !ui.shows(KAPE));
    ui.state(|app| app.set_policy(FilePolicy::HashOnly));
    assert!(ui.shows(IIS) && ui.shows(KAPE) && ui.can_save());
}

#[gpui_kit::test]
fn unsupported_protection_must_be_changed(cx: &mut TestAppContext) {
    let mut config = sample();
    config.set_param("encryption_scheme", "PGP".into());
    let exe = fake_collector(AMD64, Some((0, 74, 5)), &config.to_bytes());
    let mut ui = Ui::new(cx);
    ui.state(|app| {
        app.open_result("collector.exe".into(), open_bytes(&exe, Catalog::builtin()));
    });
    assert!(ui.shows(
        "The zip protection \"PGP\" is not supported. Choose None, Password or Certificate."
    ));
    assert!(ui.frame(|window, _| format!("{:?}", window.find("protect")).contains("PGP")));
}

#[gpui_kit::test]
fn temp_folder_warning_visible(cx: &mut TestAppContext) {
    let mut ui = Ui::with_sample(cx);
    assert!(!ui.shows(TEMP_WARNING));
    ui.type_into("temp", "E:\\Temp");
    assert_eq!(ui.settings().temp_folder, "E:\\Temp");
    assert!(ui.shows(TEMP_WARNING));
}

#[gpui_kit::test]
fn iis_adds_triage(cx: &mut TestAppContext) {
    let mut ui = Ui::with_sample(cx);
    ui.state(|app| {
        let doc = app.doc.as_mut().unwrap();
        doc.now.triage = None;
        doc.now.artifacts.retain(|a| a != "Windows.Triage.Targets");
    });
    let reason = "Drives need the Windows.Triage.Targets artifact, which this collector doesn't \
                  use. Turning on IIS logs adds it.";
    assert!(ui.shows(reason));
    assert!(ui.disabled("drive-C") && ui.disabled("drive-add"));
    assert_eq!(ui.checked("iis"), Some(false));
    assert!(!ui.disabled("iis"));

    ui.click("iis");
    assert_eq!(ui.settings().iis(), IisState::On);
    assert!(!ui.shows(reason) && !ui.disabled("drive-C"));
    assert_eq!(ui.checked("drive-C"), Some(true));
    ui.click("iis");
    assert!(ui.settings().triage.is_none());
}

#[gpui_kit::test]
fn extra_paths_can_be_edited(cx: &mut TestAppContext) {
    let mut ui = Ui::with_sample(cx);
    ui.click("extra-add");
    // The new field has the focus.
    ui.frame(|window, cx| window.input("D:\\Shares\\", cx));
    ui.click("extra-add");
    // Leaving the first field completed the folder.
    assert_eq!(ui.settings().extra_paths, ["D:\\Shares\\**", ""]);
    ui.frame(|window, cx| {
        assert_eq!(window.find("extra-0").value(), Some("D:\\Shares\\**"));
        window.input("E:\\Logs", cx);
    });
    assert!(ui.shows(r"If this is a folder, end it with \ to collect its contents."));
    ui.click("extra-remove-0");
    assert_eq!(ui.settings().extra_paths, ["E:\\Logs"]);
    ui.frame(|window, _| {
        assert_eq!(window.find("extra-0").value(), Some("E:\\Logs"));
        assert!(window.try_find("extra-1").is_none());
    });
    ui.type_into("extra-0", "\\x.log");
    assert_eq!(ui.settings().extra_paths, ["E:\\Logs\\x.log"]);
}

#[gpui_kit::test]
fn bad_file_shows_message(cx: &mut TestAppContext) {
    let folder = tempfile::tempdir().unwrap();
    let path = write(&folder, "notes.txt", b"nothing of the kind");
    let mut ui = Ui::new(cx);
    ui.click("open");
    ui.cx.simulate_path_prompt_response(|_| Some(vec![path]));
    assert!(ui.shows("This isn't a configured offline collector."));
    ui.frame(|window, _| assert!(window.find("open").visible()));
}

#[gpui_kit::test]
fn loading_can_be_cancelled(cx: &mut TestAppContext) {
    let mut ui = Ui::with_sample(cx);
    ui.state(|app| app.screen = Screen::Loading("Downloading from iCloud…".into()));
    assert!(ui.shows("Downloading from iCloud…"));
    ui.click("loading-cancel");
    ui.frame(|window, _| assert!(window.find("save").visible()));
}

#[gpui_kit::test]
fn a_cancelled_load_changes_nothing_when_it_finishes(cx: &mut TestAppContext) {
    let mut ui = Ui::with_sample(cx);
    ui.click("drive-E");
    let read = ui.start_loading("late.exe");
    ui.click("loading-cancel");
    ui.finish(&read);
    assert!(!ui.is_loading());
    assert_eq!(ui.file(), Some("collector.exe".into()));
    assert_eq!(ui.drives(), ["C:", "D:", "E:"]);
    assert!(ui.app.read_with(ui.cx, |app, _| app.error.is_none()));
}

/// The file has been read, but the window has not been told yet.
#[gpui_kit::test]
fn a_load_cancelled_at_the_last_moment_changes_nothing(cx: &mut TestAppContext) {
    let mut ui = Ui::with_sample(cx);
    let read = ui.start_loading("late.exe");
    read.release();
    while !read.done() {
        assert!(ui.cx.executor().tick(), "the file was never read");
    }
    assert!(ui.is_loading());
    ui.state(|app| app.cancel_loading());
    assert!(!ui.is_loading());
    assert_eq!(ui.file(), Some("collector.exe".into()));
}

#[gpui_kit::test]
fn the_file_opened_last_wins(cx: &mut TestAppContext) {
    let mut ui = Ui::new(cx);
    // The first is read before the second.
    let (first, second) = (ui.start_loading("a.exe"), ui.start_loading("b.exe"));
    ui.finish(&first);
    assert!(ui.is_loading() && ui.file().is_none());
    ui.finish(&second);
    assert!(!ui.is_loading());
    assert_eq!(ui.file(), Some("b.exe".into()));

    // And after it.
    let (first, second) = (ui.start_loading("c.exe"), ui.start_loading("d.exe"));
    ui.finish(&second);
    ui.finish(&first);
    assert!(!ui.is_loading());
    assert_eq!(ui.file(), Some("d.exe".into()));
}

#[gpui_kit::test]
fn a_lower_case_drive_is_the_same_drive(cx: &mut TestAppContext) {
    let mut config = sample();
    let mut args = config.artifact_args();
    args.remove("Windows.KapeFiles.Targets");
    args.insert(
        "Windows.Triage.Targets".into(),
        [
            ("Targets", r#"["KapeTriage"]"#),
            ("Devices", r#"["c:","D:"]"#),
        ]
        .map(|(name, value)| (name.to_owned(), value.into()))
        .into_iter()
        .collect::<serde_json::Map<_, _>>()
        .into(),
    );
    let artifacts = ["Windows.Triage.Targets".to_owned()];
    config.set_artifacts(&artifacts);
    config.set_artifact_args(&args);
    let exe = fake_collector(AMD64, Some((0, 77, 6)), &config.to_bytes());
    let mut ui = Ui::new(cx);
    ui.state(|app| {
        app.open_result("collector.exe".into(), open_bytes(&exe, Catalog::builtin()));
    });
    // Kept as stored, with one ticked box.
    assert_eq!(ui.drives(), ["c:", "D:"]);
    assert_eq!(ui.checked("drive-C"), Some(true));
    ui.frame(|window, _| {
        assert_eq!(window.find_all("drive-C").len(), 1);
        assert!(window.try_find("drive-c").is_none());
    });
    ui.type_into("drive-new", "C");
    ui.click("drive-add");
    assert_eq!(ui.drives(), ["c:", "D:"]);
    ui.frame(|window, _| assert_eq!(window.find_all("drive-C").len(), 1));
    assert!(!ui.app.read_with(ui.cx, |app, _| app.dirty()));

    ui.click("drive-C");
    assert_eq!(ui.drives(), ["D:"]);
    assert_eq!(ui.checked("drive-C"), Some(false));
}

#[gpui_kit::test]
fn view_only_disables_controls(cx: &mut TestAppContext) {
    let mut ui = Ui::with_version(cx, (0, 78, 0));
    ui.state(|app| {
        let doc = app.doc.as_mut().unwrap();
        doc.now.protection = Protection::Password("hunter2".into());
        doc.now.extra_paths = vec!["D:\\a.txt".into()];
        app.form = None;
    });
    // Fields don't report that they are disabled, so type into them.
    for (id, value) in [
        ("output", Some("")),
        ("temp", Some("")),
        ("password", None),
        ("drive-new", Some("")),
        ("extra-0", Some("D:\\a.txt")),
    ] {
        ui.type_into(id, "x");
        ui.frame(|window, _| assert_eq!(window.find(id).value(), value, "{id}"));
    }
    ui.app.read_with(ui.cx, |app, cx| {
        let input = app.form.as_ref().unwrap().password().read(cx);
        assert_eq!(input.value(), "hunter2");
    });
    for id in [
        "protect",
        "password-show",
        "drive-C",
        "drive-add",
        "iis",
        "extra-remove-0",
        "extra-add",
        "save",
    ] {
        assert!(ui.disabled(id), "{id}");
    }
    assert!(ui.shows(
        "This collector uses Velociraptor 0.78.0, which is newer than 0.77.6. You can view it \
         but not save it, because that would be a downgrade."
    ));
    assert!(!ui.disabled("open"));
}

/// Such a collector is not converted, so its drives are in an artifact without controls here.
#[gpui_kit::test]
fn view_only_does_not_claim_that_drives_are_unused(cx: &mut TestAppContext) {
    let mut ui = Ui::new(cx);
    let exe = fake_collector(0x14c, Some((0, 74, 5)), &sample().to_bytes());
    ui.state(|app| {
        app.open_result("collector.exe".into(), open_bytes(&exe, Catalog::builtin()));
    });
    assert!(ui.shows(
        "Drives and IIS logs can't be shown here, because this collector doesn't use the \
         Windows.Triage.Targets artifact. It may collect them with an older one."
    ));
}
