//! What the window shows, and every way it can change.
//!
//! The changes are plain methods, so that they can be tested without a window.

pub mod base;
pub mod detail;
pub mod saving;
pub mod space;
pub mod upload;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui_kit::{AppContext as _, Context, Task};
use velorepack_core::Error;
use velorepack_core::catalog::{Catalog, TRIAGE};
use velorepack_core::settings::{
    HIGH_LEVEL, Protection, Settings, Triage, changes, normalise_drive, normalise_extra_path,
};
use velorepack_core::upgrade::{Opened, Severity, open_path};

use crate::backend::Backend;
use crate::view::quick::Form;
use crate::view::save_dialog::DialogFocus;
use base::Base;
use detail::Detail;
use saving::{Dialog, Next};
use space::Space;
use upload::UploadState;

/// The drives that always have a checkbox.
const COMMON_DRIVES: [&str; 3] = ["C:", "D:", "E:"];

#[derive(Default)]
pub enum Screen {
    #[default]
    Welcome,
    /// Reading a file; the text says what is happening.
    Loading(String),
    Editing,
    /// Getting the base exe.
    BaseSetup,
}

/// An opened collector and its edited settings.
pub struct Doc {
    pub path: PathBuf,
    pub opened: Opened,
    pub before: Settings,
    pub now: Settings,
    /// What the last save wrote, if there was one.
    pub saved: Option<Settings>,
    /// The ids of the notes the user has ticked.
    pub acknowledged: BTreeSet<String>,
}

/// The ways to protect the zip that the user can choose.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum ProtectionKind {
    None,
    Password,
    Certificate,
}

impl ProtectionKind {
    pub const ALL: [Self; 3] = [Self::None, Self::Password, Self::Certificate];

    pub fn title(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Password => "Password",
            Self::Certificate => "Certificate (recommended)",
        }
    }

    /// `None` for a scheme that must be changed.
    pub fn of(protection: &Protection) -> Option<Self> {
        match protection {
            Protection::None => Some(Self::None),
            Protection::Password(_) => Some(Self::Password),
            Protection::Certificate(_) => Some(Self::Certificate),
            Protection::Unsupported(_) => None,
        }
    }
}

/// What the quick settings show besides the settings themselves.
#[derive(Default)]
pub struct Quick {
    /// The drives with a checkbox, ticked or not.
    pub drives: Vec<String>,
    pub drive_error: Option<&'static str>,
    pub password_shown: bool,
    /// The name of the certificate file the user chose.
    pub certificate_file: Option<String>,
    pub certificate_error: Option<String>,
    /// What triage was when it was removed, for adding it again.
    removed_triage: Option<RemovedTriage>,
}

#[derive(Clone)]
struct RemovedTriage {
    triage: Triage,
    /// The argument with the high-level targets, which `Triage` doesn't hold.
    high_level: Option<String>,
}

impl RemovedTriage {
    fn of(now: &Settings) -> Option<Self> {
        let args = now.args.get(TRIAGE);
        Some(Self {
            triage: now.triage.clone()?,
            high_level: args.and_then(|args| args.get(HIGH_LEVEL)).cloned(),
        })
    }

    fn restore(self, now: &mut Settings) {
        now.triage = Some(self.triage);
        if let Some(high_level) = self.high_level {
            let args = now.args.entry(TRIAGE.into()).or_default();
            args.insert(HIGH_LEVEL.into(), high_level);
        }
    }
}

#[derive(Default)]
pub struct AppState {
    pub screen: Screen,
    pub doc: Option<Doc>,
    pub error: Option<String>,
    pub quick: Quick,
    pub detail: Detail,
    pub upload: UploadState,
    /// The input fields. The view creates them for each opened collector.
    pub form: Option<Form>,
    /// Reading a collector. Dropping it discards the result.
    pub loading: Option<Task<()>>,
    /// Reading a certificate for the opened collector.
    pub certificate: Option<Task<()>>,
    /// The way to the base exe. Without one nothing can be saved.
    backend: Option<Arc<dyn Backend>>,
    pub base: Base,
    pub space: Space,
    pub dialog: Option<Dialog>,
    pub dialog_focus: Option<DialogFocus>,
}

impl AppState {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        Self {
            backend: Some(backend),
            ..Self::default()
        }
    }

    /// Opens a collector, after asking if there are unsaved changes. The only way to do so.
    pub fn open(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        if self.dirty() {
            self.dialog = Some(Dialog::Unsaved(Next::Open(path)));
        } else {
            self.read(path, cx);
        }
    }

    /// Reads a collector in the background and then shows it.
    fn read(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let file = path.clone();
        let read = async move { open_path(&file, Catalog::builtin()) };
        self.load(path, read, cx);
    }

    /// Runs `read` in the background and then shows what it returns. Only the last load counts.
    pub fn load(
        &mut self,
        path: PathBuf,
        read: impl Future<Output = Result<Opened, Error>> + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        self.error = None;
        self.screen = Screen::Loading(format!("Opening {}…", file_name(&path)));
        self.loading = Some(cx.spawn(async move |this, cx| {
            let file = path.clone();
            let elsewhere = cx.background_spawn(async move { needs_download(&file) });
            if elsewhere.await {
                let _ = this.update(cx, |app, cx| {
                    app.screen = Screen::Loading("Downloading from iCloud…".into());
                    cx.notify();
                });
            }
            let opened = cx.background_spawn(read).await;
            let _ = this.update(cx, |app, cx| {
                app.open_result(path, opened);
                cx.notify();
            });
        }));
    }

    pub fn open_result(&mut self, path: PathBuf, r: Result<Opened, Error>) {
        match r {
            Ok(opened) => {
                let before = Settings::read(&opened.config, Catalog::builtin());
                self.quick = Quick::default();
                self.upload = UploadState::default();
                let used = before.triage.iter().flat_map(|t| &t.drives);
                for drive in used.map(String::as_str).chain(COMMON_DRIVES) {
                    self.offer_drive(drive);
                }
                self.form = None;
                self.certificate = None;
                self.error = None;
                self.dialog = None;
                self.space = Space::default();
                let doc = Doc {
                    path,
                    opened,
                    now: before.clone(),
                    saved: None,
                    before,
                    acknowledged: BTreeSet::new(),
                };
                self.detail = Detail::new(&doc);
                self.doc = Some(doc);
            }
            Err(error) => self.error = Some(error.to_string()),
        }
        self.leave_loading();
    }

    /// Shows why something failed, without changing anything else.
    pub fn fail(&mut self, error: String) {
        self.error = Some(error);
    }

    pub fn cancel_loading(&mut self) {
        self.loading = None;
        self.leave_loading();
    }

    fn leave_loading(&mut self) {
        self.screen = match self.doc {
            Some(_) => Screen::Editing,
            None => Screen::Welcome,
        };
    }

    /// Whether the user changed anything since the collector was opened or saved.
    pub fn dirty(&self) -> bool {
        let doc = self.doc.as_ref();
        self.detail.has_number_fault()
            || doc.is_some_and(|doc| {
                let (config, cat) = (&doc.opened.config, Catalog::builtin());
                let saved = doc.saved.as_ref().unwrap_or(&doc.before);
                !changes(saved, &doc.now, config, cat).is_empty()
            })
    }

    /// Whether nothing about the collector or its settings prevents saving. Notes that still
    /// need ticking don't count.
    pub fn can_save(&self) -> bool {
        let typed_wrong = self.detail.has_number_fault()
            || self.param_problems().iter().any(|problem| problem.blocking);
        self.doc.as_ref().is_some_and(|doc| {
            let blocked = |severity| severity == Severity::Block;
            !typed_wrong
                && doc.opened.view_only.is_none()
                && !doc.opened.notes.iter().any(|note| blocked(note.severity))
                && !doc
                    .now
                    .validate(&doc.before)
                    .iter()
                    .any(|problem| problem.blocking)
        })
    }

    pub fn view_only(&self) -> bool {
        let doc = self.doc.as_ref();
        doc.is_some_and(|doc| doc.opened.view_only.is_some())
    }

    /// The settings, if they may be changed.
    fn edit(&mut self) -> Option<&mut Settings> {
        self.edit_doc().map(|doc| &mut doc.now)
    }

    fn edit_doc(&mut self) -> Option<&mut Doc> {
        self.doc
            .as_mut()
            .filter(|doc| doc.opened.view_only.is_none())
    }

    pub fn set_output_folder(&mut self, path: String) {
        if let Some(now) = self.edit() {
            now.output_folder = path;
        }
    }

    pub fn set_temp_folder(&mut self, path: String) {
        if let Some(now) = self.edit() {
            now.temp_folder = path;
        }
    }

    /// Switches to another kind of protection. The one the collector came with is restored, any
    /// other starts empty.
    pub fn set_protection(&mut self, kind: ProtectionKind) {
        let Some(doc) = &self.doc else { return };
        if ProtectionKind::of(&doc.now.protection) == Some(kind) {
            return;
        }
        let protection = if ProtectionKind::of(&doc.before.protection) == Some(kind) {
            doc.before.protection.clone()
        } else {
            match kind {
                ProtectionKind::None => Protection::None,
                ProtectionKind::Password => Protection::Password(Default::default()),
                ProtectionKind::Certificate => Protection::Certificate(String::new()),
            }
        };
        if let Some(now) = self.edit() {
            now.protection = protection;
            self.certificate = None;
            self.quick.password_shown = false;
            self.quick.certificate_file = None;
            self.quick.certificate_error = None;
        }
    }

    pub fn set_password(&mut self, password: String) {
        if let Some(Protection::Password(secret)) = self.edit().map(|now| &mut now.protection) {
            *secret = password.into();
        }
    }

    /// Shows the password, or hides it again.
    pub fn toggle_password(&mut self) {
        let doc = self.doc.as_ref();
        let protection = doc.map(|doc| &doc.now.protection);
        if let Some(Protection::Password(_)) = protection {
            self.quick.password_shown = !self.quick.password_shown;
        }
    }

    /// Waits for a certificate instead of any the app was waiting for.
    pub fn await_certificate(&mut self, task: Task<()>) {
        self.certificate = Some(task);
    }

    /// Takes over the content of a certificate file, or why it can't be read.
    pub fn set_certificate(&mut self, file: String, content: Result<String, String>) {
        let Some(protection @ Protection::Certificate(_)) =
            self.edit().map(|now| &mut now.protection)
        else {
            return;
        };
        match content {
            Ok(content) => {
                *protection = Protection::certificate(&content);
                self.quick.certificate_file = Some(file);
                self.quick.certificate_error = None;
            }
            Err(error) => self.quick.certificate_error = Some(error),
        }
    }

    /// Adds a checkbox for the drive, unless it has one.
    fn offer_drive(&mut self, drive: &str) {
        let drives = &mut self.quick.drives;
        if !drives.iter().any(|d| same_drive(d, drive)) {
            drives.push(drive.into());
            drives.sort_by_key(|d| drive_name(d));
        }
    }

    pub fn set_drive(&mut self, drive: &str, on: bool) {
        let Some(doc) = &self.doc else { return };
        let original = doc.before.triage.as_ref().map(|t| t.drives.clone());
        let original = original.unwrap_or_default();
        let Some(triage) = self.edit().and_then(|now| now.triage.as_mut()) else {
            return;
        };
        triage.drives.retain(|d| !same_drive(d, drive));
        if on {
            // As the collector had it, so that turning a drive off and on is no change.
            let place = |drive: &str| original.iter().position(|d| same_drive(d, drive));
            let spelling = place(drive).map_or(drive, |at| &original[at]);
            triage.drives.push(spelling.into());
            triage
                .drives
                .sort_by_key(|d| (place(d).unwrap_or(usize::MAX), drive_name(d)));
        }
    }

    /// Adds and selects the drive the user typed. Returns whether it was one.
    pub fn add_drive(&mut self, text: &str) -> bool {
        let Some(drive) = normalise_drive(text.trim()) else {
            self.quick.drive_error = Some("Enter one drive letter, such as F.");
            return false;
        };
        self.quick.drive_error = None;
        self.offer_drive(&drive);
        self.set_drive(&drive, true);
        true
    }

    /// Turns IIS log collection on or off. If that adds triage, it comes back with the targets,
    /// drives and other settings it had when it was removed.
    pub fn set_iis(&mut self, on: bool) {
        if self.view_only() {
            return;
        }
        let earlier = self.quick.removed_triage.clone();
        let Some(now) = self.edit() else { return };
        let was = RemovedTriage::of(now);
        if on
            && was.is_none()
            && let Some(earlier) = &earlier
        {
            now.triage = Some(Triage {
                targets: Vec::new(),
                ..earlier.triage.clone()
            });
            if let Some(args) = now.args.get_mut(TRIAGE) {
                args.remove(HIGH_LEVEL);
            }
        }
        now.set_iis(on, Catalog::builtin());
        if now.triage.is_none()
            && let Some(mut was) = was
        {
            // Only the IIS logs were left. The targets from before them are worth more.
            if let Some(earlier) = earlier {
                was.triage.targets = earlier.triage.targets;
                was.high_level = earlier.high_level;
            }
            self.quick.removed_triage = Some(was);
        }
        self.forget_triage_fields();
        self.restore_artifact_order();
    }

    fn forget_triage_fields(&mut self) {
        if let Some(form) = &mut self.form {
            form.forget_params(TRIAGE);
        }
    }

    pub fn add_extra_path(&mut self) {
        if let Some(now) = self.edit() {
            now.extra_paths.push(String::new());
        }
    }

    pub fn set_extra_path(&mut self, index: usize, path: String) {
        if let Some(entry) = self.edit().and_then(|now| now.extra_paths.get_mut(index)) {
            *entry = path;
        }
    }

    /// Makes a path that names a folder include what the folder holds.
    pub fn complete_extra_path(&mut self, index: usize) {
        if let Some(entry) = self.edit().and_then(|now| now.extra_paths.get_mut(index)) {
            *entry = normalise_extra_path(entry);
        }
    }

    pub fn remove_extra_path(&mut self, index: usize) {
        if let Some(now) = self.edit()
            && index < now.extra_paths.len()
        {
            now.extra_paths.remove(index);
            if let Some(form) = &mut self.form {
                form.remove_extra_path(index);
            }
        }
    }
}

pub fn file_name(path: &Path) -> String {
    let name = path.file_name().unwrap_or(path.as_os_str());
    name.to_string_lossy().into_owned()
}

/// `E:` for every spelling of that drive; anything else stays as it is.
pub fn drive_name(drive: &str) -> String {
    normalise_drive(drive).unwrap_or_else(|| drive.into())
}

pub fn same_drive(a: &str, b: &str) -> bool {
    drive_name(a) == drive_name(b)
}

/// Whether reading the file makes Windows fetch it first, as with files kept in iCloud.
fn needs_download(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    std::fs::metadata(path).is_ok_and(|file| is_online_only(file.file_attributes()))
}

fn is_online_only(attributes: u32) -> bool {
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    attributes & (OFFLINE | RECALL_ON_DATA_ACCESS) != 0
}

#[cfg(test)]
mod tests {
    use velorepack_core::settings::IisState;
    use velorepack_core::test_support::{
        AMD64, RSA_CERTIFICATE, fake_collector, sample, with_bundled_tool,
    };
    use velorepack_core::upgrade::open_bytes;

    use super::*;

    const OLD: (u16, u16, u16) = (0, 74, 5);

    pub(super) fn opened(exe: &[u8]) -> AppState {
        let mut app = AppState::default();
        app.open_result("collector.exe".into(), open_bytes(exe, Catalog::builtin()));
        app
    }

    pub(super) fn app() -> AppState {
        opened(&fake_collector(AMD64, Some(OLD), &sample().to_bytes()))
    }

    pub(super) fn now(app: &AppState) -> &Settings {
        &app.doc.as_ref().expect("nothing is open").now
    }

    fn drives(app: &AppState) -> &[String] {
        now(app).triage.as_ref().map_or(&[], |t| &t.drives)
    }

    /// The sample's settings with IIS logs as the only triage target.
    fn only_iis(app: &mut AppState) {
        let doc = app.doc.as_mut().unwrap();
        for settings in [&mut doc.before, &mut doc.now] {
            settings.triage.as_mut().unwrap().targets = vec!["IISLogFiles".into()];
        }
    }

    #[test]
    fn opening_replaces_everything_about_the_last_collector() {
        let mut app = app();
        assert!(matches!(app.screen, Screen::Editing));
        assert!(!app.dirty() && app.can_save());
        app.set_protection(ProtectionKind::Password);
        app.set_password("hunter2".into());
        app.quick.password_shown = true;
        app.add_drive("x");
        assert!(app.dirty() && app.can_save());

        app.open_result(
            "other.exe".into(),
            open_bytes(
                &fake_collector(AMD64, Some(OLD), &sample().to_bytes()),
                Catalog::builtin(),
            ),
        );
        assert!(!app.dirty() && !app.quick.password_shown);
        assert_eq!(app.quick.drives, COMMON_DRIVES);
        assert_eq!(now(&app).protection, Protection::None);
    }

    #[test]
    fn a_file_that_does_not_open_leaves_the_edits_alone() {
        let mut app = app();
        app.set_drive("D:", false);
        app.screen = Screen::Loading(String::new());
        app.open_result("bad.exe".into(), Err(Error::NotACollector));
        assert!(matches!(app.screen, Screen::Editing));
        assert_eq!(drives(&app), ["C:"]);
        assert!(app.error.is_some());

        let mut app = AppState::default();
        app.open_result("bad.exe".into(), Err(Error::NotACollector));
        assert!(matches!(app.screen, Screen::Welcome));
        assert!(!app.dirty() && !app.can_save());
    }

    #[test]
    fn a_drive_turned_off_and_on_is_no_change() {
        let mut app = app();
        app.set_drive("C:", false);
        assert_eq!(drives(&app), ["D:"]);
        app.set_drive("C:", true);
        assert_eq!(drives(&app), ["C:", "D:"]);
        assert!(!app.dirty());
    }

    #[test]
    fn added_drives_are_normalised_once() {
        let mut app = app();
        assert!(app.add_drive("f"));
        assert!(app.add_drive("F:\\"));
        assert_eq!(app.quick.drives, ["C:", "D:", "E:", "F:"]);
        assert_eq!(drives(&app), ["C:", "D:", "F:"]);
        for text in ["", "FG", "F:\\Logs", "1"] {
            assert!(!app.add_drive(text), "{text}");
            assert!(app.quick.drive_error.is_some(), "{text}");
        }
        assert!(app.add_drive("e:"));
        assert_eq!(app.quick.drive_error, None);
        assert_eq!(drives(&app), ["C:", "D:", "E:", "F:"]);
    }

    #[test]
    fn oddly_spelled_drives_get_one_checkbox() {
        let mut config = sample();
        let mut args = config.artifact_args();
        args["Windows.KapeFiles.Targets"]["Device"] = "d:,c:".into();
        config.set_artifact_args(&args);
        let mut app = opened(&fake_collector(AMD64, Some(OLD), &config.to_bytes()));
        let doc = app.doc.as_mut().unwrap();
        for settings in [&mut doc.before, &mut doc.now] {
            settings.triage.as_mut().unwrap().drives = vec!["d:".into(), "c:".into()];
        }
        app.set_drive("C:", false);
        assert_eq!(drives(&app), ["d:"]);
        app.set_drive("C:", true);
        assert_eq!(drives(&app), ["d:", "c:"]);
    }

    #[test]
    fn iis_off_and_on_keeps_the_drives() {
        let mut app = app();
        only_iis(&mut app);
        app.set_drive("E:", true);
        app.set_iis(false);
        assert!(now(&app).triage.is_none());
        app.set_iis(true);
        assert_eq!(now(&app).iis(), IisState::On);
        assert_eq!(drives(&app), ["C:", "D:", "E:"]);
        app.set_drive("E:", false);
        assert!(!app.dirty());
    }

    #[test]
    fn choosing_the_original_protection_restores_it() {
        let mut app = app();
        let doc = app.doc.as_mut().unwrap();
        for settings in [&mut doc.before, &mut doc.now] {
            settings.protection = Protection::Password("hunter2".into());
        }
        app.set_protection(ProtectionKind::Certificate);
        assert!(!app.can_save(), "there is no certificate yet");
        app.set_protection(ProtectionKind::Password);
        assert!(!app.dirty());
        app.set_protection(ProtectionKind::None);
        assert!(app.dirty() && app.can_save());
        app.set_password("late".into());
        assert_eq!(now(&app).protection, Protection::None);
    }

    #[test]
    fn the_password_can_be_shown_and_hidden() {
        let mut app = app();
        app.toggle_password();
        assert!(!app.quick.password_shown, "there is no password");
        app.set_protection(ProtectionKind::Password);
        app.toggle_password();
        assert!(app.quick.password_shown);
        app.toggle_password();
        assert!(!app.quick.password_shown);

        // A new password starts hidden.
        app.toggle_password();
        app.set_protection(ProtectionKind::None);
        app.set_protection(ProtectionKind::Password);
        assert!(!app.quick.password_shown);
    }

    #[test]
    fn a_certificate_is_checked() {
        let mut app = app();
        app.set_protection(ProtectionKind::Certificate);
        app.set_certificate("a.pem".into(), Err("Access is denied.".into()));
        assert_eq!(
            app.quick.certificate_error.as_deref(),
            Some("Access is denied.")
        );
        app.set_certificate("a.pem".into(), Ok(RSA_CERTIFICATE.into()));
        assert_eq!(app.quick.certificate_error, None);
        assert_eq!(app.quick.certificate_file.as_deref(), Some("a.pem"));
        assert!(app.can_save());
        app.set_certificate("b.pem".into(), Ok("something else".into()));
        assert!(!app.can_save());
    }

    #[test]
    fn extra_paths_are_added_completed_and_removed() {
        let mut app = app();
        app.add_extra_path();
        assert!(!app.can_save(), "an empty path blocks saving");
        app.set_extra_path(0, "D:\\Shares\\".into());
        app.complete_extra_path(0);
        assert_eq!(now(&app).extra_paths, ["D:\\Shares\\**"]);
        assert!(app.can_save());
        app.add_extra_path();
        app.set_extra_path(1, "E:\\b.txt".into());
        app.remove_extra_path(0);
        assert_eq!(now(&app).extra_paths, ["E:\\b.txt"]);
        app.set_extra_path(7, "ignored".into());
        app.complete_extra_path(7);
        app.remove_extra_path(7);
        app.remove_extra_path(0);
        assert!(!app.dirty());
    }

    #[test]
    fn what_cannot_be_saved_cannot_be_saved() {
        let newer = fake_collector(AMD64, Some((0, 78, 0)), &sample().to_bytes());
        let mut app = opened(&newer);
        assert!(app.view_only() && !app.can_save());
        app.set_output_folder("D:\\Out".into());
        app.set_temp_folder("D:\\Temp".into());
        app.set_protection(ProtectionKind::Password);
        app.set_iis(true);
        app.add_extra_path();
        assert!(
            !app.dirty(),
            "a collector that can only be viewed was edited"
        );

        let old = fake_collector(AMD64, Some(OLD), &sample().to_bytes());
        let app = opened(&with_bundled_tool(old, "WinPmem"));
        assert!(!app.view_only() && !app.can_save());
    }

    #[test]
    fn files_that_must_be_downloaded_are_recognised() {
        // Archive; archive and offline; archive, sparse, reparse point and recall.
        for (attributes, online_only) in [(0x20, false), (0x1020, true), (0x40_0620, true)] {
            assert_eq!(is_online_only(attributes), online_only, "{attributes:x}");
        }
    }
}
