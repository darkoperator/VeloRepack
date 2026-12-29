//! Saving a new collector, and what must not happen meanwhile or without asking.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use gpui_kit::{AppContext as _, Context};
use velorepack_core::Error;
use velorepack_core::catalog::Catalog;
use velorepack_core::platform::SYSTEM;
use velorepack_core::save::{Existing, IfExists, Saved, field_name, suggested_name};
use velorepack_core::settings::{Change, Protection, Settings, changes, upload_fields};
use velorepack_core::upgrade::Severity;

use super::base::Status;
use super::{AppState, Doc, Screen};
use crate::backend::Order;
use crate::clock;
use crate::legal::LegalText;

pub const PASSWORD_WARNING: &str = "Anyone holding this collector can recover this password.";
pub const CREDENTIAL_WARNING: &str = "Anyone holding this collector can recover these credentials. Use an account \
                                      that can only upload, ideally one that expires.";
pub const QUERY_WARNING: &str = "This replaces the collector's own main query, with any custom steps in it. Choose \
                                 Custom to keep it.";

/// What is shown over the window.
pub enum Dialog {
    /// What a save would do. `choosing` while the system asks for the file name.
    Review {
        choosing: bool,
    },
    /// Whether to replace a file. Only the answer to this counts, not that to the system, which may
    /// not have asked.
    Replace(Replace),
    Saving,
    Saved(Saved),
    Failed(String),
    /// Whether to give up unsaved changes.
    Unsaved(Next),
    /// The app and its licence, and where the text is that was asked for, or why it isn't there.
    About(Option<Result<PathBuf, String>>),
}

pub struct Replace {
    pub dest: PathBuf,
    pub found: Existing,
    /// Whether the file is no longer the one that the user was asked about before.
    pub changed: bool,
    /// Whether the user has agreed and the file is being looked at again.
    pub looking: bool,
}

/// What the user wanted when there were unsaved changes.
pub enum Next {
    Open(PathBuf),
    Close,
}

/// Why the collector can't be saved as it is.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Obstacle {
    ViewOnly,
    Blocked,
    Settings,
    CheckingBase,
    NoBase,
    TooLarge,
}

impl Obstacle {
    pub fn text(self) -> &'static str {
        match self {
            Self::ViewOnly => "View only",
            Self::Blocked => "This collector can't be saved. The reason is above the settings.",
            Self::Settings => "Correct the errors above before saving",
            Self::CheckingBase => "Checking the Velociraptor exe…",
            Self::NoBase => "Saving needs the official Velociraptor exe",
            Self::TooLarge => "The settings are too large to save",
        }
    }
}

pub fn holds_upload_credentials(settings: &Settings) -> bool {
    let upload = settings.upload.as_ref();
    upload.is_some_and(|u| {
        upload_fields(u.destination)
            .iter()
            .any(|field| field.secret)
    })
}

/// Whether the collector came with a main query of its own that a save would replace.
pub fn replaces_own_query(doc: &Doc) -> bool {
    doc.before.upload.is_none() && doc.now.upload.is_some()
}

impl AppState {
    /// What the user changed since the collector was opened.
    pub fn changes(&self) -> Vec<Change> {
        self.doc.as_ref().map_or_else(Vec::new, |doc| {
            let (config, cat) = (&doc.opened.config, Catalog::builtin());
            changes(&doc.before, &doc.now, config, cat)
        })
    }

    /// What the sections warn about, each with the setting it is about. Nothing here prevents
    /// saving.
    pub fn warnings(&self) -> Vec<String> {
        let Some(doc) = &self.doc else {
            return Vec::new();
        };
        let mut warnings = Vec::new();
        if let Protection::Password(_) = doc.now.protection {
            warnings.push(format!("Zip protection: {PASSWORD_WARNING}"));
        }
        if holds_upload_credentials(&doc.now) {
            warnings.push(format!("Upload destination: {CREDENTIAL_WARNING}"));
        }
        if replaces_own_query(doc) {
            warnings.push(format!("Upload destination: {QUERY_WARNING}"));
        }
        let settings = doc.now.validate(&doc.before).into_iter();
        let settings = settings.filter(|problem| !problem.blocking).map(|problem| {
            let name = field_name(problem.field);
            let (first, rest) = name.split_at(1);
            format!("{}{rest}: {}", first.to_ascii_uppercase(), problem.text)
        });
        let params = self.param_problems().into_iter();
        let params = params
            .filter(|problem| !problem.blocking)
            .map(|p| format!("{} of {}: {}", p.param, p.artifact, p.text));
        warnings.extend(settings.chain(params));
        warnings
    }

    pub fn obstacle(&self) -> Option<Obstacle> {
        let blocked = self.doc.as_ref().is_some_and(|doc| {
            let mut notes = doc.opened.notes.iter();
            notes.any(|note| note.severity == Severity::Block)
        });
        if self.view_only() {
            Some(Obstacle::ViewOnly)
        } else if blocked {
            Some(Obstacle::Blocked)
        } else if !self.can_save() {
            Some(Obstacle::Settings)
        } else if self.base.status == Status::Unknown {
            Some(Obstacle::CheckingBase)
        } else if self.base.status != Status::Ready {
            Some(Obstacle::NoBase)
        } else if self.too_large() {
            Some(Obstacle::TooLarge)
        } else {
            None
        }
    }

    /// Ticks a note, or unticks it.
    pub fn acknowledge(&mut self, id: &str, on: bool) {
        let Some(doc) = self.doc.as_mut() else { return };
        if on {
            doc.acknowledged.insert(id.into());
        } else {
            doc.acknowledged.remove(id);
        }
    }

    /// Whether every note is ticked that has to be.
    pub fn all_acknowledged(&self) -> bool {
        self.doc.as_ref().is_some_and(|doc| {
            let mut notes = doc.opened.notes.iter();
            notes.all(|note| {
                note.severity != Severity::Acknowledge || doc.acknowledged.contains(&note.id)
            })
        })
    }

    fn ready_to_save(&self) -> bool {
        self.obstacle().is_none()
            && self.all_acknowledged()
            && !self.measuring()
            && matches!(self.screen, Screen::Editing)
    }

    /// Whether the dialog may ask for the file name now.
    pub fn can_choose_destination(&self) -> bool {
        self.ready_to_save() && matches!(self.dialog, Some(Dialog::Review { choosing: false }))
    }

    /// Whether a save is running or about to start, or the system is asking for the file name. Nothing
    /// else may start.
    pub fn busy(&self) -> bool {
        matches!(
            self.dialog,
            Some(
                Dialog::Review { choosing: true }
                    | Dialog::Replace(Replace { looking: true, .. })
                    | Dialog::Saving
            )
        )
    }

    /// Shows what a save would do.
    pub fn review(&mut self) {
        let editing = matches!(self.screen, Screen::Editing);
        if editing && !self.busy() && self.obstacle().is_none() {
            self.dialog = Some(Dialog::Review { choosing: false });
        }
    }

    /// Lets the system ask for the file name, and then saves.
    pub fn choose_destination(&mut self, cx: &mut Context<Self>) {
        let Some(doc) = self.doc.as_ref().filter(|_| self.can_choose_destination()) else {
            return;
        };
        let source = doc.path.clone();
        let folder = source.parent().unwrap_or(Path::new("")).to_owned();
        let name = suggested_name(&source, clock::now());
        let answer = cx.prompt_for_new_path(&folder, Some(&name));
        self.dialog = Some(Dialog::Review { choosing: true });
        cx.spawn(async move |this, cx| {
            let chosen = match answer.await {
                Ok(Ok(Some(path))) => {
                    // The disk may be slow to answer.
                    let looked = cx.background_spawn(async move {
                        let dest = as_exe(&path);
                        // Core refuses to replace the opened collector, so don't offer it.
                        let found = Existing::at(&dest).filter(|_| dest != source);
                        (dest, found)
                    });
                    Ok(Some(looked.await))
                }
                Ok(Ok(None)) | Err(_) => Ok(None),
                Ok(Err(error)) => Err(format!("{SYSTEM} can't show the file dialog: {error}")),
            };
            let _ = this.update(cx, |app, cx| {
                match chosen {
                    Ok(Some((dest, Some(found)))) => app.ask_to_replace(dest, found, false),
                    Ok(Some((dest, None))) => app.save_to(dest, IfExists::Refuse, cx),
                    Ok(None) => app.back_to_review(),
                    Err(error) => app.dialog = Some(Dialog::Failed(error)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Shows what a save would do again, or why there can't be one any more.
    fn back_to_review(&mut self) {
        // The base exe may have been found damaged meanwhile.
        self.dialog = match self.obstacle() {
            Some(_) => None,
            None => Some(Dialog::Review { choosing: false }),
        };
        if self.obstacle() == Some(Obstacle::NoBase) {
            self.show_base_setup();
        }
    }

    fn ask_to_replace(&mut self, dest: PathBuf, found: Existing, changed: bool) {
        self.back_to_review();
        if self.dialog.is_some() {
            self.dialog = Some(Dialog::Replace(Replace {
                dest,
                found,
                changed,
                looking: false,
            }));
        }
    }

    /// Replaces the file that the question is about, provided that it is still the same one.
    pub fn replace(&mut self, cx: &mut Context<Self>) {
        let Some(Dialog::Replace(asked)) = &mut self.dialog else {
            return;
        };
        if asked.looking {
            return;
        }
        asked.looking = true;
        let (dest, agreed) = (asked.dest.clone(), asked.found);
        let path = dest.clone();
        let look = cx.background_spawn(async move { Existing::at(&path) });
        cx.spawn(async move |this, cx| {
            let found = look.await;
            let _ = this.update(cx, |app, cx| {
                match found {
                    Some(found) if found == agreed => {
                        app.save_to(dest, IfExists::Replace(found), cx);
                    }
                    Some(found) => app.ask_to_replace(dest, found, true),
                    None => app.save_to(dest, IfExists::Refuse, cx),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Lets the system ask for the file name again instead of replacing a file.
    pub fn choose_another_name(&mut self, cx: &mut Context<Self>) {
        if let Some(Dialog::Replace(Replace { looking: false, .. })) = self.dialog {
            self.back_to_review();
            self.choose_destination(cx);
        }
    }

    /// Saves, unless something prevents it by now.
    fn save_to(&mut self, dest: PathBuf, if_exists: IfExists, cx: &mut Context<Self>) {
        self.back_to_review();
        if !self.can_choose_destination() {
            return;
        }
        let (Some(doc), Some(backend)) = (&self.doc, &self.backend) else {
            return;
        };
        let settings = doc.now.clone();
        let save = cx.background_spawn(backend.save(Order {
            config: doc.opened.config.clone(),
            settings: settings.clone(),
            notes: doc.opened.notes.clone(),
            acknowledged: doc.acknowledged.clone(),
            source: doc.path.clone(),
            dest,
            if_exists,
        }));
        self.dialog = Some(Dialog::Saving);
        cx.spawn(async move |this, cx| {
            let result = save.await;
            // A file that appeared or changed while the save was running.
            let reason = match &result {
                // It changed at the last moment and is back.
                Err(Error::Restored { cause, .. })
                    if matches!(**cause, Error::OutputChanged { .. }) =>
                {
                    Err(&**cause)
                }
                other => other.as_ref(),
            };
            let in_the_way = match reason {
                Err(error @ (Error::OutputExists { path } | Error::OutputChanged { path })) => {
                    let changed = matches!(error, Error::OutputChanged { .. });
                    let path = path.clone();
                    let looked = cx.background_spawn(async move { (Existing::at(&path), path) });
                    let (found, path) = looked.await;
                    found.map(|found| (path, found, changed))
                }
                _ => None,
            };
            let _ = this.update(cx, |app, cx| {
                if let Some((path, found, changed)) = in_the_way {
                    app.ask_to_replace(path, found, changed);
                } else {
                    let failed = result.is_err();
                    app.save_finished(settings, result);
                    if failed {
                        // The base exe may be the cause, whatever the message is about.
                        app.check_base(cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn save_finished(&mut self, settings: Settings, result: Result<Saved, Error>) {
        self.dialog = match result {
            Ok(saved) => {
                if let Some(doc) = &mut self.doc {
                    doc.saved = Some(settings);
                }
                Some(Dialog::Saved(saved))
            }
            Err(error @ (Error::BaseTampered | Error::BaseMissing)) => {
                self.dialog = None;
                self.base_lost(Some(error.to_string()));
                None
            }
            Err(error) => Some(Dialog::Failed(error.to_string())),
        };
    }

    /// Shows what the app is and under which licence.
    pub fn about(&mut self) {
        if self.dialog.is_none() {
            self.dialog = Some(Dialog::About(None));
        }
    }

    /// Opens the text in the program that the system has for text files.
    pub fn show_legal_text(&mut self, text: LegalText, cx: &mut Context<Self>) {
        let Some(backend) = &self.backend else {
            return;
        };
        let write = cx.background_spawn(backend.legal_file(text));
        cx.spawn(async move |this, cx| {
            let written = write.await;
            let _ = this.update(cx, |app, cx| {
                if let Ok(path) = &written {
                    // Nothing tells whether that works, so the dialog says where the file is.
                    cx.open_with_system(path);
                }
                if let Some(Dialog::About(shown)) = &mut app.dialog {
                    *shown = Some(written.map_err(|error| error.to_string()));
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn close_dialog(&mut self) {
        if self.busy() {
            return;
        }
        match self.dialog {
            Some(Dialog::Replace(_)) => self.back_to_review(),
            _ => self.dialog = None,
        }
    }

    /// Whether the window may close now. If not, a dialog says why.
    pub fn request_close(&mut self) -> bool {
        if self.busy() {
            return false;
        }
        if self.dirty() {
            self.dialog = Some(Dialog::Unsaved(Next::Close));
            return false;
        }
        true
    }

    /// Goes on without saving the changes. Returns whether the window should close.
    pub fn discard(&mut self, cx: &mut Context<Self>) -> bool {
        match self.dialog.take() {
            Some(Dialog::Unsaved(Next::Open(path))) => {
                self.read(path, cx);
                false
            }
            Some(Dialog::Unsaved(Next::Close)) => true,
            other => {
                self.dialog = other;
                false
            }
        }
    }
}

/// The file to write for a name chosen in the system's dialog, which doesn't add the extension.
fn as_exe(chosen: &Path) -> PathBuf {
    let is_exe = |extension: &OsStr| extension.eq_ignore_ascii_case("exe");
    if chosen.extension().is_some_and(is_exe) {
        return chosen.into();
    }
    let mut name = chosen.as_os_str().to_owned();
    name.push(".exe");
    name.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_new_collector_is_always_an_exe() {
        for (chosen, path) in [
            (r"D:\a.exe", r"D:\a.exe"),
            (r"D:\a.EXE", r"D:\a.EXE"),
            (r"D:\a", r"D:\a.exe"),
            (r"D:\Case.v1", r"D:\Case.v1.exe"),
        ] {
            assert_eq!(as_exe(Path::new(chosen)), Path::new(path));
        }
    }
}
