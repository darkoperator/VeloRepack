//! Saving a new collector, and what must not happen meanwhile or without asking.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use gpui_kit::{AppContext as _, Context};
use velorepack_core::Error;
use velorepack_core::catalog::Catalog;
use velorepack_core::save::{IfExists, Saved, suggested_name};
use velorepack_core::settings::{Change, Settings, changes};
use velorepack_core::upgrade::Severity;
use windows_sys::Win32::Foundation::SYSTEMTIME;
use windows_sys::Win32::System::SystemInformation::GetLocalTime;

use super::base::Status;
use super::{AppState, Screen};
use crate::backend::Order;

/// What is shown over the window.
pub enum Dialog {
    /// What a save would do. `choosing` while Windows asks for the file name.
    Review {
        choosing: bool,
    },
    Saving,
    Saved(Saved),
    Failed(String),
    /// Whether to give up unsaved changes.
    Unsaved(Next),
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

impl AppState {
    /// What the user changed since the collector was opened.
    pub fn changes(&self) -> Vec<Change> {
        self.doc.as_ref().map_or_else(Vec::new, |doc| {
            let (config, cat) = (&doc.opened.config, Catalog::builtin());
            changes(&doc.before, &doc.now, config, cat)
        })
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

    /// Whether a save is running or Windows is asking for the file name. Nothing else may start.
    pub fn busy(&self) -> bool {
        matches!(
            self.dialog,
            Some(Dialog::Review { choosing: true } | Dialog::Saving)
        )
    }

    /// Shows what a save would do.
    pub fn review(&mut self) {
        let editing = matches!(self.screen, Screen::Editing);
        if editing && !self.busy() && self.obstacle().is_none() {
            self.dialog = Some(Dialog::Review { choosing: false });
        }
    }

    /// Lets Windows ask for the file name, and then saves.
    pub fn choose_destination(&mut self, cx: &mut Context<Self>) {
        let Some(doc) = self.doc.as_ref().filter(|_| self.can_choose_destination()) else {
            return;
        };
        let folder = doc.path.parent().unwrap_or(Path::new("")).to_owned();
        let name = suggested_name(&doc.path, local_time());
        let answer = cx.prompt_for_new_path(&folder, Some(&name));
        self.dialog = Some(Dialog::Review { choosing: true });
        cx.spawn(async move |this, cx| {
            let chosen = match answer.await {
                Ok(Ok(Some(path))) => {
                    // The disk may be slow to answer.
                    let exists = cx.background_spawn(async move {
                        let exists = std::fs::symlink_metadata(&path).is_ok();
                        destination(&path, exists)
                    });
                    Ok(Some(exists.await))
                }
                Ok(Ok(None)) | Err(_) => Ok(None),
                Ok(Err(error)) => Err(format!("Windows can't show the file dialog: {error}")),
            };
            let _ = this.update(cx, |app, cx| {
                app.destination_chosen(chosen, cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn destination_chosen(
        &mut self,
        chosen: Result<Option<(PathBuf, IfExists)>, String>,
        cx: &mut Context<Self>,
    ) {
        self.dialog = match &chosen {
            Err(error) => Some(Dialog::Failed(error.clone())),
            // The base exe may have been found damaged meanwhile.
            Ok(_) if self.obstacle().is_some() => None,
            Ok(_) => Some(Dialog::Review { choosing: false }),
        };
        if let Ok(Some((dest, if_exists))) = chosen {
            self.save_to(dest, if_exists, cx);
        }
    }

    fn save_to(&mut self, dest: PathBuf, if_exists: IfExists, cx: &mut Context<Self>) {
        let (Some(doc), Some(backend)) = (&self.doc, &self.backend) else {
            return;
        };
        if !self.can_choose_destination() {
            return;
        }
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
            let _ = this.update(cx, |app, cx| {
                let failed = result.is_err();
                app.save_finished(settings, result);
                if failed {
                    // The base exe may be the cause, whatever the message is about.
                    app.check_base(cx);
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

    pub fn close_dialog(&mut self) {
        if !self.busy() {
            self.dialog = None;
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

/// The file to write for a name chosen in the Windows dialog, and what the user agreed to. Windows
/// has asked about replacing a file of the chosen name, but not about one with `.exe` added.
fn destination(chosen: &Path, exists: bool) -> (PathBuf, IfExists) {
    let is_exe = |extension: &OsStr| extension.eq_ignore_ascii_case("exe");
    if !chosen.extension().is_some_and(is_exe) {
        let mut name = chosen.as_os_str().to_owned();
        name.push(".exe");
        return (name.into(), IfExists::Refuse);
    }
    let if_exists = match exists {
        true => IfExists::Replace,
        false => IfExists::Refuse,
    };
    (chosen.into(), if_exists)
}

/// The year, month, day, hour and minute on the user's clock.
fn local_time() -> (i32, u8, u8, u8, u8) {
    let mut now = SYSTEMTIME::default();
    // SAFETY: the pointer is valid for the whole call, which only writes a SYSTEMTIME to it.
    unsafe { GetLocalTime(&raw mut now) };
    (
        now.wYear.into(),
        now.wMonth as u8,
        now.wDay as u8,
        now.wHour as u8,
        now.wMinute as u8,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_name_that_was_asked_about_is_replaced() {
        for (chosen, exists, path, if_exists) in [
            (r"D:\a.exe", true, r"D:\a.exe", IfExists::Replace),
            (r"D:\a.EXE", false, r"D:\a.EXE", IfExists::Refuse),
            // Windows asked about `a`, not about `a.exe`.
            (r"D:\a", true, r"D:\a.exe", IfExists::Refuse),
            (r"D:\Case.v1", false, r"D:\Case.v1.exe", IfExists::Refuse),
        ] {
            assert_eq!(
                destination(Path::new(chosen), exists),
                (path.into(), if_exists),
                "{chosen}"
            );
        }
    }
}
