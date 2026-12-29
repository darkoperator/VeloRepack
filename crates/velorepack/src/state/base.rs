//! Getting the official Velociraptor exe that every save goes onto.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gpui_kit::{AppContext as _, Context, Task};
use velorepack_core::Error;

use super::saving::Dialog;
use super::space::Space;
use super::{AppState, Screen};
use crate::backend::Job;

/// How often the window shows how far a download is.
const REFRESH: Duration = Duration::from_millis(100);

#[derive(Default, PartialEq, Debug)]
pub enum Status {
    /// Not looked at yet.
    #[default]
    Unknown,
    Ready,
    /// There is none, or the reason why the one that is there can't be used.
    Missing(Option<String>),
}

pub enum Work {
    Importing,
    Downloading(Download),
}

#[derive(Default)]
pub struct Download {
    pub done: u64,
    pub total: Option<u64>,
    cancel: Arc<AtomicBool>,
}

impl Download {
    /// Whether all is there and only has to be checked, which can't be cancelled.
    pub fn complete(&self) -> bool {
        self.total.is_some_and(|total| self.done >= total)
    }

    pub fn percent(&self) -> Option<u64> {
        let total = self.total.filter(|total| *total > 0)?;
        Some((self.done.saturating_mul(100) / total).min(100))
    }
}

#[derive(Default)]
pub struct Base {
    pub status: Status,
    pub work: Option<Work>,
    /// Why the last download or import failed.
    pub error: Option<String>,
    /// What is still missing after an import that went well.
    pub note: Option<String>,
    /// The download or import.
    task: Option<Task<()>>,
    /// Passes on how far the download is.
    progress: Option<Task<()>>,
    /// Whether the download or import took the place of a check.
    interrupted: bool,
    /// The check under way. Dropping it discards what it finds.
    check: Option<Task<()>>,
}

impl AppState {
    /// Looks in the background whether the base exe is there and unchanged. Only the last check
    /// counts, and none that began before the exe was replaced or found damaged.
    pub fn check_base(&mut self, cx: &mut Context<Self>) {
        let Some(backend) = &self.backend else { return };
        if self.base.work.is_some() {
            return;
        }
        let ready = cx.background_spawn(backend.ready());
        self.base.check = Some(cx.spawn(async move |this, cx| {
            let ready = ready.await;
            let _ = this.update(cx, |app, cx| {
                app.base.check = None;
                app.base_checked(ready);
                cx.notify();
            });
        }));
    }

    fn base_checked(&mut self, ready: Result<bool, Error>) {
        match ready {
            Ok(true) => self.base_ready(),
            Ok(false) => self.base_lost(None),
            Err(error) => self.base_lost(Some(error.to_string())),
        }
    }

    fn base_ready(&mut self) {
        self.base.status = Status::Ready;
        self.base.error = None;
        self.base.note = None;
        self.leave_base_setup();
    }

    /// Goes to the setup, unless the user is looking at a collector that never could be saved.
    pub(super) fn base_lost(&mut self, reason: Option<String>) {
        let was_ready = self.base.status == Status::Ready;
        self.base.status = Status::Missing(reason);
        self.base.check = None;
        self.space = Space::default();
        if !self.busy()
            && let Some(Dialog::Review { .. } | Dialog::Replace(_)) = self.dialog
        {
            self.dialog = None;
        }
        let at_start = matches!(self.screen, Screen::Welcome) && self.error.is_none();
        if at_start || (was_ready && !matches!(self.screen, Screen::Loading(_))) {
            self.show_base_setup();
        }
    }

    pub fn show_base_setup(&mut self) {
        if !self.busy() && matches!(self.base.status, Status::Missing(_)) {
            self.screen = Screen::BaseSetup;
        }
    }

    pub fn leave_base_setup(&mut self) {
        if let Screen::BaseSetup = self.screen {
            self.leave_loading();
        }
    }

    pub fn download_base(&mut self, cx: &mut Context<Self>) {
        let Some(backend) = self.backend.clone() else {
            return;
        };
        if !self.can_get_base() {
            return;
        }
        let download = Download::default();
        let received = Arc::new(Mutex::new((0, None)));
        let latest = received.clone();
        let progress = move |done, total| {
            if let Ok(mut received) = received.lock() {
                *received = (done, total);
            }
        };
        let job = backend.download(Box::new(progress), download.cancel.clone());
        let job = async move { job.await.map(|()| Vec::new()) };
        self.get_base(Work::Downloading(download), Box::pin(job), cx);
        self.base.progress = Some(cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(REFRESH).await;
                // The job holds the other end until it has finished.
                if Arc::strong_count(&latest) == 1 {
                    return;
                }
                let Ok(received) = latest.lock().map(|received| *received) else {
                    return;
                };
                let running = this.update(cx, |app, cx| {
                    let running = app.download_progress(received);
                    cx.notify();
                    running
                });
                if !running.unwrap_or(false) {
                    return;
                }
            }
        }));
    }

    fn download_progress(&mut self, (done, total): (u64, Option<u64>)) -> bool {
        let Some(Work::Downloading(download)) = &mut self.base.work else {
            return false;
        };
        (download.done, download.total) = (done, total);
        true
    }

    /// Gives up the download. If the connection is stalled, the thread behind it only notices after
    /// up to 30 seconds. Nobody waits for that: it then deletes its own file. If the exe has just
    /// got its place, it stays there: it passed every check, and the next check finds it.
    pub fn cancel_download(&mut self, cx: &mut Context<Self>) {
        let Some(Work::Downloading(download)) = &self.base.work else {
            return;
        };
        if download.complete() {
            return;
        }
        download.cancel.store(true, Ordering::Relaxed);
        self.base.task = None;
        self.end_work();
        self.check_if_interrupted(cx);
    }

    fn end_work(&mut self) {
        self.base.work = None;
        self.base.progress = None;
    }

    /// Makes up for a check that the download or import took the place of.
    fn check_if_interrupted(&mut self, cx: &mut Context<Self>) {
        if self.base.interrupted {
            self.check_base(cx);
        }
    }

    /// Takes the exe from a file, which may be compressed as it is on GitHub.
    pub fn import_base(&mut self, file: PathBuf, cx: &mut Context<Self>) {
        let Some(backend) = self.backend.clone() else {
            return;
        };
        if self.can_get_base() {
            self.get_base(Work::Importing, backend.import(file), cx);
        }
    }

    pub fn can_get_base(&self) -> bool {
        self.base.work.is_none() && matches!(self.base.status, Status::Missing(_))
    }

    fn get_base(&mut self, work: Work, job: Job<Vec<&'static str>>, cx: &mut Context<Self>) {
        self.base.work = Some(work);
        self.base.error = None;
        self.base.note = None;
        // It may have looked at the exe that this replaces.
        self.base.interrupted = self.base.check.take().is_some();
        let job = cx.background_spawn(job);
        self.base.task = Some(cx.spawn(async move |this, cx| {
            let result = job.await;
            let _ = this.update(cx, |app, cx| {
                app.end_work();
                let is_ready = matches!(&result, Ok(missing) if missing.is_empty());
                match result {
                    Ok(missing) if missing.is_empty() => app.base_ready(),
                    Ok(missing) => {
                        app.base.status = Status::Missing(None);
                        let missing = missing.join(", ");
                        app.base.note = Some(format!("Stored. Still missing: {missing}."));
                    }
                    Err(Error::Cancelled) => {}
                    Err(error) => app.base.error = Some(explain(&error)),
                }
                if !is_ready {
                    app.check_if_interrupted(cx);
                }
                cx.notify();
            });
        }));
    }
}

/// Why getting the exe failed, with what a status from the server means.
fn explain(error: &Error) -> String {
    let Error::DownloadStatus(status) = error else {
        return error.to_string();
    };
    let meaning = match status {
        407 => "The proxy asks for a sign-in, which VeloRepack can't do.",
        401 | 403 | 451 => {
            "The download was refused, perhaps by a proxy or web filter on your network."
        }
        404 | 410 => "The file was not found at its address.",
        408 | 429 | 500..=599 => "The server is busy or has a problem. Try again later.",
        _ => "The server gave an unexpected answer.",
    };
    format!(
        "{meaning} (HTTP status {status}) You can also download the file on another computer and \
         import it."
    )
}
