//! How much of the space for settings in the base exe they take up.

use std::time::Duration;

use gpui_kit::{AppContext as _, Context, Task};
use velorepack_core::Error;
use velorepack_core::catalog::Catalog;
use velorepack_core::save::largest_definitions;
use velorepack_core::settings::Settings;

use super::AppState;
use super::base::Status;

/// How long the settings must stay the same before they are measured.
const PAUSE: Duration = Duration::from_millis(300);
/// How many artifacts to name if the settings don't fit.
const NAMED: usize = 3;

#[derive(PartialEq, Debug)]
pub struct Usage {
    pub used: usize,
    pub capacity: usize,
    /// If the settings don't fit: the largest embedded artifacts with their sizes.
    pub largest: Vec<(String, usize)>,
}

impl Usage {
    pub fn fits(&self) -> bool {
        self.used <= self.capacity
    }

    /// Rounded up, so that only settings that fit show 100 or less.
    pub fn percent(&self) -> usize {
        (self.used * 100).div_ceil(self.capacity.max(1))
    }
}

#[derive(Default)]
pub struct Space {
    /// Of the settings measured last, which may have changed since.
    pub usage: Option<Usage>,
    /// The settings that were or are being measured.
    asked: Option<Settings>,
    task: Option<Task<()>>,
}

impl AppState {
    /// Measures the settings in the background if they changed. Only the last measurement counts.
    pub fn measure(&mut self, cx: &mut Context<Self>) {
        let (Some(backend), Some(doc)) = (&self.backend, &self.doc) else {
            return;
        };
        if self.base.status != Status::Ready
            || doc.opened.view_only.is_some()
            || self.space.asked.as_ref() == Some(&doc.now)
        {
            return;
        }
        let (backend, settings) = (backend.clone(), doc.now.clone());
        let config = doc.opened.config.clone();
        self.space.asked = Some(settings.clone());
        self.space.task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(PAUSE).await;
            let usage = cx.background_spawn(async move {
                let estimate = backend.estimate(config.clone(), settings.clone());
                let (used, capacity) = estimate.await?;
                let mut largest = Vec::new();
                if used > capacity {
                    let mut config = config;
                    settings.apply(&mut config, Catalog::builtin());
                    largest = largest_definitions(&config);
                    largest.truncate(NAMED);
                }
                Ok(Usage {
                    used,
                    capacity,
                    largest,
                })
            });
            let usage = usage.await;
            let _ = this.update(cx, |app, cx| {
                app.measured(usage);
                cx.notify();
            });
        }));
    }

    fn measured(&mut self, usage: Result<Usage, Error>) {
        self.space.task = None;
        match usage {
            Ok(usage) => self.space.usage = Some(usage),
            Err(error @ (Error::BaseTampered | Error::BaseMissing)) => {
                self.base_lost(Some(error.to_string()));
            }
            // A save measures again and says what is wrong.
            Err(_) => self.space.usage = None,
        }
    }

    /// Whether the settings as they are now are still to be measured.
    pub fn measuring(&self) -> bool {
        let doc = self.doc.as_ref();
        self.space.task.is_some() || doc.is_some_and(|d| self.space.asked.as_ref() != Some(&d.now))
    }

    /// Whether it is known that the settings don't fit.
    pub fn too_large(&self) -> bool {
        self.space.usage.as_ref().is_some_and(|usage| !usage.fits())
    }
}
