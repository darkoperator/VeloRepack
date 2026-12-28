//! Getting the official Velociraptor exe: the screen, and the line that leads to it.

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::progress::Progress;
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::{ActiveTheme as _, Disableable as _, StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, App, Context, Div, IntoElement, div, px};
use velorepack_core::base::PIN;

use super::section::muted;
use super::{Tone, banner, base_version, choose_file, text};
use crate::state::base::{Download, Status, Work};
use crate::state::{AppState, Screen};

impl AppState {
    pub(super) fn base_setup(&self, cx: &mut Context<Self>) -> AnyElement {
        let version = base_version();
        let reason = match &self.base.status {
            Status::Missing(reason) => reason.clone(),
            _ => None,
        };
        let locked = !self.can_get_base();
        let checkable = reason.is_some();
        let file = PIN.url.rsplit('/').next().unwrap_or_default();

        let download = option(
            "Download",
            "download-about",
            "From Velociraptor's releases on GitHub, about 29 MB. Nothing is downloaded until you \
             press the button.",
            cx,
        )
        .child(
            h_flex().child(
                Button::new("download")
                    .primary()
                    .label(format!("Download {version}"))
                    .disabled(locked)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.download_base(cx);
                        cx.notify();
                    })),
            ),
        );
        let import = option(
            "Import",
            "import-about",
            "For a computer without internet access, or a proxy that asks for a sign-in. Download \
             this file on another computer and choose it here, as it is or unpacked:",
            cx,
        )
        .child(text("base-file", file.into()).text_sm())
        .child(
            h_flex().child(
                Button::new("import")
                    .label("Import…")
                    .disabled(locked)
                    .on_click(cx.listener(|_, _, _, cx| {
                        choose_file(cx, |this, path, cx| this.import_base(path, cx)).detach();
                    })),
            ),
        );
        let back = match self.doc {
            Some(_) => "Back to the collector",
            None => "Not now",
        };

        let content = v_flex()
            .w_full()
            .max_w(px(640.))
            .mx_auto()
            .gap_5()
            .child(
                div()
                    .text_xl()
                    .font_semibold()
                    .child(format!("Set up Velociraptor {version}")),
            )
            .child(format!(
                "VeloRepack saves every collector onto the official Velociraptor {version} exe for \
                 64-bit Windows, and needs its own copy of it. You can open and view collectors \
                 without it."
            ))
            .children(reason.map(|reason| banner("base-reason", Tone::Error, reason, cx)))
            // Above the buttons, so that it is in view in a small window too.
            .children(self.base.work.as_ref().map(|work| progress(work, cx)))
            .children(
                self.base
                    .error
                    .clone()
                    .map(|error| banner("base-error", Tone::Error, error, cx)),
            )
            .child(download)
            .child(import)
            .child(muted(
                "Either way, only the exact file that Rapid7 published and signed is accepted.",
                cx,
            ))
            .child(
                h_flex()
                    .gap_2()
                    .child(Button::new("base-back").label(back).on_click(cx.listener(
                        |this, _, _, cx| {
                            this.leave_base_setup();
                            cx.notify();
                        },
                    )))
                    .when(checkable, |this| {
                        this.child(
                            Button::new("base-check")
                                .label("Check again")
                                .disabled(locked)
                                .on_click(cx.listener(|this, _, _, cx| this.check_base(cx))),
                        )
                    }),
            );
        v_flex()
            .size_full()
            .p_6()
            .child(content)
            .overflow_y_scrollbar()
            .into_any_element()
    }

    /// Says that the exe is missing or on its way, with a button that leads to the setup.
    pub(super) fn base_line(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        if !matches!(self.base.status, Status::Missing(_))
            || matches!(self.screen, Screen::BaseSetup)
            || self.view_only()
        {
            return None;
        }
        let version = base_version();
        let (what, button) = match &self.base.work {
            None => (
                format!("Saving needs the official Velociraptor {version} exe."),
                "Set up…",
            ),
            Some(Work::Importing) => (format!("Importing Velociraptor {version}…"), "Show"),
            Some(Work::Downloading(download)) => {
                let percent = download.percent();
                let percent = percent.map_or(String::new(), |p| format!(" {p}%"));
                (
                    format!("Downloading Velociraptor {version}…{percent}"),
                    "Show",
                )
            }
        };
        let line = h_flex()
            .gap_4()
            .child(text("base-line", what.into()).text_sm())
            .child(
                Button::new("base-setup")
                    .label(button)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.show_base_setup();
                        cx.notify();
                    })),
            );
        Some(line.into_any_element())
    }
}

/// One way to get the exe.
fn option(title: &'static str, id: &'static str, about: &'static str, cx: &App) -> Div {
    v_flex()
        .gap_2()
        .p_4()
        .border_1()
        .border_color(cx.theme().border)
        .rounded(cx.theme().radius)
        .child(div().font_medium().child(title))
        .child(
            text(id, about.into())
                .text_sm()
                .text_color(cx.theme().muted_foreground),
        )
}

fn progress(work: &Work, cx: &mut Context<AppState>) -> AnyElement {
    let checking = |what: &'static str| {
        h_flex()
            .gap_3()
            .child(Spinner::new())
            .child(text("base-progress", what.into()))
            .into_any_element()
    };
    let download = match work {
        Work::Importing => return checking("Importing and checking the file…"),
        Work::Downloading(download) if download.complete() => {
            return checking("Checking the downloaded file…");
        }
        Work::Downloading(download) => download,
    };
    let bar = Progress::new("base-bar").accessibility_label("Download");
    let bar = match download.percent() {
        Some(percent) => bar.value(percent as f32),
        None => bar.loading(true),
    };
    v_flex()
        .gap_2()
        .child(bar)
        .child(
            h_flex()
                .gap_4()
                .justify_between()
                .child(text("base-progress", received(download).into()).text_sm())
                .child(
                    Button::new("download-cancel")
                        .label("Cancel")
                        .disabled(download.cancelling())
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.cancel_download();
                            cx.notify();
                        })),
                ),
        )
        .into_any_element()
}

fn received(download: &Download) -> String {
    let mb = |bytes: u64| format!("{:.1}", bytes as f64 / 1e6);
    if download.cancelling() {
        return "Cancelling… This can take up to 30 seconds.".into();
    }
    match download.total {
        Some(total) => format!("{} of {} MB", mb(download.done), mb(total)),
        None if download.done == 0 => "Connecting…".into(),
        None => format!("{} MB", mb(download.done)),
    }
}
