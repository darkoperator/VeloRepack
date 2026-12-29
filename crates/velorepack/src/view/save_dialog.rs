//! The dialog over the window: what a save will do, how it went, unsaved changes, and the licence.

use std::mem::{Discriminant, discriminant};
use std::path::PathBuf;

use gpui_kit::base::FocusTrapElement as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::clipboard::Clipboard;
use gpui_kit::component::scroll::{Scrollbar, ScrollbarMode};
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Sizable as _, StyledExt as _, h_flex, v_flex,
};
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, App, Context, Div, FocusHandle, KeyDownEvent, Pixels, Role, ScrollHandle,
    SharedString, TestSupportExt as _, Window, div, px,
};
use velorepack_core::save::Saved;
use velorepack_core::upgrade::Severity;

use super::section::{check, muted};
use super::upload::destination_title;
use super::{Tone, banner, grouped, message, text};
use crate::clock;
use crate::legal::LegalText;
use crate::state::AppState;
use crate::state::saving::{Dialog, Next, Replace};

const SIGNATURE: &str = "Repacking breaks Rapid7's signature on the exe. Antivirus or application \
                         control may warn about the new collector or block it.";
const TEST_IT: &str = "Test this collector before you rely on it. Don't run it on this computer \
                       unless you want to collect from it.";

const LICENCE: &str = "Copyright © 2026 the VeloRepack authors. This is free software: you may pass \
                       it on and change it under the GNU Affero General Public License, version 3 \
                       or later. Whoever you give it to must be able to get its source code. It \
                       comes without any warranty.";
const OTHERS: &str = "It contains artifact definitions and queries of Velociraptor, Copyright © \
                      2019-2025 Rapid7 Inc., under the same licence, and software of others under \
                      their own. VeloRepack is not a product of Rapid7.";

/// Where the keyboard goes while a dialog is shown, and where it was before.
pub struct DialogFocus {
    focus: FocusHandle,
    /// The button that Enter presses, in a dialog that has one.
    safe: FocusHandle,
    previous: Option<FocusHandle>,
    shown: Discriminant<Dialog>,
    scroll: ScrollHandle,
}

impl AppState {
    /// Moves the keyboard focus into a new dialog, and back when it is gone.
    pub(super) fn sync_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let shown = self.dialog.as_ref().map(discriminant);
        if shown == self.dialog_focus.as_ref().map(|focus| focus.shown) {
            return;
        }
        let before = self.dialog_focus.take();
        let Some(shown) = shown else {
            if let Some(previous) = before.and_then(|focus| focus.previous) {
                previous.focus(window, cx);
            }
            return;
        };
        let focus = cx.focus_handle();
        let previous = match before {
            Some(before) => before.previous,
            None => window.focused(cx),
        };
        let safe = cx.focus_handle();
        match self.dialog {
            Some(Dialog::Replace(_)) => safe.focus(window, cx),
            _ => focus.focus(window, cx),
        }
        self.dialog_focus = Some(DialogFocus {
            focus,
            safe,
            previous,
            shown,
            scroll: ScrollHandle::new(),
        });
    }

    pub(super) fn dialog(&self, window: &Window, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (dialog, focus) = (self.dialog.as_ref()?, self.dialog_focus.as_ref()?);
        let height = (window.viewport_size().height - px(260.)).max(px(160.));
        let (title, body, buttons) = match dialog {
            Dialog::Review { choosing } => (
                "Save a new collector",
                self.review_body(cx),
                self.review_buttons(*choosing, cx),
            ),
            Dialog::Replace(asked) => (
                "Replace this file?",
                replace_body(asked, cx),
                replace_buttons(asked, &focus.safe, cx),
            ),
            Dialog::Saving => (
                "Saving",
                h_flex().gap_3().child(Spinner::new()).child(text(
                    "saving",
                    "Saving the new collector and reading it back…".into(),
                )),
                buttons(),
            ),
            Dialog::Saved(saved) => ("Saved", saved_body(saved, cx), saved_buttons(saved, cx)),
            Dialog::Failed(error) => (
                "Saving failed",
                v_flex()
                    .gap_3()
                    .child(banner("save-error", Tone::Error, error.clone(), cx))
                    .when(self.dirty(), |this| {
                        this.child("Your changes are still here.")
                    }),
                buttons().child(close_button("Close", cx).primary()),
            ),
            Dialog::About(shown) => (
                "About VeloRepack",
                about_body(shown.as_ref(), cx),
                about_buttons(cx),
            ),
            Dialog::Unsaved(next) => {
                let question = match next {
                    Next::Open(_) => "Opening another collector discards your unsaved changes.",
                    Next::Close => "Closing VeloRepack discards your unsaved changes.",
                };
                (
                    "Discard unsaved changes?",
                    v_flex().child(text("unsaved", question.into())),
                    unsaved_buttons(cx),
                )
            }
        };
        let card = v_flex()
            .w_full()
            .gap_4()
            .p_6()
            .bg(cx.theme().background)
            .border_1()
            .border_color(cx.theme().border)
            .rounded(cx.theme().radius_lg)
            .shadow_lg()
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                if event.keystroke.key == "escape" {
                    this.close_dialog();
                    cx.notify();
                }
            }))
            .child(div().text_lg().font_semibold().child(title))
            .child(scrolling(body, height, &focus.scroll))
            // Outside the scrolling part, so that it is always seen.
            .when(matches!(dialog, Dialog::Review { .. }), |this| {
                this.child(message("signature", Tone::Warning, SIGNATURE, cx))
            })
            .child(buttons)
            .focus_trap("dialog-content", &focus.focus);
        let overlay = h_flex()
            .absolute()
            .inset_0()
            .occlude()
            .justify_center()
            .p_6()
            .bg(gpui_kit::black().opacity(0.5))
            .child(
                div()
                    .id("dialog")
                    .test_support()
                    .role(Role::Dialog)
                    .aria_label(title)
                    .w_full()
                    .max_w(px(640.))
                    .child(card),
            );
        Some(overlay.into_any_element())
    }

    fn review_body(&self, cx: &mut Context<Self>) -> Div {
        let Some(doc) = &self.doc else {
            return v_flex();
        };
        let changes = self.changes();
        let changes = if changes.is_empty() {
            v_flex().child(muted("The settings are as they were opened.", cx))
        } else {
            let lines = changes.into_iter().enumerate().map(|(i, change)| {
                let line = SharedString::from(format!("{}: {}", change.label, change.detail));
                div()
                    .id(("change", i))
                    .test_support()
                    .role(Role::ListItem)
                    .aria_label(line.clone())
                    .text_sm()
                    .child(line)
            });
            v_flex().gap_1().children(lines)
        };

        let warnings = self.warnings().into_iter().enumerate();
        let warnings: Vec<_> = warnings
            .map(|(i, text)| message(("warning", i), Tone::Warning, text, cx))
            .collect();

        let notes = &doc.opened.notes;
        let to_tick = notes.iter().filter(|n| n.severity == Severity::Acknowledge);
        let to_tick: Vec<_> = to_tick
            .map(|note| {
                let id = note.id.clone();
                check(SharedString::from(format!("ack:{id}")), note.text.clone())
                    .checked(doc.acknowledged.contains(&id))
                    .on_click(cx.listener(move |this, on: &bool, _, cx| {
                        this.acknowledge(&id, *on);
                        cx.notify();
                    }))
            })
            .collect();
        let infos = notes.iter().filter(|n| n.severity == Severity::Info);
        let infos: Vec<_> = infos
            .enumerate()
            .map(|(i, note)| message(("note", i), Tone::Info, note.text.clone(), cx))
            .collect();

        v_flex()
            .gap_5()
            .child(part("Your changes").child(changes))
            .child(
                part("Where the results go").child(
                    text("review-destination", destination_title(&doc.now).into()).text_sm(),
                ),
            )
            .when(!warnings.is_empty(), |this| {
                this.child(part("Warnings about these settings").children(warnings))
            })
            .when(!to_tick.is_empty(), |this| {
                this.child(part("Confirm these upgrade notes").children(to_tick))
            })
            .when(!infos.is_empty(), |this| {
                this.child(part("Upgrade notes").children(infos))
            })
    }

    fn review_buttons(&self, choosing: bool, cx: &mut Context<Self>) -> Div {
        let hint = if !self.all_acknowledged() {
            "Tick the notes that need your confirmation."
        } else if self.measuring() {
            "Measuring the settings…"
        } else {
            self.obstacle().map_or("", |obstacle| obstacle.text())
        };
        let hint = text("save-hint", hint.into())
            .flex_1()
            .min_w_0()
            .text_sm()
            .text_color(cx.theme().muted_foreground);
        buttons()
            .child(hint)
            .child(
                Button::new("save-cancel")
                    .label("Cancel")
                    .disabled(choosing)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.close_dialog();
                        cx.notify();
                    })),
            )
            .child(
                Button::new("save-confirm")
                    .primary()
                    .label("Choose where to save…")
                    .disabled(!self.can_choose_destination())
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.choose_destination(cx);
                        cx.notify();
                    })),
            )
    }
}

/// A heading with what belongs to it.
fn part(title: &'static str) -> Div {
    v_flex().gap_2().child(div().font_medium().child(title))
}

fn buttons() -> Div {
    h_flex().justify_end().gap_2()
}

/// As high as its content, up to `height`. The scrollbar stays visible if there is more.
fn scrolling(body: Div, height: Pixels, handle: &ScrollHandle) -> impl IntoElement {
    div()
        .relative()
        .w_full()
        .child(
            body.id("dialog-body")
                .w_full()
                .max_h(height)
                .pr_4()
                .overflow_y_scroll()
                .track_scroll(handle),
        )
        .child(Scrollbar::vertical(handle).mode(ScrollbarMode::Always))
}

fn close_button(label: &'static str, cx: &mut Context<AppState>) -> Button {
    Button::new("dialog-close")
        .label(label)
        .on_click(cx.listener(|this, _, _, cx| {
            this.close_dialog();
            cx.notify();
        }))
}

fn replace_body(asked: &Replace, cx: &App) -> Div {
    let path = asked.dest.display().to_string();
    let time = clock::show(asked.found.modified);
    let facts = format!(
        "{} bytes, changed {}",
        grouped(asked.found.size),
        time.unwrap_or_else(|| "at an unknown time".into())
    );
    v_flex()
        .gap_4()
        .when(asked.changed, |this| {
            let text = "The file has changed since you were asked. This is what is there now.";
            this.child(message("replace-changed", Tone::Warning, text, cx))
        })
        .child(
            v_flex()
                .gap_1()
                .child(text("replace-path", path.into()))
                .child(
                    text("replace-facts", facts.into())
                        .text_sm()
                        .text_color(cx.theme().muted_foreground),
                ),
        )
        .child("The new collector takes its place, and the file that is there now is deleted.")
}

fn replace_buttons(asked: &Replace, safe: &FocusHandle, cx: &mut Context<AppState>) -> Div {
    buttons()
        .child(
            Button::new("replace-confirm")
                .danger()
                .label("Replace")
                .disabled(asked.looking)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.replace(cx);
                    cx.notify();
                })),
        )
        .child(
            Button::new("replace-other")
                .primary()
                .track_focus(safe)
                .label("Choose another name")
                .disabled(asked.looking)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.choose_another_name(cx);
                    cx.notify();
                })),
        )
}

fn saved_body(saved: &Saved, cx: &App) -> Div {
    let path = saved.path.display().to_string();
    let hash = SharedString::from(&saved.sha256);
    v_flex()
        .gap_4()
        .child(part("New collector").child(text("saved-path", path.into())))
        .child(
            v_flex()
                .gap_1()
                .child(
                    h_flex()
                        .gap_2()
                        .child(div().font_medium().child("SHA-256"))
                        .child(
                            Clipboard::new("saved-copy")
                                .value(hash.clone())
                                .label("Copy")
                                .accessibility_label("Copy the SHA-256")
                                .small(),
                        ),
                )
                .child(
                    text("saved-hash", hash)
                        .font_family(cx.theme().mono_font_family.clone())
                        .text_sm(),
                ),
        )
        .children(saved.undeleted_previous.as_ref().map(|previous| {
            let text = format!(
                "The file that was replaced could not be deleted. It is now {}.",
                previous.display()
            );
            message("saved-previous", Tone::Warning, text, cx)
        }))
        .child(message("test-it", Tone::Warning, TEST_IT, cx))
}

fn saved_buttons(saved: &Saved, cx: &mut Context<AppState>) -> Div {
    let path = saved.path.clone();
    buttons()
        .child(
            Button::new("saved-show")
                .label("Show in folder")
                // Opens Explorer with the file selected. It is not run.
                .on_click(move |_, _, cx| cx.reveal_path(&path)),
        )
        .child(close_button("Done", cx).primary())
}

fn about_body(shown: Option<&Result<PathBuf, String>>, cx: &App) -> Div {
    let version = concat!("Version ", env!("CARGO_PKG_VERSION"));
    v_flex()
        .gap_3()
        .child(text("about-version", version.into()))
        .child(text("about-licence", LICENCE.into()).text_sm())
        .child(text("about-others", OTHERS.into()).text_sm())
        .children(shown.map(|shown| {
            let (tone, text) = match shown {
                Ok(path) => (Tone::Info, format!("The text is in {}.", path.display())),
                Err(error) => (Tone::Error, format!("The text can't be shown: {error}")),
            };
            message("about-text", tone, text, cx)
        }))
}

fn about_buttons(cx: &mut Context<AppState>) -> Div {
    let show = |id, label, text, cx: &mut Context<AppState>| {
        Button::new(id)
            .label(label)
            .on_click(cx.listener(move |this, _, _, cx| this.show_legal_text(text, cx)))
    };
    buttons()
        .child(show(
            "about-show-licence",
            "Licence",
            LegalText::Licence,
            cx,
        ))
        .child(show(
            "about-show-others",
            "Third-party notices",
            LegalText::ThirdParties,
            cx,
        ))
        .child(close_button("Close", cx).primary())
}

fn unsaved_buttons(cx: &mut Context<AppState>) -> Div {
    buttons()
        .child(
            Button::new("unsaved-discard")
                .danger()
                .label("Discard changes")
                .on_click(cx.listener(|this, _, window, cx| {
                    if this.discard(cx) {
                        window.remove_window();
                    }
                    cx.notify();
                })),
        )
        .child(
            Button::new("unsaved-cancel")
                .primary()
                .label("Keep editing")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.close_dialog();
                    cx.notify();
                })),
        )
}
