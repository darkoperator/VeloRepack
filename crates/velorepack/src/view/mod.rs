//! The window's contents: a header, the settings and a footer.

mod artifacts;
mod base_setup;
mod behaviour;
mod limits;
pub mod menu;
pub mod quick;
pub mod save_dialog;
mod section;
#[cfg(test)]
mod tests;
mod upload;

use std::path::PathBuf;

use gpui_kit::component::alert::Alert;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, IconName, StyledExt as _, h_flex, v_flex,
};
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, App, Context, Div, ElementId, Entity, ExternalPaths, IntoElement,
    PathPromptOptions, Pixels, Render, RenderOnce, Role, SharedString, Task, TestSupportExt as _,
    Window, div, px,
};
use velorepack_core::catalog::Catalog;
use velorepack_core::platform::SYSTEM;
use velorepack_core::upgrade::Severity;

use crate::state::saving::Obstacle;
use crate::state::{AppState, Doc, Screen, file_name};

/// Asks before the window closes with unsaved changes, and keeps it open during a save.
pub fn guard_closing(app: &Entity<AppState>, window: &Window, cx: &App) {
    let app = app.clone();
    window.on_window_should_close(cx, move |_, cx| {
        app.update(cx, |app, cx| {
            cx.notify();
            app.request_close()
        })
    });
}

impl Render for AppState {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_form(window, cx);
        self.sync_dialog(window, cx);
        self.measure(cx);
        let content = match (&self.screen, &self.doc) {
            (Screen::Loading(what), _) => loading(what.clone(), cx).into_any_element(),
            (Screen::BaseSetup, _) => self.base_setup(cx),
            (Screen::Editing, Some(doc)) => v_flex()
                .size_full()
                .child(header(doc, cx))
                .child(self.settings(doc, cx))
                .child(self.footer(cx))
                .into_any_element(),
            _ => self.welcome(cx).into_any_element(),
        };
        div()
            .id("window")
            .relative()
            .size_full()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .drag_over::<ExternalPaths>(|style, _, _, cx| style.bg(cx.theme().drop_target))
            .on_drop(cx.listener(|this, files: &ExternalPaths, _, cx| {
                if let Some(path) = files.paths().first() {
                    this.open(path.clone(), cx);
                    cx.notify();
                }
            }))
            .child(content)
            .children(self.dialog(window, cx))
    }
}

impl AppState {
    fn welcome(&self, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .size_full()
            .items_center()
            .justify_center()
            .gap_4()
            .p_6()
            .child(
                div()
                    .text_xl()
                    .font_semibold()
                    .child("Open a Velociraptor offline collector"),
            )
            .child(
                div()
                    .text_color(cx.theme().muted_foreground)
                    .child("Choose the collector's .exe file, or drop it here. It is never run."),
            )
            .child(open_button(cx).primary())
            .children(self.base_line(cx))
            .child(about_button(cx))
            .when_some(self.error.clone(), |this, error| {
                this.child(div().w_full().max_w(px(560.)).child(banner(
                    "error",
                    Tone::Error,
                    error,
                    cx,
                )))
            })
    }

    /// Everything between the header and the footer.
    fn settings(&self, doc: &Doc, cx: &mut Context<Self>) -> impl IntoElement {
        let blocks = doc.opened.notes.iter();
        let blocks = blocks.filter(|note| note.severity == Severity::Block);
        let alerts = self
            .error
            .iter()
            .map(|error| (Tone::Error, error.clone()))
            .chain(blocks.map(|note| (Tone::Error, note.text.clone())))
            .chain(
                doc.opened
                    .view_only
                    .iter()
                    .map(|why| (Tone::Info, why.clone())),
            );
        let alerts: Vec<_> = alerts
            .enumerate()
            .map(|(i, (tone, text))| banner(("alert", i), tone, text, cx))
            .collect();
        div().flex_1().min_h_0().child(
            v_flex()
                .size_full()
                .p_6()
                .gap_5()
                .children(alerts)
                .child(self.quick_settings(doc, cx))
                .child(
                    v_flex()
                        .pt_3()
                        .gap_2()
                        .border_t_1()
                        .border_color(cx.theme().border)
                        .child(self.artifacts_section(doc, cx))
                        .child(self.kape_section(doc, cx))
                        .child(self.behaviour_section(doc, cx))
                        .child(self.limits_section(doc, cx))
                        .child(self.upload_section(doc, cx)),
                )
                .overflow_y_scrollbar(),
        )
    }

    fn footer(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let obstacle = self.obstacle();
        // The other reasons have a line of their own.
        let explained = matches!(obstacle, Some(Obstacle::NoBase | Obstacle::TooLarge));
        let why = obstacle.filter(|_| !explained);
        let status = v_flex()
            .flex_1()
            .min_w_0()
            .gap_1()
            .text_sm()
            .text_color(cx.theme().muted_foreground)
            .child(text("footer-status", self.status().into()))
            .children(why.map(|why| text("footer-why", why.text().into())));
        v_flex()
            .flex_shrink_0()
            .border_t_1()
            .border_color(cx.theme().border)
            .children(self.too_large_lines(cx))
            .children(
                self.base_line(cx)
                    .map(|line| div().px_6().pt_3().child(line)),
            )
            .child(
                bar(cx).child(status).child(
                    Button::new("save")
                        .primary()
                        .label("Save new collector…")
                        .disabled(obstacle.is_some())
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.review();
                            cx.notify();
                        })),
                ),
            )
    }

    /// The changes, the notes and the space used, in short.
    fn status(&self) -> String {
        let count = |n: usize, one: &str| match n {
            1 => format!("1 {one}"),
            n => format!("{n} {one}s"),
        };
        let mut parts = vec![match self.changes().len() {
            0 => "No changes".into(),
            n if self.dirty() => count(n, "change"),
            n => format!("{}, saved", count(n, "change")),
        }];
        let notes = self.doc.as_ref().map_or(0, |doc| doc.opened.notes.len());
        if notes > 0 {
            parts.push(count(notes, "upgrade note"));
        }
        if let Some(usage) = &self.space.usage {
            parts.push(format!("{}% of the space used", usage.percent()));
        }
        parts.join(" · ")
    }

    /// What the user can do about settings that don't fit.
    fn too_large_lines(&self, cx: &App) -> Option<Div> {
        let usage = self.space.usage.as_ref().filter(|usage| !usage.fits())?;
        let sizes: Vec<String> = usage
            .largest
            .iter()
            .map(|(name, size)| format!("{name} ({} bytes)", grouped(*size)))
            .collect();
        let size = format!(
            "The settings are too large to save: they take up {} bytes, but only {} bytes are \
             available.",
            grouped(usage.used),
            grouped(usage.capacity)
        );
        let triage = self
            .doc
            .as_ref()
            .is_some_and(|doc| doc.now.triage.is_some());
        let advice = if triage {
            "Unticking Windows.Triage.Targets removes its definition. The others stay in the \
             collector even if you untick them."
        } else {
            "They stay in the collector even if you untick them."
        };
        let largest = format!(
            "The largest embedded artifacts are {}. {advice}",
            sizes.join(", ")
        );
        let lines = v_flex()
            .px_6()
            .pt_3()
            .gap_1()
            .child(message("too-large", Tone::Error, size, cx))
            .child(message("largest", Tone::Info, largest, cx));
        Some(lines)
    }
}

/// `79,560` for 79560.
fn grouped(n: impl ToString) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn show_version((major, minor, patch): (u16, u16, u16)) -> String {
    format!("v{major}.{minor}.{patch}")
}

/// The release that collectors are saved onto.
fn base_version() -> String {
    show_version(Catalog::builtin().base_version())
}

fn header(doc: &Doc, cx: &mut Context<AppState>) -> impl IntoElement {
    let found = doc.opened.info.version.map(show_version);
    let found = found.unwrap_or_else(|| "unknown version".into());
    let version = if doc.opened.view_only.is_some() {
        found
    } else {
        format!("{found} → {}", base_version())
    };
    bar(cx)
        .border_b_1()
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .child(div().truncate().font_semibold().child(file_name(&doc.path)))
                .child(
                    div()
                        .text_sm()
                        .text_color(cx.theme().muted_foreground)
                        .child(version),
                ),
        )
        .child(
            h_flex()
                .flex_shrink_0()
                .gap_2()
                .child(about_button(cx))
                .child(open_button(cx)),
        )
}

/// The header or the footer.
fn bar(cx: &App) -> Div {
    h_flex()
        .flex_shrink_0()
        .px_6()
        .py_3()
        .gap_4()
        .justify_between()
        .border_color(cx.theme().border)
}

fn loading(what: String, cx: &mut Context<AppState>) -> impl IntoElement {
    v_flex()
        .size_full()
        .items_center()
        .justify_center()
        .gap_4()
        .p_6()
        .child(Spinner::new())
        .child(text("loading", what.into()).max_w_full().truncate())
        .child(
            Button::new("loading-cancel")
                .label("Cancel")
                .on_click(cx.listener(|this, _, _, cx| {
                    this.cancel_loading();
                    cx.notify();
                })),
        )
}

fn about_button(cx: &mut Context<AppState>) -> Button {
    Button::new("about")
        .ghost()
        .label("About")
        .on_click(cx.listener(|this, _, _, cx| {
            this.about();
            cx.notify();
        }))
}

fn open_button(cx: &mut Context<AppState>) -> Button {
    Button::new("open")
        .label("Open…")
        .icon(IconName::FolderOpen)
        .on_click(cx.listener(|_, _, _, cx| {
            choose_file(cx, |this, path, cx| this.open(path, cx)).detach();
        }))
}

/// Lets the user pick one existing file and hands it over.
fn choose_file(
    cx: &mut Context<AppState>,
    then: impl FnOnce(&mut AppState, PathBuf, &mut Context<AppState>) + 'static,
) -> Task<()> {
    let answer = cx.prompt_for_paths(PathPromptOptions {
        files: true,
        directories: false,
        multiple: false,
        prompt: None,
    });
    cx.spawn(async move |this, cx| {
        let Ok(answer) = answer.await else { return };
        let _ = this.update(cx, |app, cx| {
            match answer {
                Ok(paths) => {
                    if let Some(path) = paths.into_iter().flatten().next() {
                        then(app, path, cx);
                    }
                }
                Err(error) => {
                    app.fail(format!("{SYSTEM} can't show the file dialog: {error}"));
                }
            }
            cx.notify();
        });
    })
}

/// A setting: its name on the left, its controls and messages below each other on the right.
#[derive(IntoElement)]
struct Row {
    name: &'static str,
    width: Pixels,
    content: Div,
}

fn row(name: &'static str) -> Row {
    Row {
        name,
        width: px(112.),
        content: v_flex().flex_1().min_w_0().gap_2(),
    }
}

impl Row {
    /// With room for the longer names in the sections.
    fn wide(mut self) -> Self {
        self.width = px(152.);
        self
    }
}

impl ParentElement for Row {
    fn extend(&mut self, elements: impl IntoIterator<Item = AnyElement>) {
        self.content.extend(elements);
    }
}

impl RenderOnce for Row {
    fn render(self, _: &mut Window, _: &mut App) -> impl IntoElement {
        // As high as a control, so that the name lines up with the first one.
        let name = h_flex().w(self.width).h(px(32.)).flex_shrink_0();
        h_flex()
            .items_start()
            .gap_4()
            .child(name.font_medium().child(self.name))
            .child(self.content)
    }
}

/// Text that assistive technology and tests can find.
fn text(id: &'static str, text: SharedString) -> impl IntoElement + Styled {
    div()
        .id(id)
        .test_support()
        .role(Role::Status)
        .aria_label(text.clone())
        .child(text)
}

#[derive(Clone, Copy, PartialEq)]
enum Tone {
    Error,
    Warning,
    Info,
}

/// A line of text beside the setting it is about.
fn message(
    id: impl Into<ElementId>,
    tone: Tone,
    text: impl Into<SharedString>,
    cx: &App,
) -> impl IntoElement {
    let text = text.into();
    let (icon, color) = match tone {
        Tone::Error => (IconName::CircleX, cx.theme().red),
        Tone::Warning => (IconName::TriangleAlert, cx.theme().yellow),
        Tone::Info => (IconName::Info, cx.theme().muted_foreground),
    };
    h_flex()
        .id(id)
        .test_support()
        .role(Role::Status)
        .aria_label(text.clone())
        .items_start()
        .gap_2()
        .text_sm()
        .child(Icon::new(icon).flex_shrink_0().mt(px(5.)).text_color(color))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .when(tone == Tone::Error, |this| this.text_color(color))
                .child(text),
        )
}

/// Something about the whole collector, above the settings.
fn banner(id: impl Into<ElementId>, tone: Tone, text: String, cx: &App) -> AnyElement {
    let text = SharedString::from(text);
    let alert = match tone {
        Tone::Error => Alert::error("alert", text.clone()),
        Tone::Warning => Alert::warning("alert", text.clone()),
        Tone::Info => Alert::info("alert", text.clone()),
    };
    div()
        .id(id)
        .test_support()
        .role(Role::Status)
        .aria_label(text)
        // The kit colours the text like the border, which is hard to read on a light background.
        .child(alert.text_color(cx.theme().foreground))
        .into_any_element()
}
