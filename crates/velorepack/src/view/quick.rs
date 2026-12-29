//! The settings that change from case to case.

use std::path::{Path, PathBuf};

use gpui_kit::component::button::Button;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{Input, InputContentType, InputEvent, InputState};
use gpui_kit::component::select::{Select, SelectEvent, SelectState};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, IconName, IndexPath, h_flex, v_flex,
};
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, App, Context, Div, Entity, IntoElement, Pixels, SharedString, Subscription, Window,
    div, px,
};
use velorepack_core::settings::{Field, IisState, Protection, Settings};

use super::artifacts::ArtifactFields;
use super::behaviour::TriageFields;
use super::limits::LimitFields;
use super::section::list_height;
use super::upload::UploadFields;
use super::{Row, Tone, choose_file, message, row, text};
use crate::state::detail::Detail;
use crate::state::saving::PASSWORD_WARNING;
use crate::state::{AppState, Doc, ProtectionKind, drive_name, file_name, same_drive};

type Choices = Vec<&'static str>;

/// The input fields of the opened collector.
pub struct Form {
    output: Entity<InputState>,
    temp: Entity<InputState>,
    protection: Entity<SelectState<Choices>>,
    password: Entity<InputState>,
    drive: Entity<InputState>,
    pub(super) artifacts: ArtifactFields,
    pub(super) triage: TriageFields,
    pub(super) limits: LimitFields,
    pub(super) upload: UploadFields,
    pub(super) list_height: Pixels,
    /// One per extra path, in the same order.
    extra_paths: Vec<(Entity<InputState>, Subscription)>,
    _subscriptions: [Subscription; 5],
}

impl Form {
    /// Drops the fields of an artifact whose parameters changed by other means than typing.
    pub fn forget_params(&mut self, artifact: &str) {
        self.artifacts.forget(artifact);
    }

    fn new(doc: &Doc, detail: &Detail, window: &mut Window, cx: &mut Context<AppState>) -> Self {
        let now = &doc.now;
        let output = field(&now.output_folder, "The folder it is run from", window, cx);
        let temp = field(&now.temp_folder, "The system temp folder", window, cx);
        let drive = field("", "F", window, cx);
        let password = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(password(now))
                .placeholder("Password")
                .masked(true)
        });
        let protection = cx.new(|cx| {
            let kind = ProtectionKind::of(&now.protection);
            let row = ProtectionKind::ALL.iter().position(|k| Some(*k) == kind);
            let titles = ProtectionKind::ALL.map(ProtectionKind::title).to_vec();
            SelectState::new(titles, row.map(IndexPath::new), window, cx)
        });

        let subscriptions = [
            on_change(&output, window, cx, AppState::set_output_folder),
            on_change(&temp, window, cx, AppState::set_temp_folder),
            on_change(&password, window, cx, AppState::set_password),
            cx.subscribe_in(&protection, window, Self::protection_chosen),
            cx.subscribe_in(&drive, window, |this, _, event, window, cx| {
                if let InputEvent::PressEnter { .. } = event {
                    this.add_typed_drive(window, cx);
                }
            }),
        ];
        Self {
            output,
            temp,
            protection,
            password,
            drive,
            artifacts: ArtifactFields::new(window, cx),
            triage: TriageFields::new(now, window, cx),
            limits: LimitFields::new(&now.limits, detail, window, cx),
            upload: UploadFields::new(doc, window, cx),
            list_height: list_height(window),
            extra_paths: Vec::new(),
            _subscriptions: subscriptions,
        }
    }

    fn protection_chosen(
        this: &mut AppState,
        _: &Entity<SelectState<Choices>>,
        event: &SelectEvent<Choices>,
        window: &mut Window,
        cx: &mut Context<AppState>,
    ) {
        let SelectEvent::Confirm(Some(title)) = event else {
            return;
        };
        let kind = ProtectionKind::ALL
            .into_iter()
            .find(|k| k.title() == *title);
        let Some(kind) = kind else { return };
        this.set_protection(kind);
        // The field must hold what is in the settings, not what was typed before.
        if let (Some(form), Some(doc)) = (&this.form, &this.doc) {
            let value = password(&doc.now);
            form.password
                .update(cx, |input, cx| input.set_value(value, window, cx));
        }
        cx.notify();
    }

    fn add_extra_path(
        &mut self,
        path: &str,
        window: &mut Window,
        cx: &mut Context<AppState>,
    ) -> &Entity<InputState> {
        let input = field(path, r"D:\Logs\*.log", window, cx);
        let subscription = cx.subscribe_in(&input, window, |this, input, event, window, cx| {
            // Removing a path moves the ones after it.
            let Some(form) = &this.form else { return };
            let index = form.extra_paths.iter().position(|(i, _)| i == input);
            let Some(index) = index else { return };
            match event {
                InputEvent::Change => {
                    this.set_extra_path(index, input.read(cx).value().to_string());
                }
                InputEvent::Blur => {
                    this.complete_extra_path(index);
                    let path = this.doc.as_ref().map(|doc| &doc.now.extra_paths[index]);
                    if let Some(path) = path.filter(|p| **p != input.read(cx).value().as_ref()) {
                        let path = path.clone();
                        input.update(cx, |input, cx| input.set_value(path, window, cx));
                    }
                }
                _ => return,
            }
            cx.notify();
        });
        self.extra_paths.push((input, subscription));
        &self.extra_paths[self.extra_paths.len() - 1].0
    }

    pub fn remove_extra_path(&mut self, index: usize) {
        if index < self.extra_paths.len() {
            drop(self.extra_paths.remove(index));
        }
    }

    #[cfg(test)]
    pub fn password(&self) -> &Entity<InputState> {
        &self.password
    }
}

pub(super) fn field(
    value: &str,
    placeholder: &'static str,
    window: &mut Window,
    cx: &mut Context<AppState>,
) -> Entity<InputState> {
    cx.new(|cx| {
        InputState::new(window, cx)
            .default_value(value.to_owned())
            .placeholder(placeholder)
    })
}

fn password(settings: &Settings) -> String {
    match &settings.protection {
        Protection::Password(secret) => secret.expose().into(),
        _ => String::new(),
    }
}

pub(super) fn on_change(
    input: &Entity<InputState>,
    window: &mut Window,
    cx: &mut Context<AppState>,
    set: impl Fn(&mut AppState, String) + 'static,
) -> Subscription {
    cx.subscribe_in(input, window, move |this, input, event, _, cx| {
        if let InputEvent::Change = event {
            set(this, input.read(cx).value().to_string());
            cx.notify();
        }
    })
}

impl AppState {
    /// Creates the input fields that are missing and passes on whether the password is shown.
    pub fn sync_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(doc) = &self.doc else { return };
        let is_new = self.form.is_none();
        let form = self
            .form
            .get_or_insert_with(|| Form::new(doc, &self.detail, window, cx));
        for path in &doc.now.extra_paths[form.extra_paths.len()..] {
            let input = form.add_extra_path(path, window, cx).clone();
            if !is_new {
                input.update(cx, |input, cx| input.focus(window, cx));
            }
        }
        form.list_height = list_height(window);
        form.triage.sync(&doc.now, window, cx);
        form.upload.sync(&doc.now, window, cx);
        let masked = !self.quick.password_shown;
        form.password.update(cx, |input, cx| {
            if input.presentation().is_masked() != masked {
                input.set_masked(masked, window, cx);
            }
        });
    }

    fn add_typed_drive(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(input) = self.form.as_ref().map(|form| form.drive.clone()) else {
            return;
        };
        let text = input.read(cx).value();
        if self.add_drive(&text) {
            input.update(cx, |input, cx| input.set_value("", window, cx));
        }
        cx.notify();
    }

    pub fn quick_settings(&self, doc: &Doc, cx: &mut Context<Self>) -> Div {
        let Some(form) = &self.form else { return div() };
        let locked = self.view_only();
        v_flex()
            .gap_5()
            .child(
                row("Output folder")
                    .child(
                        Input::new(&form.output)
                            .id("output")
                            .aria_label("Output folder")
                            .disabled(locked),
                    )
                    .children(problems(doc, |f| f == Field::Output, cx)),
            )
            .child(
                row("Temp folder")
                    .child(
                        Input::new(&form.temp)
                            .id("temp")
                            .aria_label("Temp folder")
                            .disabled(locked),
                    )
                    .children(problems(doc, |f| f == Field::Temp, cx)),
            )
            .child(self.protection_row(doc, form, locked, cx))
            .child(self.drives_row(doc, form, locked, cx))
            .child(self.iis_row(doc, locked, cx))
            .child(self.extra_paths_row(doc, form, locked, cx))
    }

    fn protection_row(&self, doc: &Doc, form: &Form, locked: bool, cx: &mut Context<Self>) -> Row {
        let mut select = Select::new(&form.protection)
            .id("protect")
            .accessibility_label("Protect zip")
            .disabled(locked);
        if let Protection::Unsupported(scheme) = &doc.now.protection {
            select = select.placeholder(format!("{scheme} (not supported)"));
        }
        let mut controls = h_flex()
            .gap_3()
            .child(div().w(px(240.)).flex_shrink_0().child(select));
        let mut warning = None;
        match &doc.now.protection {
            Protection::Password(_) => {
                let show = if self.quick.password_shown {
                    "Hide"
                } else {
                    "Show"
                };
                controls = controls
                    .child(
                        div().flex_1().min_w_0().child(
                            Input::new(&form.password)
                                .id("password")
                                .aria_label("Zip password")
                                // Keeps the text from assistive technology even while it is shown.
                                .content_type(InputContentType::NewPassword)
                                .disabled(locked),
                        ),
                    )
                    .child(
                        Button::new("password-show")
                            .label(show)
                            .accessibility_label(show)
                            .disabled(locked)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_password();
                                cx.notify();
                            })),
                    );
                warning = Some(message(
                    "password-warning",
                    Tone::Warning,
                    PASSWORD_WARNING,
                    cx,
                ));
            }
            Protection::Certificate(pem) => {
                let chosen = match &self.quick.certificate_file {
                    Some(file) => SharedString::from(file.clone()),
                    None if pem.is_empty() => "No certificate chosen".into(),
                    None => "Certificate from the opened collector".into(),
                };
                controls = controls
                    .child(
                        Button::new("certificate")
                            .label("Choose PEM file…")
                            .disabled(locked)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.await_certificate(choose_file(cx, read_certificate));
                            })),
                    )
                    .child(
                        text("certificate-file", chosen)
                            .text_sm()
                            .flex_1()
                            .min_w_0()
                            .truncate(),
                    );
            }
            Protection::None | Protection::Unsupported(_) => {}
        }
        row("Protect zip")
            .child(controls)
            .children(warning)
            .children(
                self.quick
                    .certificate_error
                    .clone()
                    .map(|error| message("certificate-error", Tone::Error, error, cx)),
            )
            .children(problems(doc, |f| f == Field::Protection, cx))
    }

    fn drives_row(&self, doc: &Doc, form: &Form, locked: bool, cx: &mut Context<Self>) -> Row {
        let triage = doc.now.triage.as_ref();
        let disabled = locked || triage.is_none();
        let boxes = self.quick.drives.iter().map(|drive| {
            let on = triage.is_some_and(|t| t.drives.iter().any(|d| same_drive(d, drive)));
            let id = format!("drive-{}", drive_name(drive).trim_end_matches(':'));
            let name = drive.clone();
            Checkbox::new(SharedString::from(id))
                .label(drive.clone())
                .checked(on)
                .disabled(disabled)
                .on_change(cx.listener(move |this, on: &bool, _, cx| {
                    this.set_drive(&name, *on);
                    cx.notify();
                }))
        });
        let boxes: Vec<_> = boxes.collect();
        row("Drives")
            .child(
                h_flex()
                    .flex_wrap()
                    .min_h(px(32.))
                    .gap_x_5()
                    .gap_y_2()
                    .children(boxes)
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                div().w(px(56.)).child(
                                    Input::new(&form.drive)
                                        .id("drive-new")
                                        .aria_label("Another drive")
                                        .disabled(disabled),
                                ),
                            )
                            .child(
                                Button::new("drive-add")
                                    .icon(IconName::Plus)
                                    .accessibility_label("Add drive")
                                    .tooltip("Add drive")
                                    .disabled(disabled)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.add_typed_drive(window, cx);
                                    })),
                            ),
                    ),
            )
            .children(triage.is_none().then(|| {
                let why = if locked {
                    "Drives and IIS logs can't be shown here, because this collector doesn't use \
                     the Windows.Triage.Targets artifact. It may collect them with an older one."
                } else {
                    "Drives need the Windows.Triage.Targets artifact, which this collector \
                     doesn't use. Turning on IIS logs adds it."
                };
                message("drives-need-triage", Tone::Info, why, cx)
            }))
            .children(
                self.quick
                    .drive_error
                    .map(|error| message("drive-error", Tone::Error, error, cx)),
            )
            .children(problems(doc, |f| f == Field::Drives, cx))
    }

    fn iis_row(&self, doc: &Doc, locked: bool, cx: &mut Context<Self>) -> Row {
        let state = doc.now.iis();
        let included = match state {
            IisState::IncludedBy(target) => Some(format!("Included by {target}")),
            IisState::On | IisState::Off => None,
        };
        row("IIS logs")
            .child(
                h_flex()
                    .min_h(px(32.))
                    .gap_4()
                    .child(
                        Checkbox::new("iis")
                            .label("Standard locations")
                            .checked(state != IisState::Off)
                            .disabled(locked || included.is_some())
                            .on_change(cx.listener(|this, on: &bool, _, cx| {
                                this.set_iis(*on);
                                cx.notify();
                            })),
                    )
                    .children(included.map(|by| {
                        text("iis-included", by.into())
                            .text_sm()
                            .text_color(cx.theme().muted_foreground)
                    })),
            )
            .children(problems(doc, |f| f == Field::Iis, cx))
    }

    fn extra_paths_row(&self, doc: &Doc, form: &Form, locked: bool, cx: &mut Context<Self>) -> Row {
        let entries = form.extra_paths.iter().enumerate().map(|(i, (input, _))| {
            v_flex()
                .gap_2()
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            div().flex_1().min_w_0().child(
                                Input::new(input)
                                    .id(SharedString::from(format!("extra-{i}")))
                                    .aria_label(format!("Extra path {}", i + 1))
                                    .disabled(locked),
                            ),
                        )
                        .child(
                            Button::new(SharedString::from(format!("extra-remove-{i}")))
                                .icon(IconName::Close)
                                .accessibility_label(format!("Remove extra path {}", i + 1))
                                .tooltip("Remove")
                                .disabled(locked)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.remove_extra_path(i);
                                    cx.notify();
                                })),
                        ),
                )
                .children(problems(doc, |f| f == Field::ExtraPath(i), cx))
        });
        let entries: Vec<_> = entries.collect();
        row("Extra paths").children(entries).child(
            h_flex().child(
                Button::new("extra-add")
                    .icon(IconName::Plus)
                    .label("Add path")
                    .disabled(locked)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.add_extra_path();
                        cx.notify();
                    })),
            ),
        )
    }
}

/// Reads the chosen file in the background. What it holds is checked with the other settings.
fn read_certificate(this: &mut AppState, path: PathBuf, cx: &mut Context<AppState>) {
    let name = file_name(&path);
    let content = async move { read_small_file(&path, "certificate") };
    take_certificate(this, name, content, cx);
}

/// Waits for the content of a certificate file in the background and then takes it over.
pub(super) fn take_certificate(
    this: &mut AppState,
    name: String,
    content: impl Future<Output = Result<String, String>> + Send + 'static,
    cx: &mut Context<AppState>,
) {
    let content = cx.background_spawn(content);
    this.await_certificate(cx.spawn(async move |this, cx| {
        let content = content.await;
        let _ = this.update(cx, |app, cx| {
            app.set_certificate(name, content);
            cx.notify();
        });
    }));
}

/// Anything that is not text is no certificate or key either, so it needs no error of its own.
pub(super) fn read_small_file(path: &Path, kind: &str) -> Result<String, String> {
    use std::io::Read as _;
    const LIMIT: u64 = 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(LIMIT + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("The {kind} file can't be read: {error}"))?;
    if bytes.len() as u64 > LIMIT {
        return Err(format!("This file is too large to be a {kind}."));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The messages about the settings whose field `belongs` here.
pub(super) fn problems(doc: &Doc, belongs: impl Fn(Field) -> bool, cx: &App) -> Vec<AnyElement> {
    let found = doc.now.validate(&doc.before).into_iter().enumerate();
    found
        .filter(|(_, problem)| belongs(problem.field))
        .map(|(i, problem)| {
            let tone = if problem.blocking {
                Tone::Error
            } else {
                Tone::Warning
            };
            message(("problem", i), tone, problem.text, cx).into_any_element()
        })
        .collect()
}
