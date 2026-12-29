//! Where the collector sends its zip.

use std::path::PathBuf;

use gpui_kit::component::button::Button;
use gpui_kit::component::input::{Input, InputContentType, InputState};
use gpui_kit::component::select::{Select, SelectEvent, SelectState};
use gpui_kit::component::{Disableable as _, IndexPath, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, Context, Div, Entity, Role, SharedString, Subscription, TestSupportExt as _,
    Window, div, px,
};
use velorepack_core::catalog::Destination;
use velorepack_core::settings::{Field, Settings, Upload, UploadField, is_private, upload_fields};

use super::artifacts::has_lines;
use super::quick::{field, on_change, problems, read_small_file};
use super::section::{Header, check, muted};
use super::{Tone, choose_file, message, row};
use crate::state::detail::Section;
use crate::state::{AppState, Doc};

type Choices = Vec<&'static str>;

/// What a main query of the collector's own is called.
const CUSTOM: &str = "Custom";
const WARNING: &str = "Anyone holding this collector can recover these credentials. Use an account \
                       that can only upload, ideally one that expires.";

const HANGS: &str = "If an upload to the share fails, the collector never ends by itself. The zip on \
                     the target is complete by then, so you can stop the collector.";

/// The fields of this section.
pub struct UploadFields {
    destination: Entity<SelectState<Choices>>,
    /// The choices of `destination`; `None` is the collector's own query.
    choices: Vec<Option<Destination>>,
    /// The destination that the fields were last made for.
    shown: Option<Destination>,
    /// The fields of `shown` that are typed in.
    inputs: Vec<(&'static UploadField, Entity<InputState>, Subscription)>,
    _subscription: Subscription,
}

fn destination(settings: &Settings) -> Option<Destination> {
    settings.upload.as_ref().map(|upload| upload.destination)
}

pub fn destination_title(settings: &Settings) -> &'static str {
    destination(settings).map_or(CUSTOM, Destination::title)
}

impl UploadFields {
    pub fn new(doc: &Doc, window: &mut Window, cx: &mut Context<AppState>) -> Self {
        let own = doc.before.upload.is_none().then_some(None);
        let choices: Vec<_> = own.into_iter().chain(Destination::ALL.map(Some)).collect();
        let titles = choices.iter().map(|d| d.map_or(CUSTOM, Destination::title));
        let titles: Choices = titles.collect();
        let chosen = destination(&doc.now);
        let row = choices.iter().position(|d| *d == chosen);
        let select = cx.new(|cx| SelectState::new(titles, row.map(IndexPath::new), window, cx));
        let subscription = cx.subscribe_in(
            &select,
            window,
            |this, _, event: &SelectEvent<Choices>, _, cx| {
                let SelectEvent::Confirm(Some(title)) = event else {
                    return;
                };
                let known = Destination::ALL.into_iter().find(|d| d.title() == *title);
                this.set_destination(known);
                cx.notify();
            },
        );
        Self {
            destination: select,
            choices,
            shown: chosen,
            inputs: inputs(doc.now.upload.as_ref(), window, cx),
            _subscription: subscription,
        }
    }

    /// Makes the fields of another destination, and hides what became private while typing.
    pub fn sync(&mut self, now: &Settings, window: &mut Window, cx: &mut Context<AppState>) {
        let chosen = destination(now);
        if self.shown != chosen {
            self.shown = chosen;
            let row = self.choices.iter().position(|d| *d == chosen);
            self.destination.update(cx, |select, cx| {
                select.set_selected_index(row.map(IndexPath::new), window, cx);
            });
            self.inputs = inputs(now.upload.as_ref(), window, cx);
        }
        let Some(upload) = &now.upload else { return };
        for (field, input, _) in &self.inputs {
            let masked = is_hidden(field, upload);
            input.update(cx, |input, cx| {
                if input.presentation().is_masked() != masked {
                    input.set_masked(masked, window, cx);
                }
            });
        }
    }
}

/// Whether the field shows dots instead of its text.
fn is_hidden(field: &UploadField, upload: &Upload) -> bool {
    let value = upload.value(field.name);
    is_private(field, value) || has_lines(value)
}

fn inputs(
    upload: Option<&Upload>,
    window: &mut Window,
    cx: &mut Context<AppState>,
) -> Vec<(&'static UploadField, Entity<InputState>, Subscription)> {
    let Some(upload) = upload else {
        return Vec::new();
    };
    upload_fields(upload.destination)
        .iter()
        .filter(|f| !f.multiline && !f.boolean)
        .map(|f| {
            let value = upload.value(f.name);
            // The field has one line. It must not flatten a text that it can't show.
            let replaces = has_lines(value);
            let input = if replaces {
                field("", "Hidden. Type to replace it.", window, cx)
            } else {
                field(value, example(upload.destination, f.name), window, cx)
            };
            let masked = is_hidden(f, upload);
            input.update(cx, |input, cx| input.set_masked(masked, window, cx));
            let subscription = on_change(&input, window, cx, move |this, text| {
                if replaces && text.is_empty() {
                    this.reset_upload_arg(f.name);
                } else {
                    this.set_upload_arg(f.name, &text);
                }
            });
            (f, input, subscription)
        })
        .collect()
}

/// What an empty field shows: an example, or what leaving it empty means.
fn example(destination: Destination, field: &str) -> &'static str {
    match (destination, field) {
        (_, "credentialsToken") => "Only for temporary credentials",
        (_, "region") => "us-east-1",
        (Destination::S3, "endpoint") => {
            "Only for compatible storage: https://minio.example.com:9000"
        }
        (_, "s3UploadRoot") => "The top of the bucket",
        (_, "serverSideEncryption") => "The bucket's setting, or AES256 or aws:kms",
        (_, "kmsEncryptionKey") => "Only for aws:kms",
        (_, "sas_url") => "https://account.blob.core.windows.net/container?…",
        (_, "server_address") => r"\\server\share",
        (Destination::Sftp, "endpoint") => "sftp.example.com:22",
        (_, "path") => "/uploads",
        (_, "hostkey") => "ecdsa-sha2-nistp256 AAAA…",
        (_, "url") => "https://dav.example.com/uploads",
        (_, "user_agent") => "Optional",
        _ => "",
    }
}

/// What the user must know about a field beyond its problems.
fn hint(field: &str) -> Option<&'static str> {
    match field {
        "server_address" => Some("A folder below the share must already exist."),
        "username" => Some(
            "Enter only the name. It means an account of the server, or of the domain that the \
             server belongs to.",
        ),
        "hostkey" => Some(
            "The key type and the key, with one space between them and nothing else. Use the \
             server's ECDSA key if it has one.",
        ),
        _ => None,
    }
}

fn file_hint(field: &str) -> &'static str {
    match field {
        "GCSKey" => "The JSON file of a service account.",
        _ => "In PEM format, without a passphrase.",
    }
}

fn id(field: &str) -> SharedString {
    SharedString::from(format!("upload:{field}"))
}

impl AppState {
    pub(super) fn upload_section(&self, doc: &Doc, cx: &mut Context<Self>) -> AnyElement {
        let mut found = Vec::new();
        let fields = destination(&doc.now).map_or(&[][..], upload_fields);
        if fields.iter().any(|field| field.secret) {
            let line = message("upload-warning", Tone::Warning, WARNING, cx);
            found.push(line.into_any_element());
        }
        // Beside the fields while the section is open.
        if !self.detail.is_open(Section::Upload) {
            found.extend(problems(doc, |f| matches!(f, Field::Upload(_)), cx));
        }
        let header = Header {
            section: Section::Upload,
            id: "upload",
            title: format!("Upload destination: {}", destination_title(&doc.now)),
            summary: None,
            problems: found,
        };
        self.section(header, Self::upload_controls, cx)
    }

    fn upload_controls(&self, cx: &mut Context<Self>) -> AnyElement {
        let (Some(doc), Some(form)) = (&self.doc, &self.form) else {
            return div().into_any_element();
        };
        let locked = self.view_only();
        let custom = doc.before.upload.is_none().then(|| {
            let (tone, text) = if locked {
                (
                    Tone::Info,
                    "This collector has a main query of its own, so VeloRepack can't tell where \
                     its results go.",
                )
            } else if doc.now.upload.is_none() {
                (
                    Tone::Info,
                    "This collector has a main query of its own, so VeloRepack can't tell where \
                     its results go. It is kept as it is. Choosing a destination replaces it, \
                     with any custom steps in it.",
                )
            } else {
                (
                    Tone::Warning,
                    "This replaces the collector's own main query, with any custom steps in it. \
                     Choose Custom to keep it.",
                )
            };
            message(id("custom"), tone, text, cx).into_any_element()
        });
        let select = Select::new(&form.upload.destination)
            .id(id("destination"))
            .accessibility_label("Upload destination")
            .disabled(locked);
        let upload = doc.now.upload.as_ref();
        let fields = upload.map_or(&[][..], |u| upload_fields(u.destination));
        let is_smb = destination(&doc.now) == Some(Destination::Smb);
        let hangs = is_smb.then(|| message(id("hangs"), Tone::Info, HANGS, cx).into_any_element());
        let rows = fields.iter().zip(upload.into_iter().cycle());
        let rows: Vec<_> = rows
            .map(|(field, upload)| {
                // The label of a checkbox stands beside it.
                let name = if field.boolean {
                    "Certificate"
                } else {
                    field.label
                };
                row(name)
                    .wide()
                    .child(self.upload_control(field, upload, locked, cx))
                    .children(problems(doc, |f| f == Field::Upload(field.name), cx))
            })
            .collect();
        v_flex()
            .gap_4()
            .child(
                row("Destination")
                    .wide()
                    .child(div().w(px(280.)).child(select))
                    .children(custom)
                    .children(hangs),
            )
            .children(rows)
            .into_any_element()
    }

    fn upload_control(
        &self,
        field: &'static UploadField,
        upload: &Upload,
        locked: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let name = field.name;
        if field.multiline {
            return self
                .upload_file(field, upload, locked, cx)
                .into_any_element();
        }
        if field.boolean {
            let tick = check(id(name), field.label)
                .checked(upload.value(name) == "true")
                .disabled(locked)
                .on_change(cx.listener(move |this, on: &bool, _, cx| {
                    this.set_upload_arg(name, if *on { "true" } else { "false" });
                    cx.notify();
                }));
            return div().py(px(6.)).child(tick).into_any_element();
        }
        let inputs = self.form.iter().flat_map(|form| &form.upload.inputs);
        let input = inputs.into_iter().find(|(f, ..)| f.name == name);
        let Some((_, input, _)) = input else {
            return div().into_any_element();
        };
        let hidden = is_hidden(field, upload);
        v_flex()
            .gap_1()
            .child(
                Input::new(input)
                    .id(id(name))
                    .aria_label(field.label)
                    // Keeps the text from assistive technology.
                    .when(hidden, |input| {
                        input.content_type(InputContentType::NewPassword)
                    })
                    .disabled(locked),
            )
            .children(hint(name).map(|text| {
                muted(text, cx)
                    .id(id(&format!("{name}:hint")))
                    .test_support()
                    .role(Role::Status)
                    .aria_label(text)
            }))
            .when(hidden && !field.secret, |this| {
                this.child(muted("Hidden, because it can hold credentials.", cx))
            })
            .into_any_element()
    }

    /// A key that comes from a file. Its text is never shown.
    fn upload_file(
        &self,
        field: &'static UploadField,
        upload: &Upload,
        locked: bool,
        cx: &mut Context<Self>,
    ) -> Div {
        let name = field.name;
        let loaded = !upload.value(name).is_empty();
        let label = if loaded {
            "Replace…"
        } else {
            "Choose file…"
        };
        let error = self.upload.file_error.as_ref();
        let error = error.filter(|(field, _)| *field == name);
        v_flex()
            .gap_1()
            .child(
                h_flex()
                    .min_h(px(32.))
                    .gap_3()
                    .when(loaded, |this| {
                        this.child(
                            div()
                                .id(id(&format!("{name}:status")))
                                .test_support()
                                .role(Role::Status)
                                .aria_label("Loaded")
                                .text_sm()
                                .child("Loaded"),
                        )
                    })
                    .child(
                        Button::new(id(name))
                            .label(label)
                            .accessibility_label(label)
                            .disabled(locked)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let read = move |this: &mut Self, path, cx: &mut Context<Self>| {
                                    read_upload_file(this, name, path, cx);
                                };
                                this.await_upload_file(choose_file(cx, read));
                            })),
                    )
                    .when(loaded, |this| {
                        this.child(
                            Button::new(id(&format!("{name}:remove")))
                                .label("Remove")
                                .disabled(locked)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.remove_upload_file(name);
                                    cx.notify();
                                })),
                        )
                    })
                    .child(muted(file_hint(name), cx).flex_1().min_w_0()),
            )
            .children(error.map(|(_, error)| {
                message(id(&format!("{name}:error")), Tone::Error, error.clone(), cx)
            }))
    }
}

fn read_upload_file(
    this: &mut AppState,
    name: &'static str,
    path: PathBuf,
    cx: &mut Context<AppState>,
) {
    take_upload_file(this, name, async move { read_small_file(&path, "key") }, cx);
}

/// Waits for the content of a file in the background and then takes it over.
pub(super) fn take_upload_file(
    this: &mut AppState,
    name: &'static str,
    content: impl Future<Output = Result<String, String>> + Send + 'static,
    cx: &mut Context<AppState>,
) {
    let content = cx.background_spawn(content);
    this.await_upload_file(cx.spawn(async move |this, cx| {
        let content = content.await;
        let _ = this.update(cx, |app, cx| {
            app.set_upload_file(name, content);
            cx.notify();
        });
    }));
}
