//! How the collector runs and what its output looks like.

use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::select::{Select, SelectEvent, SelectState};
use gpui_kit::component::{Disableable as _, IndexPath, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::{AnyElement, Context, Entity, SharedString, Subscription, Window, div, px};
use velorepack_core::settings::{Field, Limits};

use super::quick::{field, on_change, problems};
use super::section::{Header, check, muted};
use super::{Tone, message, row};
use crate::state::detail::{Detail, Number, Section, Switch};
use crate::state::{AppState, Doc};

type Choices = Vec<SharedString>;

const FORMATS: [&str; 2] = ["csv", "jsonl"];

/// The fields of this section.
pub struct LimitFields {
    template: Entity<InputState>,
    format: Entity<SelectState<Choices>>,
    numbers: [Entity<InputState>; 5],
    _subscriptions: Vec<Subscription>,
}

impl LimitFields {
    pub fn new(
        limits: &Limits,
        detail: &Detail,
        window: &mut Window,
        cx: &mut Context<AppState>,
    ) -> Self {
        let template = field(&limits.filename_template, "Collection-%FQDN%", window, cx);
        let format = cx.new(|cx| {
            let mut formats: Choices = FORMATS.map(SharedString::from).to_vec();
            let mut chosen = formats.iter().position(|f| *f == limits.format);
            if chosen.is_none() && !limits.format.is_empty() {
                formats.push(limits.format.clone().into());
                chosen = Some(formats.len() - 1);
            }
            SelectState::new(formats, chosen.map(IndexPath::new), window, cx)
        });
        let numbers = Number::ALL.map(|number| {
            let text = match detail.number_typed(number) {
                Some(typed) => typed.to_owned(),
                None => number.of(limits).to_string(),
            };
            field(&text, "", window, cx)
        });

        let mut subscriptions = vec![
            on_change(&template, window, cx, AppState::set_filename_template),
            cx.subscribe_in(
                &format,
                window,
                |this, _, event: &SelectEvent<Choices>, _, cx| {
                    if let SelectEvent::Confirm(Some(format)) = event {
                        this.set_format(format.to_string());
                        cx.notify();
                    }
                },
            ),
        ];
        for (number, input) in Number::ALL.into_iter().zip(&numbers) {
            subscriptions.push(on_change(input, window, cx, move |this, text| {
                this.set_number(number, &text);
            }));
        }
        Self {
            template,
            format,
            numbers,
            _subscriptions: subscriptions,
        }
    }
}

fn number_id(number: Number) -> &'static str {
    match number {
        Number::Level => "level",
        Number::Concurrency => "concurrency",
        Number::CpuLimit => "cpu_limit",
        Number::ProgressTimeout => "progress_timeout",
        Number::Timeout => "timeout",
    }
}

fn number_help(number: Number) -> &'static str {
    match number {
        Number::Level => "From 0 (no compression) to 9 (smallest).",
        Number::Concurrency => "How many queries run at the same time.",
        Number::CpuLimit => "Percent, from 0 to 100. 0 means no limit.",
        Number::ProgressTimeout => "Seconds without progress before a query stops. 0 means never.",
        Number::Timeout => "Seconds before the collection stops. 0 means never.",
    }
}

fn switch_texts(switch: Switch) -> (&'static str, &'static str) {
    match switch {
        Switch::DeleteOnExit => ("delete_on_exit", "Delete the output when done"),
        Switch::RequireAdmin => ("require_admin", "Require administrator"),
        Switch::Verbose => ("verbose", "Verbose"),
        Switch::Prompt => ("prompt", "Prompt before exit"),
    }
}

impl AppState {
    pub(super) fn limits_section(&self, doc: &Doc, cx: &mut Context<Self>) -> AnyElement {
        let mut found = problems(doc, |f| f == Field::Limits, cx);
        // Beside the field while the section is open.
        if !self.detail.is_open(Section::Limits) {
            for number in Number::ALL {
                if self.detail.number_typed(number).is_some() {
                    let text = format!("Correct the {}.", lower_first(number.title()));
                    let id = (number_id(number), 0usize);
                    found.push(message(id, Tone::Error, text, cx).into_any_element());
                }
            }
        }
        let header = Header {
            section: Section::Limits,
            id: "limits",
            title: "Limits and format".into(),
            summary: None,
            problems: found,
        };
        self.section(header, Self::limits, cx)
    }

    fn limits(&self, cx: &mut Context<Self>) -> AnyElement {
        let (Some(doc), Some(form)) = (&self.doc, &self.form) else {
            return div().into_any_element();
        };
        let (fields, limits) = (&form.limits, &doc.now.limits);
        let locked = self.view_only();
        let numbers = Number::ALL.into_iter().zip(&fields.numbers);
        let numbers = numbers.map(|(number, input)| {
            let wrong = self.detail.number_typed(number).map(|_| {
                let id = SharedString::from(format!("{}:problem", number_id(number)));
                let text = "Enter a whole number from 0 to 4294967295.";
                message(id, Tone::Error, text, cx)
            });
            row(number.title())
                .wide()
                .child(
                    h_flex()
                        .gap_4()
                        .child(
                            div().w(px(120.)).flex_shrink_0().child(
                                Input::new(input)
                                    .id(number_id(number))
                                    .aria_label(number.title())
                                    .disabled(locked),
                            ),
                        )
                        .child(muted(number_help(number), cx).flex_1().min_w_0()),
                )
                .children(wrong)
        });
        let numbers: Vec<_> = numbers.collect();
        let switches = Switch::ALL.map(|switch| {
            let (id, label) = switch_texts(switch);
            check(id, label)
                .checked(switch.of(limits))
                .disabled(locked)
                .on_change(cx.listener(move |this, on: &bool, _, cx| {
                    this.set_switch(switch, *on);
                    cx.notify();
                }))
        });
        v_flex()
            .gap_4()
            .child(
                row("File name")
                    .wide()
                    .child(
                        Input::new(&fields.template)
                            .id("filename_template")
                            .aria_label("Output file name")
                            .disabled(locked),
                    )
                    .child(muted(
                        "%Hostname%, %FQDN% and %TIMESTAMP% are filled in on the target.",
                        cx,
                    )),
            )
            .child(
                row("Format").wide().child(
                    div().w(px(120.)).child(
                        Select::new(&fields.format)
                            .id("format")
                            .placeholder("Not set")
                            .accessibility_label("Output format")
                            .disabled(locked),
                    ),
                ),
            )
            .children(numbers)
            .child(
                row("Options")
                    .wide()
                    .child(v_flex().py(px(6.)).gap_3().children(switches)),
            )
            .into_any_element()
    }
}

/// Keeps `CPU` as it is.
fn lower_first(title: &str) -> String {
    let mut chars = title.chars();
    match (chars.next(), chars.clone().next()) {
        (Some(first), Some(second)) if second.is_lowercase() => {
            first.to_lowercase().chain(chars).collect()
        }
        _ => title.into(),
    }
}
