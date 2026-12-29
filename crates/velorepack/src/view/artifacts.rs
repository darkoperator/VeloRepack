//! The artifacts to collect and their parameters.

use std::collections::HashMap;
use std::rc::Rc;

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{
    Input, InputContentType, InputEvent, InputState, Textarea, TextareaState,
};
use gpui_kit::component::select::{Select, SelectEvent, SelectState};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, IconName, IndexPath, Sizable as _, StyledExt as _, h_flex,
    v_flex,
};
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, Context, Div, Entity, ListAlignment, ListState, Role, SharedString, Subscription,
    TestSupportExt as _, Window, div, list, px,
};
use velorepack_core::catalog::{ParamDef, TRIAGE};
use velorepack_core::settings::{Control, Field, Listed, choices_in, has_own_control, truthy};

use super::quick::{field, on_change, problems};
use super::section::{Header, check, disclosure, muted, scroll_frame};
use super::{Tone, message};
use crate::state::detail::{ParamProblem, Section, first_paragraph};
use crate::state::{AppState, Doc};

/// The artifact that saves an image of the target's memory.
const MEMORY: &str = "Windows.Memory.Acquisition";
/// About as high as a row without parameters, for the scrollbar.
const ROW_HEIGHT: f32 = 58.;

/// The fields of this section.
pub struct ArtifactFields {
    search: Entity<InputState>,
    rows: ListState,
    /// The fields of the parameters that were shown so far, by artifact and parameter.
    params: HashMap<(String, String), (ParamField, Subscription)>,
    _subscription: Subscription,
}

type Choices = Vec<SharedString>;

#[derive(Clone)]
enum ParamField {
    Line(Entity<InputState>),
    Lines(Entity<TextareaState>),
    Choice(Entity<SelectState<Choices>>),
    Masked(Entity<InputState>),
}

impl ArtifactFields {
    pub fn new(window: &mut Window, cx: &mut Context<AppState>) -> Self {
        let search = field("", "Search artifacts", window, cx);
        let subscription = on_change(&search, window, cx, |this, text| {
            this.search_artifacts(text);
            // Back to the top, and the rows are other ones now.
            let count = this.detail.found_artifacts().len();
            if let Some(form) = &this.form {
                form.artifacts.reset_rows(count);
            }
        });
        Self {
            search,
            rows: ListState::new(0, ListAlignment::Top, px(200.)),
            params: HashMap::new(),
            _subscription: subscription,
        }
    }

    /// Drops an artifact's fields. They are created again from the settings.
    pub fn forget(&mut self, artifact: &str) {
        self.params.retain(|(name, _), _| name != artifact);
    }

    fn reset_rows(&self, count: usize) {
        self.rows.reset_with_uniform_height(count, px(ROW_HEIGHT));
    }
}

/// Whether a single line would lose part of the text.
pub(super) fn has_lines(text: &str) -> bool {
    text.contains(['\n', '\r', '\t'])
}

impl AppState {
    pub(super) fn artifacts_section(&self, doc: &Doc, cx: &mut Context<Self>) -> AnyElement {
        // Without targets, triage says so under the KAPE targets.
        let here = |f| f == Field::Artifacts && doc.now.triage.is_none();
        let mut found = problems(doc, here, cx);
        let wrong = self.param_problems();
        for (i, problem) in wrong.iter().filter(|p| p.blocking).enumerate() {
            let text = format!("Correct {} of {}.", problem.param, problem.artifact);
            let line = message(("param-problem", i), Tone::Error, text, cx);
            found.push(line.into_any_element());
        }
        let header = Header {
            section: Section::Artifacts,
            id: "artifacts",
            title: format!("Artifacts ({})", doc.now.artifacts.len()),
            summary: None,
            problems: found,
        };
        self.section(header, Self::artifact_list, cx)
    }

    fn artifact_list(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(form) = &self.form else {
            return div().into_any_element();
        };
        let fields = &form.artifacts;
        let found = self.detail.found_artifacts();
        if fields.rows.item_count() != found.len() {
            fields.reset_rows(found.len());
        }
        let rows = if found.is_empty() {
            message(
                "artifacts-none",
                Tone::Info,
                "No artifacts match the search.",
                cx,
            )
            .into_any_element()
        } else {
            let row = cx.processor(move |this: &mut Self, i: usize, window, cx| {
                match found.get(i).and_then(|i| this.detail.artifacts.get(*i)) {
                    Some(artifact) => this.artifact_row(artifact.clone(), window, cx),
                    None => div().into_any_element(),
                }
            });
            let rows = list(fields.rows.clone(), row).size_full();
            scroll_frame("artifact-rows", rows, &fields.rows, form.list_height, cx)
                .into_any_element()
        };
        v_flex()
            .gap_3()
            .child(
                Input::new(&fields.search)
                    .id("artifact-search")
                    .aria_label("Search artifacts")
                    .prefix(IconName::Search),
            )
            .child(rows)
            .into_any_element()
    }

    fn artifact_row(
        &mut self,
        artifact: Rc<Listed>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let name = &artifact.name;
        let ticked = self.collects(name);
        let none = Default::default();
        let def = artifact.def.as_ref().unwrap_or(&none);
        let params: Vec<&ParamDef> = def
            .params
            .iter()
            .filter(|p| !has_own_control(name, &p.name))
            .collect();
        let expanded = ticked && !params.is_empty() && self.detail.is_expanded(name);
        if expanded {
            for param in &params {
                self.sync_param(name, param, window, cx);
            }
        }

        let (tick, toggled) = (name.clone(), name.clone());
        let toggle = (ticked && !params.is_empty()).then(|| {
            let label = match params.len() {
                1 => "1 parameter".to_owned(),
                count => format!("{count} parameters"),
            };
            let button = Button::new(SharedString::from(format!("params:{name}")))
                .ghost()
                .xsmall()
                .icon(if expanded {
                    IconName::ChevronDown
                } else {
                    IconName::ChevronRight
                })
                .label(label);
            disclosure(button, expanded, cx, move |this, open| {
                if this.detail.is_expanded(&toggled) != open {
                    this.toggle_params(&toggled);
                }
            })
        });
        let description = if artifact.def.is_some() {
            first_paragraph(&def.description)
        } else {
            "VeloRepack doesn't know this artifact.".into()
        };
        let has_tools = !def.tools.is_empty();
        let problems = self.param_problems();
        v_flex()
            .w_full()
            .px_3()
            .py_2()
            .gap_1()
            .border_b_1()
            .border_color(cx.theme().border)
            .child(
                h_flex()
                    .gap_3()
                    .min_h(px(24.))
                    .child(
                        div().flex_1().min_w_0().child(
                            check(SharedString::from(format!("artifact:{name}")), name.clone())
                                .checked(ticked)
                                .disabled(self.view_only() || has_tools)
                                .on_change(cx.listener(move |this, on: &bool, _, cx| {
                                    this.set_artifact(&tick, *on);
                                    cx.notify();
                                })),
                        ),
                    )
                    .children(toggle),
            )
            .when(!description.is_empty(), |this| {
                let line = muted(description, cx);
                this.child(line.pl_6().w_full().truncate())
            })
            .when(has_tools, |this| {
                let text = format!(
                    "Needs tools that VeloRepack can't add: {}",
                    def.tools.join(", ")
                );
                let line = message("needs-tools", Tone::Info, text, cx);
                this.child(div().pl_6().child(line))
            })
            .when(name == MEMORY, |this| {
                let text = "On Hyper-V machines with dynamic memory, Velociraptor may save an \
                            empty memory image without reporting an error. Check its size after \
                            collecting.";
                let line = message("memory-note", Tone::Info, text, cx);
                this.child(div().pl_6().child(line))
            })
            .when(expanded, |this| {
                let rows = params.iter().map(|param| {
                    let problem = problems
                        .iter()
                        .find(|p| p.artifact == *name && p.param == param.name);
                    self.param_row(name, param, problem, cx)
                });
                let rows: Vec<_> = rows.collect();
                this.child(
                    v_flex()
                        .pl_6()
                        .pt_2()
                        .gap_4()
                        .when(name == TRIAGE, |this| {
                            this.child(message(
                                "triage-elsewhere",
                                Tone::Info,
                                "Its targets, drives, file policy and slow searches are set under \
                                 KAPE targets, Drives and Collection behaviour.",
                                cx,
                            ))
                        })
                        .children(rows),
                )
            })
            .into_any_element()
    }

    /// Creates the field of a parameter that needs one and has none yet.
    fn sync_param(
        &mut self,
        artifact: &str,
        param: &ParamDef,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = (artifact.to_owned(), param.name.clone());
        let (Some(doc), Some(form)) = (&self.doc, &mut self.form) else {
            return;
        };
        if form.artifacts.params.contains_key(&key) {
            return;
        }
        let value = doc.now.param_value(artifact, param).to_owned();
        let (name, param_name) = key.clone();
        let set = move |this: &mut Self, text: String| this.set_param(&name, &param_name, &text);
        let created = match param.control() {
            Control::Check => return,
            Control::Checklist if choices_in(&value).is_some() => return,
            Control::Choice => {
                let mut choices: Choices = param.choices.iter().map(SharedString::from).collect();
                let mut chosen = choices.iter().position(|c| *c == value);
                if chosen.is_none() && !value.is_empty() {
                    choices.push(value.into());
                    chosen = Some(choices.len() - 1);
                }
                let state =
                    cx.new(|cx| SelectState::new(choices, chosen.map(IndexPath::new), window, cx));
                let subscription = cx.subscribe_in(
                    &state,
                    window,
                    move |this, _, event: &SelectEvent<Choices>, _, cx| {
                        if let SelectEvent::Confirm(Some(choice)) = event {
                            set(this, choice.to_string());
                            cx.notify();
                        }
                    },
                );
                (ParamField::Choice(state), subscription)
            }
            // A masked field has one line. It must not flatten a text it doesn't even show.
            Control::Hidden if has_lines(&value) => {
                let state = cx.new(|cx| {
                    InputState::new(window, cx)
                        .placeholder("Hidden. Type to replace it.")
                        .masked(true)
                });
                let (name, param_name) = key.clone();
                let subscription = on_change(&state, window, cx, move |this, text| {
                    if text.is_empty() {
                        this.reset_param(&name, &param_name);
                    } else {
                        set(this, text);
                    }
                });
                (ParamField::Masked(state), subscription)
            }
            Control::Hidden => {
                let state = cx.new(|cx| {
                    InputState::new(window, cx)
                        .default_value(value)
                        .masked(true)
                });
                let subscription = on_change(&state, window, cx, set);
                (ParamField::Masked(state), subscription)
            }
            Control::Text | Control::Checklist
                if has_lines(&value)
                    || has_lines(&param.default)
                    || ["yara", "csv"].contains(&param.kind.as_str()) =>
            {
                let state = cx.new(|cx| {
                    TextareaState::new(window, cx)
                        .auto_grow(2, 8)
                        .default_value(value)
                });
                let subscription = cx.subscribe_in(
                    &state,
                    window,
                    move |this, state, event: &InputEvent, _, cx| {
                        if let InputEvent::Change = event {
                            set(this, state.read(cx).value().to_string());
                            cx.notify();
                        }
                    },
                );
                (ParamField::Lines(state), subscription)
            }
            Control::Number | Control::Text | Control::Checklist => {
                let state = field(&value, "", window, cx);
                let subscription = on_change(&state, window, cx, set);
                (ParamField::Line(state), subscription)
            }
        };
        form.artifacts.params.insert(key, created);
    }

    /// The name on the left; the control, what is wrong and the description on the right.
    fn param_row(
        &self,
        artifact: &str,
        param: &ParamDef,
        problem: Option<&ParamProblem>,
        cx: &mut Context<Self>,
    ) -> Div {
        let id = SharedString::from(format!("param:{artifact}:{}", param.name));
        let problem = problem.map(|problem| {
            let (tone, text) = if problem.blocking {
                (Tone::Error, problem.text.to_owned())
            } else {
                (
                    Tone::Warning,
                    "This is how it was in the opened collector, but it doesn't suit the type of \
                     this parameter. It is kept as it is."
                        .to_owned(),
                )
            };
            message(SharedString::from(format!("{id}:problem")), tone, text, cx).into_any_element()
        });
        let description = param.description.split_whitespace().collect::<Vec<_>>();
        let description = description.join(" ");
        h_flex()
            .items_start()
            .gap_4()
            .child(
                div()
                    .w(px(200.))
                    .pt(px(6.))
                    .flex_shrink_0()
                    .text_sm()
                    .font_medium()
                    .child(param.name.clone()),
            )
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_1()
                    .child(self.param_control(id, artifact, param, cx))
                    .children(problem)
                    .when(!description.is_empty(), |this| {
                        this.child(muted(description, cx))
                    }),
            )
    }

    fn param_control(
        &self,
        id: SharedString,
        artifact: &str,
        param: &ParamDef,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let (Some(doc), Some(form)) = (&self.doc, &self.form) else {
            return div().into_any_element();
        };
        let locked = self.view_only();
        let label = SharedString::from(param.name.clone());
        let key = (artifact.to_owned(), param.name.clone());
        if let Some((field, _)) = form.artifacts.params.get(&key) {
            return match field {
                ParamField::Line(state) => {
                    let input = Input::new(state).id(id).aria_label(label).disabled(locked);
                    if param.control() == Control::Number {
                        div().w(px(240.)).child(input).into_any_element()
                    } else {
                        input.into_any_element()
                    }
                }
                ParamField::Masked(state) => Input::new(state)
                    .id(id)
                    .aria_label(label)
                    // Keeps the text from assistive technology.
                    .content_type(InputContentType::NewPassword)
                    .disabled(locked)
                    .into_any_element(),
                ParamField::Lines(state) => div()
                    .id(id)
                    .test_support()
                    .w_full()
                    .child(Textarea::new(state).aria_label(label).disabled(locked))
                    .into_any_element(),
                ParamField::Choice(state) => div()
                    .w(px(240.))
                    .child(
                        Select::new(state)
                            .id(id)
                            .placeholder("Not set")
                            .accessibility_label(label)
                            .disabled(locked),
                    )
                    .into_any_element(),
            };
        }

        let value = doc.now.param_value(artifact, param);
        if param.control() == Control::Check {
            let check = Checkbox::new(id)
                .accessibility_label(label)
                .checked(truthy(value))
                .disabled(locked)
                .on_change(cx.listener(move |this, on: &bool, _, cx| {
                    this.set_param(&key.0, &key.1, if *on { "Y" } else { "N" });
                    cx.notify();
                }));
            return h_flex().min_h(px(32.)).child(check).into_any_element();
        }

        // Any of the choices, with those the definition lacks after the others.
        let chosen = choices_in(value).unwrap_or_default();
        let original = choices_in(doc.before.param_value(artifact, param)).unwrap_or_default();
        let mut choices = param.choices.clone();
        for choice in original.into_iter().chain(chosen.iter().cloned()) {
            if !choices.contains(&choice) {
                choices.push(choice);
            }
        }
        let boxes = choices.into_iter().map(|choice| {
            let (key, value) = (key.clone(), choice.clone());
            check(SharedString::from(format!("{id}:{choice}")), choice.clone())
                .checked(chosen.contains(&choice))
                .disabled(locked)
                .on_change(cx.listener(move |this, on: &bool, _, cx| {
                    this.set_choice(&key.0, &key.1, &value, *on);
                    cx.notify();
                }))
        });
        let boxes: Vec<_> = boxes.collect();
        h_flex()
            .id(id)
            .role(Role::Group)
            .aria_label(label)
            .test_support()
            .flex_wrap()
            .min_h(px(32.))
            .gap_x_5()
            .gap_y_2()
            .children(boxes)
            .into_any_element()
    }
}
