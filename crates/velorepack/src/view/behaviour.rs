//! What Windows.Triage.Targets collects and how it goes about it.

use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::select::{Select, SelectEvent, SelectState};
use gpui_kit::component::{Disableable as _, IconName, IndexPath, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, Context, Entity, ScrollStrategy, SharedString, Subscription,
    UniformListScrollHandle, Window, div, px, uniform_list,
};
use velorepack_core::settings::{Field, FilePolicy, Settings};

use super::quick::{field, on_change, problems};
use super::section::{Header, check, muted, scroll_frame};
use super::{Tone, message, row};
use crate::state::detail::Section;
use crate::state::{AppState, Doc};

type Choices = Vec<&'static str>;

const POLICIES: [(FilePolicy, &str); 3] = [
    (FilePolicy::AllFiles, "All files"),
    (FilePolicy::ExcludeSigned, "Skip signed executables"),
    (FilePolicy::HashOnly, "Hashes only"),
];

/// The fields of these two sections.
pub struct TriageFields {
    search: Entity<InputState>,
    rows: UniformListScrollHandle,
    policy: Entity<SelectState<Choices>>,
    /// The policy in the settings when the field was last set to it.
    shown: Option<usize>,
    _subscriptions: [Subscription; 2],
}

fn place(policy: &FilePolicy) -> Option<usize> {
    POLICIES.iter().position(|(p, _)| p == policy)
}

impl TriageFields {
    pub fn new(now: &Settings, window: &mut Window, cx: &mut Context<AppState>) -> Self {
        let search = field("", "Search KAPE targets", window, cx);
        let chosen = now.triage.as_ref().and_then(|t| place(&t.policy));
        let policy = cx.new(|cx| {
            let titles = POLICIES.map(|(_, title)| title).to_vec();
            SelectState::new(titles, chosen.map(IndexPath::new), window, cx)
        });
        let subscriptions = [
            on_change(&search, window, cx, |this, text| {
                this.search_targets(text);
                if let Some(form) = &this.form {
                    form.triage.rows.scroll_to_item(0, ScrollStrategy::Top);
                }
            }),
            cx.subscribe_in(
                &policy,
                window,
                |this, _, event: &SelectEvent<Choices>, _, cx| {
                    let SelectEvent::Confirm(Some(chosen)) = event else {
                        return;
                    };
                    if let Some((policy, _)) = POLICIES.iter().find(|(_, title)| title == chosen) {
                        this.set_policy(policy.clone());
                        cx.notify();
                    }
                },
            ),
        ];
        Self {
            search,
            rows: UniformListScrollHandle::new(),
            policy,
            shown: chosen,
            _subscriptions: subscriptions,
        }
    }

    /// Triage can come and go, with another policy than the field shows. A choice that the settings
    /// don't have yet is left alone.
    pub fn sync(&mut self, now: &Settings, window: &mut Window, cx: &mut Context<AppState>) {
        let chosen = now.triage.as_ref().and_then(|t| place(&t.policy));
        if self.shown != chosen {
            self.shown = chosen;
            self.policy.update(cx, |policy, cx| {
                policy.set_selected_index(chosen.map(IndexPath::new), window, cx);
            });
        }
    }
}

impl AppState {
    pub(super) fn kape_section(&self, doc: &Doc, cx: &mut Context<Self>) -> AnyElement {
        let here = |f| f == Field::Artifacts && doc.now.triage.is_some();
        let count = doc.now.triage.as_ref().map_or(0, |t| t.targets.len());
        let header = Header {
            section: Section::Kape,
            id: "kape",
            title: format!("KAPE targets ({count})"),
            summary: None,
            problems: problems(doc, here, cx),
        };
        self.section(header, Self::target_list, cx)
    }

    fn target_list(&self, cx: &mut Context<Self>) -> AnyElement {
        let (Some(doc), Some(form)) = (&self.doc, &self.form) else {
            return div().into_any_element();
        };
        let fields = &form.triage;
        let found = self.detail.found_targets();
        let rows = if found.is_empty() {
            message(
                "kape-none",
                Tone::Info,
                "No KAPE targets match the search.",
                cx,
            )
            .into_any_element()
        } else {
            let count = found.len();
            let draw = cx.processor(
                move |this: &mut Self, rows: std::ops::Range<usize>, _, cx| {
                    let rows = found.get(rows).unwrap_or_default();
                    rows.iter().map(|i| this.target_row(*i, cx)).collect()
                },
            );
            let list = uniform_list("targets", count, draw)
                .track_scroll(&fields.rows)
                .size_full();
            scroll_frame("target-rows", list, &fields.rows, form.list_height, cx).into_any_element()
        };
        let without_triage = doc.now.triage.is_none().then(|| {
            let why = if self.view_only() {
                "KAPE targets can't be shown here, because this collector doesn't use the \
                 Windows.Triage.Targets artifact. It may collect them with an older one."
            } else {
                "KAPE targets need the Windows.Triage.Targets artifact. Tick it under Artifacts, \
                 or turn on IIS logs."
            };
            message("kape-need-triage", Tone::Info, why, cx)
        });
        let high_level = doc.now.high_level_targets();
        let high_level = (doc.now.triage.is_some() && !high_level.is_empty()).then(|| {
            let text = format!(
                "The parameter HighLevelTargets of Windows.Triage.Targets also selects {}.",
                high_level.join(", ")
            );
            message("kape-high-level", Tone::Info, text, cx)
        });
        v_flex()
            .gap_3()
            .children(without_triage)
            .children(high_level)
            .child(
                Input::new(&fields.search)
                    .id("kape-search")
                    .aria_label("Search KAPE targets")
                    .prefix(IconName::Search),
            )
            .child(rows)
            .into_any_element()
    }

    fn target_row(&self, index: usize, cx: &mut Context<Self>) -> AnyElement {
        let triage = self.doc.as_ref().and_then(|doc| doc.now.triage.as_ref());
        let Some(name) = self.detail.targets.get(index).cloned() else {
            return div().into_any_element();
        };
        h_flex()
            .w_full()
            .h(px(32.))
            .px_3()
            .child(
                check(SharedString::from(format!("target:{name}")), name.clone())
                    .checked(triage.is_some_and(|t| t.targets.contains(&name)))
                    .disabled(self.view_only() || triage.is_none())
                    .on_change(cx.listener(move |this, on: &bool, _, cx| {
                        this.set_target(&name, *on);
                        cx.notify();
                    })),
            )
            .into_any_element()
    }

    pub(super) fn behaviour_section(&self, doc: &Doc, cx: &mut Context<Self>) -> AnyElement {
        let summary = doc.now.triage.as_ref().map(|triage| {
            let title = place(&triage.policy).map_or("", |i| POLICIES[i].1);
            let slow = if triage.slow_searches { "on" } else { "off" };
            format!("{title}, slow searches {slow}")
        });
        let header = Header {
            section: Section::Behaviour,
            id: "behaviour",
            title: "Collection behaviour".into(),
            summary,
            problems: Vec::new(),
        };
        self.section(header, Self::behaviour, cx)
    }

    fn behaviour(&self, cx: &mut Context<Self>) -> AnyElement {
        let (Some(doc), Some(form)) = (&self.doc, &self.form) else {
            return div().into_any_element();
        };
        let triage = doc.now.triage.as_ref();
        let disabled = self.view_only() || triage.is_none();
        let without_triage = triage.is_none().then(|| {
            let why = if self.view_only() {
                "File policy and slow searches can't be shown here, because this collector \
                 doesn't use the Windows.Triage.Targets artifact."
            } else {
                "File policy and slow searches need the Windows.Triage.Targets artifact. Tick it \
                 under Artifacts, or turn on IIS logs."
            };
            message("behaviour-needs-triage", Tone::Info, why, cx)
        });
        v_flex()
            .gap_5()
            .children(without_triage)
            .child(
                row("File policy")
                    .wide()
                    .child(
                        div().w(px(240.)).child(
                            Select::new(&form.triage.policy)
                                .id("policy")
                                .placeholder("Not used")
                                .accessibility_label("File policy")
                                .disabled(disabled),
                        ),
                    )
                    .child(muted(
                        "Which of the files that the KAPE targets match are collected.",
                        cx,
                    )),
            )
            .child(
                row("Slow searches").wide().child(
                    h_flex().min_h(px(32.)).child(
                        check("slow", "Include KAPE targets that search whole drives")
                            .checked(triage.is_some_and(|t| t.slow_searches))
                            .disabled(disabled)
                            .on_change(cx.listener(|this, on: &bool, _, cx| {
                                this.set_slow_searches(*on);
                                cx.notify();
                            })),
                    ),
                ),
            )
            .into_any_element()
    }
}
