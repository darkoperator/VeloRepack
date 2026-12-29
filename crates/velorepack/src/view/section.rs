//! What the sections below the quick settings have in common.

use std::rc::Rc;

use gpui_kit::base::ScrollbarHandle;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::collapsible::Collapsible;
use gpui_kit::component::scroll::{ScrollableElement as _, ScrollableMask};
use gpui_kit::component::{ActiveTheme as _, IconName, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::{
    AccessibleAction, AnyElement, App, Axis, Context, Div, ElementId, Interactivity, Pixels,
    SharedString, TestSupportExt as _, Window, div, px,
};

use crate::state::AppState;
use crate::state::detail::Section;

pub struct Header {
    pub section: Section,
    pub id: &'static str,
    pub title: String,
    /// The settings in short, shown while the section is closed.
    pub summary: Option<String>,
    /// What is wrong in the section, shown whether it is open or not.
    pub problems: Vec<AnyElement>,
}

impl AppState {
    pub(super) fn section(
        &self,
        header: Header,
        content: impl FnOnce(&Self, &mut Context<Self>) -> AnyElement,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let section = header.section;
        let open = self.detail.is_open(section);
        let icon = if open {
            IconName::ChevronDown
        } else {
            IconName::ChevronRight
        };
        let title = SharedString::from(header.title);
        let summary = header.summary.filter(|_| !open).map(|summary| {
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .child(summary)
        });
        let toggle = Button::new(header.id)
            .ghost()
            .icon(icon)
            .label(title.clone())
            .accessibility_label(title);
        let toggle = disclosure(toggle, open, cx, move |this, open| {
            if this.detail.is_open(section) != open {
                this.toggle_section(section);
            }
        });
        let problems = header.problems;
        Collapsible::new()
            .open(open)
            .w_full()
            .flex_shrink_0()
            .gap_3()
            .child(
                h_flex()
                    .ml(px(-12.))
                    .gap_4()
                    .child(toggle)
                    .children(summary),
            )
            .when(!problems.is_empty(), |this| {
                this.child(v_flex().gap_2().children(problems))
            })
            .when(open, |this| {
                this.content(div().w_full().pb_2().child(content(self, cx)))
            })
            .into_any_element()
    }
}

/// A button that opens and closes something, by a click or by what a screen reader calls Expand and
/// Collapse. `set` opens or closes it, and does nothing if it already is as asked.
pub fn disclosure(
    mut button: Button,
    open: bool,
    cx: &mut Context<AppState>,
    set: impl Fn(&mut AppState, bool) + 'static,
) -> Button {
    let app = cx.weak_entity();
    let set = Rc::new(move |cx: &mut App| {
        let _ = app.update(cx, |app, cx| {
            set(app, !open);
            cx.notify();
        });
    });
    let change = if open {
        AccessibleAction::Collapse
    } else {
        AccessibleAction::Expand
    };
    let asked = set.clone();
    // The kit's button says that it can be expanded, but has no way to act on it.
    let _ = Listeners(button.interactivity()).on_a11y_action(change, move |_, _, cx| asked(cx));
    button.aria_expanded(open).on_click(move |_, _, cx| set(cx))
}

/// Adds listeners to an element whose own type doesn't offer them.
struct Listeners<'a>(&'a mut Interactivity);

impl InteractiveElement for Listeners<'_> {
    fn interactivity(&mut self) -> &mut Interactivity {
        self.0
    }
}

impl StatefulInteractiveElement for Listeners<'_> {}

/// The height of a list that scrolls by itself. It leaves room to see what is around it.
pub fn list_height(window: &Window) -> Pixels {
    (window.viewport_size().height * 0.55).clamp(px(240.), px(640.))
}

/// A frame of fixed height around a list that only draws the rows in view. At either end of the
/// list the wheel moves the page instead.
pub fn scroll_frame<H: ScrollbarHandle + Clone>(
    id: &'static str,
    list: impl IntoElement,
    handle: &H,
    height: Pixels,
    cx: &App,
) -> impl IntoElement {
    div()
        .id(id)
        .test_support()
        .relative()
        .w_full()
        .h(height)
        .border_1()
        .border_color(cx.theme().border)
        .rounded(cx.theme().radius)
        .overflow_hidden()
        .child(list)
        .child(ScrollableMask::new(Axis::Vertical, handle))
        .vertical_scrollbar(handle)
}

/// A checkbox whose label keeps the lower ends of its letters, which the kit's own label cuts off.
pub fn check(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Checkbox {
    let label = label.into();
    Checkbox::new(id)
        .accessibility_label(label.clone())
        .child(div().pb(px(3.)).child(label))
}

pub fn muted(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .text_sm()
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}
