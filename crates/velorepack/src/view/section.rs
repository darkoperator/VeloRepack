//! What the sections below the quick settings have in common.

use gpui_kit::base::ScrollbarHandle;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::collapsible::Collapsible;
use gpui_kit::component::scroll::{ScrollableElement as _, ScrollableMask};
use gpui_kit::component::{ActiveTheme as _, IconName, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::{
    AnyElement, App, Axis, Context, Div, ElementId, Pixels, SharedString, TestSupportExt as _,
    Window, div, px,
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
            .accessibility_label(title)
            .aria_expanded(open)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.toggle_section(section);
                cx.notify();
            }));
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
