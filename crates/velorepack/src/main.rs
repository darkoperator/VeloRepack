//! Shows a Velociraptor offline collector's settings, changes them and saves a new collector.

mod state;
mod view;

use gpui_kit::component::Theme;
use gpui_kit::{
    AppContext as _, SharedString, TitlebarOptions, WindowBounds, WindowOptions, px, size,
};

use state::AppState;

fn main() {
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx| {
            gpui_kit::init(cx);
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();

            let options = WindowOptions {
                window_bounds: Some(WindowBounds::centered(None, size(px(1100.), px(760.)), cx)),
                window_min_size: Some(size(px(800.), px(600.))),
                titlebar: Some(TitlebarOptions {
                    title: Some(SharedString::from("VeloRepack")),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let window = gpui_kit::open_window(options, cx, |window, cx| {
                Theme::sync_system_appearance(Some(window), cx);
                window
                    .observe_window_appearance(|window, cx| {
                        Theme::sync_system_appearance(Some(window), cx);
                    })
                    .detach();
                cx.new(|_| AppState::default())
            });
            cx.spawn(async move |cx| {
                if let Err(error) = window.await {
                    eprintln!("The window can't be opened: {error}");
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
        });
}
