//! Shows a Velociraptor offline collector's settings, changes them and saves a new collector.

// Debug builds keep the console, for messages.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backend;
mod clock;
mod legal;
mod state;
mod view;

use std::sync::Arc;

use gpui_kit::component::Theme;
use gpui_kit::{
    AppContext as _, SharedString, TitlebarOptions, WindowBounds, WindowOptions, px, size,
};

use backend::Official;
use state::AppState;
use velorepack_core::base::BaseStore;
use view::{guard_closing, menu};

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
                let backend = Official::new(BaseStore::default_location().ok());
                let app = cx.new(|_| AppState::new(Arc::new(backend)));
                guard_closing(&app, window, cx);
                menu::install(&app, window, cx);
                app.update(cx, |app, cx| app.check_base(cx));
                app
            });
            cx.spawn(async move |cx| {
                if let Err(error) = window.await {
                    report(&format!("The window can't be opened: {error}"));
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
        });
}

/// Shows an error that the app has no window for. An app started from the Finder has no terminal
/// either.
#[cfg(target_os = "macos")]
fn report(error: &str) {
    eprintln!("{error}");
    // The text is an argument, so that nothing in it can be taken for a part of the script.
    let script = [
        "on run argv",
        "display alert \"VeloRepack\" message (item 1 of argv) as critical",
        "end run",
    ];
    let mut command = std::process::Command::new("/usr/bin/osascript");
    for line in script {
        command.args(["-e", line]);
    }
    // There is nobody left to tell if this fails.
    let _ = command.arg("--").arg(error).output();
}

/// Shows an error that the app has no window for. A release build has no console either.
#[cfg(windows)]
fn report(error: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};

    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (error, title) = (wide(error), wide("VeloRepack"));
    // SAFETY: both strings end in a zero and live until the call returns.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            error.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}
