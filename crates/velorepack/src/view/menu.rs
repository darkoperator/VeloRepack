//! The menu bar and shortcuts that a Mac app has. Windows shows neither.

use gpui_kit::component::input::{Copy, Cut, Paste, Redo, SelectAll, Undo};
use gpui_kit::{App, Entity, KeyBinding, Menu, MenuItem, OsAction, Window, actions};

use super::choose_file;
use crate::state::AppState;

actions!(velorepack, [About, OpenCollector, Quit]);

/// Makes the menus act on this window, and shows them on a Mac.
pub fn install(app: &Entity<AppState>, window: &Window, cx: &mut App) {
    // The window may be handling the key that caused the action, so each waits until it is done.
    let about = app.clone();
    cx.on_action(move |_: &About, cx| {
        let app = about.clone();
        cx.defer(move |cx| {
            app.update(cx, |app, cx| {
                app.about();
                cx.notify();
            });
        });
    });
    let open = app.clone();
    cx.on_action(move |_: &OpenCollector, cx| {
        let app = open.clone();
        cx.defer(move |cx| {
            app.update(cx, |app, cx| {
                if app.dialog.is_none() {
                    choose_file(cx, |this, path, cx| this.open(path, cx)).detach();
                }
            });
        });
    });
    let (quit, handle) = (app.clone(), window.window_handle());
    cx.on_action(move |_: &Quit, cx| {
        let app = quit.clone();
        cx.defer(move |cx| {
            let may_close = app.update(cx, |app, cx| {
                cx.notify();
                app.request_close()
            });
            if may_close {
                // The app ends with its window. If that is gone, the app is ending already.
                let _ = handle.update(cx, |_, window, _| window.remove_window());
            }
        });
    });
    if cfg!(target_os = "macos") {
        // First, as the menus show them.
        cx.bind_keys([
            KeyBinding::new("cmd-o", OpenCollector, None),
            KeyBinding::new("cmd-q", Quit, None),
        ]);
        cx.set_menus(menus());
    }
}

fn menus() -> [Menu; 3] {
    [
        // macOS shows the name of the app instead.
        Menu::new("VeloRepack").items([
            MenuItem::action("About VeloRepack", About),
            MenuItem::separator(),
            MenuItem::action("Quit VeloRepack", Quit),
        ]),
        Menu::new("File").items([MenuItem::action("Open…", OpenCollector)]),
        Menu::new("Edit").items([
            MenuItem::os_action("Undo", Undo, OsAction::Undo),
            MenuItem::os_action("Redo", Redo, OsAction::Redo),
            MenuItem::separator(),
            MenuItem::os_action("Cut", Cut, OsAction::Cut),
            MenuItem::os_action("Copy", Copy, OsAction::Copy),
            MenuItem::os_action("Paste", Paste, OsAction::Paste),
            MenuItem::os_action("Select All", SelectAll, OsAction::SelectAll),
        ]),
    ]
}
