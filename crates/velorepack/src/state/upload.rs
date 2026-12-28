//! Where the collector sends its zip, and every way the user changes it.

use gpui_kit::Task;
use velorepack_core::catalog::Destination;
use velorepack_core::settings::{Upload, upload_fields};

use super::{AppState, Doc};

/// What the upload section shows besides the settings themselves.
#[derive(Default)]
pub struct UploadState {
    /// What was set for the destinations that were left, for coming back to them. Never saved.
    left: Vec<Upload>,
    /// Why the file for a field can't be used.
    pub file_error: Option<(&'static str, String)>,
    /// Reading a file for a field. Dropping it discards the result.
    reading: Option<Task<()>>,
}

impl AppState {
    /// Switches to another destination, with what was last set for it. `None` is the main query
    /// that the collector came with, if that is one of its own.
    pub fn set_destination(&mut self, to: Option<Destination>) {
        let Some(Doc { before, now, .. }) = self.edit_doc() else {
            return;
        };
        let of = |upload: &Option<Upload>| upload.as_ref().map(|u| u.destination);
        if of(&now.upload) == to || (to.is_none() && before.upload.is_some()) {
            return;
        }
        let was = now.upload.take();
        now.set_destination(before, to);

        let state = &mut self.upload;
        state.file_error = None;
        state.reading = None;
        let earlier = state.left.iter().position(|u| Some(u.destination) == to);
        let earlier = earlier.map(|at| state.left.swap_remove(at));
        state.left.extend(was);
        if let (Some(now), Some(earlier)) = (self.edit(), earlier) {
            now.upload = Some(earlier);
        }
    }

    pub fn set_upload_arg(&mut self, name: &str, value: &str) {
        if let Some(Doc { before, now, .. }) = self.edit_doc() {
            now.set_upload_arg(before, name, value);
        }
    }

    /// Gives a field the value the collector came with, if any.
    pub fn reset_upload_arg(&mut self, name: &str) {
        let Some(Doc { before, now, .. }) = self.edit_doc() else {
            return;
        };
        let to = now.upload.as_ref().map(|u| u.destination);
        let original = before.upload.as_ref();
        let original = original.filter(|u| Some(u.destination) == to);
        let value = original.map_or("", |u| u.value(name));
        now.set_upload_arg(before, name, value);
    }

    /// Waits for a file for a field instead of any the app was waiting for.
    pub fn await_upload_file(&mut self, task: Task<()>) {
        self.upload.reading = Some(task);
    }

    /// Takes over the content of a file, or why it can't be read. What the content is worth is
    /// checked with the other settings.
    pub fn set_upload_file(&mut self, name: &'static str, content: Result<String, String>) {
        let upload = self.edit().and_then(|now| now.upload.as_ref());
        let fields = upload.map_or(&[][..], |u| upload_fields(u.destination));
        if !fields.iter().any(|field| field.name == name) {
            return;
        }
        match content {
            Ok(content) => {
                self.upload.file_error = None;
                // Some editors put a byte order mark ahead of the text.
                self.set_upload_arg(name, content.trim_start_matches('\u{feff}'));
            }
            Err(error) => self.upload.file_error = Some((name, error)),
        }
    }

    pub fn remove_upload_file(&mut self, name: &str) {
        self.set_upload_arg(name, "");
        self.upload.file_error = None;
    }
}

#[cfg(test)]
mod tests {
    use velorepack_core::catalog::Catalog;
    use velorepack_core::test_support::{AMD64, fake_collector, sample};

    use super::super::tests::{app, now, opened};
    use super::*;

    const SECRET: &str = "hunter2-secret";

    fn upload(app: &AppState) -> &Upload {
        now(app).upload.as_ref().expect("a custom query")
    }

    fn sftp(app: &mut AppState) {
        app.set_destination(Some(Destination::Sftp));
        app.set_upload_arg("endpoint", "srv:22");
        app.set_upload_arg("user", "up");
        app.set_upload_file("privatekey", Ok(key()));
    }

    fn key() -> String {
        let kind = ["PRIVATE", "KEY"].join(" ");
        format!("-----BEGIN {kind}-----\n{SECRET}\n-----END {kind}-----\n")
    }

    #[test]
    fn leaving_a_destination_forgets_nothing() {
        let mut app = app();
        assert_eq!(upload(&app).destination, Destination::Zip);
        sftp(&mut app);
        assert!(app.dirty() && app.can_save());
        let typed = upload(&app).clone();
        app.set_destination(Some(Destination::Smb));
        assert!(upload(&app).args.is_empty() && !app.can_save());
        app.set_upload_arg("username", "someone");
        app.set_destination(Some(Destination::Sftp));
        assert!(*upload(&app) == typed);
        app.set_destination(Some(Destination::Smb));
        assert_eq!(upload(&app).value("username"), "someone");
        app.set_destination(Some(Destination::Zip));
        assert!(!app.dirty() && app.can_save());

        // Another collector starts without any of it.
        let exe = fake_collector(AMD64, Some((0, 74, 5)), &sample().to_bytes());
        let other = velorepack_core::upgrade::open_bytes(&exe, Catalog::builtin());
        app.open_result("other.exe".into(), other);
        app.set_destination(Some(Destination::Sftp));
        assert!(upload(&app).args.is_empty());
    }

    #[test]
    fn a_custom_query_can_be_left_and_restored() {
        let mut config = sample();
        config.set_collector_query("SELECT upload_smb(file='x') FROM scope()".into());
        let mut app = opened(&fake_collector(AMD64, Some((0, 77, 6)), &config.to_bytes()));
        assert_eq!(now(&app).upload, None);
        app.set_upload_arg("username", "x");
        assert!(!app.dirty());
        sftp(&mut app);
        let typed = upload(&app).clone();
        app.set_destination(None);
        assert!(now(&app).upload.is_none() && !app.dirty());
        app.set_destination(Some(Destination::Sftp));
        assert!(*upload(&app) == typed);
    }

    #[test]
    fn there_is_no_custom_query_to_choose_otherwise() {
        let mut app = app();
        sftp(&mut app);
        app.set_destination(None);
        assert_eq!(upload(&app).destination, Destination::Sftp);
    }

    #[test]
    fn a_file_is_taken_over_or_its_error_shown() {
        let mut app = app();
        sftp(&mut app);
        let error = Some(("privatekey", "Access is denied.".to_owned()));
        app.set_upload_file("privatekey", Err("Access is denied.".into()));
        assert_eq!(app.upload.file_error, error);
        assert_eq!(upload(&app).value("privatekey"), key());
        app.set_upload_file("privatekey", Ok(format!("\u{feff}{}", key())));
        assert_eq!(app.upload.file_error, None);
        assert_eq!(upload(&app).value("privatekey"), key());
        app.remove_upload_file("privatekey");
        assert!(!app.can_save());
        // One that arrives after the destination was changed belongs nowhere.
        app.set_destination(Some(Destination::Azure));
        app.set_upload_file("privatekey", Err("late".into()));
        app.set_upload_file("privatekey", Ok(key()));
        assert!(app.upload.file_error.is_none() && upload(&app).args.is_empty());
    }

    #[test]
    fn a_value_can_be_put_back() {
        let mut app = app();
        sftp(&mut app);
        app.reset_upload_arg("user");
        assert_eq!(upload(&app).value("user"), "");
    }

    #[test]
    fn what_can_only_be_viewed_keeps_its_destination() {
        let newer = fake_collector(AMD64, Some((0, 78, 0)), &sample().to_bytes());
        let mut app = opened(&newer);
        sftp(&mut app);
        assert!(!app.dirty());
        assert_eq!(upload(&app).destination, Destination::Zip);
    }
}
