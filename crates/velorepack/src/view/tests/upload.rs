//! The upload destination.

use serde_json::json;
use velorepack_core::catalog::Destination;
use velorepack_core::config::CollectorConfig;
use velorepack_core::settings::upload_fields;
use velorepack_core::test_support::{KEY_TEXT, private_key};

use gpui_kit::SharedString;

use super::super::quick::take_certificate;
use super::super::upload::take_upload_file;
use super::*;
use crate::state::detail::{Section, Switch};

const SECRET: &str = "hunter2-secret";
const WARNING: &str = "Anyone holding this collector can recover these credentials. Use an account \
                       that can only upload, ideally one that expires.";
const DELETES: &str = "The collector deletes the zip even if the upload fails.";
const DELETES_ALL: &str = "With a local zip this deletes the only copy of the results.";

const PLAIN_NAME: &str = "Enter only the name. It means an account of the server, or of the domain \
                          that the server belongs to.";
const HANGS: &str = "If an upload to the share fails, the collector never ends by itself. The zip on \
                     the target is complete by then, so you can stop the collector.";

fn id(field: &str) -> SharedString {
    SharedString::from(format!("upload:{field}"))
}

/// The base's own collector for this destination.
fn config(destination: Destination, args: serde_json::Value) -> CollectorConfig {
    let mut config = sample();
    config.set_collector_query(Catalog::builtin().collector_query(destination));
    config.set_param("target_args", args.to_string().into());
    config
}

impl Ui<'_> {
    /// Opens the section with this destination chosen.
    fn upload_to(&mut self, destination: Destination) {
        self.state(|app| {
            if !app.detail.is_open(Section::Upload) {
                app.toggle_section(Section::Upload);
            }
            app.set_destination(Some(destination));
        });
    }

    fn upload_value(&mut self, field: &str) -> String {
        let upload = self.settings().upload.expect("a custom query");
        upload.value(field).to_owned()
    }

    fn all_text(&mut self) -> String {
        self.frame(|window, _| format!("{:?} {:?}", window.elements(), texts(window)))
    }

    fn is_masked(&mut self, field: &str) -> bool {
        let name = id(field);
        self.frame(|window, _| window.find(name).role() == Some(Role::PasswordInput))
    }
}

#[gpui_kit::test]
async fn destination_shows_its_fields(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    assert_eq!(ui.label("upload"), "Upload destination: Local zip");
    assert!(!ui.has(id("destination")));
    ui.click("upload");
    assert_eq!(ui.value(id("destination")).as_deref(), Some("Local zip"));
    ui.choose(id("destination"), 5, "SFTP").await;
    assert_eq!(ui.label("upload"), "Upload destination: SFTP");
    for destination in Destination::ALL {
        ui.upload_to(destination);
        let title = destination.title();
        assert_eq!(ui.value(id("destination")).as_deref(), Some(title));
        for other in Destination::ALL {
            for field in upload_fields(other) {
                let is_here = upload_fields(destination)
                    .iter()
                    .any(|f| f.name == field.name);
                assert_eq!(ui.has(id(field.name)), is_here, "{title}: {}", field.name);
            }
        }
    }
}

#[gpui_kit::test]
fn typed_fields_reach_the_settings_and_come_back(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.upload_to(Destination::S3);
    assert!(ui.shows("Bucket is required.") && !ui.can_save());
    // Said at the top of the section too, when it is closed.
    ui.click("upload");
    assert!(ui.shows("Bucket is required."));
    ui.click("upload");
    ui.type_into(id("bucket"), "cases ü");
    ui.type_into(id("credentialsKey"), "a");
    assert!(ui.shows("Enter both the access key ID and the secret access key, or neither."));
    ui.type_into(id("credentialsSecret"), "b");
    ui.click(id("noverifycert"));
    assert!(ui.can_save());
    assert_eq!(ui.upload_value("bucket"), "cases ü");
    assert_eq!(ui.upload_value("noverifycert"), "true");
    assert_eq!(ui.checked(id("noverifycert")), Some(true));

    ui.upload_to(Destination::Gcs);
    assert_eq!(ui.value(id("bucket")).as_deref(), Some(""));
    ui.type_into(id("bucket"), "other");
    ui.upload_to(Destination::S3);
    assert_eq!(ui.value(id("bucket")).as_deref(), Some("cases ü"));
    assert_eq!(ui.upload_value("credentialsSecret"), "b");
    ui.click(id("noverifycert"));
    assert_eq!(ui.upload_value("noverifycert"), "");
}

#[gpui_kit::test]
fn secret_fields_masked(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    for destination in Destination::ALL {
        ui.upload_to(destination);
        for field in upload_fields(destination) {
            if field.multiline || field.boolean {
                continue;
            }
            ui.type_into(id(field.name), "https://up:");
            assert_eq!(ui.is_masked(field.name), field.secret, "{}", field.name);
            // From here on it holds a user name and a password.
            ui.type_into(id(field.name), &format!("{SECRET}@srv/"));
            assert!(ui.is_masked(field.name), "{}", field.name);
            assert!(!ui.all_text().contains(SECRET), "{}", field.name);
            assert!(
                ui.upload_value(field.name).contains(SECRET),
                "{}",
                field.name
            );
        }
    }
}

#[gpui_kit::test]
fn keys_come_from_a_file_and_are_never_shown(cx: &mut TestAppContext) {
    let folder = tempfile::tempdir().unwrap();
    let path = write(&folder, "id_upload", private_key().as_bytes());
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.upload_to(Destination::Sftp);
    assert!(ui.shows("Private key is required."));
    let label = |ui: &mut Ui| {
        ui.frame(|window, _| window.find(id("privatekey")).label().unwrap().to_owned())
    };
    assert_eq!(label(&mut ui), "Choose file…");
    assert!(!ui.has(id("privatekey:remove")));
    ui.click(id("privatekey"));
    ui.cx.simulate_path_prompt_response(|_| Some(vec![path]));
    assert!(ui.shows("Loaded"));
    assert_eq!(label(&mut ui), "Replace…");
    assert_eq!(ui.upload_value("privatekey"), private_key());
    let shown = ui.all_text();
    assert!(!shown.contains(KEY_TEXT) && !shown.contains("BEGIN"));

    ui.click(id("privatekey:remove"));
    assert_eq!(ui.upload_value("privatekey"), "");
    assert!(!ui.shows("Loaded"));

    ui.click(id("privatekey"));
    let missing = folder.path().join("missing");
    ui.cx.simulate_path_prompt_response(|_| Some(vec![missing]));
    assert!(ui.has(id("privatekey:error")));
}

#[gpui_kit::test]
fn what_the_collector_came_with_is_shown_but_no_secret(cx: &mut TestAppContext) {
    let args =
        json!({"endpoint": "srv:22", "user": "up", "privatekey": private_key(), "hostkey": "AAAA"});
    let mut ui = Ui::with_config(cx, &config(Destination::Sftp, args));
    assert_eq!(ui.label("upload"), "Upload destination: SFTP");
    ui.click("upload");
    assert_eq!(ui.value(id("endpoint")).as_deref(), Some("srv:22"));
    assert!(ui.shows("Loaded") && !ui.dirty() && ui.can_save());
    assert!(!ui.all_text().contains(KEY_TEXT));
}

/// One line can't hold it, and what isn't shown must not be flattened unnoticed.
#[gpui_kit::test]
fn a_value_with_lines_is_kept_until_it_is_replaced(cx: &mut TestAppContext) {
    let password = format!("{SECRET}\nsecond");
    let args = json!({"server_address": r"\\srv\up", "username": "up", "password": password});
    let mut ui = Ui::with_config(cx, &config(Destination::Smb, args));
    ui.click("upload");
    ui.type_into(id("password"), "x");
    assert_eq!(ui.upload_value("password"), "x");
    ui.retype(id("password"), "");
    assert_eq!(ui.upload_value("password"), password);
    assert!(!ui.dirty() && !ui.all_text().contains(SECRET));
}

#[gpui_kit::test]
fn credential_warning_visible(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.click("upload");
    assert!(!ui.shows(WARNING));
    for destination in Destination::ALL.into_iter().skip(1) {
        ui.upload_to(destination);
        assert!(ui.shows(WARNING), "{destination:?}");
        ui.click("upload");
        assert!(ui.shows(WARNING), "{destination:?} closed");
    }
    assert!(!ui.shows(DELETES));
    ui.state(|app| app.set_switch(Switch::DeleteOnExit, true));
    assert!(ui.shows(DELETES));
    ui.upload_to(Destination::Zip);
    assert!(!ui.shows(WARNING) && !ui.shows(DELETES));
}

#[gpui_kit::test]
fn deleting_a_local_zip_warns(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    assert!(!ui.shows(DELETES_ALL));
    ui.click("limits");
    ui.click("delete_on_exit");
    assert!(ui.shows(DELETES_ALL) && ui.can_save());
    ui.click("limits");
    assert!(ui.shows(DELETES_ALL), "closed");
    ui.upload_to(Destination::Smb);
    assert!(!ui.shows(DELETES_ALL) && ui.shows(DELETES));
    ui.upload_to(Destination::Zip);
    assert!(ui.shows(DELETES_ALL) && !ui.shows(DELETES));
    ui.click("limits");
    ui.click("delete_on_exit");
    assert!(!ui.shows(DELETES_ALL));
}

#[gpui_kit::test]
fn a_collector_that_deletes_its_local_zip_warns(cx: &mut TestAppContext) {
    let mut config = sample();
    config.set_param("DeleteOnExit", json!("Y"));
    let mut ui = Ui::with_config(cx, &config);
    assert!(ui.shows(DELETES_ALL) && !ui.dirty() && ui.can_save());
}

#[gpui_kit::test]
async fn a_custom_query_must_be_replaced_to_edit_it(cx: &mut TestAppContext) {
    let mut config = sample();
    config.set_collector_query("SELECT 1 FROM scope()".into());
    let mut ui = Ui::tall_with(cx, (0, 77, 6), &config);
    assert_eq!(ui.label("upload"), "Upload destination: Custom");
    ui.click("upload");
    assert_eq!(ui.value(id("destination")).as_deref(), Some("Custom"));
    assert!(ui.has(id("custom")) && !ui.dirty());
    ui.choose(id("destination"), 4, "Azure").await;
    assert!(ui.has(id("sas_url")) && ui.dirty());
    assert!(ui.has(id("custom")), "what choosing did is still said");
    ui.choose(id("destination"), 0, "Custom").await;
    assert!(!ui.has(id("sas_url")) && !ui.dirty());
}

#[gpui_kit::test]
fn view_only_disables_upload(cx: &mut TestAppContext) {
    let args = json!({"endpoint": "srv:22", "user": "up", "privatekey": private_key()});
    let config = config(Destination::Sftp, args);
    let mut ui = Ui::tall_with(cx, (0, 78, 0), &config);
    ui.click("upload");
    for name in ["destination", "privatekey", "privatekey:remove"] {
        assert!(ui.disabled(id(name)), "{name}");
    }
    ui.type_into(id("user"), "x");
    assert_eq!(ui.value(id("user")).as_deref(), Some("up"));
    ui.state(|app| app.set_upload_arg("user", "x"));
    assert_eq!(ui.upload_value("user"), "up");
}

#[gpui_kit::test]
fn forms_that_velociraptor_needs_are_said_beside_the_field(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.upload_to(Destination::Smb);
    assert!(ui.shows("A folder below the share must already exist."));
    assert!(ui.shows(PLAIN_NAME) && ui.shows(HANGS));
    ui.type_into(id("server_address"), r"\\srv:445\share\in\new");
    ui.type_into(id("username"), "up");
    ui.type_into(id("password"), SECRET);
    assert!(ui.can_save());
    ui.type_into(id("username"), ":");
    assert!(!ui.can_save());
    ui.retype(id("username"), r"DOM\up");
    assert!(!ui.can_save());

    ui.upload_to(Destination::Sftp);
    assert!(!ui.shows(HANGS));
    assert!(ui.shows(
        "The key type and the key, with one space between them and nothing else. Use the \
         server's ECDSA key if it has one."
    ));
    ui.state(|app| app.set_upload_file("privatekey", Ok(private_key())));
    ui.type_into(id("endpoint"), "srv:22");
    ui.type_into(id("user"), "up");
    assert!(ui.can_save());
    ui.type_into(id("hostkey"), "srv ssh-ed25519 AAAA");
    assert!(!ui.can_save());
}

/// A file whose content arrives when the test says so.
fn slow_file(
    content: Result<String, String>,
) -> (PendingRead, impl Future<Output = Result<String, String>>) {
    let read = PendingRead::default();
    let waiting = read.clone();
    (read, async move {
        waiting.released().await;
        content
    })
}

impl Ui<'_> {
    /// Starts reading a key that arrives when the test says so.
    fn read_key(&mut self, content: Result<String, String>) -> PendingRead {
        let (read, content) = slow_file(content);
        self.app.update(self.cx, |app, cx| {
            take_upload_file(app, "privatekey", content, cx);
        });
        self.frame(|_, _| ());
        read
    }
}

#[gpui_kit::test]
fn a_removed_key_does_not_come_back(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.upload_to(Destination::Sftp);
    let read = ui.read_key(Ok(private_key()));
    ui.finish(&read);
    assert_eq!(ui.upload_value("privatekey"), private_key());

    for late in [Ok(private_key()), Err("late".into())] {
        ui.state(|app| app.set_upload_file("privatekey", Ok(private_key())));
        let read = ui.read_key(late);
        ui.click(id("privatekey:remove"));
        ui.finish(&read);
        assert_eq!(ui.upload_value("privatekey"), "");
        assert!(!ui.shows("Loaded") && !ui.has(id("privatekey:error")));
    }
}

#[gpui_kit::test]
fn only_the_last_key_file_counts(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.upload_to(Destination::Sftp);
    let first = ui.read_key(Ok("first".into()));
    let second = ui.read_key(Ok(private_key()));
    ui.finish(&second);
    ui.finish(&first);
    assert_eq!(ui.upload_value("privatekey"), private_key());

    // Even if the user comes back to the destination before it arrives.
    let late = ui.read_key(Ok("late".into()));
    ui.upload_to(Destination::Smb);
    ui.upload_to(Destination::Sftp);
    ui.finish(&late);
    assert_eq!(ui.upload_value("privatekey"), private_key());

    // Another collector is open by then, with the same destination.
    let late = ui.read_key(Ok("late".into()));
    let args = json!({"endpoint": "srv:22", "user": "up", "privatekey": private_key()});
    let exe = fake_collector(
        AMD64,
        Some((0, 74, 5)),
        &config(Destination::Sftp, args).to_bytes(),
    );
    ui.state(|app| app.open_result("other.exe".into(), open_bytes(&exe, Catalog::builtin())));
    ui.finish(&late);
    assert_eq!(ui.upload_value("privatekey"), private_key());
    assert!(!ui.dirty());
}

#[gpui_kit::test]
fn a_late_certificate_belongs_nowhere(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    let read = |ui: &mut Ui, pem: &str| {
        let (read, content) = slow_file(Ok(pem.into()));
        ui.app.update(ui.cx, |app, cx| {
            take_certificate(app, format!("{pem}.pem"), content, cx);
        });
        read
    };
    let certificate = |pem: &str| Protection::Certificate(pem.into());
    ui.state(|app| app.set_protection(ProtectionKind::Certificate));
    let first = read(&mut ui, "first");
    let second = read(&mut ui, "second");
    ui.finish(&second);
    ui.finish(&first);
    assert_eq!(ui.settings().protection, certificate("second"));

    let late = read(&mut ui, "late");
    ui.state(|app| app.set_protection(ProtectionKind::None));
    ui.state(|app| app.set_protection(ProtectionKind::Certificate));
    ui.finish(&late);
    assert_eq!(ui.settings().protection, certificate(""));

    let late = read(&mut ui, "late");
    let exe = fake_collector(AMD64, Some((0, 74, 5)), &sample().to_bytes());
    ui.state(|app| {
        app.open_result("other.exe".into(), open_bytes(&exe, Catalog::builtin()));
        app.set_protection(ProtectionKind::Certificate);
    });
    ui.finish(&late);
    assert_eq!(ui.settings().protection, certificate(""));
}
