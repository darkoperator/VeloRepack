//! Where the collector sends its zip: the main query of the base release for that destination, and
//! the arguments its upload function gets.

mod forms;
mod keys;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{Map, Value, json};

use super::changes::{on_off, secret_change};
use super::read::text;
use super::{Field, Protection, Settings};
use crate::catalog::{Catalog, Destination};
use crate::config::{COLLECTOR, CollectorConfig};
use crate::upgrade::{known_destination, standard_collector};
use forms::{caution, fault, half_credentials, is_unencrypted};

pub use forms::is_private;

/// `args` holds every argument as text, also those this app doesn't know. One that is absent
/// has no entry. `Debug` never prints a value.
#[derive(Clone, PartialEq)]
pub struct Upload {
    pub destination: Destination,
    pub args: BTreeMap<String, String>,
}

impl Upload {
    pub fn new(destination: Destination) -> Self {
        Self {
            destination,
            args: BTreeMap::new(),
        }
    }

    pub fn value(&self, field: &str) -> &str {
        self.args.get(field).map_or("", String::as_str)
    }
}

impl fmt::Debug for Upload {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Upload")
            .field("destination", &self.destination)
            .field("args", &self.args.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// An argument that a destination takes. The text of a `boolean` one is `true` or `false`.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct UploadField {
    pub name: &'static str,
    pub label: &'static str,
    pub required: bool,
    /// Never shown, not even in part.
    pub secret: bool,
    /// Several lines, so it comes from a file.
    pub multiline: bool,
    pub boolean: bool,
}

const fn field(name: &'static str, label: &'static str) -> UploadField {
    UploadField {
        name,
        label,
        required: false,
        secret: false,
        multiline: false,
        boolean: false,
    }
}

impl UploadField {
    const fn required(mut self) -> Self {
        self.required = true;
        self
    }

    const fn secret(mut self) -> Self {
        self.secret = true;
        self
    }

    const fn multiline(mut self) -> Self {
        self.multiline = true;
        self.secret()
    }

    const fn boolean(mut self) -> Self {
        self.boolean = true;
        self
    }
}

const S3: &[UploadField] = &[
    field("bucket", "Bucket").required(),
    field("credentialsKey", "Access key ID").secret(),
    field("credentialsSecret", "Secret access key").secret(),
    field("credentialsToken", "Session token").secret(),
    field("region", "Region"),
    field("endpoint", "Endpoint"),
    field("s3UploadRoot", "Folder"),
    field("serverSideEncryption", "Encryption"),
    field("kmsEncryptionKey", "KMS key").secret(),
    field("noverifycert", "Skip the certificate check").boolean(),
];
const GCS: &[UploadField] = &[
    field("bucket", "Bucket").required(),
    field("GCSKey", "Service account key")
        .required()
        .multiline(),
];
const AZURE: &[UploadField] = &[field("sas_url", "SAS URL").required().secret()];
const SMB: &[UploadField] = &[
    field("server_address", "Share").required(),
    field("username", "User name").required(),
    field("password", "Password").required().secret(),
];
const SFTP: &[UploadField] = &[
    field("endpoint", "Server").required(),
    field("user", "User name").required(),
    field("privatekey", "Private key").required().multiline(),
    field("path", "Folder"),
    field("hostkey", "Host key"),
];
const WEBDAV: &[UploadField] = &[
    field("url", "URL").required(),
    field("basic_auth_user", "User name"),
    field("basic_auth_password", "Password").secret(),
    field("user_agent", "User agent"),
];

/// The arguments of the base's `SpecSchema`, in the order to show them.
pub fn upload_fields(destination: Destination) -> &'static [UploadField] {
    match destination {
        Destination::Zip => &[],
        Destination::S3 => S3,
        Destination::Gcs => GCS,
        Destination::Azure => AZURE,
        Destination::Smb => SMB,
        Destination::Sftp => SFTP,
        Destination::WebDav => WEBDAV,
    }
}

fn known(destination: Destination, name: &str) -> Option<&'static UploadField> {
    upload_fields(destination).iter().find(|f| f.name == name)
}

/// Whether VQL takes the value for true, which it does for any text that is not empty, even "N".
fn is_on(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(on) => *on,
        Value::Number(n) => n.as_f64() != Some(0.),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

pub(super) fn read_upload(c: &CollectorConfig, cat: &Catalog) -> Option<Upload> {
    let destination = known_destination(c, cat)?;
    let args = c.target_args().into_iter().map(|(name, value)| {
        let value = match known(destination, &name) {
            Some(field) if field.boolean => is_on(&value).to_string(),
            _ => text(Some(&value)),
        };
        (name, value)
    });
    Some(Upload {
        destination,
        args: args.collect(),
    })
}

impl Settings {
    fn destination(&self) -> Option<Destination> {
        self.upload.as_ref().map(|upload| upload.destination)
    }

    /// Switches to a destination: the one the collector came with (`before`) as it was, any other
    /// empty. `None` brings back a main query of its own, if it came with one.
    pub fn set_destination(&mut self, before: &Settings, to: Option<Destination>) {
        if before.destination() == to {
            self.upload = before.upload.clone();
        } else if to.is_some() {
            self.upload = to.map(Upload::new);
        }
    }

    /// Sets an argument that the destination knows. An empty one is left out, unless that is how
    /// the collector came (`before`).
    pub fn set_upload_arg(&mut self, before: &Settings, name: &str, value: &str) {
        let original = original(self, before).and_then(|args| args.get(name));
        let Some(upload) = &mut self.upload else {
            return;
        };
        let Some(field) = known(upload.destination, name) else {
            return;
        };
        let value = match value {
            "true" => "true",
            _ if field.boolean && original.is_some() => "false",
            _ if field.boolean => "",
            value => value,
        };
        if value.is_empty() && original.is_none_or(|original| !original.is_empty()) {
            upload.args.remove(name);
        } else {
            upload.args.insert(name.into(), value.into());
        }
    }

    pub(super) fn apply_upload(&self, old: &Settings, c: &mut CollectorConfig, cat: &Catalog) {
        let Some(new) = self.upload.as_ref().filter(|_| self.upload != old.upload) else {
            return;
        };
        let before = original(self, old);
        let mut args = Map::new();
        if before.is_some() {
            args = c.target_args();
        } else {
            let query = cat.collector_query(new.destination);
            if old.upload.is_some() {
                c.set_collector_query(query);
            } else {
                // Its own logic can be anywhere in the definition.
                c.put_definition(standard_collector(c.definition(COLLECTOR), &query));
            }
        }
        for name in before.into_iter().flat_map(BTreeMap::keys) {
            if !new.args.contains_key(name) {
                args.shift_remove(name);
            }
        }
        for (name, value) in &new.args {
            if before.and_then(|b| b.get(name)) == Some(value) {
                continue;
            }
            // Those of another destination, or of none that is known, have no place here.
            let Some(field) = known(new.destination, name) else {
                continue;
            };
            let value = if field.boolean {
                json!(value == "true")
            } else {
                json!(value)
            };
            args.insert(name.clone(), value);
        }
        c.set_target_args(&args);
    }
}

/// The arguments in `before`, if they are for the same destination as those in `now`.
fn original<'a>(now: &Settings, before: &'a Settings) -> Option<&'a BTreeMap<String, String>> {
    let upload = before.upload.as_ref()?;
    (now.destination() == Some(upload.destination)).then_some(&upload.args)
}

/// Finds what is wrong with the upload, or risky about it.
pub(super) fn check(now: &Settings, before: &Settings, add: &mut impl FnMut(Field, bool, &str)) {
    let Some(upload) = &now.upload else { return };
    let destination = upload.destination;
    if now.limits.delete_on_exit {
        let text = match destination {
            Destination::Zip => "With a local zip this deletes the only copy of the results.",
            _ => "The collector deletes the zip even if the upload fails.",
        };
        add(Field::Limits, false, text);
    }
    if destination == Destination::Zip {
        return;
    }
    if now.protection == Protection::None {
        add(
            Field::Protection,
            false,
            "The zip is uploaded without a password or certificate, so anyone who can read it at \
             the destination can open it.",
        );
    }

    let template = now.limits.filename_template.to_ascii_lowercase();
    let sets_apart = ["%fqdn%", "%hostname%", "%computername%", "%timestamp%"];
    if !template.is_empty() && !sets_apart.iter().any(|name| template.contains(name)) {
        add(
            Field::Limits,
            false,
            "Every upload gets the same name, so one can replace another. Put %FQDN% or \
             %TIMESTAMP% in the file name.",
        );
    }

    let original = original(now, before);
    let is_edited =
        |name: &str| original.is_none_or(|args| args.get(name) != upload.args.get(name));
    for field in upload_fields(destination) {
        let here = Field::Upload(field.name);
        let value = upload.value(field.name);
        // Blanks as a host key are no missing key but one that never matches.
        let is_missing = match field.name {
            "hostkey" => value.is_empty(),
            _ => value.trim().is_empty(),
        };
        if is_missing {
            if field.required {
                add(here, true, &format!("{} is required.", field.label));
            }
            if field.name == "hostkey" {
                add(
                    here,
                    false,
                    "Without a host key, the collector doesn't check that it uploads to the right \
                     server.",
                );
            }
            continue;
        }
        if let Some(text) = fault(destination, field, value) {
            add(here, is_edited(field.name), text);
        } else if ["sas_url", "url", "endpoint"].contains(&field.name) && is_unencrypted(value) {
            add(
                here,
                false,
                "With http, others on the network can read the upload and its credentials. Use \
                 https if you can.",
            );
        } else if let Some(text) = caution(destination, field, value) {
            add(here, false, text);
        }
        if field.boolean && value == "true" {
            add(
                here,
                false,
                "Without this check, someone on the network can pose as the server and get the \
                 upload and its credentials.",
            );
        }
    }
    if let Some(text) = half_credentials(upload).filter(|_| destination == Destination::S3) {
        let edited = S3
            .iter()
            .any(|f| f.name.starts_with("credentials") && is_edited(f.name));
        add(Field::Upload("credentialsSecret"), edited, text);
    }
}

/// Lists what the user changed. The arguments of a destination that was left go without saying.
pub(super) fn list_changes(
    before: &Settings,
    after: &Settings,
    add: &mut impl FnMut(&str, String),
) {
    let (from, to) = (before.destination(), after.destination());
    if from != to {
        let title = |d: Option<Destination>| d.map_or("Custom", Destination::title);
        add(
            "Upload destination",
            format!("{} to {}", title(from), title(to)),
        );
    }
    let Some(upload) = &after.upload else { return };
    let none = BTreeMap::new();
    let was = original(after, before).unwrap_or(&none);
    let mut others: BTreeSet<&str> = was.keys().chain(upload.args.keys()).map(|n| &**n).collect();
    for field in upload_fields(upload.destination) {
        others.remove(field.name);
        let value = |args: &BTreeMap<String, String>| args.get(field.name).cloned();
        let (old, new) = (value(was), value(&upload.args));
        if old == new {
            continue;
        }
        let (old, new) = (old.unwrap_or_default(), new.unwrap_or_default());
        let detail = if field.boolean {
            format!("{} to {}", on_off(old == "true"), on_off(new == "true"))
        } else if is_private(field, &old) || is_private(field, &new) {
            secret_change(&old, &new).unwrap_or("changed").into()
        } else if old.is_empty() {
            format!("set to {new}")
        } else if new.is_empty() {
            "removed".into()
        } else {
            format!("{old} to {new}")
        };
        add(&format!("Upload: {}", field.label), detail);
    }
    // Nothing is known about these, so they can be credentials.
    for name in others.into_iter().filter(|_| from == to) {
        if was.get(name) != upload.args.get(name) {
            add(&format!("Upload: {name}"), "changed".into());
        }
    }
}
