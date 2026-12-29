//! The settings a user can edit: read from a collector, checked, written back and compared.
//!
//! `apply` writes only what differs from what `read` sees, so a value stored in an unusual way
//! stays as it was until the user edits it.

mod apply;
mod certificate;
mod changes;
mod iis;
mod params;
mod pem;
mod read;
mod upload;
mod validate;

#[cfg(test)]
mod fixtures;

pub use changes::{Change, changes};
pub use params::{Control, Listed, choices_in, definition, has_own_control, listed, param_fault};
pub use read::truthy;
pub use upload::{Upload, UploadField, is_private, upload_fields};
pub use validate::{Field, Problem, normalise_drive, normalise_extra_path};

use std::collections::BTreeMap;
use std::fmt;

use serde_json::json;

use crate::catalog::{EXTRA_PATHS_NAME, TRIAGE};

/// A value that is never shown: `Debug` prints `***`.
#[derive(Clone, PartialEq, Default)]
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self(value.into())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("***")
    }
}

/// How the output zip is protected. `Debug` never prints a password or certificate text.
#[derive(Clone, PartialEq)]
pub enum Protection {
    None,
    Password(Secret),
    /// A PEM certificate.
    Certificate(String),
    /// A scheme this app cannot set up, as the collector spells it.
    Unsupported(String),
}

impl Protection {
    /// The certificate in the text of a PEM file. Some editors put a byte order mark ahead of it,
    /// and with that Velociraptor finds no certificate.
    pub fn certificate(pem: &str) -> Self {
        Self::Certificate(pem.trim_start_matches('\u{feff}').into())
    }
}

impl fmt::Debug for Protection {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Protection::None => f.write_str("None"),
            Protection::Password(_) => f.write_str("Password"),
            Protection::Certificate(_) => f.write_str("Certificate"),
            Protection::Unsupported(scheme) => f.debug_tuple("Unsupported").field(scheme).finish(),
        }
    }
}

/// Which of the matched files are uploaded.
#[derive(Clone, PartialEq, Debug)]
pub enum FilePolicy {
    AllFiles,
    ExcludeSigned,
    HashOnly,
}

/// The `Windows.Triage.Targets` settings the app has controls for.
#[derive(Clone, PartialEq, Debug)]
pub struct Triage {
    pub targets: Vec<String>,
    pub drives: Vec<String>,
    pub policy: FilePolicy,
    pub slow_searches: bool,
}

/// A limit that should be a whole number.
#[derive(Clone, PartialEq, Debug)]
pub enum Limit {
    Number(u32),
    /// What the collector stores instead of one, as text.
    Other(String),
}

impl From<u32> for Limit {
    fn from(number: u32) -> Self {
        Self::Number(number)
    }
}

impl PartialEq<u32> for Limit {
    fn eq(&self, number: &u32) -> bool {
        *self == Self::Number(*number)
    }
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Number(number) => number.fmt(f),
            Self::Other(text) => f.write_str(text),
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Limits {
    pub filename_template: String,
    pub format: String,
    pub level: Limit,
    pub concurrency: Limit,
    pub cpu_limit: Limit,
    pub progress_timeout: Limit,
    pub timeout: Limit,
    pub delete_on_exit: bool,
    pub require_admin: bool,
    pub verbose: bool,
    pub prompt: bool,
}

impl Limits {
    /// The whole numbers and what they are called.
    pub(super) fn numbers(&self) -> [(&'static str, &Limit); 5] {
        [
            ("Compression level", &self.level),
            ("Concurrency", &self.concurrency),
            ("CPU limit", &self.cpu_limit),
            ("Progress timeout", &self.progress_timeout),
            ("Overall timeout", &self.timeout),
        ]
    }
}

/// What the UI edits. `Debug` names the artifact arguments but never prints their values, which
/// can be credentials.
#[derive(Clone, PartialEq)]
pub struct Settings {
    /// Empty means the working folder.
    pub output_folder: String,
    /// Empty means the system temp folder.
    pub temp_folder: String,
    pub protection: Protection,
    /// Where the zip goes. `None` if the collector has a main query of its own, which is kept
    /// with its arguments until a destination is chosen.
    pub upload: Option<Upload>,
    /// Whether `Windows.Triage.Targets` is collected. This, not `artifacts`, decides it.
    pub triage: Option<Triage>,
    pub extra_paths: Vec<String>,
    /// Every artifact collected, apart from the one behind `extra_paths`.
    pub artifacts: Vec<String>,
    /// Arguments per artifact, without those held in `triage` and `extra_paths`. Those of
    /// artifacts that are not collected are kept here but never saved.
    pub args: BTreeMap<String, BTreeMap<String, String>>,
    pub limits: Limits,
}

impl Settings {
    /// Whether the artifact of exactly this name is collected.
    pub fn collects(&self, name: &str) -> bool {
        match name {
            TRIAGE => self.triage.is_some(),
            EXTRA_PATHS_NAME => !self.extra_paths.is_empty(),
            _ => self.artifacts.iter().any(|a| a == name),
        }
    }
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let names: BTreeMap<&String, Vec<&String>> = self
            .args
            .iter()
            .map(|(artifact, args)| (artifact, args.keys().collect()))
            .collect();
        f.debug_struct("Settings")
            .field("output_folder", &self.output_folder)
            .field("temp_folder", &self.temp_folder)
            .field("protection", &self.protection)
            .field("upload", &self.upload)
            .field("triage", &self.triage)
            .field("extra_paths", &self.extra_paths)
            .field("artifacts", &self.artifacts)
            .field("args", &names)
            .field("limits", &self.limits)
            .finish()
    }
}

/// Whether the IIS logs are collected.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum IisState {
    Off,
    On,
    /// Collected by another selected target, named here.
    IncludedBy(&'static str),
}

/// The triage parameters that `Triage` holds instead of `args`.
pub(super) const HELD: [&str; 4] = [
    "Targets",
    "Devices",
    "CollectionPolicy",
    "DropVerySlowRules",
];

/// The triage parameter naming meta-targets, collected together with `Targets`. It stays in
/// `args`, where an absent one means none: `read` fills in a definition's default.
pub const HIGH_LEVEL: &str = "HighLevelTargets";

/// The `Collector` parameters that hold the protection.
pub(super) const SCHEME: &str = "encryption_scheme";
pub(super) const SCHEME_ARGS: &str = "encryption_args";

/// A JSON list of strings; anything else is empty.
pub(super) fn string_list(json: &str) -> Vec<String> {
    serde_json::from_str(json).unwrap_or_default()
}

pub(super) fn list_text(items: &[String]) -> String {
    json!(items).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_debug_shows_no_contents() {
        let certificate = Protection::Certificate("CERTBODY".into());
        assert_eq!(format!("{certificate:?}"), "Certificate");
        let password = Protection::Password("hunter2".into());
        assert_eq!(format!("{password:?}"), "Password");
        assert_eq!(format!("{:?}", Protection::None), "None");
        let other = Protection::Unsupported("PGP".into());
        assert_eq!(format!("{other:?}"), r#"Unsupported("PGP")"#);
    }
}
