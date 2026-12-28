//! What the tests of the settings modules share.

use serde_json::json;

use super::Settings;
use crate::catalog::{Catalog, TRIAGE};
use crate::config::CollectorConfig;
use crate::test_support::sample;

pub(super) const PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

pub(super) fn cat() -> &'static Catalog {
    Catalog::builtin()
}

/// The sample as an upgrade would leave it: triage in place of KapeFiles.
pub(super) fn upgraded() -> CollectorConfig {
    let mut c = sample();
    let artifacts: Vec<String> = c
        .artifacts()
        .into_iter()
        .map(|a| match a.as_str() {
            "Windows.KapeFiles.Targets" => TRIAGE.to_owned(),
            _ => a,
        })
        .collect();
    c.set_artifacts(&artifacts);
    let args = json!({TRIAGE: {
        "Targets": r#"["KapeTriage","RemoteAdmin","WSL"]"#,
        "Devices": r#"["C:","D:"]"#,
        "CollectionPolicy": "AllFiles",
        "DropVerySlowRules": "N",
    }});
    c.set_artifact_args(args.as_object().unwrap());
    c.put_definition(cat().triage().clone());
    c
}

pub(super) fn read(c: &CollectorConfig) -> Settings {
    Settings::read(c, cat())
}

/// Edits the upgraded fixture's settings and applies them to it.
pub(super) fn edit(change: impl FnOnce(&mut Settings)) -> CollectorConfig {
    let mut c = upgraded();
    let mut s = read(&c);
    change(&mut s);
    s.apply(&mut c, cat());
    c
}

pub(super) fn settings(change: impl FnOnce(&mut Settings)) -> Settings {
    let mut s = read(&upgraded());
    change(&mut s);
    s
}

pub(super) fn arg(s: &mut Settings, artifact: &str, name: &str, value: &str) {
    s.args
        .entry(artifact.into())
        .or_default()
        .insert(name.into(), value.into());
}

pub(super) fn private_key(kind: &str) -> String {
    format!("-----BEGIN {kind}-----\nKEYBODY\n-----END {kind}-----\n")
}

pub(super) const KEY_KINDS: [&str; 4] = [
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
];
