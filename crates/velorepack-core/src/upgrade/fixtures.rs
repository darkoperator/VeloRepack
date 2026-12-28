//! What the tests of the upgrade modules share.

use serde_json::{Map, Value, json};

use super::kape::KAPE;
use super::{Note, Severity, upgrade};
use crate::catalog::{Catalog, TRIAGE};
use crate::config::CollectorConfig;
use crate::test_support::sample;

pub(super) const OLD: Option<(u16, u16, u16)> = Some((0, 74, 5));

pub(super) fn cat() -> &'static Catalog {
    Catalog::builtin()
}

/// The sample upgraded from 0.74.5, after `change` has edited it.
pub(super) fn upgraded(change: impl FnOnce(&mut CollectorConfig)) -> (CollectorConfig, Vec<Note>) {
    let mut c = sample();
    change(&mut c);
    upgrade(c, OLD, cat())
}

/// The sample upgraded with these arguments for `Windows.KapeFiles.Targets`.
pub(super) fn kape(args: Value) -> (CollectorConfig, Vec<Note>) {
    upgraded(|c| set_args(c, KAPE, args))
}

pub(super) fn set_args(c: &mut CollectorConfig, artifact: &str, args: Value) {
    let mut all = c.artifact_args();
    all.insert(artifact.into(), args);
    c.set_artifact_args(&all);
}

/// Collects only these artifacts, without arguments.
pub(super) fn select(c: &mut CollectorConfig, names: &[&str]) {
    c.set_artifacts(&names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>());
    c.set_artifact_args(&Map::new());
}

/// Embeds an artifact that runs `query`.
pub(super) fn embed(c: &mut CollectorConfig, name: &str, query: &str) {
    c.put_definition(json!({"name": name, "sources": [{"query": query}]}));
}

pub(super) fn triage_arg(c: &CollectorConfig, name: &str) -> Value {
    c.artifact_args()[TRIAGE][name].clone()
}

pub(super) fn triage_list(c: &CollectorConfig, name: &str) -> Vec<String> {
    serde_json::from_str(triage_arg(c, name).as_str().unwrap()).unwrap()
}

pub(super) fn note<'a>(notes: &'a [Note], id: &str) -> &'a Note {
    notes
        .iter()
        .find(|n| n.id == id)
        .unwrap_or_else(|| panic!("no note {id} in {notes:#?}"))
}

pub(super) fn has(notes: &[Note], id: &str) -> bool {
    notes.iter().any(|n| n.id == id)
}

/// The ids of the notes that are more than information.
pub(super) fn serious(notes: &[Note]) -> Vec<&str> {
    notes
        .iter()
        .filter(|n| n.severity != Severity::Info)
        .map(|n| n.id.as_str())
        .collect()
}
