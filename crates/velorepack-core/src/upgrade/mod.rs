//! Opens a collector and turns its settings into ones that suit the base release, with notes on
//! what changed.
//!
//! Notes name artifacts, parameters and targets, never the values given to them: those can be
//! credentials.

mod collector;
mod kape;
mod open;

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod tests;

pub(crate) use collector::{known_destination, standard_collector};
pub use open::{Opened, open_bytes, open_path};

use serde_json::{Map, Value};

use crate::catalog::{ArtifactDef, Catalog, EXTRA_PATHS_NAME, TRIAGE, split_source};
use crate::config::{COLLECTOR, CollectorConfig, list, name_of, text};

type Version = (u16, u16, u16);

/// The definition that hands out tools packed in the exe.
pub(crate) const FETCH_BINARY: &str = "Generic.Utils.FetchBinary";
/// The oldest release whose `Collector` queries are known.
const OLDEST_KNOWN: Version = (0, 74, 0);
/// The release that `Catalog::changed_since_0745` compares with.
const CHANGES_SINCE: Version = (0, 74, 5);
/// The first release that collects every artifact named in `Parameters`, listed in `Artifacts`
/// or not. The base does too, and it fails if one of them does not exist.
const PARAMETERS_SELECT: Version = (0, 77, 4);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Info,
    /// The user must tick the note before saving.
    Acknowledge,
    /// Saving is refused.
    Block,
}

/// Something the user should know about the opened collector.
#[derive(Clone, Debug, PartialEq)]
pub struct Note {
    /// Stable, and unique among the notes of one collector, e.g. `missing-artifact:Foo`.
    pub id: String,
    pub severity: Severity,
    pub text: String,
}

#[derive(Default)]
struct Notes(Vec<Note>);

impl Notes {
    /// Adds a note, unless there is one with this id.
    fn add(&mut self, severity: Severity, id: impl Into<String>, text: impl Into<String>) {
        let id = id.into();
        if self.0.iter().all(|note| note.id != id) {
            self.0.push(Note {
                id,
                severity,
                text: text.into(),
            });
        }
    }

    fn info(&mut self, id: impl Into<String>, text: impl Into<String>) {
        self.add(Severity::Info, id, text);
    }

    fn acknowledge(&mut self, id: impl Into<String>, text: impl Into<String>) {
        self.add(Severity::Acknowledge, id, text);
    }
}

/// What a collector collects: artifact names in order, and arguments per name.
struct Selection {
    names: Vec<String>,
    args: Map<String, Value>,
}

/// Converts the settings of a collector older than the base; others are returned as they are.
/// `None` is a version that could not be read, which counts as older than every known release.
pub fn upgrade(
    old: CollectorConfig,
    version: Option<Version>,
    cat: &Catalog,
) -> (CollectorConfig, Vec<Note>) {
    let mut c = old;
    let mut notes = Notes::default();
    // Before converting, which discards the definitions it replaces.
    block_embedded_tools(&c, &mut notes);
    if version.is_none_or(|v| v < cat.base_version()) {
        convert(&mut c, version, cat, &mut notes);
    }
    block_double_preconditions(&c, cat, &mut notes);
    block_built_in_tools(&c, cat, &mut notes);
    note_size_filter(&c, &mut notes);
    (c, notes.0)
}

fn convert(c: &mut CollectorConfig, version: Option<Version>, cat: &Catalog, notes: &mut Notes) {
    note_version(version, cat, notes);
    let mut selection = Selection {
        names: c.artifacts(),
        args: c.artifact_args(),
    };
    settle_unselected_args(&mut selection, version, notes);
    kape::convert(c, &mut selection, cat, notes);
    let is_triage = |name: &String| split_source(name).0 == TRIAGE;
    if selection.names.iter().any(is_triage) && c.definition(TRIAGE).is_none() {
        c.put_definition(cat.triage().clone());
    }
    resolve_names(c, &mut selection, cat, notes);
    drop_unknown_parameters(c, &mut selection, cat, notes);
    if version.is_none_or(|v| v <= CHANGES_SINCE) {
        note_changed_defaults(c, &selection, cat, notes);
    }
    if selection.names != c.artifacts() {
        c.set_artifacts(&selection.names);
    }
    if selection.args != c.artifact_args() {
        c.set_artifact_args(&selection.args);
    }
    check_embedded(c, cat, notes);
    collector::rebuild(c, cat, notes);
}

fn note_version(version: Option<Version>, cat: &Catalog, notes: &mut Notes) {
    let base = shown(cat.base_version());
    notes.info(
        "general",
        format!(
            "The new collector uses the standard Windows amd64 build of Velociraptor {base}. \
             Built-in artifacts can behave differently in it, so do a test run before you rely \
             on it."
        ),
    );
    match version {
        None => notes.info(
            "version-unknown",
            "The Velociraptor version of this collector could not be read, so it is treated as \
             older than 0.74. Check the settings carefully.",
        ),
        Some(v) if v < OLDEST_KNOWN => notes.info(
            "old-version",
            format!(
                "This collector uses Velociraptor {}. Versions before 0.74 are not fully \
                 supported, so check the settings carefully.",
                shown(v)
            ),
        ),
        Some(_) => {}
    }
}

/// Deals with arguments for artifacts that are not selected. Left in place, the base would
/// collect those artifacts.
fn settle_unselected_args(selection: &mut Selection, version: Option<Version>, notes: &mut Notes) {
    let Selection { names, args } = selection;
    if version.is_some_and(|v| v >= PARAMETERS_SELECT) {
        for name in args.keys() {
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
        return;
    }
    args.retain(|name, values| {
        let selected = names.contains(name);
        let given: Vec<&str> = values
            .as_object()
            .into_iter()
            .flat_map(Map::keys)
            .map(String::as_str)
            .collect();
        if !selected && !given.is_empty() {
            notes.info(
                format!("unused-arguments:{name}"),
                format!(
                    "Settings for {name} ({}) were dropped, because this collector doesn't \
                     collect that artifact.",
                    given.join(", ")
                ),
            );
        }
        selected
    });
}

/// Renames artifacts that go by another name in the base and drops those it lacks.
fn resolve_names(c: &CollectorConfig, selection: &mut Selection, cat: &Catalog, notes: &mut Notes) {
    let Selection { names, args } = selection;
    let old_names = std::mem::take(names);
    for name in &old_names {
        let (artifact, source) = split_source(name);
        let new = if c.definition(artifact).is_some() {
            name.clone()
        } else if let Some(found) = built_in(cat, artifact) {
            format!("{}{source}", found.name)
        } else {
            args.shift_remove(name);
            notes.acknowledge(
                format!("missing-artifact:{name}"),
                format!(
                    "{name} doesn't exist in Velociraptor {} and was removed. Look for a \
                     replacement under Artifacts.",
                    shown(cat.base_version())
                ),
            );
            continue;
        };
        if new != *name {
            let moved = args.shift_remove(name);
            if !old_names.contains(&new) && !names.contains(&new) {
                notes.info(
                    format!("renamed:{name}"),
                    format!("{name} is now called {new}. It is still collected."),
                );
                if let Some(moved) = moved {
                    args.insert(new.clone(), moved);
                }
            } else if given_args(moved.as_ref()) == given_args(args.get(&new)) {
                notes.info(
                    format!("duplicate:{name}"),
                    format!(
                        "{name} is now called {new}, which was also selected. It is collected once."
                    ),
                );
            } else {
                notes.acknowledge(
                    format!("duplicate:{name}"),
                    format!(
                        "{name} is now called {new}, which was also selected with different \
                         settings. Only the settings of {new} were kept. Check them under \
                         Artifacts."
                    ),
                );
            }
        }
        if !names.contains(&new) {
            names.push(new);
        }
    }
}

/// The arguments, if there are any; an empty mapping sets nothing.
fn given_args(args: Option<&Value>) -> Option<&Map<String, Value>> {
    args.and_then(Value::as_object).filter(|a| !a.is_empty())
}

/// Drops arguments the base's artifacts have no parameter for. Embedded artifacts are the
/// collector's own, so their arguments are left alone.
fn drop_unknown_parameters(
    c: &CollectorConfig,
    selection: &mut Selection,
    cat: &Catalog,
    notes: &mut Notes,
) {
    for (name, args) in &mut selection.args {
        let (artifact, _) = split_source(name);
        let embedded = c.definition(artifact);
        if embedded.is_some_and(|def| artifact != TRIAGE || def != cat.triage()) {
            continue;
        }
        let (Some(known), Some(args)) = (cat.get(artifact), args.as_object_mut()) else {
            continue;
        };
        args.retain(|param, _| {
            let exists = known.params.iter().any(|p| p.name == *param);
            if !exists {
                notes.info(
                    format!("missing-parameter:{name}.{param}"),
                    format!(
                        "{artifact} no longer has the setting {param}, so it was dropped. Check \
                         the artifact's settings under Artifacts."
                    ),
                );
            }
            exists
        });
    }
}

fn note_changed_defaults(
    c: &CollectorConfig,
    selection: &Selection,
    cat: &Catalog,
    notes: &mut Notes,
) {
    for name in &selection.names {
        let (artifact, _) = split_source(name);
        let changes = cat.changed_since_0745(artifact);
        if c.definition(artifact).is_none() && !changes.is_empty() {
            notes.info(
                format!("changed-defaults:{artifact}"),
                format!(
                    "{artifact} has changed since 0.74.5: {}. Check its settings under Artifacts.",
                    changes.join("; ")
                ),
            );
        }
    }
}

/// Notes embedded artifacts that replace a built-in one or call one that is not there.
fn check_embedded(c: &CollectorConfig, cat: &Catalog, notes: &mut Notes) {
    let ours = [COLLECTOR, FETCH_BINARY, TRIAGE, EXTRA_PATHS_NAME];
    for name in c.definition_names() {
        let Some(def) = c.definition(&name) else {
            continue;
        };
        if !ours.contains(&name.as_str()) && cat.get(&name).is_some() {
            notes.acknowledge(
                format!("shadows-builtin:{name}"),
                format!(
                    "This collector has its own version of the built-in artifact {name}. Its own \
                     version was kept, so check that it still works in a test run."
                ),
            );
        }
        // The first two are rebuilt, and the shipped triage definition only calls built-ins.
        if [COLLECTOR, FETCH_BINARY].contains(&name.as_str()) || def == cat.triage() {
            continue;
        }
        for called in called_artifacts(def) {
            if c.definition(called).is_none() && built_in(cat, called).is_none() {
                notes.acknowledge(
                    format!("custom-artifact-call:{name}:{called}"),
                    format!(
                        "The custom artifact {name} uses {called}, which the new collector \
                         doesn't have. It may fail or collect nothing, so check it in a test run."
                    ),
                );
            }
        }
    }
}

/// The names in `Artifact.<name>` anywhere in the parts of a definition that run. A text search:
/// it also finds names in comments.
fn called_artifacts(def: &Value) -> Vec<&str> {
    const CALL: &str = "Artifact.";
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut names = Vec::new();
    for vql in vql_parts(def) {
        for (at, _) in vql.match_indices(CALL) {
            if vql[..at].ends_with(is_word) {
                continue;
            }
            let rest = &vql[at + CALL.len()..];
            let end = rest.find(|c| !is_word(c) && c != '.').unwrap_or(rest.len());
            let name = rest[..end].trim_end_matches('.');
            if !name.is_empty() {
                names.push(name);
            }
        }
    }
    names
}

/// Every piece of VQL in a definition.
fn vql_parts(def: &Value) -> Vec<&str> {
    let mut parts = vec![&def["export"], &def["precondition"]];
    for source in list(def, "sources") {
        parts.extend([&source["precondition"], &source["query"]]);
        parts.extend(list(source, "queries"));
    }
    parts.into_iter().filter_map(Value::as_str).collect()
}

/// Upstream's triage definition doesn't upload files that Windows lists as empty, which it can do
/// while a program is writing them. The shipped one does; a collector's own is left as it is.
fn note_size_filter(c: &CollectorConfig, notes: &mut Notes) {
    let sources = c
        .definition(TRIAGE)
        .map_or(&[][..], |def| list(def, "sources"));
    let filters = |vql: &str| {
        let code: String = without_comments_and_texts(vql).split_whitespace().collect();
        code.to_ascii_lowercase().contains("wheresize>0")
    };
    if sources
        .iter()
        .filter(|source| name_of(source) == Some("Uploads"))
        .flat_map(|source| list(source, "queries").iter().chain([&source["query"]]))
        .filter_map(Value::as_str)
        .any(filters)
    {
        notes.info(
            "triage-skips-open-files",
            format!(
                "This collector has its own version of {TRIAGE}, which was kept. Files that are \
                 being written during the collection, such as active logs, may be skipped."
            ),
        );
    }
}

/// VQL with a blank for each comment and an empty text for each text.
fn without_comments_and_texts(vql: &str) -> String {
    let mut code = String::new();
    let mut rest = vql;
    // What follows the first `end`, or nothing.
    let after = |text: &'_ str, end: &str| text.find(end).map_or(text.len(), |at| at + end.len());
    while let Some(next) = rest.chars().next() {
        let skipped = if rest.starts_with("--") || rest.starts_with("//") {
            code.push('\n');
            after(rest, "\n")
        } else if let Some(inner) = rest.strip_prefix("/*") {
            code.push(' ');
            2 + after(inner, "*/")
        } else if let Some(inner) = rest.strip_prefix("'''") {
            code.push_str("''");
            3 + after(inner, "'''")
        } else if matches!(next, '\'' | '"') {
            code.push_str("''");
            let mut escaped = false;
            let end = rest[1..].find(|c| {
                let is_end = c == next && !escaped;
                escaped = c == '\\' && !escaped;
                is_end
            });
            end.map_or(rest.len(), |at| at + 2)
        } else if next == '`' {
            // A name, in which quotes mean nothing.
            let len = 1 + after(&rest[1..], "`");
            code.push_str(&rest[..len]);
            len
        } else {
            code.push(next);
            next.len_utf8()
        };
        rest = &rest[skipped..];
    }
    code
}

/// Velociraptor refuses to load such an artifact, and then the whole collector.
fn block_double_preconditions(c: &CollectorConfig, cat: &Catalog, notes: &mut Notes) {
    let has_one = |part: &Value| part["precondition"].as_str().is_some_and(|p| !p.is_empty());
    for name in c.definition_names() {
        let Some(def) = c.definition(&name) else {
            continue;
        };
        if has_one(def) && list(def, "sources").iter().any(has_one) {
            notes.add(
                Severity::Block,
                format!("two-preconditions:{name}"),
                format!(
                    "The artifact {name} has a precondition of its own and another one in a \
                     source. Velociraptor {} refuses that, so this collector can't be saved. \
                     Correct the artifact and build the collector again.",
                    shown(cat.base_version())
                ),
            );
        }
    }
}

fn block_embedded_tools(c: &CollectorConfig, notes: &mut Notes) {
    for name in c.definition_names() {
        let tools = c
            .definition(&name)
            .map_or(&[][..], |def| list(def, "tools"));
        let tools: Vec<&str> = tools
            .iter()
            .map(|tool| {
                let name = name_of(tool).filter(|name| !name.is_empty());
                name.unwrap_or("unnamed tool")
            })
            .collect();
        note_tools(&name, &tools.join(", "), notes);
    }
}

fn block_built_in_tools(c: &CollectorConfig, cat: &Catalog, notes: &mut Notes) {
    for name in c.artifacts() {
        let (artifact, _) = split_source(&name);
        if c.definition(artifact).is_none()
            && let Some(known) = cat.resolve(artifact)
        {
            note_tools(artifact, &known.tools.join(", "), notes);
        }
    }
}

/// Third-party tools would be missing from the saved collector, whatever version it came from.
fn note_tools(artifact: &str, tools: &str, notes: &mut Notes) {
    if !tools.is_empty() {
        notes.add(
            Severity::Block,
            format!("artifact-tools:{artifact}"),
            format!(
                "{artifact} needs third-party tools ({tools}), which VeloRepack can't add. This \
                 collector can't be saved."
            ),
        );
    }
}

/// The artifact as the base itself has it, by its name or an old one. Triage is in the catalog
/// but must be embedded.
fn built_in<'a>(cat: &'a Catalog, name: &str) -> Option<&'a ArtifactDef> {
    cat.resolve(name).filter(|found| found.name != TRIAGE)
}

/// The default of a definition's parameter as text; missing is empty.
fn default_of(def: &Value, param: &str) -> String {
    let param = list(def, "parameters")
        .iter()
        .find(|p| name_of(p) == Some(param));
    text(param.and_then(|p| p.get("default")))
}

fn shown((major, minor, patch): Version) -> String {
    format!("{major}.{minor}.{patch}")
}
