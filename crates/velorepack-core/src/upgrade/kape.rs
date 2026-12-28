//! Replaces `Windows.KapeFiles.Targets`, which the base lacks, with `Windows.Triage.Targets`.
//!
//! The old artifact has one yes/no parameter per target. Newer triage packs ship a deprecated
//! stand-in under the same name that takes the parameters of the new artifact.

use serde_json::{Map, Value, json};

use super::{Notes, Selection, default_of};
use crate::catalog::{Catalog, TRIAGE, split_source};
use crate::config::{CollectorConfig, list, name_of, named, same_definition, text};
use crate::settings::{normalise_drive, truthy};

pub(super) const KAPE: &str = "Windows.KapeFiles.Targets";

/// The drives the old artifact searched when told nothing else.
const OLD_DRIVES: &str = "C:,D:";
/// Parameters of the old artifact that are not targets.
const DEVICE: &str = "Device";
const VSS_AGE: &str = "VSSAnalysisAge";
const NO_EQUIVALENT: [&str; 2] = ["UseAutoAccessor", "NTFS_CACHE_TIME"];
const RULES: [&str; 2] = ["KapeRules", "KapeTargets"];

/// What Notepad++ was called, and is now. By its letters it could also be `Notepad`, which is
/// Windows Notepad.
const NOTEPAD_PLUS_PLUS: (&str, &str) = ("Notepad__", "Notepad_");

/// Parameters of the new artifact.
const TARGETS: &str = "Targets";
const HIGH_LEVEL: &str = "HighLevelTargets";
const DEVICES: &str = "Devices";
const POLICY: &str = "CollectionPolicy";
const DROP_SLOW: &str = "DropVerySlowRules";
const VSS_DAYS: &str = "VSS_MAX_AGE_DAYS";

pub(super) fn convert(
    c: &mut CollectorConfig,
    selection: &mut Selection,
    cat: &Catalog,
    notes: &mut Notes,
) {
    let Selection { names, args } = selection;
    let is_kape = |name: &str| split_source(name).0 == KAPE;
    if !names.iter().any(|n| is_kape(n)) {
        return;
    }
    // Each selected source of the artifact has its own arguments.
    let mut sources: Vec<&String> = Vec::new();
    for name in names.iter().filter(|n| is_kape(n)) {
        if !sources.contains(&name) {
            sources.push(name);
        }
    }
    let selected: Vec<Map<String, Value>> = sources
        .into_iter()
        .map(|name| match args.shift_remove(name) {
            Some(Value::Object(values)) => values,
            _ => Map::new(),
        })
        .collect();
    let definition = c.definition(KAPE).cloned();
    c.remove_definition(KAPE);

    // A collector that selects the new artifact itself keeps its own definition of it.
    let selects_triage = names.iter().any(|n| split_source(n).0 == TRIAGE);
    let own = c.definition(TRIAGE);
    if !selects_triage && own.is_some_and(|own| !is_shipped(own, cat.triage())) {
        notes.acknowledge(
            "triage-definition",
            format!(
                "This collector had its own version of {TRIAGE}, which was replaced with the one \
                 VeloRepack ships. Any rules added to it are gone, so check the selected KAPE \
                 targets."
            ),
        );
    }
    let triage = own
        .filter(|_| selects_triage)
        .unwrap_or(cat.triage())
        .clone();

    let mut parts: Vec<Map<String, Value>> =
        if takes_new_parameters(definition.as_ref(), &selected, cat) {
            notes.info(
                "kape-renamed",
                format!("{KAPE} is now called {TRIAGE}. Its settings were carried over."),
            );
            selected
                .into_iter()
                .map(|args| stub_args(args, definition.as_ref(), &triage, notes))
                .collect()
        } else {
            notes.info(
                "kape-converted",
                format!(
                    "{KAPE} was replaced by {TRIAGE}, with the same drives and KAPE targets. As \
                     before, it uploads every matching file and runs slow searches."
                ),
            );
            if definition.is_some() {
                notes.acknowledge(
                    "kape-definition",
                    format!(
                        "This collector had its own version of {KAPE}. Any rules added to it are \
                         gone, so check the selected KAPE targets."
                    ),
                );
            }
            let mut ignored = Vec::new();
            let parts = selected
                .iter()
                .map(|args| converted_args(args, definition.as_ref(), &triage, &mut ignored, notes))
                .collect();
            note_ignored_options(&ignored, notes);
            parts
        };
    if names.iter().any(|n| n == TRIAGE) {
        let existing = args.get(TRIAGE).and_then(Value::as_object);
        parts.insert(0, existing.cloned().unwrap_or_default());
    }
    let new = merge_all(parts, &triage, notes);
    args.insert(TRIAGE.into(), Value::Object(new));
    c.put_definition(triage);

    let mut placed = false;
    names.retain_mut(|name| {
        if !is_kape(name) && name != TRIAGE {
            return true;
        }
        *name = TRIAGE.into();
        !std::mem::replace(&mut placed, true)
    });
}

/// Whether this is the shipped definition, or upstream's, which only has one more line: it skips
/// files listed as empty.
fn is_shipped(own: &Value, shipped: &Value) -> bool {
    let mut own = own.clone();
    for source in own["sources"].as_array_mut().into_iter().flatten() {
        if name_of(source) == Some("Uploads")
            && let Some(query) = source["query"].as_str()
        {
            let kept = query.lines().filter(|line| line.trim() != "WHERE Size > 0");
            source["query"] = kept.collect::<Vec<_>>().join("\n").into();
        }
    }
    same_definition(&own, shipped)
}

/// Whether this is the deprecated stand-in rather than the old artifact.
fn takes_new_parameters(
    definition: Option<&Value>,
    selected: &[Map<String, Value>],
    cat: &Catalog,
) -> bool {
    match definition {
        Some(def) => named(list(def, "parameters"), TARGETS).is_some(),
        None => {
            let params = cat.get(TRIAGE).map_or(&[][..], |a| &a.params);
            let mut args = selected.iter().flat_map(Map::keys);
            args.any(|arg| params.iter().any(|p| p.name == *arg))
        }
    }
}

/// The stand-in's arguments, plus any default of its own that the new artifact does not share.
fn stub_args(
    mut args: Map<String, Value>,
    definition: Option<&Value>,
    triage: &Value,
    notes: &mut Notes,
) -> Map<String, Value> {
    for param in definition.map_or(&[][..], |def| list(def, "parameters")) {
        let Some(name) = name_of(param) else { continue };
        let default = text(param.get("default"));
        if !args.contains_key(name)
            && named(list(triage, "parameters"), name).is_some()
            && default != default_of(triage, name)
        {
            args.insert(name.into(), default.into());
        }
    }
    let choices = target_names(triage);
    for list in [TARGETS, HIGH_LEVEL] {
        for target in string_list(&text(args.get(list))).unwrap_or_default() {
            if !choices.contains(&target.as_str()) {
                note_unknown_target(&target, notes);
            }
        }
    }
    args
}

/// The old artifact's arguments in the new artifact's terms. Adds to `ignored` the options that
/// look on but were not.
fn converted_args(
    old: &Map<String, Value>,
    definition: Option<&Value>,
    triage: &Value,
    ignored: &mut Vec<String>,
    notes: &mut Notes,
) -> Map<String, Value> {
    let params = definition.map_or(&[][..], |def| list(def, "parameters"));
    let value_of = |name: &str| match (old.get(name), definition) {
        (Some(value), _) => text(Some(value)),
        (None, Some(def)) => default_of(def, name),
        (None, None) => String::new(),
    };
    let choices = target_names(triage);
    let mut selected = Vec::new();

    for (name, value) in old {
        let id = format!("kape-option:{name}");
        let is_option = || {
            named(params, name).is_some_and(|p| p["type"] == "bool")
                || find_target(name, &choices).is_some()
        };
        if [DEVICE, VSS_AGE].contains(&name.as_str()) {
            continue;
        }
        if RULES.contains(&name.as_str()) {
            notes.acknowledge(
                id,
                format!(
                    "This collector used its own KAPE rules ({name}), which can't be carried \
                     over. Check the KAPE targets, and add missing files as extra paths."
                ),
            );
        } else if NO_EQUIVALENT.contains(&name.as_str()) {
            notes.info(
                id,
                format!("The KAPE option {name} no longer exists and was dropped."),
            );
        } else if argument_is_on(value) {
            selected.push(name.as_str());
        } else if is_option() {
            if looks_on(&text(Some(value))) && !ignored.contains(name) {
                ignored.push(name.clone());
            }
        } else if !is_off(&text(Some(value))) {
            notes.info(
                id,
                format!("The KAPE option {name} is not known and was dropped."),
            );
        }
    }
    let by_default = params
        .iter()
        .filter(|p| p["type"] == "bool" && truthy(&text(p.get("default"))))
        .filter_map(name_of)
        .filter(|name| !old.contains_key(*name) && !NO_EQUIVALENT.contains(name));
    selected.extend(by_default);

    let mut targets: Vec<&str> = Vec::new();
    for name in selected {
        let Some(target) = find_target(name, &choices) else {
            note_unknown_target(name, notes);
            continue;
        };
        if !target.eq_ignore_ascii_case(name) {
            notes.info(
                format!("kape-target-renamed:{name}"),
                format!(
                    "The KAPE target \"{name}\" is now called \"{target}\". It is still selected."
                ),
            );
        }
        if !targets.contains(&target) {
            targets.push(target);
        }
    }

    let mut new = Map::new();
    new.insert(TARGETS.into(), json!(targets).to_string().into());
    new.insert(
        DEVICES.into(),
        json!(drives(&value_of(DEVICE))).to_string().into(),
    );
    new.insert(POLICY.into(), "AllFiles".into());
    new.insert(DROP_SLOW.into(), "N".into());
    let age = value_of(VSS_AGE);
    if !matches!(age.trim(), "" | "0") {
        new.insert(VSS_DAYS.into(), age.into());
    }
    new
}

fn note_ignored_options(ignored: &[String], notes: &mut Notes) {
    if !ignored.is_empty() {
        notes.info(
            "kape-ignored-options",
            format!(
                "The old collector ignored these KAPE options because of how they were set: {}. \
                 They are still off, so select them under KAPE targets if you want them.",
                ignored.join(", ")
            ),
        );
    }
}

/// The comma-separated drives; none means the old default.
fn drives(text: &str) -> Vec<String> {
    let mut drives = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let drive = normalise_drive(part).unwrap_or_else(|| part.to_owned());
        if !drives.contains(&drive) {
            drives.push(drive);
        }
    }
    if drives.is_empty() {
        return OLD_DRIVES.split(',').map(str::to_owned).collect();
    }
    drives
}

/// How Velociraptor reads a yes/no argument. Defaults in a definition are read by `truthy`,
/// which accepts more.
fn argument_is_on(value: &Value) -> bool {
    match value {
        Value::String(s) => matches!(s.as_str(), "Y" | "TRUE" | "true" | "True"),
        Value::Number(n) => n.as_f64().is_some_and(|n| n > 0.0),
        other => other == &Value::Bool(true),
    }
}

/// Whether text was probably meant as yes.
fn looks_on(value: &str) -> bool {
    truthy(value) || value == "1"
}

fn is_off(value: &str) -> bool {
    ["", "n", "no", "false", "0"]
        .iter()
        .any(|off| value.eq_ignore_ascii_case(off))
}

/// The names the definition's `Targets` parameter accepts.
fn target_names(triage: &Value) -> Vec<&str> {
    named(list(triage, "parameters"), TARGETS)
        .map_or(&[][..], |param| list(param, "choices"))
        .iter()
        .filter_map(Value::as_str)
        .collect()
}

/// The target of this name, or else the only one with the same letters and digits: `$MFT` was
/// once spelled `_MFT` and is now `MFT`. The globs of every such pair in 0.74.5 were compared, and
/// the new target covers the old one.
fn find_target<'a>(name: &str, choices: &[&'a str]) -> Option<&'a str> {
    let plain = |name: &str| -> String {
        let kept = name.chars().filter(char::is_ascii_alphanumeric);
        kept.map(|c| c.to_ascii_lowercase()).collect()
    };
    let exact = choices.iter().find(|c| **c == name);
    let found = exact.or_else(|| choices.iter().find(|c| c.eq_ignore_ascii_case(name)));
    if let Some(found) = found {
        return Some(found);
    }
    let (old, new) = NOTEPAD_PLUS_PLUS;
    if name == old {
        return choices.iter().find(|c| **c == new).copied();
    }
    let wanted = plain(name);
    let mut alike = choices.iter().filter(|c| plain(c) == wanted);
    match (alike.next(), alike.next()) {
        (Some(only), None) if !wanted.is_empty() => Some(only),
        _ => None,
    }
}

fn note_unknown_target(name: &str, notes: &mut Notes) {
    notes.acknowledge(
        format!("kape-target:{name}"),
        format!(
            "The KAPE target \"{name}\" no longer exists, so its files won't be collected. Look \
             for a replacement under KAPE targets."
        ),
    );
}

/// Joins the arguments of every selection that becomes the one new artifact.
fn merge_all(
    parts: Vec<Map<String, Value>>,
    triage: &Value,
    notes: &mut Notes,
) -> Map<String, Value> {
    let several = parts.len() > 1;
    let mut conflicts = Vec::new();
    let merged = parts
        .into_iter()
        .reduce(|all, part| merge(all, part, triage, &mut conflicts))
        .unwrap_or_default();
    if !conflicts.is_empty() {
        notes.acknowledge(
            "kape-merged",
            format!(
                "Several selections of {KAPE} or {TRIAGE} are now one artifact, but they \
                 disagreed on: {}. Check these settings.",
                conflicts.join(", ")
            ),
        );
    } else if several {
        notes.info(
            "kape-merged",
            format!(
                "Several selections of {KAPE} or {TRIAGE} are now one artifact, which collects \
                 what they did together."
            ),
        );
    }
    merged
}

/// Joins two sets of arguments, naming in `conflicts` the ones that disagree. An absent argument
/// means the default. Of two that disagree, the one that collects more is used if that can be
/// told, and otherwise the first.
fn merge(
    mut existing: Map<String, Value>,
    added: Map<String, Value>,
    triage: &Value,
    conflicts: &mut Vec<String>,
) -> Map<String, Value> {
    let mut names: Vec<String> = existing.keys().chain(added.keys()).cloned().collect();
    names.sort();
    names.dedup();
    for name in names {
        let value_in = |args: &Map<String, Value>| match args.get(&name) {
            Some(value) => text(Some(value)),
            None => default_of(triage, &name),
        };
        let (ours, theirs) = (value_in(&existing), value_in(&added));
        if ours == theirs {
            continue;
        }
        let is_list = [TARGETS, HIGH_LEVEL, DEVICES].contains(&name.as_str());
        let lists = string_list(&ours).zip(string_list(&theirs));
        if let (true, Some((mut all, more))) = (is_list, lists) {
            for item in more {
                if !all.contains(&item) {
                    all.push(item);
                }
            }
            existing.insert(name, json!(all).to_string().into());
            continue;
        }
        if collects_more(&name, &theirs, &ours) {
            existing.insert(name.clone(), theirs.into());
        }
        if !conflicts.contains(&name) {
            conflicts.push(name);
        }
    }
    existing
}

/// Whether `value` makes the new artifact collect more than `than` does.
fn collects_more(name: &str, value: &str, than: &str) -> bool {
    let rank = |value: &str| match name {
        POLICY => ["HashOnly", "ExcludeSigned", "AllFiles"]
            .iter()
            .position(|p| *p == value)
            .unwrap_or(0) as u64,
        DROP_SLOW => u64::from(!truthy(value)),
        VSS_DAYS => value.trim().parse().unwrap_or(0),
        _ => 0,
    };
    rank(value) > rank(than)
}

/// A JSON list of strings; empty text is an empty list.
fn string_list(json: &str) -> Option<Vec<String>> {
    if json.is_empty() {
        return Some(Vec::new());
    }
    serde_json::from_str(json).ok()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::fixtures::*;
    use super::super::{Note, Severity, upgrade};
    use super::*;
    use crate::catalog::TRIAGE;
    use crate::config::CollectorConfig;
    use crate::test_support::{sample, upstream_triage};

    /// An old-style definition with these parameters.
    fn old_definition(parameters: Value) -> Value {
        json!({"name": KAPE, "parameters": parameters, "sources": [{"query": "SELECT 1"}]})
    }

    /// The deprecated definition of newer triage packs, cut down to what tells it apart.
    fn stub() -> Value {
        json!({"name": KAPE, "parameters": [
            {"name": "HighLevelTargets", "type": "multichoice", "default": "[]"},
            {"name": "Targets", "type": "multichoice", "default": "[]"},
            {"name": "Devices", "type": "json_array", "default": "[\"C:\"]"},
            {"name": "CollectionPolicy", "type": "choices", "default": "ExcludeSigned"},
            {"name": "DropVerySlowRules", "type": "bool", "default": "Y"},
            {"name": "VSS_MAX_AGE_DAYS", "type": "int", "default": 0},
        ]})
    }

    fn both(c: &mut CollectorConfig, kape: Value, triage: Value) {
        select(
            c,
            &["Windows.System.Pslist", KAPE, "Windows.Sys.Drivers", TRIAGE],
        );
        set_args(c, KAPE, kape);
        set_args(c, TRIAGE, triage);
    }

    #[test]
    fn kape_device_split() {
        for (device, expected) in [
            ("C:, E:", vec!["C:", "E:"]),
            ("c:\\ ,D,,C:", vec!["C:", "D:"]),
            (r"\\.\X:", vec![r"\\.\X:"]),
            ("", vec!["C:", "D:"]),
        ] {
            let (c, _) = kape(json!({"KapeTriage": "Y", "Device": device}));
            assert_eq!(triage_list(&c, "Devices"), expected, "{device}");
        }
    }

    #[test]
    fn vss_carried_over() {
        for age in [json!("7"), json!(7)] {
            let (c, _) = kape(json!({"KapeTriage": "Y", "VSSAnalysisAge": age}));
            assert_eq!(triage_arg(&c, "VSS_MAX_AGE_DAYS"), "7");
        }
        let (c, _) = kape(json!({"KapeTriage": "Y", "VSSAnalysisAge": 0}));
        assert!(triage_arg_is_absent(&c, "VSS_MAX_AGE_DAYS"));
    }

    fn triage_arg_is_absent(c: &CollectorConfig, name: &str) -> bool {
        c.artifact_args()[TRIAGE].get(name).is_none()
    }

    #[test]
    fn unknown_kape_target() {
        let (c, notes) = kape(json!({"KapeTriage": "Y", "NoSuch": "Y"}));
        assert_eq!(triage_list(&c, "Targets"), ["KapeTriage"]);
        assert_eq!(serious(&notes), ["kape-target:NoSuch"]);
        let unknown = note(&notes, "kape-target:NoSuch");
        assert_eq!(unknown.severity, Severity::Acknowledge);
        assert!(unknown.text.contains("NoSuch"));

        let (_, notes) = kape(json!({"KapeTriage": "Y", "NoSuch": "N"}));
        assert!(!format!("{notes:?}").contains("NoSuch"));
    }

    #[test]
    fn a_respelled_target_is_still_selected() {
        for (old, new) in [
            ("_Bitmap", "Bitmap"),
            ("_Boot", "Boot"),
            ("_J", "J"),
            ("_LogFile", "LogFile"),
            ("_MFT", "MFT"),
            ("_MFTMirr", "MFTMirr"),
            ("_SDS", "SDS"),
            ("_T", "T"),
            ("DC__", "DC_"),
            ("Everything__VoidTools_", "Everything_VoidTools_"),
            ("Nicotine__", "Nicotine_"),
            ("QFinderPro__QNAP_", "QFinderPro_QNAP_"),
        ] {
            let (c, notes) = kape(json!({old: "Y"}));
            assert_eq!(triage_list(&c, "Targets"), [new]);
            assert_eq!(serious(&notes), [""; 0]);
            let text = &note(&notes, &format!("kape-target-renamed:{old}")).text;
            assert!(text.contains(old) && text.contains(&format!("\"{new}\"")));
        }
    }

    #[test]
    fn notepad_plus_plus_and_notepad_stay_apart() {
        let (c, notes) = kape(json!({"Notepad__": "Y"}));
        assert_eq!(triage_list(&c, "Targets"), ["Notepad_"]);
        assert_eq!(serious(&notes), [""; 0]);
        assert!(has(&notes, "kape-target-renamed:Notepad__"));

        let (c, notes) = kape(json!({"Notepad": "Y"}));
        assert_eq!(triage_list(&c, "Targets"), ["Notepad"]);
        assert!(!has(&notes, "kape-target-renamed:Notepad"));
    }

    #[test]
    fn a_respelled_target_with_no_single_match_is_left_to_the_user() {
        let own = json!({"name": TRIAGE, "parameters": [
            {"name": "Targets", "default": "[]", "choices": ["A_B", "AB", "Notepad"]},
        ]});
        let (c, notes) = upgraded(|c| {
            both(c, json!({"A__B": "Y", "Notepad__": "Y"}), json!({}));
            c.put_definition(own);
        });
        assert!(triage_arg_is_absent(&c, "Targets"));
        assert!(has(&notes, "kape-target:A__B") && has(&notes, "kape-target:Notepad__"));
    }

    /// Selects these sources of the stand-in, each with its own arguments.
    fn sources(definition: Option<Value>, sources: [Value; 2]) -> (CollectorConfig, Vec<Note>) {
        upgraded(|c| {
            let names = [format!("{KAPE}/A"), format!("{KAPE}/B")];
            select(c, &[&names[0], "Windows.System.Pslist", &names[1]]);
            if let Some(definition) = definition {
                c.put_definition(definition);
            }
            for (name, args) in names.iter().zip(sources) {
                set_args(c, name, args);
            }
        })
    }

    #[test]
    fn two_sources_with_different_targets_keep_both() {
        for definition in [Some(stub()), None] {
            let (c, notes) = sources(
                definition,
                [
                    json!({"Targets": "[\"WSL\"]", "Devices": "[\"D:\"]"}),
                    json!({"Targets": "[\"MFT\",\"WSL\"]", "Devices": "[\"E:\"]"}),
                ],
            );
            assert_eq!(c.artifacts(), [TRIAGE, "Windows.System.Pslist"]);
            assert_eq!(triage_list(&c, "Targets"), ["WSL", "MFT"]);
            assert_eq!(triage_list(&c, "Devices"), ["D:", "E:"]);
            assert_eq!(serious(&notes), [""; 0]);
            assert_eq!(note(&notes, "kape-merged").severity, Severity::Info);
        }
    }

    #[test]
    fn two_sources_that_disagree_need_acknowledgement() {
        let (c, notes) = sources(
            Some(stub()),
            [
                json!({"Targets": "[\"WSL\"]", "CollectionPolicy": "AllFiles", "VSS_MAX_AGE_DAYS": "3"}),
                json!({"Targets": "[\"WSL\"]", "CollectionPolicy": "HashOnly", "VSS_MAX_AGE_DAYS": "3"}),
            ],
        );
        assert_eq!(triage_arg(&c, "CollectionPolicy"), "AllFiles");
        assert_eq!(triage_arg(&c, "VSS_MAX_AGE_DAYS"), "3");
        assert_eq!(serious(&notes), ["kape-merged"]);
        let text = &note(&notes, "kape-merged").text;
        assert!(text.contains("CollectionPolicy") && !text.contains("VSS"));
        assert!(!text.contains("HashOnly") && !text.contains("AllFiles"));
    }

    #[test]
    fn a_source_without_arguments_counts_with_its_defaults() {
        let args = json!({"Targets": "[\"WSL\"]", "CollectionPolicy": "HashOnly"});
        let (c, notes) = sources(None, [args, json!({})]);
        assert_eq!(triage_list(&c, "Targets"), ["WSL"]);
        assert_eq!(triage_arg(&c, "CollectionPolicy"), "ExcludeSigned");
        assert_eq!(serious(&notes), ["kape-merged"]);
    }

    #[test]
    fn old_style_sources_merge_too() {
        let (c, notes) = sources(
            None,
            [
                json!({"WSL": "Y", "Device": "D:", "MFT": "1"}),
                json!({"KapeTriage": "Y", "Device": "E:", "RemoteAdmin": "yes"}),
            ],
        );
        assert_eq!(triage_list(&c, "Targets"), ["WSL", "KapeTriage"]);
        assert_eq!(triage_list(&c, "Devices"), ["D:", "E:"]);
        let ignored = &note(&notes, "kape-ignored-options").text;
        assert!(ignored.contains("MFT, RemoteAdmin"), "{ignored}");
        assert_eq!(serious(&notes), [""; 0]);
    }

    #[test]
    fn a_name_listed_twice_is_one_selection() {
        let args = json!({"Targets": "[\"WSL\"]", "CollectionPolicy": "HashOnly"});
        let (c, notes) = upgraded(|c| {
            select(c, &[KAPE, KAPE]);
            set_args(c, KAPE, args.clone());
        });
        assert_eq!(c.artifacts(), [TRIAGE]);
        assert_eq!(c.artifact_args()[TRIAGE], args);
        assert!(!has(&notes, "kape-merged"));
    }

    #[test]
    fn a_selected_source_of_triage_keeps_its_definition() {
        let own = json!({"name": TRIAGE, "parameters": [
            {"name": "Targets", "default": "[]", "choices": ["OwnTarget"]},
        ]});
        let source = format!("{TRIAGE}/Uploads");
        let (c, notes) = upgraded(|c| {
            select(c, &[KAPE, &source]);
            set_args(c, KAPE, json!({"OwnTarget": "Y"}));
            c.put_definition(own.clone());
        });
        assert!(c.definition(TRIAGE) == Some(&own));
        assert_eq!(c.artifacts(), [TRIAGE, &source]);
        assert_eq!(triage_list(&c, "Targets"), ["OwnTarget"]);
        assert_eq!(serious(&notes), [""; 0]);
    }

    #[test]
    fn arguments_are_on_only_where_velociraptor_reads_them_so() {
        for on in [
            json!("Y"),
            json!("TRUE"),
            json!("true"),
            json!("True"),
            json!(true),
            json!(1),
        ] {
            let (c, notes) = kape(json!({"KapeTriage": on}));
            assert_eq!(triage_list(&c, "Targets"), ["KapeTriage"], "{on}");
            assert!(!has(&notes, "kape-ignored-options"));
        }
        for off in [
            json!("N"),
            json!("false"),
            json!("0"),
            json!(""),
            json!(false),
            json!(0),
            json!(null),
        ] {
            let (c, notes) = kape(json!({"KapeTriage": off, "NoSuch": off}));
            assert!(triage_list(&c, "Targets").is_empty(), "{off}");
            assert!(!format!("{notes:?}").contains("NoSuch"), "{off}");
            assert!(!has(&notes, "kape-ignored-options"));
        }
    }

    #[test]
    fn numbers_are_on_above_zero() {
        for (number, on) in [(json!(2), 1), (json!(0.5), 1), (json!(-1), 0)] {
            let (c, _) = kape(json!({"KapeTriage": number}));
            assert_eq!(triage_list(&c, "Targets").len(), on, "{number}");
        }
    }

    #[test]
    fn ambiguous_values_stay_off_and_are_noted_once() {
        let (c, notes) = kape(json!({
            "KapeTriage": "Y", "WSL": "1", "RemoteAdmin": "y", "_MFT": "yes", "ServerTriage": "Ok",
        }));
        assert_eq!(triage_list(&c, "Targets"), ["KapeTriage"]);
        let ignored = note(&notes, "kape-ignored-options");
        assert_eq!(ignored.severity, Severity::Info);
        assert!(
            ignored
                .text
                .contains("WSL, RemoteAdmin, _MFT, ServerTriage")
        );
        assert_eq!(serious(&notes), [""; 0]);
    }

    #[test]
    fn definition_defaults_are_read_more_freely_than_arguments() {
        for (default, on) in [
            (json!("y"), true),
            (json!("Yes"), true),
            (json!("ok"), true),
            (json!(true), true),
            (json!("1"), false),
            (json!("N"), false),
        ] {
            let (c, notes) = upgraded(|c| {
                c.put_definition(old_definition(json!([
                    {"name": "WSL", "type": "bool", "default": default},
                ])));
                set_args(c, KAPE, json!({}));
            });
            assert_eq!(
                triage_list(&c, "Targets").len(),
                usize::from(on),
                "{default}"
            );
            assert!(!has(&notes, "kape-ignored-options"));
        }
    }

    #[test]
    fn replacing_a_different_triage_definition_needs_acknowledgement() {
        let mut same = cat().triage().clone();
        same["tools"] = json!([]);
        let mut other = cat().triage().clone();
        other["export"] = json!("LET X <= 1");
        let mut guarded = cat().triage().clone();
        guarded["precondition"] = json!("SELECT 1 FROM scope() WHERE FALSE");
        let mut more = cat().triage().clone();
        more["parameters"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "Own"}));
        for (own, replaced) in [
            (same, false),
            (upstream_triage(), false),
            (other, true),
            (guarded, true),
            (more, true),
        ] {
            for definition in [None, Some(stub())] {
                let (c, notes) = upgraded(|c| {
                    c.put_definition(own.clone());
                    if let Some(definition) = definition {
                        c.put_definition(definition);
                    }
                });
                assert!(c.definition(TRIAGE) == Some(cat().triage()));
                let ids = if replaced {
                    vec!["triage-definition"]
                } else {
                    vec![]
                };
                assert_eq!(serious(&notes), ids);
                assert!(!has(&notes, "triage-skips-open-files"));
            }
        }
    }

    #[test]
    fn target_names_match_exactly_before_ignoring_case() {
        let (c, notes) = kape(json!({"kapetriage": "Y", "KapeTriage": "Y", "wsl": "Y"}));
        assert_eq!(triage_list(&c, "Targets"), ["KapeTriage", "WSL"]);
        assert_eq!(serious(&notes), [""; 0]);
    }

    #[test]
    fn dropped_options_are_named_without_values() {
        let (c, notes) = kape(json!({
            "KapeTriage": "Y",
            "UseAutoAccessor": "Y",
            "NTFS_CACHE_TIME": "SECRET1",
            "KapeRules": "SECRET2",
            "Other": "SECRET3",
        }));
        for (name, severity) in [
            ("UseAutoAccessor", Severity::Info),
            ("NTFS_CACHE_TIME", Severity::Info),
            ("KapeRules", Severity::Acknowledge),
            ("Other", Severity::Info),
        ] {
            let dropped = note(&notes, &format!("kape-option:{name}"));
            assert_eq!(dropped.severity, severity, "{name}");
            assert!(dropped.text.contains(name));
        }
        assert!(!format!("{notes:?}").contains("SECRET"));
        assert_eq!(c.artifact_args()[TRIAGE].as_object().unwrap().len(), 4);
    }

    #[test]
    fn defaults_of_an_embedded_definition_count() {
        let (c, notes) = upgraded(|c| {
            c.put_definition(old_definition(json!([
                {"name": "UseAutoAccessor", "type": "bool", "default": "Y"},
                {"name": "Device", "default": "E:,F:"},
                {"name": "VSSAnalysisAge", "type": "int", "default": 3},
                {"name": "KapeTriage", "type": "bool"},
                {"name": "WSL", "type": "bool", "default": "Y"},
                {"name": "RemoteAdmin", "type": "bool", "default": "Y"},
            ])));
            set_args(c, KAPE, json!({"KapeTriage": "Y", "RemoteAdmin": "N"}));
        });
        assert_eq!(triage_list(&c, "Targets"), ["KapeTriage", "WSL"]);
        assert_eq!(triage_list(&c, "Devices"), ["E:", "F:"]);
        assert_eq!(triage_arg(&c, "VSS_MAX_AGE_DAYS"), "3");
        assert!(c.definition(KAPE).is_none());
        // The definition can hold rules of its own.
        assert_eq!(serious(&notes), ["kape-definition"]);
    }

    #[test]
    fn deprecated_stub_moves_unchanged() {
        let args = json!({
            "HighLevelTargets": "[\"_SANS_Triage\"]",
            "Targets": "[\"WSL\"]",
            "CollectionPolicy": "HashOnly",
            "VSS_MAX_AGE_DAYS": "4",
        });
        for definition in [Some(stub()), None] {
            let mut c = sample();
            if let Some(definition) = definition {
                c.put_definition(definition);
            }
            set_args(&mut c, KAPE, args.clone());
            let (c, notes) = upgrade(c, Some((0, 76, 1)), cat());
            assert_eq!(c.artifacts()[1], TRIAGE);
            assert_eq!(c.artifact_args()[TRIAGE], args);
            assert!(c.definition(KAPE).is_none());
            assert!(c.definition(TRIAGE) == Some(cat().triage()));
            assert_eq!(serious(&notes), [""; 0]);
            assert!(has(&notes, "kape-renamed"));
        }
    }

    #[test]
    fn stub_without_arguments_is_told_by_its_definition() {
        let (c, notes) = upgraded(|c| {
            c.put_definition(stub());
            set_args(c, KAPE, json!({}));
        });
        assert!(triage_arg_is_absent(&c, "CollectionPolicy"));
        assert!(has(&notes, "kape-renamed"));
    }

    #[test]
    fn stub_defaults_that_differ_are_written_out() {
        let (c, _) = upgraded(|c| {
            let mut stub = stub();
            stub["parameters"][1]["default"] = json!("[\"WSL\"]");
            c.put_definition(stub);
            set_args(c, KAPE, json!({"Devices": "[\"D:\"]"}));
        });
        assert_eq!(
            c.artifact_args()[TRIAGE],
            json!({"Devices": "[\"D:\"]", "Targets": "[\"WSL\"]"})
        );
    }

    #[test]
    fn stub_targets_that_are_gone_need_acknowledgement() {
        let (c, notes) = kape(json!({"Targets": "[\"WSL\",\"NoSuch\"]"}));
        assert_eq!(triage_arg(&c, "Targets"), "[\"WSL\",\"NoSuch\"]");
        assert_eq!(serious(&notes), ["kape-target:NoSuch"]);
    }

    #[test]
    fn a_custom_call_to_a_dropped_definition_is_noted() {
        let (_, notes) = upgraded(|c| {
            c.put_definition(stub());
            embed(
                c,
                "Custom.A",
                "SELECT * FROM Artifact.Windows.KapeFiles.Targets()",
            );
        });
        let id = format!("custom-artifact-call:Custom.A:{KAPE}");
        assert_eq!(serious(&notes), [id]);
    }

    /// Embedded because a custom artifact calls it, not to be collected itself.
    #[test]
    fn an_unselected_definition_stays() {
        let (c, notes) = upgraded(|c| {
            select(c, &["Custom.A"]);
            c.put_definition(stub());
            embed(
                c,
                "Custom.A",
                "SELECT * FROM Artifact.Windows.KapeFiles.Targets()",
            );
        });
        assert!(c.definition(KAPE) == Some(&stub()));
        assert_eq!(serious(&notes), [""; 0]);
    }

    #[test]
    fn both_artifacts_merge() {
        let (c, notes) = upgraded(|c| {
            both(
                c,
                json!({"WSL": "Y", "KapeTriage": "Y", "Device": "E:"}),
                json!({
                    "Targets": "[\"KapeTriage\", \"MFT\"]",
                    "HighLevelTargets": "[\"_Live\"]",
                    "CollectionPolicy": "AllFiles",
                    "DropVerySlowRules": "N",
                }),
            );
        });
        assert_eq!(
            c.artifacts(),
            ["Windows.System.Pslist", TRIAGE, "Windows.Sys.Drivers"]
        );
        assert_eq!(triage_list(&c, "Targets"), ["KapeTriage", "MFT", "WSL"]);
        assert_eq!(triage_list(&c, "Devices"), ["C:", "E:"]);
        assert_eq!(triage_list(&c, "HighLevelTargets"), ["_Live"]);
        assert_eq!(note(&notes, "kape-merged").severity, Severity::Info);
        assert_eq!(serious(&notes), [""; 0]);
    }

    #[test]
    fn conflicts_keep_what_collects_more_and_are_named() {
        let (c, notes) = upgraded(|c| {
            both(
                c,
                json!({"WSL": "Y", "VSSAnalysisAge": "9"}),
                json!({"Targets": "[\"MFT\"]", "VSS_MAX_AGE_DAYS": "4", "MaxFileSize": "12345"}),
            );
        });
        assert_eq!(triage_arg(&c, "CollectionPolicy"), "AllFiles");
        assert_eq!(triage_arg(&c, "DropVerySlowRules"), "N");
        assert_eq!(triage_arg(&c, "VSS_MAX_AGE_DAYS"), "9");
        assert_eq!(triage_arg(&c, "MaxFileSize"), "12345");
        assert_eq!(serious(&notes), ["kape-merged"]);
        let text = &note(&notes, "kape-merged").text;
        for name in [
            "CollectionPolicy",
            "DropVerySlowRules",
            "VSS_MAX_AGE_DAYS",
            "MaxFileSize",
        ] {
            assert!(text.contains(name), "{text}");
        }
        assert!(!text.contains("12345"));
    }

    #[test]
    fn a_selected_triage_keeps_its_own_definition() {
        let own = json!({"name": TRIAGE, "parameters": [
            {"name": "Targets", "default": "[]", "choices": ["OwnTarget", "WSL"]},
            {"name": "Devices", "default": "[\"C:\"]"},
        ]});
        let (c, notes) = upgraded(|c| {
            both(c, json!({"OwnTarget": "Y", "MFT": "Y"}), json!({}));
            c.put_definition(own.clone());
        });
        assert!(!has(&notes, "triage-definition"));
        assert!(c.definition(TRIAGE) == Some(&own));
        assert_eq!(triage_list(&c, "Targets"), ["OwnTarget"]);
        assert!(has(&notes, "kape-target:MFT"));
    }
}
