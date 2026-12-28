//! Replaces `Windows.KapeFiles.Targets`, which the base lacks, with `Windows.Triage.Targets`.
//!
//! The old artifact has one yes/no parameter per target. Newer triage packs ship a deprecated
//! stand-in under the same name that takes the parameters of the new artifact.

use serde_json::{Map, Value, json};

use super::{Notes, Selection, default_of};
use crate::catalog::{Catalog, TRIAGE, split_source};
use crate::config::{CollectorConfig, list, name_of, named, text};
use crate::settings::{normalise_drive, truthy};

pub(super) const KAPE: &str = "Windows.KapeFiles.Targets";

/// The drives the old artifact searched when told nothing else.
const OLD_DRIVES: &str = "C:,D:";
/// Parameters of the old artifact that are not targets.
const DEVICE: &str = "Device";
const VSS_AGE: &str = "VSSAnalysisAge";
const NO_EQUIVALENT: [&str; 2] = ["UseAutoAccessor", "NTFS_CACHE_TIME"];
const RULES: [&str; 2] = ["KapeRules", "KapeTargets"];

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
    let mut old = Map::new();
    for name in names.iter().filter(|n| is_kape(n)) {
        if let Some(Value::Object(values)) = args.shift_remove(name) {
            old.extend(values);
        }
    }
    let definition = c.definition(KAPE).cloned();
    c.remove_definition(KAPE);

    // A collector that selects the new artifact itself keeps its own definition of it.
    let selects_triage = names.iter().any(|n| n == TRIAGE);
    let triage = c
        .definition(TRIAGE)
        .filter(|_| selects_triage)
        .unwrap_or(cat.triage())
        .clone();

    let new = if takes_new_parameters(definition.as_ref(), &old, cat) {
        notes.info(
            "kape-renamed",
            format!("{KAPE} is now called {TRIAGE}. Its settings were carried over."),
        );
        stub_args(old, definition.as_ref(), &triage, notes)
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
        converted_args(&old, definition.as_ref(), &triage, notes)
    };
    let new = if selects_triage {
        let existing = args.get(TRIAGE).and_then(Value::as_object);
        merge(existing.cloned().unwrap_or_default(), new, &triage, notes)
    } else {
        new
    };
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

/// Whether this is the deprecated stand-in rather than the old artifact.
fn takes_new_parameters(
    definition: Option<&Value>,
    args: &Map<String, Value>,
    cat: &Catalog,
) -> bool {
    match definition {
        Some(def) => named(list(def, "parameters"), TARGETS).is_some(),
        None => {
            let params = cat.get(TRIAGE).map_or(&[][..], |a| &a.params);
            args.keys().any(|arg| params.iter().any(|p| p.name == *arg))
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
                note_unknown_target(&target, &choices, notes);
            }
        }
    }
    args
}

/// The old artifact's arguments in the new artifact's terms.
fn converted_args(
    old: &Map<String, Value>,
    definition: Option<&Value>,
    triage: &Value,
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
        let value = text(Some(value));
        let id = format!("kape-option:{name}");
        let is_bool = || named(params, name).is_some_and(|p| p["type"] == "bool");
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
        } else if is_on(&value) {
            selected.push(name.as_str());
        } else if !is_off(&value) && !is_bool() && find_target(name, &choices).is_none() {
            notes.info(
                id,
                format!("The KAPE option {name} is not known and was dropped."),
            );
        }
    }
    let by_default = params
        .iter()
        .filter(|p| p["type"] == "bool" && is_on(&text(p.get("default"))))
        .filter_map(name_of)
        .filter(|name| !old.contains_key(*name) && !NO_EQUIVALENT.contains(name));
    selected.extend(by_default);

    let mut targets: Vec<&str> = Vec::new();
    for name in selected {
        match find_target(name, &choices) {
            Some(target) if targets.contains(&target) => {}
            Some(target) => targets.push(target),
            None => note_unknown_target(name, &choices, notes),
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

/// Velociraptor reads fewer spellings than this as on, and which ones depends on whether the
/// value is an argument or a default. Accepting them all can only collect more.
fn is_on(value: &str) -> bool {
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

fn find_target<'a>(name: &str, choices: &[&'a str]) -> Option<&'a str> {
    let exact = choices.iter().find(|c| **c == name);
    exact
        .or_else(|| choices.iter().find(|c| c.eq_ignore_ascii_case(name)))
        .copied()
}

fn note_unknown_target(name: &str, choices: &[&str], notes: &mut Notes) {
    // Names once spelled `$MFT` and `Notepad++` as `_MFT` and `Notepad__`; now `MFT`, `Notepad_`.
    let respelled = name.trim_start_matches('_').replace("__", "_");
    let advice = match find_target(&respelled, choices) {
        Some(close) => format!("Select \"{close}\" instead if it is what you need."),
        None => "Look for a replacement under KAPE targets.".to_owned(),
    };
    notes.acknowledge(
        format!("kape-target:{name}"),
        format!(
            "The KAPE target \"{name}\" no longer exists, so its files won't be collected. {advice}"
        ),
    );
}

/// Joins two sets of arguments for the new artifact. An absent argument means the default.
/// Where they disagree, the one that collects more is used if that can be told.
fn merge(
    mut existing: Map<String, Value>,
    added: Map<String, Value>,
    triage: &Value,
    notes: &mut Notes,
) -> Map<String, Value> {
    let mut names: Vec<String> = existing.keys().chain(added.keys()).cloned().collect();
    names.sort();
    names.dedup();
    let mut conflicts = Vec::new();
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
        conflicts.push(name);
    }
    if conflicts.is_empty() {
        notes.info(
            "kape-merged",
            format!("{KAPE} and {TRIAGE} were both selected. They are now one artifact."),
        );
    } else {
        notes.acknowledge(
            "kape-merged",
            format!(
                "{KAPE} and {TRIAGE} were both selected and are now one artifact, but they \
                 disagreed on: {}. Check these settings.",
                conflicts.join(", ")
            ),
        );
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
    use super::super::{Severity, upgrade};
    use super::*;
    use crate::catalog::TRIAGE;
    use crate::config::CollectorConfig;
    use crate::test_support::sample;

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
    fn a_renamed_target_is_suggested() {
        for (old, new) in [("_MFT", "\"MFT\""), ("Notepad__", "\"Notepad_\"")] {
            let (_, notes) = kape(json!({old: "Y"}));
            let text = &note(&notes, &format!("kape-target:{old}")).text;
            assert!(text.contains(new), "{text}");
        }
    }

    #[test]
    fn options_are_on_in_every_accepted_spelling() {
        for on in [
            json!("Y"),
            json!("yes"),
            json!("True"),
            json!("1"),
            json!(true),
            json!(1),
        ] {
            let (c, _) = kape(json!({"KapeTriage": on}));
            assert_eq!(triage_list(&c, "Targets"), ["KapeTriage"], "{on}");
        }
        for off in [
            json!("N"),
            json!("false"),
            json!("0"),
            json!(""),
            json!(false),
            json!(null),
        ] {
            let (c, notes) = kape(json!({"KapeTriage": off, "NoSuch": off}));
            assert!(triage_list(&c, "Targets").is_empty(), "{off}");
            assert!(!format!("{notes:?}").contains("NoSuch"), "{off}");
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
        assert!(c.definition(TRIAGE) == Some(&own));
        assert_eq!(triage_list(&c, "Targets"), ["OwnTarget"]);
        assert!(has(&notes, "kape-target:MFT"));
    }
}
