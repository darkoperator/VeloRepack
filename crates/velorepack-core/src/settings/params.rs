//! The artifacts a user can choose from, and their parameters as the user edits them.

use std::collections::BTreeSet;

use super::{HELD, HIGH_LEVEL, Settings, list_text, truthy};
use crate::catalog::{ArtifactDef, Catalog, EXTRA_PATHS_NAME, ParamDef, TRIAGE, split_source};
use crate::config::{COLLECTOR, CollectorConfig};
use crate::upgrade::FETCH_BINARY;

/// The kind of control that suits a parameter.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Control {
    Check,
    /// One of the choices.
    Choice,
    /// Any of the choices.
    Checklist,
    Number,
    Text,
    /// Text that is not to be read off the screen.
    Hidden,
}

/// An artifact the user can tick. `def` is absent if nothing is known about it.
#[derive(Clone, Debug, PartialEq)]
pub struct Listed {
    pub name: String,
    pub def: Option<ArtifactDef>,
}

impl ParamDef {
    pub fn control(&self) -> Control {
        match self.kind.to_ascii_lowercase().as_str() {
            "bool" => Control::Check,
            "choices" if !self.choices.is_empty() => Control::Choice,
            "multichoice" if !self.choices.is_empty() => Control::Checklist,
            _ if self.is_sensitive() => Control::Hidden,
            _ if self.is_number() => Control::Number,
            _ => Control::Text,
        }
    }

    /// Whether the value can be a credential. The editor masks such a parameter unless it is
    /// ticked or chosen from a list, and the summary of changes never shows its value.
    pub fn is_sensitive(&self) -> bool {
        let kind = self.kind.to_ascii_lowercase();
        ["redacted", "hidden"].contains(&kind.as_str()) || is_secret_name(&self.name)
    }

    fn is_number(&self) -> bool {
        let kind = self.kind.to_ascii_lowercase();
        ["int", "int64", "integer"].contains(&kind.as_str())
    }

    /// Whether two values mean the same to the artifact.
    fn same(&self, a: &str, b: &str) -> bool {
        let sorted = |value| {
            choices_in(value).map(|mut items| {
                items.sort();
                items
            })
        };
        a == b
            || match self.control() {
                Control::Check => truthy(a) == truthy(b),
                Control::Checklist => sorted(a).is_some_and(|a| Some(a) == sorted(b)),
                _ => false,
            }
    }
}

/// Whether an argument of this name is likely to hold a credential.
fn is_secret_name(name: &str) -> bool {
    const NAMES: [&str; 8] = [
        "password",
        "passwd",
        "secret",
        "token",
        "credential",
        "apikey",
        "accesskey",
        "privatekey",
    ];
    // `access_key`, `Access-Key` and `Access Key` are all `accesskey`.
    let plain: String = name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect::<String>()
        .to_lowercase();
    NAMES.iter().any(|n| plain.contains(n))
}

/// The definition of an artifact that a saved collector would use: its own, or else the base's.
pub fn definition(name: &str, c: &CollectorConfig, cat: &Catalog) -> Option<ArtifactDef> {
    let (artifact, _) = split_source(name);
    match c.definition(artifact) {
        Some(own) => Some(ArtifactDef::from_definition(own)),
        None => cat.resolve(artifact).cloned(),
    }
}

/// What the collector collects, what else it holds and what the base offers, sorted by name with
/// the collected ones first. The artifact behind `extra_paths` is left out.
pub fn listed(s: &Settings, c: &CollectorConfig, cat: &Catalog) -> Vec<Listed> {
    let selectable = cat.selectable().into_iter().map(|a| a.name.clone());
    let embedded = c.definition_names().into_iter().filter(|name| {
        let kind = c.definition(name).and_then(|def| def.get("type")?.as_str());
        kind.is_none_or(|k| k.is_empty() || k.eq_ignore_ascii_case("client"))
    });
    // These two run the others.
    let offered = embedded
        .chain(selectable)
        .filter(|name| ![COLLECTOR, FETCH_BINARY].contains(&name.as_str()));
    let names: BTreeSet<String> = s
        .artifacts
        .iter()
        .cloned()
        .chain(offered)
        .filter(|name| name != EXTRA_PATHS_NAME)
        .collect();
    let mut names: Vec<String> = names.into_iter().collect();
    names.sort_by_cached_key(|name| (!s.collects(name), name.to_lowercase()));
    names
        .into_iter()
        .map(|name| {
            let mut def = definition(&name, c, cat);
            for param in s.args.get(&name).into_iter().flat_map(|args| args.keys()) {
                let params = &mut def.get_or_insert_default().params;
                if !params.iter().any(|p| p.name == *param) {
                    params.push(ParamDef {
                        name: param.clone(),
                        ..Default::default()
                    });
                }
            }
            Listed { name, def }
        })
        .collect()
}

/// Whether `Triage` holds this parameter, so that it is not shown with the other ones.
pub fn has_own_control(artifact: &str, param: &str) -> bool {
    artifact == TRIAGE && HELD.contains(&param)
}

/// The entries of a `Checklist` value, or `None` if it is something else.
pub fn choices_in(value: &str) -> Option<Vec<String>> {
    if value.is_empty() {
        return Some(Vec::new());
    }
    serde_json::from_str(value).ok()
}

/// Why `value` does not suit the parameter. The message never repeats the value.
pub fn param_fault(param: &ParamDef, value: &str) -> Option<&'static str> {
    if value == param.default {
        return None;
    }
    if param.is_number() && !is_integer(value) {
        Some("Enter a whole number, without spaces or other characters.")
    } else if param.control() == Control::Checklist && choices_in(value).is_none() {
        Some("This is not a list of choices, so it can't be shown as one.")
    } else {
        None
    }
}

/// Decimal or `0x` hexadecimal, as Velociraptor reads it.
fn is_integer(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    let (digits, radix) = match digits.strip_prefix("0x") {
        Some(hex) => (hex, 16),
        None => (digits, 10),
    };
    digits.chars().all(|c| c.is_digit(radix)) && u64::from_str_radix(digits, radix).is_ok()
}

impl Settings {
    /// The value in effect: the one given, or else the default.
    pub fn param_value<'a>(&'a self, artifact: &str, param: &'a ParamDef) -> &'a str {
        let given = self.args.get(artifact).and_then(|a| a.get(&param.name));
        given.map_or(default_value(artifact, param), String::as_str)
    }

    /// Sets a parameter. What equals the default is left out, unless the opened collector
    /// (`before`) had it, whose own spelling comes back when a value returns to it.
    pub fn set_param(&mut self, before: &Settings, artifact: &str, param: &ParamDef, value: &str) {
        let stored = before.args.get(artifact);
        let original = stored.and_then(|args| args.get(&param.name));
        let value = match original {
            Some(original) if param.same(original, value) => original,
            _ if param.same(default_value(artifact, param), value) => {
                if let Some(args) = self.args.get_mut(artifact) {
                    args.remove(&param.name);
                    if args.is_empty() && stored.is_none() {
                        self.args.remove(artifact);
                    }
                }
                return;
            }
            _ => value,
        };
        let args = self.args.entry(artifact.into()).or_default();
        args.insert(param.name.clone(), value.into());
    }

    /// Ticks or clears one choice of a `Checklist`, keeping the others and their order.
    pub fn set_choice(
        &mut self,
        before: &Settings,
        artifact: &str,
        param: &ParamDef,
        choice: &str,
        on: bool,
    ) {
        let Some(mut chosen) = choices_in(self.param_value(artifact, param)) else {
            return;
        };
        let original = choices_in(before.param_value(artifact, param)).unwrap_or_default();
        chosen.retain(|c| c != choice);
        if on {
            chosen.push(choice.into());
            let place = |list: &[String], choice: &String| {
                list.iter().position(|c| c == choice).unwrap_or(usize::MAX)
            };
            chosen.sort_by_key(|c| (place(&original, c), place(&param.choices, c)));
        }
        self.set_param(before, artifact, param, &list_text(&chosen));
    }
}

/// The value of a parameter that is not given. `HIGH_LEVEL` then means no targets, whatever the
/// definition says.
fn default_value<'a>(artifact: &str, param: &'a ParamDef) -> &'a str {
    if artifact == TRIAGE && param.name == HIGH_LEVEL {
        "[]"
    } else {
        &param.default
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::fixtures::{arg, cat, read, settings, upgraded};
    use super::*;

    const NAME: &str = "Custom.Theirs";

    fn param(kind: &str, default: &str) -> ParamDef {
        ParamDef {
            name: "P".into(),
            kind: kind.into(),
            default: default.into(),
            ..Default::default()
        }
    }

    fn stored(s: &Settings) -> Option<&str> {
        s.args.get(NAME)?.get("P").map(String::as_str)
    }

    #[test]
    fn controls_follow_the_type() {
        let with_choices = |kind: &str| ParamDef {
            choices: vec!["a".into()],
            ..param(kind, "")
        };
        let named = |kind: &str, name: &str| ParamDef {
            name: name.into(),
            ..param(kind, "")
        };
        for (def, control) in [
            (param("bool", ""), Control::Check),
            (with_choices("choices"), Control::Choice),
            (with_choices("multichoice"), Control::Checklist),
            (param("int", ""), Control::Number),
            (param("INT64", ""), Control::Number),
            (param("redacted", ""), Control::Hidden),
            (param("hidden", ""), Control::Hidden),
            (param("", ""), Control::Text),
            (param("regex", ""), Control::Text),
            (named("", "Api Key"), Control::Hidden),
            (named("string", "S3Secret"), Control::Hidden),
            (named("regex", "TokenRegex"), Control::Hidden),
            (named("csv", "Credentials"), Control::Hidden),
            (named("bool", "UseToken"), Control::Check),
            // Nothing to choose from.
            (param("choices", ""), Control::Text),
            (param("multichoice", ""), Control::Text),
        ] {
            assert_eq!(def.control(), control, "{}", def.kind);
        }
    }

    #[test]
    fn faults() {
        let int = param("int", "");
        for value in ["", "0", "-5", "0x48", "18446744073709551615"] {
            assert_eq!(param_fault(&int, value), None, "{value}");
        }
        for value in ["abc", " 5", "5 ", "1.5", "0x", "-", "18446744073709551616"] {
            assert!(param_fault(&int, value).is_some(), "{value}");
        }
        assert!(param_fault(&param("int", "5"), "").is_some());
        // Whatever the artifact itself says is right.
        assert_eq!(param_fault(&param("int", "ten"), "ten"), None);
        assert_eq!(param_fault(&param("regex", ""), "abc"), None);
    }

    #[test]
    fn a_default_is_not_stored() {
        let before = settings(|_| {});
        let mut s = before.clone();
        let int = param("int", "10");
        s.set_param(&before, NAME, &int, "11");
        assert_eq!(stored(&s), Some("11"));
        assert_eq!(s.param_value(NAME, &int), "11");
        s.set_param(&before, NAME, &int, "10");
        assert_eq!(s, before, "no empty entry is left either");
        assert_eq!(s.param_value(NAME, &int), "10");

        let check = param("bool", "");
        s.set_param(&before, NAME, &check, "Y");
        assert_eq!(stored(&s), Some("Y"));
        s.set_param(&before, NAME, &check, "N");
        assert_eq!(s, before);
    }

    #[test]
    fn a_stored_value_comes_back_as_it_was() {
        for (kind, default, was, other, same) in [
            ("int", "10", "10", "11", "10"),
            ("bool", "Y", "true", "N", "Y"),
            ("bool", "N", "", "Y", "N"),
        ] {
            let before = settings(|s| arg(s, NAME, "P", was));
            let mut s = before.clone();
            let def = param(kind, default);
            s.set_param(&before, NAME, &def, other);
            assert_eq!(stored(&s), Some(other));
            s.set_param(&before, NAME, &def, same);
            assert_eq!(s, before, "{kind}");
        }
        // Stored, but edited to the default.
        let before = settings(|s| arg(s, NAME, "P", "7"));
        let mut s = before.clone();
        s.set_param(&before, NAME, &param("int", "10"), "10");
        assert_eq!(stored(&s), None);
    }

    #[test]
    fn choices_keep_the_ones_not_listed_and_the_order() {
        let def = ParamDef {
            choices: ["a", "b", "c"].map(String::from).into(),
            ..param("multichoice", r#"["a", "b"]"#)
        };
        let before = settings(|_| {});
        let mut s = before.clone();
        s.set_choice(&before, NAME, &def, "c", true);
        assert_eq!(stored(&s), Some(r#"["a","b","c"]"#));
        s.set_choice(&before, NAME, &def, "c", false);
        assert_eq!(s, before);
        s.set_choice(&before, NAME, &def, "a", false);
        s.set_choice(&before, NAME, &def, "a", true);
        assert_eq!(s, before, "the order alone is no change");

        let before = settings(|s| arg(s, NAME, "P", r#"["gone", "b"]"#));
        let mut s = before.clone();
        s.set_choice(&before, NAME, &def, "b", false);
        assert_eq!(stored(&s), Some(r#"["gone"]"#));
        s.set_choice(&before, NAME, &def, "b", true);
        assert_eq!(s, before);

        assert_eq!(choices_in("not a list"), None);
        let before = settings(|s| arg(s, NAME, "P", "not a list"));
        let mut s = before.clone();
        s.set_choice(&before, NAME, &def, "b", true);
        assert_eq!(s, before, "a value that can't be read is not replaced");
    }

    /// Without the argument, triage saves an empty list whatever the definition's default is.
    #[test]
    fn a_default_for_the_high_level_targets_is_stored() {
        let def = ParamDef {
            name: HIGH_LEVEL.into(),
            choices: vec!["_Live".into()],
            ..param("multichoice", r#"["_Live"]"#)
        };
        let before = settings(|_| {});
        let mut s = before.clone();
        assert_eq!(s.param_value(TRIAGE, &def), "[]");
        s.set_choice(&before, TRIAGE, &def, "_Live", true);
        assert_eq!(s.args[TRIAGE][HIGH_LEVEL], r#"["_Live"]"#);
        s.set_choice(&before, TRIAGE, &def, "_Live", false);
        assert_eq!(s, before);
    }

    #[test]
    fn the_collectors_own_artifacts_are_listed_first() {
        let mut c = upgraded();
        c.put_definition(json!({
            "name": NAME,
            "description": "Theirs",
            "tools": [{"name": "ToolA", "url": "x"}],
            "parameters": [
                {"name": "A", "type": "int", "default": 5},
                {"name": "B", "default": ["x"], "choices": ["x", 1]},
                {"name": "C", "type": "bool", "default": true},
                "not a parameter",
            ],
        }));
        c.put_definition(json!({"name": "Custom.Server", "type": "SERVER"}));
        c.put_definition(json!({"name": EXTRA_PATHS_NAME}));
        c.put_definition(json!({"name": "Windows.System.Pslist", "description": "Changed"}));
        let mut s = read(&c);
        s.artifacts.push("No.Such.Artifact".into());
        s.artifacts.push("Windows.System.Pslist/Part".into());
        let all = listed(&s, &c, cat());

        let (chosen, others) = all.split_at(s.artifacts.len());
        assert!(chosen.iter().all(|a| s.artifacts.contains(&a.name)));
        for part in [chosen, others] {
            assert!(part.is_sorted_by_key(|a| a.name.to_lowercase()));
        }
        let names: BTreeSet<&str> = all.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names.len(), all.len(), "each is listed once");
        for absent in ["Collector", FETCH_BINARY, EXTRA_PATHS_NAME, "Custom.Server"] {
            assert!(!names.contains(absent), "{absent}");
        }
        assert!(names.contains("Windows.Search.FileFinder"));

        let find = |name: &str| all.iter().find(|a| a.name == name).unwrap().def.clone();
        assert_eq!(find("No.Such.Artifact"), None);
        for name in ["Windows.System.Pslist", "Windows.System.Pslist/Part"] {
            assert_eq!(find(name).unwrap().description, "Changed", "{name}");
        }
        let theirs = find(NAME).unwrap();
        assert_eq!(theirs.tools, ["ToolA"]);
        let defaults: Vec<_> = theirs.params.iter().map(|p| p.default.as_str()).collect();
        assert_eq!(defaults, ["5", r#"["x"]"#, "true"]);
        assert_eq!(theirs.params[1].choices, ["x", "1"]);
        assert!(has_own_control(TRIAGE, "Targets") && !has_own_control(NAME, "Targets"));
        assert!(!has_own_control(TRIAGE, "MaxFileSize"));
    }

    /// A collector's own definition can hold a credential as a default.
    #[test]
    fn debug_output_shows_no_defaults_or_choices() {
        let mut c = upgraded();
        c.put_definition(json!({
            "name": NAME,
            "description": "hunter2",
            "parameters": [
                {"name": "Token", "type": "redacted", "default": "hunter2"},
                {"name": "Plain", "type": "choices", "default": "hunter2",
                 "description": "hunter2", "choices": ["hunter2"]},
            ],
        }));
        let mut s = read(&c);
        s.artifacts.push(NAME.into());
        let all = listed(&s, &c, cat());
        let theirs = all.iter().find(|a| a.name == NAME).unwrap();
        let def = theirs.def.as_ref().unwrap();
        assert_eq!(def.params[0].default, "hunter2");
        let shown = format!("{all:?} {def:?} {:#?} {:?}", def.params, def.params[1]);
        assert!(!shown.contains("hunter2"));
        for name in [NAME, "Token", "redacted", "Plain", "choices"] {
            assert!(shown.contains(name), "{name}");
        }
    }

    #[test]
    fn a_number_that_is_hidden_is_still_checked() {
        let pin = ParamDef {
            name: "TokenId".into(),
            ..param("int", "")
        };
        assert_eq!(pin.control(), Control::Hidden);
        assert!(param_fault(&pin, "abc").is_some());
        assert_eq!(param_fault(&pin, "7"), None);
    }

    #[test]
    fn stored_arguments_without_a_definition_are_listed() {
        let c = upgraded();
        let mut s = read(&c);
        s.artifacts.push("No.Such.Artifact".into());
        arg(&mut s, "No.Such.Artifact", "Regex", "x");
        arg(&mut s, "No.Such.Artifact", "Password", "hunter2");
        arg(&mut s, "Windows.System.Pslist", "Gone", "x");
        let all = listed(&s, &c, cat());
        let find = |name: &str| {
            let found = all.iter().find(|a| a.name == name).unwrap();
            found.def.clone().unwrap().params
        };
        let params = find("No.Such.Artifact");
        let kinds: Vec<_> = params
            .iter()
            .map(|p| (p.name.as_str(), p.control()))
            .collect();
        assert_eq!(
            kinds,
            [("Password", Control::Hidden), ("Regex", Control::Text)]
        );
        assert_eq!(find("Windows.System.Pslist").last().unwrap().name, "Gone");
        assert!(!format!("{all:?}").contains("hunter2"));
    }
}
