//! Reading the settings out of a collector.

use std::collections::BTreeMap;

use serde_json::Value;

use super::upload::read_upload;
use super::{
    FilePolicy, HELD, HIGH_LEVEL, Limit, Limits, Protection, SCHEME, SCHEME_ARGS, Settings, Triage,
    string_list,
};
use crate::catalog::{Catalog, EXTRA_PATHS_NAME as EXTRA, TRIAGE};
use crate::config::{CollectorConfig, decoded};

impl Settings {
    pub fn read(c: &CollectorConfig, cat: &Catalog) -> Settings {
        let argv = c.argv();
        let (temp_folder, flags) = split_argv(&argv);
        let has = |flag: &str| flags.contains(&flag);
        let number = |name| {
            let stored = c.param_text(name);
            match stored.trim() {
                "" => Limit::Number(0),
                text => text.parse().map_or(Limit::Other(stored), Limit::Number),
            }
        };
        let all_args = c.artifact_args();
        // The base collects every artifact that `Parameters` names, listed or not.
        let mut artifacts = c.artifacts();
        for name in all_args.keys() {
            if !artifacts.contains(name) {
                artifacts.push(name.clone());
            }
        }

        let extra_paths = if artifacts.iter().any(|a| a == EXTRA) {
            string_list(&text(all_args.get(EXTRA).and_then(|a| a.get("Paths"))))
        } else {
            Vec::new()
        };
        artifacts.retain(|a| a != EXTRA);
        let triage = artifacts
            .iter()
            .any(|a| a == TRIAGE)
            .then(|| read_triage(c, cat, all_args.get(TRIAGE)));

        let mut args = BTreeMap::new();
        for (artifact, values) in &all_args {
            if artifact == EXTRA {
                continue;
            }
            let held = |name: &str| triage.is_some() && artifact == TRIAGE && HELD.contains(&name);
            let Some(all) = values.as_object() else {
                continue;
            };
            let kept: BTreeMap<String, String> = all
                .iter()
                .filter(|(name, _)| !held(name))
                .map(|(name, value)| (name.clone(), text(Some(value))))
                .collect();
            // An entry that only held what `triage` now does is not listed.
            if !kept.is_empty() || all.is_empty() {
                args.insert(artifact.clone(), kept);
            }
        }

        if triage.is_some() {
            let stored = all_args.get(TRIAGE).and_then(|a| a.get(HIGH_LEVEL));
            let default = definition_default(c, cat, HIGH_LEVEL);
            if stored.is_none() && !string_list(&default).is_empty() {
                args.entry(TRIAGE.to_owned())
                    .or_default()
                    .insert(HIGH_LEVEL.into(), default);
            }
        }

        Settings {
            output_folder: c.param_text("OutputPrefix"),
            temp_folder,
            protection: read_protection(c),
            upload: read_upload(c, cat),
            triage,
            extra_paths,
            artifacts,
            args,
            limits: Limits {
                filename_template: c.param_text("FilenameTemplate"),
                format: c.param_text("Format"),
                level: number("Level"),
                concurrency: number("Concurrency"),
                cpu_limit: number("CpuLimit"),
                progress_timeout: number("ProgressTimeout"),
                timeout: number("Timeout"),
                delete_on_exit: truthy(&c.param_text("DeleteOnExit")),
                require_admin: has("--require_admin"),
                verbose: has("-v") || has("--verbose"),
                prompt: has("--prompt"),
            },
        }
    }
}

/// The temp folder in `argv`, and the other arguments. The last `--tempdir` wins.
fn split_argv(argv: &[String]) -> (String, Vec<&str>) {
    let mut temp = String::new();
    let mut others = Vec::new();
    let mut args = argv.iter();
    while let Some(arg) = args.next() {
        if arg == "--tempdir" {
            temp = args.next().cloned().unwrap_or_default();
        } else if let Some(path) = arg.strip_prefix("--tempdir=") {
            temp = path.into();
        } else {
            others.push(arg.as_str());
        }
    }
    (temp, others)
}

fn read_protection(c: &CollectorConfig) -> Protection {
    let scheme = c.param_text(SCHEME);
    let args = c.param(SCHEME_ARGS).map(decoded).unwrap_or_default();
    let arg = |name| text(args.get(name));
    match scheme.to_ascii_lowercase().as_str() {
        "" | "none" => Protection::None,
        "password" => Protection::Password(arg("password").into()),
        "x509" => Protection::Certificate(arg("public_key")),
        _ => Protection::Unsupported(scheme),
    }
}

/// The default of a triage parameter in the embedded definition, or else the shipped one.
pub(super) fn definition_default(c: &CollectorConfig, cat: &Catalog, name: &str) -> String {
    let definition = c.definition(TRIAGE).unwrap_or(cat.triage());
    let parameters = definition.get("parameters").and_then(Value::as_array);
    let parameter = parameters
        .into_iter()
        .flatten()
        .find(|p| p.get("name").and_then(Value::as_str) == Some(name));
    text(parameter.and_then(|p| p.get("default")))
}

/// Arguments that are absent take the default of the embedded definition, or the shipped one.
fn read_triage(c: &CollectorConfig, cat: &Catalog, args: Option<&Value>) -> Triage {
    let value = |name: &str| match args.and_then(|a| a.get(name)) {
        Some(value) => text(Some(value)),
        None => definition_default(c, cat, name),
    };
    // VQL matches the policy as a case-blind pattern, and treats an empty one as the default.
    let policy = value("CollectionPolicy").to_ascii_lowercase();
    Triage {
        targets: string_list(&value("Targets")),
        drives: string_list(&value("Devices")),
        policy: if policy.contains("hashonly") {
            FilePolicy::HashOnly
        } else if policy.is_empty() || policy.contains("excludesigned") {
            FilePolicy::ExcludeSigned
        } else {
            FilePolicy::AllFiles
        },
        slow_searches: !truthy(&value("DropVerySlowRules")),
    }
}

/// Velociraptor's spellings of a true `bool` parameter.
pub fn truthy(value: &str) -> bool {
    ["y", "yes", "true", "ok"]
        .iter()
        .any(|t| value.eq_ignore_ascii_case(t))
}

pub(super) fn text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::Secret;
    use super::super::fixtures::{read, upgraded};
    use super::*;

    #[test]
    fn fixture_reads() {
        let s = read(&upgraded());
        assert_eq!(s.protection, Protection::None);
        assert_eq!(
            s.triage,
            Some(Triage {
                targets: ["KapeTriage", "RemoteAdmin", "WSL"]
                    .map(String::from)
                    .into(),
                drives: ["C:", "D:"].map(String::from).into(),
                policy: FilePolicy::AllFiles,
                slow_searches: true,
            })
        );
        assert_eq!(s.artifacts.len(), 17);
        assert!(!s.args.contains_key(TRIAGE));
        assert_eq!(s.limits.format, "csv");
        assert_eq!(s.limits.filename_template, "Collection-%FQDN%-%TIMESTAMP%");
        assert!(s.limits.verbose && s.limits.require_admin && !s.limits.prompt);
        assert!(!s.limits.delete_on_exit);
        assert!(s.validate(&s).is_empty(), "{:?}", s.validate(&s));
    }

    #[test]
    fn artifacts_named_only_in_parameters_are_listed_after_the_others() {
        let mut c = upgraded();
        let listed = c.artifacts();
        let mut args = c.artifact_args();
        for name in ["Windows.Z", &listed[2], "Windows.A", EXTRA] {
            args.insert(name.into(), json!({}));
        }
        c.set_artifact_args(&args);
        let expected = [listed, vec!["Windows.Z".into(), "Windows.A".into()]].concat();
        assert_eq!(read(&c).artifacts, expected);

        c.set_artifacts(&[]);
        assert!(read(&c).triage.is_some());
    }

    #[test]
    fn schemes_are_read_without_regard_to_case() {
        for (scheme, expected) in [
            ("", Protection::None),
            ("NONE", Protection::None),
            ("password", Protection::Password(Secret::default())),
            ("x509", Protection::Certificate(String::new())),
            ("PGP", Protection::Unsupported("PGP".into())),
        ] {
            let mut c = upgraded();
            c.set_param("encryption_scheme", json!(scheme));
            assert_eq!(read(&c).protection, expected, "{scheme}");
        }
    }

    #[test]
    fn absent_triage_arguments_read_as_the_definitions_defaults() {
        let mut c = upgraded();
        c.set_artifact_args(&serde_json::Map::new());
        let triage = read(&c).triage.unwrap();
        assert_eq!(triage.drives, ["C:"]);
        assert_eq!(triage.policy, FilePolicy::ExcludeSigned);
        assert!(!triage.slow_searches && triage.targets.is_empty());
    }
}
