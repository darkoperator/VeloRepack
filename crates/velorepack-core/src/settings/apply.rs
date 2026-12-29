//! Writing edited settings back into a collector.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::read::definition_default;
use super::validate::{certificate_blocks, has_private_key};
use super::{
    FilePolicy, HELD, HIGH_LEVEL, Limit, Limits, Protection, SCHEME, SCHEME_ARGS, Settings, Triage,
    list_text, normalise_extra_path, string_list,
};
use crate::catalog::{Catalog, EXTRA_PATHS_NAME as EXTRA, TRIAGE, extra_paths_definition};
use crate::config::{CollectorConfig, decoded};

impl Settings {
    /// Writes into `c` whatever differs from what it holds now.
    pub fn apply(&self, c: &mut CollectorConfig, cat: &Catalog) {
        let old = Settings::read(c, cat);
        if self.output_folder != old.output_folder {
            c.set_param("OutputPrefix", json!(self.output_folder));
        }
        self.apply_argv(&old, c);
        if self.protection != old.protection {
            write_protection(&self.protection, c);
        }
        self.apply_upload(&old, c, cat);
        self.apply_artifacts(&old, c, cat);
        self.apply_args(&old, c, cat);
        self.apply_limits(&old.limits, c);
    }

    fn apply_argv(&self, old: &Settings, c: &mut CollectorConfig) {
        let mut argv = c.argv();
        if self.temp_folder != old.temp_folder {
            set_temp_folder(&mut argv, &self.temp_folder);
        }
        let (new, was) = (&self.limits, &old.limits);
        for (on, before, flag, long) in [
            (new.verbose, was.verbose, "-v", "--verbose"),
            (
                new.require_admin,
                was.require_admin,
                "--require_admin",
                "--require_admin",
            ),
            (new.prompt, was.prompt, "--prompt", "--prompt"),
        ] {
            if on == before {
                continue;
            }
            if on {
                argv.push(flag.into());
            } else {
                argv.retain(|a| a != flag && a != long);
            }
        }
        if argv != c.argv() {
            c.set_argv(argv);
        }
    }

    /// The artifact list, and the definitions it needs.
    fn apply_artifacts(&self, old: &Settings, c: &mut CollectorConfig, cat: &Catalog) {
        let collects_extra = !self.extra_paths.is_empty();
        let changed = self.artifacts != old.artifacts
            || self.triage.is_some() != old.triage.is_some()
            || collects_extra == old.extra_paths.is_empty();
        if changed {
            let mut names = self.artifacts.clone();
            names.retain(|a| a != EXTRA && (a != TRIAGE || self.triage.is_some()));
            if self.triage.is_some() && !names.iter().any(|a| a == TRIAGE) {
                names.push(TRIAGE.into());
            }
            if collects_extra {
                names.push(EXTRA.into());
            }
            c.set_artifacts(&names);
        }

        if self.triage.is_none() {
            if old.triage.is_some() {
                c.remove_definition(TRIAGE);
            }
        } else if c.definition(TRIAGE).is_none() {
            c.put_definition(cat.triage().clone());
        }
        if !collects_extra {
            if changed {
                c.remove_definition(EXTRA);
            }
        } else if c.definition(EXTRA).is_none() {
            c.put_definition(extra_paths_definition());
        }
    }

    fn apply_args(&self, old: &Settings, c: &mut CollectorConfig, cat: &Catalog) {
        let mut all = c.artifact_args();

        for artifact in old.args.keys().chain(self.args.keys()) {
            let (before, after) = (old.args.get(artifact), self.args.get(artifact));
            if artifact == EXTRA || before == after {
                continue;
            }
            let entry = object_entry(&mut all, artifact);
            for name in before.into_iter().flat_map(BTreeMap::keys) {
                if after.is_none_or(|a| !a.contains_key(name)) {
                    entry.shift_remove(name);
                }
            }
            for (name, value) in after.into_iter().flatten() {
                if before.and_then(|b| b.get(name)) != Some(value) {
                    entry.insert(name.clone(), json!(value));
                }
            }
            if after.is_none() && entry.is_empty() {
                all.shift_remove(artifact);
            }
        }

        if let Some(new) = &self.triage {
            let was = old.triage.as_ref().map(triage_values);
            for (i, (name, value)) in HELD.iter().zip(triage_values(new)).enumerate() {
                if was.as_ref().is_none_or(|was| was[i] != value) {
                    object_entry(&mut all, TRIAGE).insert((*name).into(), value.into());
                }
            }
        }

        // Leaving the argument out would bring a non-empty default back into effect.
        let named = self
            .args
            .get(TRIAGE)
            .is_some_and(|a| a.contains_key(HIGH_LEVEL));
        if self.triage.is_some()
            && !named
            && !string_list(&definition_default(c, cat, HIGH_LEVEL)).is_empty()
        {
            object_entry(&mut all, TRIAGE).insert(HIGH_LEVEL.into(), "[]".into());
        }

        if self.extra_paths != old.extra_paths {
            let paths: Vec<String> = self
                .extra_paths
                .iter()
                .map(|p| normalise_extra_path(p))
                .collect();
            object_entry(&mut all, EXTRA).insert("Paths".into(), list_text(&paths).into());
        }

        // An artifact named here is collected even if it is not in the artifact list.
        let untouched = self.extra_paths == old.extra_paths;
        all.retain(|name, _| self.collects(name) || (name == EXTRA && untouched));

        if all != c.artifact_args() {
            c.set_artifact_args(&all);
        }
    }

    fn apply_limits(&self, old: &Limits, c: &mut CollectorConfig) {
        let new = &self.limits;
        let mut set = |name: &str, value: Value, before: Value| {
            if value != before {
                c.set_param(name, value);
            }
        };
        set(
            "FilenameTemplate",
            json!(new.filename_template),
            json!(old.filename_template),
        );
        set("Format", json!(new.format), json!(old.format));
        set("Level", number(&new.level), number(&old.level));
        set(
            "Concurrency",
            number(&new.concurrency),
            number(&old.concurrency),
        );
        set("CpuLimit", number(&new.cpu_limit), number(&old.cpu_limit));
        set(
            "ProgressTimeout",
            number(&new.progress_timeout),
            number(&old.progress_timeout),
        );
        set("Timeout", number(&new.timeout), number(&old.timeout));
        set(
            "DeleteOnExit",
            json!(new.delete_on_exit),
            json!(old.delete_on_exit),
        );
    }
}

fn number(limit: &Limit) -> Value {
    match limit {
        Limit::Number(number) => json!(number),
        Limit::Other(text) => json!(text),
    }
}

/// Replaces every `--tempdir` with one two-element form where the first stood.
fn set_temp_folder(argv: &mut Vec<String>, path: &str) {
    let is_flag = |a: &String| a == "--tempdir" || a.starts_with("--tempdir=");
    let at = argv.iter().position(is_flag);
    let mut kept = Vec::new();
    let mut args = std::mem::take(argv).into_iter();
    while let Some(arg) = args.next() {
        if arg == "--tempdir" {
            args.next();
        } else if !is_flag(&arg) {
            kept.push(arg);
        }
    }
    if !path.is_empty() {
        let at = at.unwrap_or(kept.len()).min(kept.len());
        kept.splice(at..at, ["--tempdir".into(), path.into()]);
    }
    *argv = kept;
}

fn write_protection(protection: &Protection, c: &mut CollectorConfig) {
    let filtered;
    let (scheme, public_key, password) = match protection {
        Protection::None => ("None", "", ""),
        Protection::Password(secret) => ("Password", "", secret.expose()),
        // The collector is handed out, so a key chosen with the certificate must not go in it.
        Protection::Certificate(pem) if has_private_key(pem) => {
            filtered = certificate_blocks(pem);
            ("X509", filtered.as_str(), "")
        }
        Protection::Certificate(pem) => ("X509", pem.as_str(), ""),
        // Only the name is known, so its arguments are left alone.
        Protection::Unsupported(scheme) => return c.set_param(SCHEME, json!(scheme)),
    };
    let mut args = match c.param(SCHEME_ARGS).map(decoded) {
        Some(Value::Object(args)) => args,
        _ => Map::new(),
    };
    args.insert("public_key".into(), public_key.into());
    args.insert("password".into(), password.into());
    c.set_param(SCHEME, json!(scheme));
    c.set_param(SCHEME_ARGS, Value::Object(args).to_string().into());
}

/// The values for `HELD`, in its order.
fn triage_values(triage: &Triage) -> [String; 4] {
    let policy = match triage.policy {
        FilePolicy::AllFiles => "AllFiles",
        FilePolicy::ExcludeSigned => "ExcludeSigned",
        FilePolicy::HashOnly => "HashOnly",
    };
    [
        list_text(&triage.targets),
        list_text(&triage.drives),
        policy.into(),
        if triage.slow_searches { "N" } else { "Y" }.into(),
    ]
}

fn object_entry<'a>(map: &'a mut Map<String, Value>, key: &str) -> &'a mut Map<String, Value> {
    let value = map.entry(key).or_insert(Value::Null);
    if !value.is_object() {
        *value = Value::Object(Map::new());
    }
    value.as_object_mut().expect("just made an object")
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::fixtures::{KEY_KINDS, PEM, arg, cat, edit, private_key, read, upgraded};
    use super::*;
    use crate::config::semantically_equal;
    use crate::test_support::sample;

    fn encryption_args(c: &CollectorConfig) -> Value {
        serde_json::from_str(c.param("encryption_args").unwrap().as_str().unwrap()).unwrap()
    }

    fn triage_arg(c: &CollectorConfig, name: &str) -> String {
        c.artifact_args()[TRIAGE][name].as_str().unwrap().to_owned()
    }

    #[test]
    fn read_then_apply_changes_nothing() {
        for before in [upgraded(), sample()] {
            let mut after = before.clone();
            read(&before).apply(&mut after, cat());
            assert!(before == after);
            assert_eq!(semantically_equal(&before, &after), Ok(()));
        }
    }

    #[test]
    fn unusual_originals_survive_until_edited() {
        let mut c = upgraded();
        c.set_param("Level", json!("5"));
        c.set_param("DeleteOnExit", json!("N"));
        c.set_param("encryption_scheme", json!("x509"));
        c.set_param("encryption_args", json!({"public_key": PEM, "extra": 1}));
        c.set_argv(vec![
            "--tempdir=E:\\T".into(),
            "--foo".into(),
            "--verbose".into(),
        ]);
        let mut args = c.artifact_args();
        args.insert("Custom.X".into(), json!({"n": 5, "keep": [1]}));
        args.insert("Custom.Empty".into(), json!({}));
        c.set_artifact_args(&args);

        let before = c.clone();
        let mut s = read(&c);
        assert_eq!(s.temp_folder, "E:\\T");
        assert_eq!(s.protection, Protection::Certificate(PEM.into()));
        assert_eq!(s.limits.level, 5);
        assert!(s.limits.verbose);
        s.apply(&mut c, cat());
        assert!(before == c);

        // Editing one field leaves the others as they were stored.
        s.output_folder = "D:\\Out".into();
        arg(&mut s, "Custom.X", "n", "6");
        s.apply(&mut c, cat());
        assert_eq!(c.param("Level"), Some(&json!("5")));
        assert_eq!(c.param_text("encryption_scheme"), "x509");
        assert_eq!(c.argv(), before.argv());
        assert_eq!(
            c.artifact_args()["Custom.X"],
            json!({"n": "6", "keep": [1]})
        );
        assert_eq!(c.artifact_args()["Custom.Empty"], json!({}));
    }

    #[test]
    fn temp_folder_in_argv() {
        let mut c = upgraded();
        let mut argv = c.argv();
        argv.push("--foo".into());
        c.set_argv(argv.clone());
        let mut s = read(&c);
        s.temp_folder = "E:\\Temp".into();
        s.apply(&mut c, cat());
        let now = c.argv();
        let at = now.iter().position(|a| a == "--tempdir").unwrap();
        assert_eq!(now[at + 1], "E:\\Temp");
        assert_eq!(read(&c).temp_folder, "E:\\Temp");
        s.temp_folder = String::new();
        s.apply(&mut c, cat());
        assert_eq!(c.argv(), argv);
    }

    #[test]
    fn joined_temp_folder_is_rewritten_as_two_elements() {
        let mut c = upgraded();
        c.set_argv(vec!["a".into(), "--tempdir=C:\\Old".into(), "b".into()]);
        let mut s = read(&c);
        s.temp_folder = "E:\\New".into();
        s.apply(&mut c, cat());
        assert_eq!(c.argv(), ["a", "--tempdir", "E:\\New", "b"]);
    }

    #[test]
    fn flags_are_added_and_removed() {
        let c = edit(|s| {
            s.limits.verbose = false;
            s.limits.require_admin = false;
            s.limits.prompt = true;
        });
        assert_eq!(c.argv(), ["artifacts", "collect", "Collector", "--prompt"]);
    }

    #[test]
    fn limits_and_output_are_written() {
        let c = edit(|s| {
            s.output_folder = "D:\\Out".into();
            s.limits = Limits {
                filename_template: "x-%FQDN%".into(),
                format: "jsonl".into(),
                level: 5.into(),
                concurrency: 2.into(),
                cpu_limit: 50.into(),
                progress_timeout: 60.into(),
                timeout: 3600.into(),
                delete_on_exit: true,
                ..s.limits.clone()
            };
        });
        assert_eq!(c.param_text("OutputPrefix"), "D:\\Out");
        assert_eq!(c.param_text("FilenameTemplate"), "x-%FQDN%");
        assert_eq!(c.param_text("Format"), "jsonl");
        assert_eq!(c.param("Level"), Some(&json!(5)));
        assert_eq!(c.param("Concurrency"), Some(&json!(2)));
        assert_eq!(c.param("CpuLimit"), Some(&json!(50)));
        assert_eq!(c.param("ProgressTimeout"), Some(&json!(60)));
        assert_eq!(c.param("Timeout"), Some(&json!(3600)));
        assert_eq!(c.param("DeleteOnExit"), Some(&json!(true)));
    }

    #[test]
    fn password_applied() {
        let password = "p\"w, \u{fc} ";
        let mut c = edit(|s| s.protection = Protection::Password(password.into()));
        assert_eq!(c.param_text("encryption_scheme"), "Password");
        assert_eq!(encryption_args(&c)["password"], password);
        assert_eq!(encryption_args(&c)["public_key"], "");
        assert_eq!(read(&c).protection, Protection::Password(password.into()));
        let mut s = read(&c);
        s.protection = Protection::None;
        s.apply(&mut c, cat());
        assert_eq!(c.param_text("encryption_scheme"), "None");
        assert_eq!(
            encryption_args(&c),
            json!({"public_key": "", "password": ""})
        );
    }

    #[test]
    fn certificate_applied() {
        let c = edit(|s| s.protection = Protection::Certificate(PEM.into()));
        assert_eq!(c.param_text("encryption_scheme"), "X509");
        assert_eq!(
            encryption_args(&c),
            json!({"public_key": PEM, "password": ""})
        );
    }

    #[test]
    fn a_private_key_is_never_written() {
        for kind in KEY_KINDS {
            let key = private_key(kind);
            // Beside the certificate, and inside what looks like one.
            let nested = format!("-----BEGIN CERTIFICATE-----\n{key}-----END CERTIFICATE-----\n");
            for (pem, expected) in [
                (format!("{key}{PEM}{key}"), PEM),
                (format!("{PEM}{key}"), PEM),
                (nested, ""),
                (key.clone(), ""),
            ] {
                let c = edit(|s| s.protection = Protection::Certificate(pem));
                assert_eq!(encryption_args(&c)["public_key"], expected, "{kind}");
                let written = String::from_utf8(c.to_bytes()).unwrap();
                assert!(!written.contains("KEYBODY") && !written.contains("PRIVATE KEY"));
            }
        }
    }

    #[test]
    fn drives_applied() {
        let c = edit(|s| {
            s.triage.as_mut().unwrap().drives = ["C:", "D:", "E:"].map(String::from).into();
        });
        assert_eq!(triage_arg(&c, "Devices"), r#"["C:","D:","E:"]"#);
    }

    #[test]
    fn policy_and_slow_searches_applied() {
        for (policy, name) in [
            (FilePolicy::ExcludeSigned, "ExcludeSigned"),
            (FilePolicy::HashOnly, "HashOnly"),
        ] {
            let c = edit(|s| {
                let triage = s.triage.as_mut().unwrap();
                triage.policy = policy.clone();
                triage.slow_searches = false;
            });
            assert_eq!(triage_arg(&c, "CollectionPolicy"), name);
            assert_eq!(triage_arg(&c, "DropVerySlowRules"), "Y");
            assert_eq!(read(&c).triage.unwrap().policy, policy);
        }
    }

    #[test]
    fn removing_triage_removes_definition_and_held_arguments() {
        let c = edit(|s| {
            arg(s, TRIAGE, "MaxFileSize", "10");
            s.triage = None;
            s.artifacts.retain(|a| a != TRIAGE);
        });
        assert!(c.definition(TRIAGE).is_none());
        assert!(!c.artifacts().contains(&TRIAGE.to_owned()));
        assert!(!c.artifact_args().contains_key(TRIAGE));
    }

    /// The fixture with arguments for a listed artifact, one source of an artifact, and an
    /// artifact that only `Parameters` names, which the base collects all the same.
    fn with_args() -> CollectorConfig {
        let mut c = upgraded();
        let mut names = c.artifacts();
        names.push(ONE_SOURCE.into());
        c.set_artifacts(&names);
        let mut args = c.artifact_args();
        args.insert(LISTED.into(), json!({"ProcessRegex": "a"}));
        args.insert(ONE_SOURCE.into(), json!({"Key": "b"}));
        args.insert(ONLY_ARGS.into(), json!({"Key": "c"}));
        c.set_artifact_args(&args);
        c
    }

    const LISTED: &str = "Windows.System.Pslist";
    const ONE_SOURCE: &str = "Windows.System.DLLs/Part";
    const ONLY_ARGS: &str = "Windows.System.TaskScheduler";

    #[test]
    fn unticked_artifacts_leave_both_lists() {
        for name in [LISTED, ONE_SOURCE, ONLY_ARGS] {
            let mut c = with_args();
            let mut s = read(&c);
            assert!(s.artifacts.iter().any(|a| a == name), "{name}");
            s.artifacts.retain(|a| a != name);
            // Its arguments stay in the settings, for ticking it again.
            assert!(s.args.contains_key(name));
            s.apply(&mut c, cat());
            assert!(!c.artifacts().iter().any(|a| a == name), "{name}");
            assert!(!c.artifact_args().contains_key(name), "{name}");
            for other in [LISTED, ONE_SOURCE, ONLY_ARGS] {
                assert_eq!(c.artifact_args().contains_key(other), other != name);
                assert_eq!(c.artifacts().iter().any(|a| a == other), other != name);
            }

            s.artifacts.push(name.into());
            s.apply(&mut c, cat());
            assert_eq!(c.artifact_args()[name], with_args().artifact_args()[name]);
            assert!(c.artifacts().iter().any(|a| a == name));
        }
    }

    #[test]
    fn one_source_and_the_whole_artifact_are_separate() {
        let mut c = with_args();
        let mut s = read(&c);
        s.artifacts.retain(|a| a != "Windows.System.DLLs");
        s.apply(&mut c, cat());
        assert!(c.artifacts().iter().any(|a| a == ONE_SOURCE));
        assert_eq!(c.artifact_args()[ONE_SOURCE], json!({"Key": "b"}));
    }

    #[test]
    fn arguments_of_unticked_artifacts_are_never_written() {
        let mut c = with_args();
        let mut s = read(&c);
        s.artifacts.retain(|a| a != LISTED);
        arg(&mut s, LISTED, "ProcessRegex", "edited");
        arg(&mut s, "Windows.Sys.Users", "Key", "never selected");
        s.apply(&mut c, cat());
        assert!(!c.artifact_args().contains_key(LISTED));
        assert!(!c.artifact_args().contains_key("Windows.Sys.Users"));
    }

    #[test]
    fn unrelated_edits_leave_the_selection_as_stored() {
        let mut c = with_args();
        // Spaced differently from how this app writes it.
        for name in ["Artifacts", "Parameters"] {
            let stored: Value = serde_json::from_str(&c.param_text(name)).unwrap();
            c.set_param(name, serde_json::to_string_pretty(&stored).unwrap().into());
        }
        let before = c.clone();
        let mut s = read(&c);
        s.apply(&mut c, cat());
        assert!(c == before);
        s.output_folder = r"D:\Out".into();
        s.apply(&mut c, cat());
        for name in ["Artifacts", "Parameters"] {
            assert_eq!(c.param(name), before.param(name));
        }
    }

    #[test]
    fn extra_paths_named_only_in_parameters_are_editable() {
        let mut c = upgraded();
        c.put_definition(extra_paths_definition());
        let mut args = c.artifact_args();
        args.insert(EXTRA.into(), json!({"Paths": r#"["D:\\a.txt"]"#}));
        c.set_artifact_args(&args);
        let before = c.clone();
        let mut s = read(&c);
        assert_eq!(s.extra_paths, [r"D:\a.txt"]);
        assert!(!s.artifacts.iter().any(|a| a == EXTRA));
        assert!(!s.args.contains_key(EXTRA));
        s.apply(&mut c, cat());
        assert!(c == before);
        s.extra_paths.clear();
        s.apply(&mut c, cat());
        assert!(!c.artifact_args().contains_key(EXTRA));
    }

    #[test]
    fn existing_triage_definition_is_kept() {
        let mut c = upgraded();
        c.put_definition(json!({"name": TRIAGE, "description": "theirs"}));
        let mut s = read(&c);
        s.triage.as_mut().unwrap().drives = vec!["E:".into()];
        s.apply(&mut c, cat());
        assert_eq!(c.definition(TRIAGE).unwrap()["description"], "theirs");
    }

    #[test]
    fn adding_triage_writes_definition_and_all_four_arguments() {
        let mut c = sample();
        let mut s = read(&c);
        s.set_iis(true, cat());
        s.apply(&mut c, cat());
        assert_eq!(c.definition(TRIAGE), Some(cat().triage()));
        assert_eq!(triage_arg(&c, "Targets"), r#"["IISLogFiles"]"#);
        assert_eq!(triage_arg(&c, "Devices"), r#"["C:"]"#);
        assert_eq!(triage_arg(&c, "CollectionPolicy"), "AllFiles");
        assert_eq!(triage_arg(&c, "DropVerySlowRules"), "N");
        assert_eq!(read(&c), s);
    }

    #[test]
    fn extra_paths_add_and_remove_artifact() {
        let mut c = upgraded();
        let mut names = c.artifacts();
        names.push("Windows.Search.FileFinder".into());
        c.set_artifacts(&names);
        let mut args = c.artifact_args();
        args.insert(
            "Windows.Search.FileFinder".into(),
            json!({"Upload_File": "N"}),
        );
        c.set_artifact_args(&args);
        let original = c.clone();

        let mut s = read(&c);
        s.extra_paths = vec!["D:\\Shares\\**".into()];
        s.apply(&mut c, cat());
        assert_eq!(c.definition(EXTRA), Some(&extra_paths_definition()));
        assert_eq!(c.artifacts().last().map(String::as_str), Some(EXTRA));
        assert_eq!(
            c.artifact_args()[EXTRA],
            json!({"Paths": r#"["D:\\Shares\\**"]"#})
        );
        assert_eq!(
            c.artifact_args()["Windows.Search.FileFinder"],
            json!({"Upload_File": "N"})
        );
        let added = read(&c);
        assert_eq!(added, s);
        assert!(!added.artifacts.contains(&EXTRA.to_owned()));
        assert!(!added.args.contains_key(EXTRA));

        s.extra_paths.clear();
        s.apply(&mut c, cat());
        assert!(c.definition(EXTRA).is_none());
        assert!(!c.artifacts().contains(&EXTRA.to_owned()));
        assert!(!c.artifact_args().contains_key(EXTRA));
        assert_eq!(semantically_equal(&original, &c), Ok(()));
    }
}
