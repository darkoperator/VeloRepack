//! The summary of what the user changed, with secrets masked.

use std::collections::{BTreeMap, BTreeSet};

use super::{FilePolicy, Protection, Settings, definition, upload};
use crate::catalog::{Catalog, TRIAGE};
use crate::config::CollectorConfig;

/// One line of the summary of what the user changed. Holds no secrets.
#[derive(Clone, PartialEq, Debug)]
pub struct Change {
    pub label: String,
    pub detail: String,
}

/// What the user changed, in the order the screen shows it. `c` is the opened collector, whose own
/// definitions say which arguments are secret.
pub fn changes(
    before: &Settings,
    after: &Settings,
    c: &CollectorConfig,
    cat: &Catalog,
) -> Vec<Change> {
    let mut out = Vec::new();
    let mut add = |label: &str, detail: String| {
        out.push(Change {
            label: label.into(),
            detail,
        })
    };
    let from_to = |a: &str, b: &str| format!("{a} to {b}");
    let folder = |path: &str, empty: &str| if path.is_empty() { empty } else { path }.to_owned();

    if before.output_folder != after.output_folder {
        let show = |s: &Settings| folder(&s.output_folder, "working folder");
        add("Output folder", from_to(&show(before), &show(after)));
    }
    if before.temp_folder != after.temp_folder {
        let show = |s: &Settings| folder(&s.temp_folder, "system temp folder");
        add("Temp folder", from_to(&show(before), &show(after)));
    }

    let (was, now) = (&before.protection, &after.protection);
    let kind = |p: &Protection| match p {
        Protection::None => "None".to_owned(),
        Protection::Password(_) => "Password".to_owned(),
        Protection::Certificate(_) => "Certificate".to_owned(),
        Protection::Unsupported(scheme) => scheme.clone(),
    };
    if kind(was) != kind(now) {
        add("Zip protection", from_to(&kind(was), &kind(now)));
    }
    let password = |p: &Protection| match p {
        Protection::Password(secret) => secret.expose().to_owned(),
        _ => String::new(),
    };
    if let Some(what) = secret_change(&password(was), &password(now)) {
        add("Zip password", what.into());
    }
    let certificate = |p: &Protection| match p {
        Protection::Certificate(pem) => pem.clone(),
        _ => String::new(),
    };
    if let Some(what) = secret_change(&certificate(was), &certificate(now)) {
        add("Zip certificate", what.into());
    }

    match (&before.triage, &after.triage) {
        (Some(_), None) => add("KAPE triage", "removed".into()),
        (None, Some(_)) => add("KAPE triage", "added".into()),
        _ => {}
    }
    if let Some(new) = &after.triage {
        let was = before.triage.as_ref();
        if was.map(|t| &t.drives) != Some(&new.drives) {
            let old = was.map_or_else(String::new, |t| t.drives.join(", "));
            let old = folder(&old, "no drives");
            add(
                "Drives",
                from_to(&old, &folder(&new.drives.join(", "), "no drives")),
            );
        }
        let old = was.map_or(&[][..], |t| &t.targets);
        if let Some(detail) = list_change(old, &new.targets) {
            add("KAPE targets", detail);
        }
        let policy = |p: &FilePolicy| match p {
            FilePolicy::AllFiles => "All files",
            FilePolicy::ExcludeSigned => "Skip signed executables",
            FilePolicy::HashOnly => "Hashes only",
        };
        match was {
            Some(t) if t.policy != new.policy => {
                add(
                    "File policy",
                    from_to(policy(&t.policy), policy(&new.policy)),
                );
            }
            None => add("File policy", policy(&new.policy).into()),
            _ => {}
        }
        match was {
            Some(t) if t.slow_searches != new.slow_searches => add(
                "Slow searches",
                from_to(on_off(t.slow_searches), on_off(new.slow_searches)),
            ),
            None => add("Slow searches", on_off(new.slow_searches).into()),
            _ => {}
        }
    }

    if let Some(detail) = list_change(&before.extra_paths, &after.extra_paths) {
        add("Extra paths", detail);
    }
    // Triage has its own line above.
    let others = |s: &Settings| {
        let mut names = s.artifacts.clone();
        names.retain(|a| a != TRIAGE);
        names
    };
    if let Some(detail) = list_change(&others(before), &others(after)) {
        add("Artifacts", detail);
    }

    let artifacts: BTreeSet<&String> = before.args.keys().chain(after.args.keys()).collect();
    let empty = BTreeMap::new();
    for artifact in artifacts {
        // Removing an artifact has its own line, and what it leaves behind is not saved.
        if !after.collects(artifact) {
            continue;
        }
        let was = before.args.get(artifact);
        let was = was.filter(|_| before.collects(artifact)).unwrap_or(&empty);
        let now = after.args.get(artifact).unwrap_or(&empty);
        let names: BTreeSet<&String> = was.keys().chain(now.keys()).collect();
        if was == now {
            continue;
        }
        let def = definition(artifact, c, cat);
        for name in names {
            let (old, new) = (was.get(name), now.get(name));
            if old == new {
                continue;
            }
            let params = def.iter().flat_map(|def| &def.params);
            let params: Vec<_> = params.filter(|p| p.name == **name).collect();
            // What nothing is known about can be a credential too.
            let detail = if params.is_empty() || params.iter().any(|p| p.is_sensitive()) {
                let default = params.first().map_or("", |p| &p.default);
                let value = |v: Option<&String>| v.map_or(default, String::as_str).to_owned();
                // Even storing what was the default already is something a save writes.
                let what = secret_change(&value(old), &value(new));
                what.unwrap_or("changed").into()
            } else {
                match (old, new) {
                    (Some(old), Some(new)) => from_to(old, new),
                    (None, Some(new)) => format!("set to {new}"),
                    _ => "removed".into(),
                }
            };
            add(&format!("{artifact}: {name}"), detail);
        }
    }

    let (was, now) = (&before.limits, &after.limits);
    for (label, old, new) in [
        (
            "Output file name",
            &was.filename_template,
            &now.filename_template,
        ),
        ("Output format", &was.format, &now.format),
    ] {
        if old != new {
            add(label, from_to(old, new));
        }
    }
    for (label, old, new) in [
        ("Compression level", was.level, now.level),
        ("Concurrency", was.concurrency, now.concurrency),
        ("CPU limit", was.cpu_limit, now.cpu_limit),
        (
            "Progress timeout",
            was.progress_timeout,
            now.progress_timeout,
        ),
        ("Overall timeout", was.timeout, now.timeout),
    ] {
        if old != new {
            add(label, from_to(&old.to_string(), &new.to_string()));
        }
    }
    for (label, old, new) in [
        ("Delete on exit", was.delete_on_exit, now.delete_on_exit),
        (
            "Require administrator",
            was.require_admin,
            now.require_admin,
        ),
        ("Verbose", was.verbose, now.verbose),
        ("Prompt before exit", was.prompt, now.prompt),
    ] {
        if old != new {
            add(label, from_to(on_off(old), on_off(new)));
        }
    }
    upload::list_changes(before, after, &mut add);
    out
}

pub(super) fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// What happened to a secret, where empty means there is none.
pub(super) fn secret_change(before: &str, after: &str) -> Option<&'static str> {
    match (before.is_empty(), after.is_empty()) {
        _ if before == after => None,
        (true, _) => Some("set"),
        (_, true) => Some("removed"),
        _ => Some("changed"),
    }
}

fn list_change(before: &[String], after: &[String]) -> Option<String> {
    let missing_from = |these: &[String], those: &[String]| {
        those
            .iter()
            .filter(|item| !these.contains(item))
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let parts: Vec<String> = [
        ("added", missing_from(before, after)),
        ("removed", missing_from(after, before)),
    ]
    .into_iter()
    .filter(|(_, items)| !items.is_empty())
    .map(|(verb, items)| format!("{verb} {items}"))
    .collect();
    (!parts.is_empty()).then(|| parts.join("; "))
}

#[cfg(test)]
mod tests {
    use super::super::{Control, Secret, definition};
    use serde_json::json;

    use super::super::fixtures::{arg, cat, read, settings, upgraded};
    use super::*;

    fn details(before: &Settings, after: &Settings) -> Vec<(String, String)> {
        details_in(&upgraded(), before, after)
    }

    fn details_in(
        c: &CollectorConfig,
        before: &Settings,
        after: &Settings,
    ) -> Vec<(String, String)> {
        changes(before, after, c, cat())
            .into_iter()
            .map(|c| (c.label, c.detail))
            .collect()
    }

    #[test]
    fn secrets_never_shown() {
        let before = settings(|_| {});
        let after = settings(|s| {
            s.protection = Protection::Password("hunter2".into());
            arg(s, "Windows.Search.SMBFileFinder", "Username", "hunter2");
            arg(s, "Windows.Search.SMBFileFinder", "Password", "hunter2");
            arg(s, "Windows.System.Pslist", "ApiKey", "hunter2");
            arg(s, "Windows.System.Pslist", "my_SECRET_value", "hunter2");
            arg(s, "Custom.Theirs", "Anything", "hunter2");
            for name in ["Windows.Search.SMBFileFinder", "Custom.Theirs"] {
                s.artifacts.push(name.into());
            }
        });
        assert_eq!(Secret::from("hunter2").expose(), "hunter2");
        let mut shown = format!("{after:?} {:?}", after.validate(&before));
        for (from, to) in [(&before, &after), (&after, &before), (&after, &after)] {
            for change in changes(from, to, &upgraded(), cat()) {
                shown += &format!("{} {}\n", change.label, change.detail);
            }
        }
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("Username"));
        assert_eq!(format!("{:?}", Secret::from("hunter2")), "***");
    }

    #[test]
    fn secret_changes_say_only_what_happened() {
        let with = |value: &str| {
            settings(|s| {
                s.protection = Protection::Password(value.into());
                arg(s, "Windows.System.Pslist", "token", value);
            })
        };
        let none = settings(|_| {});
        let entry = |label: &str, detail: &str| (label.to_owned(), detail.to_owned());
        let token = "Windows.System.Pslist: token";
        let set = details(&none, &with("a"));
        assert!(set.contains(&entry("Zip password", "set")), "{set:?}");
        assert!(set.contains(&entry(token, "set")), "{set:?}");
        assert_eq!(
            details(&with("a"), &with("b")),
            [entry("Zip password", "changed"), entry(token, "changed")]
        );
        let removed = details(&with("a"), &none);
        assert!(removed.contains(&entry("Zip password", "removed")));
        assert!(removed.contains(&entry(token, "removed")));
    }

    #[test]
    fn changes_describe_each_edit() {
        let before = settings(|_| {});
        assert!(changes(&before, &before, &upgraded(), cat()).is_empty());
        let after = settings(|s| {
            s.output_folder = r"D:\Out".into();
            s.temp_folder = r"E:\T".into();
            let triage = s.triage.as_mut().unwrap();
            triage.drives = vec!["E:".into()];
            triage.targets = ["KapeTriage", "WSL", "IISLogFiles"]
                .map(String::from)
                .into();
            triage.policy = FilePolicy::HashOnly;
            triage.slow_searches = false;
            s.extra_paths = vec![r"D:\a.txt".into()];
            s.artifacts.retain(|a| a != "Windows.System.Pslist");
            arg(s, "Windows.System.DLLs", "DllRegex", "x");
            s.limits.level = 5;
            s.limits.prompt = true;
        });
        let found = details(&before, &after);
        for (label, detail) in [
            ("Output folder", r"working folder to D:\Out"),
            ("Temp folder", r"system temp folder to E:\T"),
            ("Drives", "C:, D: to E:"),
            ("KAPE targets", "added IISLogFiles; removed RemoteAdmin"),
            ("File policy", "All files to Hashes only"),
            ("Slow searches", "on to off"),
            ("Extra paths", r"added D:\a.txt"),
            ("Artifacts", "removed Windows.System.Pslist"),
            ("Windows.System.DLLs: DllRegex", "set to x"),
            ("Compression level", "0 to 5"),
            ("Prompt before exit", "off to on"),
        ] {
            assert!(
                found.contains(&(label.into(), detail.into())),
                "{label}: {found:?}"
            );
        }
        assert_eq!(found.len(), 11, "{found:?}");

        let without = settings(|s| {
            s.triage = None;
            s.artifacts.retain(|a| a != TRIAGE);
        });
        assert_eq!(
            details(&before, &without),
            [("KAPE triage".to_owned(), "removed".to_owned())]
        );
        assert!(details(&without, &before).contains(&("KAPE triage".into(), "added".into())));
    }

    /// The editor and the summary follow the same definition: the collector's own.
    #[test]
    fn the_collectors_own_definition_says_what_is_secret() {
        const NAME: &str = "Windows.System.Pslist";
        let mut c = upgraded();
        let kinds = [
            ("ProcessRegex", "redacted"),
            ("Upper", "REDACTED"),
            ("Tucked", "hidden"),
            ("DbPassword", ""),
            ("SecretTable", "csv"),
            ("Plain", ""),
        ];
        let params: Vec<_> = kinds
            .iter()
            .map(|(name, kind)| json!({"name": name, "type": kind}))
            .collect();
        c.put_definition(json!({"name": NAME, "parameters": params}));
        let before = read(&c);
        for artifact in [NAME.to_owned(), format!("{NAME}/Part")] {
            let mut before = before.clone();
            before.artifacts.push(artifact.clone());
            let def = definition(&artifact, &c, cat()).unwrap();
            for (i, (name, _)) in kinds.into_iter().enumerate() {
                let mut after = before.clone();
                arg(&mut after, &artifact, name, "hunter2");
                let shown = name == "Plain";
                assert_eq!(def.params[i].control() == Control::Hidden, !shown, "{name}");
                let detail = if shown { "set to hunter2" } else { "set" };
                assert_eq!(
                    details_in(&c, &before, &after),
                    [(format!("{artifact}: {name}"), detail.to_owned())]
                );
            }
            // Nothing is known about this one.
            let mut after = before.clone();
            arg(&mut after, &artifact, "Gone", "hunter2");
            let found = details_in(&c, &before, &after);
            assert_eq!(found[0].1, "set", "{artifact}");
        }
    }

    #[test]
    fn a_secret_default_counts_as_a_value() {
        const NAME: &str = "Custom.Theirs";
        let mut c = upgraded();
        c.put_definition(json!({"name": NAME, "parameters": [
            {"name": "Key", "type": "hidden", "default": "hunter2"},
        ]}));
        let mut before = read(&c);
        before.artifacts.push(NAME.into());
        for (value, what) in [("", "removed"), ("hunter3", "changed")] {
            let mut after = before.clone();
            arg(&mut after, NAME, "Key", value);
            let line = |what: &str| [(format!("{NAME}: Key"), what.to_owned())];
            assert_eq!(details_in(&c, &before, &after), line(what));
        }
    }

    #[test]
    fn unticking_is_reported_once() {
        let name = "Windows.System.Pslist";
        let entry = |label: &str, detail: &str| (label.to_owned(), detail.to_owned());
        let ticked = settings(|s| arg(s, name, "ProcessRegex", "a"));
        for keep_args in [true, false] {
            let mut unticked = ticked.clone();
            unticked.artifacts.retain(|a| a != name);
            if !keep_args {
                unticked.args.remove(name);
            }
            assert_eq!(
                details(&ticked, &unticked),
                [entry("Artifacts", &format!("removed {name}"))]
            );
            assert_eq!(
                details(&unticked, &ticked),
                [
                    entry("Artifacts", &format!("added {name}")),
                    entry(&format!("{name}: ProcessRegex"), "set to a")
                ]
            );
        }
        let with_size = settings(|s| arg(s, TRIAGE, "MaxFileSize", "10"));
        let mut without = with_size.clone();
        without.triage = None;
        without.artifacts.retain(|a| a != TRIAGE);
        assert_eq!(
            details(&with_size, &without),
            [entry("KAPE triage", "removed")]
        );
    }

    #[test]
    fn arguments_of_one_source_are_shown_like_the_artifacts() {
        let name = "Windows.System.Pslist/Part";
        let before = settings(|s| s.artifacts.push(name.into()));
        let mut after = before.clone();
        arg(&mut after, name, "ProcessRegex", "a");
        assert_eq!(
            details(&before, &after),
            [(format!("{name}: ProcessRegex"), "set to a".to_owned())]
        );
    }

    #[test]
    fn credential_names_are_masked_whatever_their_separators() {
        let token = "Windows.System.Pslist";
        for name in [
            "access_key",
            "private-key",
            "Api Key",
            "SecretKey",
            "Access.Key",
            "PASS_WORD",
        ] {
            let with = |value: &str| settings(|s| arg(s, token, name, value));
            let none = settings(|_| {});
            let line = |what: &str| [(format!("{token}: {name}"), what.to_owned())];
            assert_eq!(details(&none, &with("hunter2")), line("set"));
            assert_eq!(details(&with("hunter2"), &with("hunter3")), line("changed"));
            assert_eq!(details(&with("hunter2"), &none), line("removed"));
        }
    }
}
