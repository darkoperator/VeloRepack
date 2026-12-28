//! The settings a user can edit: read from a collector, checked, written back and compared.
//!
//! `apply` writes only what differs from what `read` sees, so a value stored in an unusual way
//! stays as it was until the user edits it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{Map, Value, json};

use crate::catalog::{Catalog, EXTRA_PATHS_NAME as EXTRA, TRIAGE, extra_paths_definition};
use crate::config::{CollectorConfig, decoded};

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

#[derive(Clone, PartialEq, Debug)]
pub struct Limits {
    pub filename_template: String,
    pub format: String,
    pub level: u32,
    pub concurrency: u32,
    pub cpu_limit: u32,
    pub progress_timeout: u32,
    pub timeout: u32,
    pub delete_on_exit: bool,
    pub require_admin: bool,
    pub verbose: bool,
    pub prompt: bool,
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
    /// Whether `Windows.Triage.Targets` is collected. This, not `artifacts`, decides it.
    pub triage: Option<Triage>,
    pub extra_paths: Vec<String>,
    pub artifacts: Vec<String>,
    /// Arguments per artifact, without those held in `triage` and `extra_paths`.
    pub args: BTreeMap<String, BTreeMap<String, String>>,
    pub limits: Limits,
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

/// Something wrong with the settings. A blocking problem prevents saving.
#[derive(Clone, PartialEq, Debug)]
pub struct Problem {
    pub field: Field,
    pub blocking: bool,
    pub text: String,
}

/// The control a problem belongs to.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Field {
    Output,
    Temp,
    Protection,
    Drives,
    /// The index in `extra_paths`.
    ExtraPath(usize),
    Artifacts,
    Limits,
}

/// One line of the summary of what the user changed. Holds no secrets.
#[derive(Clone, PartialEq, Debug)]
pub struct Change {
    pub label: String,
    pub detail: String,
}

const IIS: &str = "IISLogFiles";
/// The targets whose rules include all of `IISLogFiles`; a test checks this against the
/// shipped definition.
const IIS_INCLUDERS: [&str; 2] = ["ServerTriage", "WebServers"];
/// The triage parameter naming meta-targets, collected together with `Targets`.
const HIGH_LEVEL: &str = "HighLevelTargets";
/// The triage parameters that `Triage` holds instead of `args`.
const HELD: [&str; 4] = [
    "Targets",
    "Devices",
    "CollectionPolicy",
    "DropVerySlowRules",
];
/// The `Collector` parameters that hold the protection.
const SCHEME: &str = "encryption_scheme";
const SCHEME_ARGS: &str = "encryption_args";

const TEMP_WARNING: &str = "This folder must already exist on the target, on an NTFS drive, with \
                            free space for the target's RAM. Otherwise Velociraptor uses the \
                            system temp folder.";

impl Settings {
    pub fn read(c: &CollectorConfig, cat: &Catalog) -> Settings {
        let argv = c.argv();
        let (temp_folder, flags) = split_argv(&argv);
        let has = |flag: &str| flags.contains(&flag);
        let number = |name| c.param_text(name).trim().parse().unwrap_or(0);
        let mut artifacts = c.artifacts();
        let all_args = c.artifact_args();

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

        Settings {
            output_folder: c.param_text("OutputPrefix"),
            temp_folder,
            protection: read_protection(c),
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
        self.apply_artifacts(&old, c, cat);
        self.apply_args(&old, c);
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

    fn apply_args(&self, old: &Settings, c: &mut CollectorConfig) {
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

        match (&self.triage, &old.triage) {
            (Some(new), was) => {
                let was = was.as_ref().map(triage_values);
                for (i, (name, value)) in HELD.iter().zip(triage_values(new)).enumerate() {
                    if was.as_ref().is_none_or(|was| was[i] != value) {
                        object_entry(&mut all, TRIAGE).insert((*name).into(), value.into());
                    }
                }
            }
            (None, Some(_)) => {
                let entry = object_entry(&mut all, TRIAGE);
                // What `args` still names was put there on purpose.
                let kept = self.args.get(TRIAGE);
                for name in HELD {
                    if kept.is_none_or(|k| !k.contains_key(name)) {
                        entry.shift_remove(name);
                    }
                }
                if entry.is_empty() {
                    all.shift_remove(TRIAGE);
                }
            }
            (None, None) => {}
        }

        if self.extra_paths != old.extra_paths {
            if self.extra_paths.is_empty() {
                all.shift_remove(EXTRA);
            } else {
                let paths: Vec<String> = self
                    .extra_paths
                    .iter()
                    .map(|p| normalise_extra_path(p))
                    .collect();
                object_entry(&mut all, EXTRA).insert("Paths".into(), list_text(&paths).into());
            }
        }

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
        set("Level", json!(new.level), json!(old.level));
        set(
            "Concurrency",
            json!(new.concurrency),
            json!(old.concurrency),
        );
        set("CpuLimit", json!(new.cpu_limit), json!(old.cpu_limit));
        set(
            "ProgressTimeout",
            json!(new.progress_timeout),
            json!(old.progress_timeout),
        );
        set("Timeout", json!(new.timeout), json!(old.timeout));
        set(
            "DeleteOnExit",
            json!(new.delete_on_exit),
            json!(old.delete_on_exit),
        );
    }

    pub fn validate(&self) -> Vec<Problem> {
        let mut problems = Vec::new();
        let mut add = |field, blocking, text: &str| {
            problems.push(Problem {
                field,
                blocking,
                text: text.into(),
            })
        };

        if let Some(text) = folder_fault(&self.output_folder, false) {
            add(Field::Output, true, text);
        }
        if let Some(text) = folder_fault(&self.temp_folder, true) {
            add(Field::Temp, true, text);
        }
        if !self.temp_folder.is_empty() {
            add(Field::Temp, false, TEMP_WARNING);
        }

        match &self.protection {
            Protection::Password(password) if password.expose().is_empty() => {
                add(Field::Protection, true, "Enter a password for the zip.");
            }
            Protection::Certificate(pem) if has_private_key(pem) => add(
                Field::Protection,
                true,
                "This file also contains a private key. Choose a file that holds only the \
                 certificate.",
            ),
            Protection::Certificate(pem) if certificate_blocks(pem).is_empty() => {
                add(
                    Field::Protection,
                    true,
                    "Choose a certificate file in PEM format. It starts with \
                     \"-----BEGIN CERTIFICATE-----\" and ends with \
                     \"-----END CERTIFICATE-----\".",
                );
            }
            Protection::Unsupported(scheme) => add(
                Field::Protection,
                true,
                &format!(
                    "The zip protection \"{scheme}\" is not supported. Choose None, Password \
                     or Certificate."
                ),
            ),
            _ => {}
        }

        if let Some(triage) = &self.triage {
            if triage.drives.is_empty() {
                add(
                    Field::Drives,
                    true,
                    "Add at least one drive to collect from.",
                );
            }
            if triage.targets.is_empty() && self.high_level_targets().is_empty() {
                add(
                    Field::Artifacts,
                    true,
                    "Choose at least one KAPE target, or remove Windows.Triage.Targets.",
                );
            }
        }
        if self.triage.is_none()
            && self.extra_paths.is_empty()
            && self.artifacts.iter().all(|a| a == TRIAGE || a == EXTRA)
        {
            add(
                Field::Artifacts,
                true,
                "Nothing would be collected. Choose an artifact or add an extra path.",
            );
        }

        for (i, path) in self.extra_paths.iter().enumerate() {
            let field = Field::ExtraPath(i);
            if let Some(text) = extra_path_fault(path) {
                add(field, true, text);
                continue;
            }
            let parts: Vec<&str> = path.split(is_separator).collect();
            if parts.iter().any(|part| is_short_name(part)) {
                add(
                    field,
                    false,
                    "This looks like an 8.3 short name (such as USERNA~1). The search ignores \
                     short names and would collect nothing. Use the full name.",
                );
            }
            if parts.last().is_some_and(|last| is_bare(last)) {
                add(
                    field,
                    false,
                    r"If this is a folder, end it with \ to collect its contents.",
                );
            }
        }

        let limits = &self.limits;
        if limits.filename_template.is_empty() {
            add(Field::Limits, true, "Enter a name for the output file.");
        }
        if limits.level > 9 {
            add(
                Field::Limits,
                true,
                "Set the compression level from 0 to 9.",
            );
        }
        if !matches!(limits.format.as_str(), "csv" | "jsonl") {
            add(
                Field::Limits,
                false,
                "The output format is not csv or jsonl. It is kept as it is.",
            );
        }
        problems
    }

    /// Turns IIS log collection on or off, adding triage if turning it on needs it and removing
    /// it if turning it off leaves it with no targets.
    pub fn set_iis(&mut self, on: bool, _cat: &Catalog) {
        if on {
            if !self.artifacts.iter().any(|a| a == TRIAGE) {
                self.artifacts.push(TRIAGE.into());
            }
            let triage = self.triage.get_or_insert_with(|| Triage {
                targets: Vec::new(),
                drives: vec!["C:".into()],
                policy: FilePolicy::AllFiles,
                slow_searches: true,
            });
            if !triage.targets.iter().any(|t| t == IIS) {
                triage.targets.push(IIS.into());
            }
            return;
        }
        let Some(triage) = &mut self.triage else {
            return;
        };
        triage.targets.retain(|t| t != IIS);
        let no_targets = triage.targets.is_empty();
        let mut high = self.high_level_targets();
        if high.iter().any(|t| t == IIS) {
            high.retain(|t| t != IIS);
            if let Some(args) = self.args.get_mut(TRIAGE) {
                args.insert(HIGH_LEVEL.into(), list_text(&high));
            }
        }
        if no_targets && high.is_empty() {
            self.triage = None;
            self.artifacts.retain(|a| a != TRIAGE);
        }
    }

    pub fn iis(&self) -> IisState {
        let Some(triage) = &self.triage else {
            return IisState::Off;
        };
        let high = self.high_level_targets();
        let selected = |name: &str| triage.targets.iter().chain(&high).any(|t| t == name);
        match IIS_INCLUDERS.into_iter().find(|name| selected(name)) {
            Some(name) => IisState::IncludedBy(name),
            None if selected(IIS) => IisState::On,
            None => IisState::Off,
        }
    }

    fn high_level_targets(&self) -> Vec<String> {
        self.args
            .get(TRIAGE)
            .and_then(|args| args.get(HIGH_LEVEL))
            .map(|list| string_list(list))
            .unwrap_or_default()
    }
}

/// `E`, `E:` or `E:\` as `E:`; anything else is not a drive.
pub fn normalise_drive(s: &str) -> Option<String> {
    let mut chars = s.chars();
    let letter = chars.next().filter(char::is_ascii_alphabetic)?;
    matches!(chars.as_str(), "" | ":" | ":\\" | ":/")
        .then(|| format!("{}:", letter.to_ascii_uppercase()))
}

/// A path ending in a separator means everything under that folder.
pub fn normalise_extra_path(s: &str) -> String {
    if s.ends_with(is_separator) {
        format!("{s}**")
    } else {
        s.into()
    }
}

/// What the user changed, in the order the screen shows it.
pub fn changes(before: &Settings, after: &Settings) -> Vec<Change> {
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
        let was = before.args.get(artifact).unwrap_or(&empty);
        let now = after.args.get(artifact).unwrap_or(&empty);
        let names: BTreeSet<&String> = was.keys().chain(now.keys()).collect();
        for name in names {
            let (old, new) = (was.get(name), now.get(name));
            if old == new {
                continue;
            }
            let detail = if is_secret(artifact, name) {
                let value = |v: Option<&String>| v.map_or("", String::as_str).to_owned();
                match secret_change(&value(old), &value(new)) {
                    Some(what) => what.into(),
                    None => continue,
                }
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
    out
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// What happened to a secret, where empty means there is none.
fn secret_change(before: &str, after: &str) -> Option<&'static str> {
    match (before.is_empty(), after.is_empty()) {
        _ if before == after => None,
        (true, _) => Some("set"),
        (_, true) => Some("removed"),
        _ => Some("changed"),
    }
}

/// Whether an argument's value must be kept out of summaries. The arguments of an artifact the
/// catalog does not know are all treated so, since their types cannot be seen from here.
fn is_secret(artifact: &str, name: &str) -> bool {
    const NAMES: [&str; 9] = [
        "password",
        "passwd",
        "secret",
        "token",
        "credential",
        "apikey",
        "api_key",
        "accesskey",
        "privatekey",
    ];
    let lower = name.to_ascii_lowercase();
    if NAMES.iter().any(|n| lower.contains(n)) {
        return true;
    }
    Catalog::builtin().resolve(artifact).is_none_or(|def| {
        def.params
            .iter()
            .any(|p| p.name == name && p.kind == "redacted")
    })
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

/// Any kind of PEM private key: plain, RSA, EC or encrypted.
fn has_private_key(pem: &str) -> bool {
    pem.contains("PRIVATE KEY")
}

/// The complete `CERTIFICATE` blocks in `pem` that hold no private key, and nothing else.
fn certificate_blocks(pem: &str) -> String {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    pem.split_inclusive(END)
        .filter(|part| part.ends_with(END))
        .filter_map(|part| part.rfind(BEGIN).map(|at| &part[at..]))
        .filter(|block| !has_private_key(block))
        .map(|block| format!("{block}\n"))
        .collect()
}

/// Arguments that are absent take the default of the embedded definition, or the shipped one.
fn read_triage(c: &CollectorConfig, cat: &Catalog, args: Option<&Value>) -> Triage {
    let value = |name: &str| {
        if let Some(value) = args.and_then(|a| a.get(name)) {
            return text(Some(value));
        }
        let definition = c.definition(TRIAGE).unwrap_or(cat.triage());
        let parameters = definition.get("parameters").and_then(Value::as_array);
        let parameter = parameters
            .into_iter()
            .flatten()
            .find(|p| p.get("name").and_then(Value::as_str) == Some(name));
        text(parameter.and_then(|p| p.get("default")))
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

/// Velociraptor's spellings of a true `bool` parameter.
fn truthy(value: &str) -> bool {
    ["y", "yes", "true", "ok"]
        .iter()
        .any(|t| value.eq_ignore_ascii_case(t))
}

fn text(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// A JSON list of strings; anything else is empty.
fn string_list(json: &str) -> Vec<String> {
    serde_json::from_str(json).unwrap_or_default()
}

fn list_text(items: &[String]) -> String {
    json!(items).to_string()
}

fn object_entry<'a>(map: &'a mut Map<String, Value>, key: &str) -> &'a mut Map<String, Value> {
    let value = map.entry(key).or_insert(Value::Null);
    if !value.is_object() {
        *value = Value::Object(Map::new());
    }
    value.as_object_mut().expect("just made an object")
}

fn is_separator(c: char) -> bool {
    c == '\\' || c == '/'
}

/// `X:\...` or `\\server\share...`.
fn is_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    if let [drive, b':', b'\\' | b'/', ..] = bytes {
        return drive.is_ascii_alphabetic();
    }
    let Some(unc) = path
        .strip_prefix(is_separator)
        .and_then(|p| p.strip_prefix(is_separator))
    else {
        return false;
    };
    let mut parts = unc.split(is_separator);
    parts.next().is_some_and(|server| !server.is_empty())
        && parts.next().is_some_and(|share| !share.is_empty())
}

fn has_forbidden_chars(path: &str) -> bool {
    path.chars()
        .any(|c| matches!(c, '"' | '<' | '>' | '|') || c.is_control())
}

/// The length of a `%NAME%` reference at the start of `path`.
fn variable_at_start(path: &str) -> Option<usize> {
    let end = path.strip_prefix('%')?.find(['%', '\\', '/'])?;
    (end > 0 && path.as_bytes()[end + 1] == b'%').then_some(end + 2)
}

fn has_variable(path: &str) -> bool {
    path.match_indices('%')
        .any(|(at, _)| variable_at_start(&path[at..]).is_some())
}

/// Why an output or temp folder cannot be used; empty means the default and is fine.
fn folder_fault(path: &str, allows_variables: bool) -> Option<&'static str> {
    if path.is_empty() {
        None
    } else if has_forbidden_chars(path) || path.contains(['*', '?']) {
        Some("Remove the characters \" < > | * ? and any line breaks or tabs from the folder.")
    } else if !allows_variables && has_variable(path) {
        Some("Variables such as %TEMP% are not expanded here. Type the full folder path.")
    } else if is_absolute(path) || (allows_variables && variable_at_start(path).is_some()) {
        None
    } else {
        Some(r"Enter a full path, such as D:\Folder or \\server\share\folder.")
    }
}

fn extra_path_fault(path: &str) -> Option<&'static str> {
    if path.is_empty() {
        Some("Enter a path, or remove this entry.")
    } else if has_forbidden_chars(path) {
        Some("Remove the characters \" < > | and any line breaks or tabs from the path.")
    } else if has_variable(path) {
        Some("Variables such as %USERPROFILE% are not expanded here. Type the full path.")
    } else if !is_absolute(path) {
        Some(r"Enter a full path, such as D:\Folder\file.txt or \\server\share\*.log.")
    } else {
        None
    }
}

/// Like `USERNA~1` or `LONGFI~1.TXT`.
fn is_short_name(part: &str) -> bool {
    let (base, extension) = part.split_once('.').unwrap_or((part, ""));
    base.chars().count() <= 8
        && extension.chars().count() <= 3
        && base.rsplit_once('~').is_some_and(|(stem, number)| {
            !stem.is_empty() && !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
        })
}

/// A last component that could as well name a folder: no wildcard and no extension.
fn is_bare(last: &str) -> bool {
    !last.is_empty() && !last.contains(['*', '?', '.'])
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use serde_json::{Value, json};

    use super::*;
    use crate::config::semantically_equal;
    use crate::test_support::sample;

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

    fn cat() -> &'static Catalog {
        Catalog::builtin()
    }

    /// The sample as an upgrade would leave it: triage in place of KapeFiles.
    fn upgraded() -> CollectorConfig {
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

    fn read(c: &CollectorConfig) -> Settings {
        Settings::read(c, cat())
    }

    /// Edits the upgraded fixture's settings and applies them to it.
    fn edit(change: impl FnOnce(&mut Settings)) -> CollectorConfig {
        let mut c = upgraded();
        let mut s = read(&c);
        change(&mut s);
        s.apply(&mut c, cat());
        c
    }

    fn settings(change: impl FnOnce(&mut Settings)) -> Settings {
        let mut s = read(&upgraded());
        change(&mut s);
        s
    }

    fn encryption_args(c: &CollectorConfig) -> Value {
        serde_json::from_str(c.param("encryption_args").unwrap().as_str().unwrap()).unwrap()
    }

    fn triage_arg(c: &CollectorConfig, name: &str) -> String {
        c.artifact_args()[TRIAGE][name].as_str().unwrap().to_owned()
    }

    /// The problems found after `change`, as (blocking, text), for one field.
    fn problems(field: Field, change: impl FnOnce(&mut Settings)) -> Vec<(bool, String)> {
        settings(change)
            .validate()
            .into_iter()
            .filter(|p| p.field == field)
            .map(|p| (p.blocking, p.text))
            .collect()
    }

    fn blocks(field: Field, change: impl FnOnce(&mut Settings)) -> bool {
        problems(field, change).iter().any(|p| p.0)
    }

    fn details(before: &Settings, after: &Settings) -> Vec<(String, String)> {
        changes(before, after)
            .into_iter()
            .map(|c| (c.label, c.detail))
            .collect()
    }

    fn arg(s: &mut Settings, artifact: &str, name: &str, value: &str) {
        s.args
            .entry(artifact.into())
            .or_default()
            .insert(name.into(), value.into());
    }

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
        assert!(s.validate().is_empty(), "{:?}", s.validate());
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
                level: 5,
                concurrency: 2,
                cpu_limit: 50,
                progress_timeout: 60,
                timeout: 3600,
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
    fn absent_triage_arguments_read_as_the_definitions_defaults() {
        let mut c = upgraded();
        c.set_artifact_args(&serde_json::Map::new());
        let triage = read(&c).triage.unwrap();
        assert_eq!(triage.drives, ["C:"]);
        assert_eq!(triage.policy, FilePolicy::ExcludeSigned);
        assert!(!triage.slow_searches && triage.targets.is_empty());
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
        assert_eq!(c.artifact_args()[TRIAGE], json!({"MaxFileSize": "10"}));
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
    fn drive_forms() {
        for s in ["e", "E", "E:", "e:\\"] {
            assert_eq!(normalise_drive(s).as_deref(), Some("E:"), "{s}");
        }
        for s in ["", "EE", "1:", "\\\\srv\\c$", ":", "E:\\x", "\u{e9}:"] {
            assert_eq!(normalise_drive(s), None, "{s}");
        }
    }

    #[test]
    fn iis_states() {
        assert_eq!(settings(|_| {}).iis(), IisState::Off);
        assert_eq!(settings(|s| s.set_iis(true, cat())).iis(), IisState::On);
        for name in ["ServerTriage", "WebServers"] {
            let listed = settings(|s| s.triage.as_mut().unwrap().targets.push(name.into()));
            assert_eq!(listed.iis(), IisState::IncludedBy(name));
            let high = settings(|s| arg(s, TRIAGE, "HighLevelTargets", &json!([name]).to_string()));
            assert_eq!(high.iis(), IisState::IncludedBy(name));
        }
        for name in ["_BasicCollection", "_KapeTriage", "_Live", "_SANS_Triage"] {
            let high = settings(|s| arg(s, TRIAGE, "HighLevelTargets", &json!([name]).to_string()));
            assert_eq!(high.iis(), IisState::Off, "{name}");
        }

        let mut s = settings(|s| {
            s.triage = None;
            s.artifacts.retain(|a| a != TRIAGE);
        });
        assert_eq!(s.iis(), IisState::Off);
        s.set_iis(false, cat());
        assert!(s.triage.is_none());
        s.set_iis(true, cat());
        s.set_iis(true, cat());
        assert_eq!(
            s.triage,
            Some(Triage {
                targets: vec!["IISLogFiles".into()],
                drives: vec!["C:".into()],
                policy: FilePolicy::AllFiles,
                slow_searches: true,
            })
        );
        assert_eq!(s.artifacts.iter().filter(|a| *a == TRIAGE).count(), 1);

        arg(&mut s, TRIAGE, "HighLevelTargets", r#"["IISLogFiles"]"#);
        s.set_iis(false, cat());
        assert_eq!(s.iis(), IisState::Off);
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

    /// Only base64 text from the shipped triage definition is decoded here.
    fn unbase64(text: &str) -> Vec<u8> {
        let (mut bits, mut have, mut out) = (0u32, 0, Vec::new());
        for c in text
            .bytes()
            .filter(|&c| c != b'=' && !c.is_ascii_whitespace())
        {
            let value = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                _ => 63,
            };
            bits = (bits << 6) | u32::from(value);
            have += 6;
            if have >= 8 {
                have -= 8;
                out.push((bits >> have) as u8);
            }
        }
        out
    }

    #[test]
    fn iis_includers_match_the_shipped_targets() {
        let export = cat().triage()["export"].as_str().unwrap();
        let start = "LET GlobTable <= gunzip(string=base64decode(string=\"";
        let encoded = export.split_once(start).unwrap().1;
        let encoded = encoded.split_once('"').unwrap().0;
        let mut text = String::new();
        flate2::read::GzDecoder::new(&unbase64(encoded)[..])
            .read_to_string(&mut text)
            .unwrap();

        // Target -> (glob, referenced target).
        let mut table = BTreeMap::<String, Vec<(String, String)>>::new();
        let mut reader = csv::ReaderBuilder::new()
            .trim(csv::Trim::All)
            .from_reader(text.trim().as_bytes());
        for row in reader.records() {
            let row = row.unwrap();
            table
                .entry(row[0].into())
                .or_default()
                .push((row[2].into(), row[3].into()));
        }
        fn globs(
            table: &BTreeMap<String, Vec<(String, String)>>,
            target: &str,
            seen: &mut Vec<String>,
        ) -> std::collections::BTreeSet<String> {
            let mut all = std::collections::BTreeSet::new();
            if seen.iter().any(|s| s == target) {
                return all;
            }
            seen.push(target.into());
            for (glob, reference) in table.get(target).into_iter().flatten() {
                if reference.is_empty() {
                    all.insert(glob.clone());
                } else {
                    all.extend(globs(table, reference, seen));
                }
            }
            all
        }
        let iis = globs(&table, "IISLogFiles", &mut Vec::new());
        assert!(!iis.is_empty());
        let includers: Vec<&str> = table
            .keys()
            .filter(|t| *t != "IISLogFiles")
            .filter(|t| iis.is_subset(&globs(&table, t, &mut Vec::new())))
            .map(String::as_str)
            .collect();
        assert_eq!(includers, IIS_INCLUDERS);
    }

    #[test]
    fn extra_paths_add_and_remove_artifact() {
        let mut c = upgraded();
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

    #[test]
    fn folder_forms() {
        assert_eq!(normalise_extra_path(r"D:\Shares\"), r"D:\Shares\**");
        assert_eq!(normalise_extra_path("D:/Shares/"), "D:/Shares/**");
        assert_eq!(normalise_extra_path(r"D:\a\*.log"), r"D:\a\*.log");
        let c = edit(|s| s.extra_paths = vec![r"D:\Shares\".into()]);
        assert_eq!(read(&c).extra_paths, [r"D:\Shares\**"]);
    }

    fn path_problems(path: &str) -> Vec<(bool, String)> {
        problems(Field::ExtraPath(0), |s| s.extra_paths = vec![path.into()])
    }

    #[test]
    fn bare_folder_warns() {
        let found = path_problems(r"D:\Shares\Finance");
        assert_eq!(
            found,
            [(
                false,
                r"If this is a folder, end it with \ to collect its contents.".to_owned()
            )]
        );
        for path in [
            r"D:\a.txt",
            r"D:\Shares\**",
            r"D:\Sh*",
            r"D:\Shares\",
            r"\\srv\share\a.log",
        ] {
            assert!(path_problems(path).is_empty(), "{path}");
        }
    }

    #[test]
    fn extra_path_rules() {
        for path in [
            "",
            "Shares\\a.txt",
            "D:a.txt",
            r"\a.txt",
            r"\\srv",
            r"D:\a|b.txt",
            r"D:\a<b.txt",
            r"D:\a>b.txt",
            "D:\\a\"b.txt",
            "D:\\a\nb.txt",
            r"%USERPROFILE%\a.txt",
            r"C:\Users\%USERNAME%\a.txt",
        ] {
            let found = path_problems(path);
            assert!(found.iter().any(|p| p.0), "{path}: {found:?}");
        }
        for path in [
            "D:/a/b.txt",
            r"\\srv\share\*.log",
            r"D:\100%\a.txt",
            r"D:\a?.txt",
        ] {
            assert!(path_problems(path).is_empty(), "{path}");
        }
        for path in [
            r"C:\Users\USERNA~1\a.txt",
            r"C:\PROGRA~2\**",
            r"D:\LONGFI~1.TXT",
        ] {
            let found = path_problems(path);
            assert!(
                matches!(&found[..], [(false, text)] if text.contains("short name")),
                "{path}: {found:?}"
            );
        }
        assert!(path_problems(r"D:\backup~old\a.txt").is_empty());
        let second = problems(Field::ExtraPath(1), |s| {
            s.extra_paths = vec![r"D:\a.txt".into(), "bad".into()];
        });
        assert_eq!(second.len(), 1);
    }

    #[test]
    fn output_folder_rules() {
        let output = |v: &str| blocks(Field::Output, |s| s.output_folder = v.into());
        for bad in [
            r"%TEMP%\x",
            r"D:\%USERNAME%",
            "Out",
            r"D:\a*",
            r"D:\a?",
            r"D:\a|",
            "D:\\a\t",
        ] {
            assert!(output(bad), "{bad}");
        }
        for good in ["", r"D:\Out", r"\\srv\share\out", "E:/x"] {
            assert!(!output(good), "{good}");
        }
    }

    #[test]
    fn temp_folder_rules() {
        let temp = |v: &str| problems(Field::Temp, |s| s.temp_folder = v.into());
        let warning = "This folder must already exist on the target, on an NTFS drive, with \
                       free space for the target's RAM. Otherwise Velociraptor uses the system \
                       temp folder.";
        for good in [
            r"%SystemDrive%\T",
            r"E:\T",
            r"D:\%COMPUTERNAME%\T",
            "%TEMP%",
        ] {
            assert_eq!(temp(good), [(false, warning.to_owned())], "{good}");
        }
        for bad in ["Temp", r"\Temp", r"%%\T", r"E:\a*", r"E:\a?", r"E:\a<"] {
            let found = temp(bad);
            assert!(found.iter().any(|p| p.0), "{bad}");
            assert!(found.contains(&(false, warning.to_owned())), "{bad}");
        }
        assert!(temp("").is_empty());
    }

    #[test]
    fn protection_rules() {
        for protection in [
            Protection::Password(Secret::default()),
            Protection::Certificate("not a certificate".into()),
            Protection::Unsupported("PGP".into()),
        ] {
            assert!(
                blocks(Field::Protection, |s| s.protection = protection.clone()),
                "{protection:?}"
            );
        }
        for protection in [
            Protection::None,
            Protection::Password("x".into()),
            Protection::Certificate(PEM.into()),
        ] {
            assert!(!blocks(Field::Protection, |s| s.protection = protection));
        }
    }

    #[test]
    fn no_artifacts_blocks() {
        let none = |s: &mut Settings| {
            s.artifacts.clear();
            s.triage = None;
        };
        assert!(blocks(Field::Artifacts, none));
        assert!(!blocks(Field::Artifacts, |s| {
            none(s);
            s.extra_paths = vec![r"D:\a.txt".into()];
        }));
    }

    #[test]
    fn triage_needs_drives_and_targets() {
        assert!(blocks(Field::Drives, |s| s
            .triage
            .as_mut()
            .unwrap()
            .drives
            .clear()));
        let no_targets = |s: &mut Settings| s.triage.as_mut().unwrap().targets.clear();
        assert!(blocks(Field::Artifacts, no_targets));
        assert!(!blocks(Field::Artifacts, |s| {
            no_targets(s);
            arg(s, TRIAGE, "HighLevelTargets", r#"["_SANS_Triage"]"#);
        }));
    }

    #[test]
    fn limit_rules() {
        assert!(blocks(Field::Limits, |s| s
            .limits
            .filename_template
            .clear()));
        assert!(blocks(Field::Limits, |s| s.limits.level = 10));
        assert!(!blocks(Field::Limits, |s| s.limits.level = 9));
        let odd = problems(Field::Limits, |s| s.limits.format = "xml".into());
        assert!(matches!(&odd[..], [(false, _)]), "{odd:?}");
        let c = {
            let mut c = upgraded();
            c.set_param("Format", json!("xml"));
            let s = read(&c);
            s.apply(&mut c, cat());
            c
        };
        assert_eq!(c.param_text("Format"), "xml");
    }

    fn private_key(kind: &str) -> String {
        format!("-----BEGIN {kind}-----\nKEYBODY\n-----END {kind}-----\n")
    }

    const KEY_KINDS: [&str; 4] = [
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
    ];

    #[test]
    fn a_private_key_beside_the_certificate_blocks() {
        for kind in KEY_KINDS {
            let key = private_key(kind);
            for pem in [format!("{PEM}{key}"), format!("{key}{PEM}"), key.clone()] {
                let found = problems(Field::Protection, |s| {
                    s.protection = Protection::Certificate(pem);
                });
                assert_eq!(
                    found,
                    [(
                        true,
                        "This file also contains a private key. Choose a file that holds only \
                         the certificate."
                            .to_owned()
                    )],
                    "{kind}"
                );
            }
        }
    }

    #[test]
    fn an_unfinished_certificate_blocks() {
        for pem in [
            "-----BEGIN CERTIFICATE-----\nMIIB\n",
            "-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n",
        ] {
            assert!(blocks(Field::Protection, |s| {
                s.protection = Protection::Certificate(pem.into());
            }));
        }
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
    fn protection_debug_shows_no_contents() {
        let certificate = Protection::Certificate("CERTBODY".into());
        assert_eq!(format!("{certificate:?}"), "Certificate");
        let password = Protection::Password("hunter2".into());
        assert_eq!(format!("{password:?}"), "Password");
        assert_eq!(format!("{:?}", Protection::None), "None");
        let other = Protection::Unsupported("PGP".into());
        assert_eq!(format!("{other:?}"), r#"Unsupported("PGP")"#);
    }

    #[test]
    fn iis_on_then_off_without_triage_changes_nothing() {
        let original = settings(|s| {
            s.triage = None;
            s.artifacts.retain(|a| a != TRIAGE);
        });
        let mut s = original.clone();
        s.set_iis(true, cat());
        s.set_iis(false, cat());
        assert_eq!(s, original);
    }

    #[test]
    fn iis_off_keeps_triage_with_other_targets() {
        let original = settings(|s| s.triage.as_mut().unwrap().policy = FilePolicy::HashOnly);
        let mut s = original.clone();
        s.set_iis(true, cat());
        s.set_iis(false, cat());
        assert_eq!(s, original);

        // Only a high-level target is left.
        let mut s = settings(|s| {
            s.triage.as_mut().unwrap().targets = vec!["IISLogFiles".into()];
            arg(s, TRIAGE, "HighLevelTargets", r#"["_SANS_Triage"]"#);
        });
        s.set_iis(false, cat());
        assert!(s.triage.is_some_and(|t| t.targets.is_empty()));
    }

    #[test]
    fn iis_off_removes_triage_that_collects_nothing_else() {
        let mut s = settings(|s| s.triage.as_mut().unwrap().targets = vec!["IISLogFiles".into()]);
        s.set_iis(false, cat());
        assert!(s.triage.is_none());
        assert!(!s.artifacts.iter().any(|a| a == TRIAGE));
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
        });
        assert_eq!(Secret::from("hunter2").expose(), "hunter2");
        let mut shown = format!("{after:?} {:?}", after.validate());
        for (from, to) in [(&before, &after), (&after, &before), (&after, &after)] {
            for change in changes(from, to) {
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
        assert!(changes(&before, &before).is_empty());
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
}
