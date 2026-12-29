//! What the sections below the quick settings show, and every way they change it.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use velorepack_core::catalog::{Catalog, ParamDef, TRIAGE};
use velorepack_core::settings::{
    FilePolicy, Limit, Limits, Listed, Triage, definition, has_own_control, listed, param_fault,
};

use super::{AppState, Doc, RemovedTriage};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Section {
    Artifacts,
    Kape,
    Behaviour,
    Limits,
    Upload,
}

/// The limits that are whole numbers.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Number {
    Level,
    Concurrency,
    CpuLimit,
    ProgressTimeout,
    Timeout,
}

impl Number {
    pub const ALL: [Self; 5] = [
        Self::Level,
        Self::Concurrency,
        Self::CpuLimit,
        Self::ProgressTimeout,
        Self::Timeout,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Level => "Compression level",
            Self::Concurrency => "Concurrency",
            Self::CpuLimit => "CPU limit",
            Self::ProgressTimeout => "Progress timeout",
            Self::Timeout => "Overall timeout",
        }
    }

    pub fn of(self, limits: &Limits) -> &Limit {
        match self {
            Self::Level => &limits.level,
            Self::Concurrency => &limits.concurrency,
            Self::CpuLimit => &limits.cpu_limit,
            Self::ProgressTimeout => &limits.progress_timeout,
            Self::Timeout => &limits.timeout,
        }
    }

    fn set(self, limits: &mut Limits, value: Limit) {
        *match self {
            Self::Level => &mut limits.level,
            Self::Concurrency => &mut limits.concurrency,
            Self::CpuLimit => &mut limits.cpu_limit,
            Self::ProgressTimeout => &mut limits.progress_timeout,
            Self::Timeout => &mut limits.timeout,
        } = value;
    }
}

/// The limits that are on or off.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Switch {
    DeleteOnExit,
    RequireAdmin,
    Verbose,
    Prompt,
}

impl Switch {
    pub const ALL: [Self; 4] = [
        Self::DeleteOnExit,
        Self::RequireAdmin,
        Self::Verbose,
        Self::Prompt,
    ];

    pub fn of(self, limits: &Limits) -> bool {
        match self {
            Self::DeleteOnExit => limits.delete_on_exit,
            Self::RequireAdmin => limits.require_admin,
            Self::Verbose => limits.verbose,
            Self::Prompt => limits.prompt,
        }
    }

    fn set(self, limits: &mut Limits, on: bool) {
        *match self {
            Self::DeleteOnExit => &mut limits.delete_on_exit,
            Self::RequireAdmin => &mut limits.require_admin,
            Self::Verbose => &mut limits.verbose,
            Self::Prompt => &mut limits.prompt,
        } = on;
    }
}

/// A parameter of a collected artifact whose value does not suit it. The value is not in here,
/// because it can be a credential.
#[derive(Clone, PartialEq, Debug)]
pub struct ParamProblem {
    pub artifact: String,
    pub param: String,
    /// Whether the user typed it. What the opened collector came with never prevents saving.
    pub blocking: bool,
    pub text: &'static str,
}

/// What the sections show besides the settings themselves.
#[derive(Default)]
pub struct Detail {
    /// In the order of when the collector was opened, so that ticking one moves nothing.
    pub artifacts: Vec<Rc<Listed>>,
    pub targets: Vec<String>,
    open: Vec<Section>,
    /// The artifacts whose parameters are shown while they are ticked.
    expanded: BTreeSet<String>,
    artifact_search: String,
    target_search: String,
    /// What was typed for a number and is not one.
    numbers: BTreeMap<Number, String>,
}

impl Detail {
    pub(super) fn new(doc: &Doc) -> Self {
        let (config, cat) = (&doc.opened.config, Catalog::builtin());
        let artifacts = listed(&doc.before, config, cat);

        // The chosen ones first, with those that the definition lacks among them.
        let chosen = doc.before.triage.as_ref().map(|t| t.targets.clone());
        let chosen = chosen.unwrap_or_default();
        let known = definition(TRIAGE, config, cat).unwrap_or_default().params;
        let known = known.into_iter().find(|p| p.name == "Targets");
        let mut targets = known.map_or_else(Vec::new, |p| p.choices);
        targets.extend(chosen.iter().cloned());
        targets.sort_by_cached_key(|t| (!chosen.contains(t), t.to_lowercase(), t.clone()));
        targets.dedup();

        Self {
            artifacts: artifacts.into_iter().map(Rc::new).collect(),
            targets,
            ..Default::default()
        }
    }

    pub fn is_open(&self, section: Section) -> bool {
        self.open.contains(&section)
    }

    pub fn is_expanded(&self, artifact: &str) -> bool {
        self.expanded.contains(artifact)
    }

    /// What is typed for a number, if it is not one.
    pub fn number_typed(&self, number: Number) -> Option<&str> {
        self.numbers.get(&number).map(String::as_str)
    }

    /// Whether something typed for a number is not one.
    pub(super) fn has_number_fault(&self) -> bool {
        !self.numbers.is_empty()
    }

    /// The artifacts that the search finds, as indices.
    pub fn found_artifacts(&self) -> Vec<usize> {
        let texts = self.artifacts.iter().map(|a| {
            let description = a.def.as_ref().map_or("", |def| &def.description);
            format!("{} {}", a.name, first_paragraph(description))
        });
        found(texts, &self.artifact_search)
    }

    /// The targets that the search finds, as indices.
    pub fn found_targets(&self) -> Vec<usize> {
        found(self.targets.iter().cloned(), &self.target_search)
    }

    fn find(&self, artifact: &str) -> Option<Rc<Listed>> {
        self.artifacts.iter().find(|a| a.name == artifact).cloned()
    }

    fn param(&self, artifact: &str, name: &str) -> Option<ParamDef> {
        let listed = self.find(artifact)?;
        let params = &listed.def.as_ref()?.params;
        params.iter().find(|p| p.name == name).cloned()
    }
}

/// The part of an artifact's description that the list shows: the first paragraph, on one line.
pub fn first_paragraph(description: &str) -> String {
    let lines = description.trim_start().lines().map(str::trim);
    let lines = lines.take_while(|line| !line.is_empty());
    lines.collect::<Vec<_>>().join(" ")
}

/// The indices of the texts that hold every word of `search`.
fn found(texts: impl Iterator<Item = String>, search: &str) -> Vec<usize> {
    let search = search.to_lowercase();
    let words: Vec<&str> = search.split_whitespace().collect();
    texts
        .enumerate()
        .filter(|(_, text)| {
            let text = text.to_lowercase();
            words.iter().all(|word| text.contains(word))
        })
        .map(|(i, _)| i)
        .collect()
}

/// Looking around, which is also possible in a collector that can only be viewed.
impl AppState {
    pub fn toggle_section(&mut self, section: Section) {
        if self.detail.is_open(section) {
            self.detail.open.retain(|s| *s != section);
        } else {
            self.detail.open.push(section);
        }
    }

    pub fn search_artifacts(&mut self, text: String) {
        self.detail.artifact_search = text;
    }

    pub fn search_targets(&mut self, text: String) {
        self.detail.target_search = text;
    }

    /// Shows or hides the parameters of a ticked artifact.
    pub fn toggle_params(&mut self, artifact: &str) {
        if !self.detail.expanded.remove(artifact) {
            self.detail.expanded.insert(artifact.into());
        }
    }

    pub fn collects(&self, artifact: &str) -> bool {
        let doc = self.doc.as_ref();
        doc.is_some_and(|doc| doc.now.collects(artifact))
    }

    /// The parameters of collected artifacts whose values don't suit them.
    pub fn param_problems(&self) -> Vec<ParamProblem> {
        let Some(doc) = &self.doc else {
            return Vec::new();
        };
        let mut problems = Vec::new();
        for artifact in &self.detail.artifacts {
            let name = &artifact.name;
            let (true, Some(def)) = (doc.now.collects(name), &artifact.def) else {
                continue;
            };
            for param in &def.params {
                let value = doc.now.param_value(name, param);
                if has_own_control(name, &param.name) {
                    continue;
                }
                if let Some(text) = param_fault(param, value) {
                    problems.push(ParamProblem {
                        artifact: name.clone(),
                        param: param.name.clone(),
                        blocking: value != doc.before.param_value(name, param),
                        text,
                    });
                }
            }
        }
        problems
    }
}

impl AppState {
    /// Ticks or clears an artifact and shows the parameters of one that was just ticked. What was
    /// set for a cleared one is kept for ticking it again.
    pub fn set_artifact(&mut self, name: &str, on: bool) {
        let Some(listed) = self.detail.find(name) else {
            return;
        };
        let needs_tools = listed.def.as_ref().is_some_and(|d| !d.tools.is_empty());
        if self.view_only() || needs_tools || self.collects(name) == on {
            return;
        }
        if name == TRIAGE {
            let removed = self.quick.removed_triage.take();
            let Some(now) = self.edit() else { return };
            if !on {
                let triage = RemovedTriage::of(now);
                now.triage = None;
                self.quick.removed_triage = triage;
            } else if let Some(removed) = removed {
                removed.restore(now);
            } else {
                now.triage = Some(Triage {
                    targets: Vec::new(),
                    drives: vec!["C:".into()],
                    policy: FilePolicy::AllFiles,
                    slow_searches: true,
                });
            }
            self.forget_triage_fields();
        }
        let Some(now) = self.edit() else { return };
        now.artifacts.retain(|a| a != name);
        if on {
            now.artifacts.push(name.into());
            self.detail.expanded.insert(name.into());
        }
        self.restore_artifact_order();
    }

    /// Puts the artifacts that the collector came with back in its order, before any others.
    pub(super) fn restore_artifact_order(&mut self) {
        if let Some(Doc { before, now, .. }) = self.edit_doc() {
            in_order_of(&mut now.artifacts, &before.artifacts);
        }
    }

    /// Takes over a parameter as typed, even if it doesn't suit its type.
    pub fn set_param(&mut self, artifact: &str, param: &str, value: &str) {
        let Some(param) = self.detail.param(artifact, param) else {
            return;
        };
        if let Some(Doc { before, now, .. }) = self.edit_doc() {
            now.set_param(before, artifact, &param, value);
        }
    }

    /// Gives a parameter the value the collector came with.
    pub fn reset_param(&mut self, artifact: &str, param: &str) {
        let Some(param) = self.detail.param(artifact, param) else {
            return;
        };
        if let Some(Doc { before, now, .. }) = self.edit_doc() {
            let value = before.param_value(artifact, &param);
            now.set_param(before, artifact, &param, value);
        }
    }

    pub fn set_choice(&mut self, artifact: &str, param: &str, choice: &str, on: bool) {
        let Some(param) = self.detail.param(artifact, param) else {
            return;
        };
        if let Some(Doc { before, now, .. }) = self.edit_doc() {
            now.set_choice(before, artifact, &param, choice, on);
        }
    }

    pub fn set_target(&mut self, target: &str, on: bool) {
        let Some(Doc { before, now, .. }) = self.edit_doc() else {
            return;
        };
        let Some(triage) = &mut now.triage else {
            return;
        };
        triage.targets.retain(|t| t != target);
        if on {
            triage.targets.push(target.into());
            let original = before.triage.as_ref().map_or(&[][..], |t| &t.targets);
            in_order_of(&mut triage.targets, original);
        }
    }

    pub fn set_policy(&mut self, policy: FilePolicy) {
        if let Some(triage) = self.edit().and_then(|now| now.triage.as_mut()) {
            triage.policy = policy;
        }
    }

    pub fn set_slow_searches(&mut self, on: bool) {
        if let Some(triage) = self.edit().and_then(|now| now.triage.as_mut()) {
            triage.slow_searches = on;
        }
    }

    /// Takes over a number, or keeps what was typed beside the last one if it is none. What the
    /// collector came with is taken in any case.
    pub fn set_number(&mut self, number: Number, text: &str) {
        let Some(Doc { before, now, .. }) = self.edit_doc() else {
            return;
        };
        let original = number.of(&before.limits);
        // `parse` would also take a plus sign.
        let digits = text.bytes().all(|b| b.is_ascii_digit());
        let value = if original.to_string() == text {
            Some(original.clone())
        } else {
            text.parse().ok().filter(|_| digits).map(Limit::Number)
        };
        match value {
            Some(value) => {
                number.set(&mut now.limits, value);
                self.detail.numbers.remove(&number);
            }
            None => {
                self.detail.numbers.insert(number, text.into());
            }
        }
    }

    pub fn set_switch(&mut self, switch: Switch, on: bool) {
        if let Some(now) = self.edit() {
            switch.set(&mut now.limits, on);
        }
    }

    pub fn set_filename_template(&mut self, template: String) {
        if let Some(now) = self.edit() {
            now.limits.filename_template = template;
        }
    }

    pub fn set_format(&mut self, format: String) {
        if let Some(now) = self.edit() {
            now.limits.format = format;
        }
    }
}

/// Moves the items that `original` has to the front, in its order. The others keep theirs.
fn in_order_of(items: &mut [String], original: &[String]) {
    items.sort_by_key(|item| {
        let place = original.iter().position(|o| o == item);
        place.unwrap_or(usize::MAX)
    });
}

#[cfg(test)]
mod tests {
    use velorepack_core::settings::Settings;

    use velorepack_core::settings::{IisState, Limit};
    use velorepack_core::test_support::{AMD64, fake_collector, sample};

    use super::super::tests::{app, now, opened};
    use super::*;

    const FINDER: &str = "Windows.Search.FileFinder";
    const PSLIST: &str = "Windows.System.Pslist";

    fn saved(app: &AppState) -> velorepack_core::config::CollectorConfig {
        let doc = app.doc.as_ref().unwrap();
        let mut config = doc.opened.config.clone();
        doc.now.apply(&mut config, Catalog::builtin());
        config
    }

    fn unchanged(app: &AppState) -> bool {
        !app.dirty() && saved(app) == app.doc.as_ref().unwrap().opened.config
    }

    #[test]
    fn ticking_an_artifact_off_and_on_is_no_change() {
        let mut app = app();
        assert!(app.collects(PSLIST) && !app.collects(FINDER));
        app.set_artifact(PSLIST, false);
        assert!(!app.collects(PSLIST) && app.dirty());
        app.set_artifact(PSLIST, true);
        assert!(unchanged(&app));
        app.set_artifact(FINDER, true);
        app.set_artifact(FINDER, true);
        assert_eq!(now(&app).artifacts.last().unwrap(), FINDER);
        assert_eq!(now(&app).artifacts.len(), 18);
        assert!(app.can_save());
        app.set_artifact(FINDER, false);
        assert!(unchanged(&app));
    }

    #[test]
    fn what_cannot_be_added_is_not() {
        let mut app = app();
        for name in ["Windows.Sysinternals.Autoruns", "No.Such.Artifact"] {
            app.set_artifact(name, true);
            assert!(!app.collects(name), "{name}");
        }
        assert!(unchanged(&app));
    }

    #[test]
    fn triage_off_and_on_loses_nothing() {
        let mut app = app();
        app.set_drive("E:", true);
        app.set_policy(FilePolicy::HashOnly);
        app.set_slow_searches(false);
        app.set_target("Chrome", true);
        app.set_param(TRIAGE, "MaxFileSize", "7");
        let before = now(&app).clone();
        app.set_artifact(TRIAGE, false);
        assert!(now(&app).triage.is_none() && !app.collects(TRIAGE));
        assert!(!now(&app).artifacts.iter().any(|a| a == TRIAGE));
        // Neither of these is possible without triage, and neither forgets it.
        app.set_iis(false);
        app.set_target("Chrome", false);
        app.set_artifact(TRIAGE, true);
        assert!(*now(&app) == before);
    }

    /// Edited triage with a high-level target, and how it was before clearing.
    fn edited_triage() -> (AppState, Settings) {
        let mut app = app();
        app.set_drive("E:", true);
        app.set_policy(FilePolicy::HashOnly);
        app.set_slow_searches(false);
        app.set_param(TRIAGE, "MaxFileSize", "7");
        app.set_choice(TRIAGE, "HighLevelTargets", "_Live", true);
        let before = now(&app).clone();
        assert_eq!(before.high_level_targets(), ["_Live"]);
        (app, before)
    }

    /// Whether triage collects the IIS logs alone, set up otherwise like `before`.
    fn only_iis(app: &AppState, before: &Settings) -> bool {
        let expected = Triage {
            targets: vec!["IISLogFiles".into()],
            ..before.triage.clone().unwrap()
        };
        let now = now(app);
        now.triage == Some(expected) && now.high_level_targets().is_empty()
    }

    #[test]
    fn iis_after_clearing_triage_collects_only_iis() {
        let (mut app, before) = edited_triage();
        app.set_artifact(TRIAGE, false);
        app.set_iis(true);
        assert!(only_iis(&app, &before));
        assert_eq!(now(&app).iis(), IisState::On);
        let read = Settings::read(&saved(&app), Catalog::builtin());
        assert_eq!(read.triage, now(&app).triage);
        assert!(read.high_level_targets().is_empty());

        // Turning it off again leaves triage cleared, with everything still remembered.
        app.set_iis(false);
        assert!(now(&app).triage.is_none());
        app.set_artifact(TRIAGE, true);
        assert!(*now(&app) == before);
    }

    #[test]
    fn edits_made_while_only_iis_was_collected_are_kept() {
        let (mut app, before) = edited_triage();
        app.set_artifact(TRIAGE, false);
        app.set_iis(true);
        app.set_policy(FilePolicy::ExcludeSigned);
        app.set_iis(false);
        app.set_artifact(TRIAGE, true);
        let expected = Triage {
            policy: FilePolicy::ExcludeSigned,
            ..before.triage.clone().unwrap()
        };
        assert_eq!(now(&app).triage, Some(expected));
        assert_eq!(now(&app).high_level_targets(), ["_Live"]);
    }

    /// Clearing always remembers what is there at that moment, so ticking again undoes it.
    #[test]
    fn clearing_after_iis_remembers_only_iis() {
        let (mut app, before) = edited_triage();
        app.set_artifact(TRIAGE, false);
        app.set_iis(true);
        app.set_artifact(TRIAGE, false);
        assert!(now(&app).triage.is_none());
        app.set_artifact(TRIAGE, true);
        assert!(only_iis(&app, &before));
    }

    #[test]
    fn triage_that_was_never_there_needs_targets() {
        let mut config = sample();
        config.set_artifacts(&[PSLIST.to_owned()]);
        config.set_artifact_args(&Default::default());
        let mut app = opened(&fake_collector(AMD64, Some((0, 74, 5)), &config.to_bytes()));
        assert!(app.can_save());
        app.set_artifact(TRIAGE, true);
        assert!(!app.can_save(), "no targets are chosen");
        app.set_target("Chrome", true);
        assert!(app.can_save());
        let triage = now(&app).triage.clone().unwrap();
        assert_eq!(triage.drives, ["C:"]);
        assert_eq!(triage.policy, FilePolicy::AllFiles);
        assert!(triage.slow_searches);
        app.set_artifact(TRIAGE, false);
        assert!(unchanged(&app));
    }

    #[test]
    fn targets_keep_their_order() {
        let mut app = app();
        let first = now(&app).triage.as_ref().unwrap().targets[0].clone();
        app.set_target(&first, false);
        app.set_target("Chrome", true);
        app.set_target("Chrome", false);
        app.set_target(&first, true);
        assert!(unchanged(&app));
    }

    #[test]
    fn values_of_the_wrong_type_block_saving() {
        let mut app = app();
        app.set_artifact(FINDER, true);
        app.set_param(FINDER, "MaxFileSize", "abc");
        assert_eq!(now(&app).args[FINDER]["MaxFileSize"], "abc");
        assert!(!app.can_save());
        let problems = app.param_problems();
        assert_eq!(problems.len(), 1);
        assert_eq!(problems[0].param, "MaxFileSize");
        assert!(problems[0].blocking);
        assert!(!format!("{problems:?}").contains("abc"));
        // It is not saved then.
        app.set_artifact(FINDER, false);
        assert!(app.can_save() && app.param_problems().is_empty());
        app.set_artifact(FINDER, true);
        app.set_param(FINDER, "MaxFileSize", "0");
        assert!(app.can_save());
        assert!(!now(&app).args.contains_key(FINDER));
    }

    #[test]
    fn a_value_the_collector_came_with_only_warns() {
        let mut config = sample();
        let mut artifacts = config.artifacts();
        artifacts.push(FINDER.into());
        config.set_artifacts(&artifacts);
        let mut args = config.artifact_args();
        args.insert(
            FINDER.into(),
            [("MaxFileSize".to_owned(), "abc".into())]
                .into_iter()
                .collect::<serde_json::Map<_, _>>()
                .into(),
        );
        config.set_artifact_args(&args);
        let mut app = opened(&fake_collector(AMD64, Some((0, 74, 5)), &config.to_bytes()));
        let blocking = |app: &AppState| {
            let problems = app.param_problems();
            problems.iter().map(|p| p.blocking).collect::<Vec<_>>()
        };
        assert_eq!(blocking(&app), [false]);
        assert!(app.can_save() && unchanged(&app));
        app.set_param(FINDER, "MaxFileSize", "abcd");
        assert_eq!(blocking(&app), [true]);
        assert!(!app.can_save());
        app.set_param(FINDER, "MaxFileSize", "abc");
        assert!(app.can_save() && unchanged(&app));
    }

    #[test]
    fn numbers_that_are_none_are_kept_as_typed() {
        let mut app = app();
        for text in ["abc", "", "-1", "+1", "4294967296"] {
            app.set_number(Number::Timeout, text);
            assert_eq!(app.detail.number_typed(Number::Timeout), Some(text));
            assert_eq!(now(&app).limits.timeout, 0);
            assert!(!app.can_save() && app.dirty(), "{text}");
        }
        app.set_number(Number::Timeout, "600");
        assert_eq!(app.detail.number_typed(Number::Timeout), None);
        assert_eq!(now(&app).limits.timeout, 600);
        assert!(app.can_save());
        app.set_number(Number::Timeout, "0");
        assert!(unchanged(&app));
        app.set_number(Number::Level, "10");
        assert!(!app.can_save());
    }

    #[test]
    fn a_limit_that_is_no_number_can_be_replaced_and_restored() {
        let mut config = sample();
        config.set_param("Timeout", "1h".into());
        let exe = fake_collector(AMD64, Some((0, 74, 5)), &config.to_bytes());
        let mut app = opened(&exe);
        let timeout = |app: &AppState| now(app).limits.timeout.clone();
        assert_eq!(timeout(&app), Limit::Other("1h".into()));
        assert!(!app.dirty() && app.can_save());
        app.set_number(Number::Timeout, "0");
        assert!(app.dirty() && timeout(&app) == 0);
        app.set_number(Number::Timeout, "1");
        app.set_number(Number::Timeout, "2h");
        assert!(!app.can_save());
        app.set_number(Number::Timeout, "1h");
        assert!(!app.dirty() && app.can_save());
        assert_eq!(timeout(&app), Limit::Other("1h".into()));
    }

    #[test]
    fn searches_look_at_every_word() {
        let mut app = app();
        assert_eq!(
            app.detail.found_artifacts().len(),
            app.detail.artifacts.len()
        );
        app.search_artifacts("  FILEFINDER  search".into());
        let names = |app: &AppState| {
            let found = app.detail.found_artifacts();
            found
                .iter()
                .map(|i| app.detail.artifacts[*i].name.clone())
                .collect::<Vec<_>>()
        };
        assert!(names(&app).contains(&FINDER.to_owned()));
        assert!(names(&app).len() < 10);
        app.search_artifacts("no such artifact zzz".into());
        assert!(names(&app).is_empty());
        app.search_targets("iislog".into());
        let found = app.detail.found_targets();
        assert_eq!(app.detail.targets[found[0]], "IISLogFiles");
    }

    #[test]
    fn descriptions_are_cut_after_the_first_paragraph() {
        for (text, shown) in [
            ("", ""),
            ("One line", "One line"),
            ("\n  Two\r\n  lines.\r\n\r\nMore", "Two lines."),
        ] {
            assert_eq!(first_paragraph(text), shown);
        }
    }

    #[test]
    fn what_can_only_be_viewed_is_not_changed() {
        let newer = fake_collector(AMD64, Some((0, 78, 0)), &sample().to_bytes());
        let mut app = opened(&newer);
        app.set_artifact(FINDER, true);
        app.set_artifact(PSLIST, false);
        app.set_artifact(TRIAGE, true);
        app.set_param(PSLIST, "ProcessRegex", "x");
        app.set_choice("Windows.Forensics.SRUM", "Tables", "Network Usage", false);
        app.set_target("Chrome", true);
        app.set_policy(FilePolicy::HashOnly);
        app.set_slow_searches(false);
        app.set_number(Number::Timeout, "abc");
        app.set_number(Number::Level, "5");
        for switch in Switch::ALL {
            app.set_switch(switch, !switch.of(&now(&app).limits.clone()));
        }
        app.set_filename_template("x".into());
        app.set_format("jsonl".into());
        let doc = app.doc.as_ref().unwrap();
        assert!(doc.now == doc.before && !app.dirty());
        // Looking around is not a change.
        app.toggle_section(Section::Artifacts);
        app.toggle_params(PSLIST);
        assert!(app.detail.is_open(Section::Artifacts) && app.detail.is_expanded(PSLIST));
    }
}
