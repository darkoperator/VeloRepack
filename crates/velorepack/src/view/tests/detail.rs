//! The sections below the quick settings.

use gpui_kit::{ScrollDelta, SharedString};
use velorepack_core::catalog::{ParamDef, TRIAGE};
use velorepack_core::config::CollectorConfig;
use velorepack_core::settings::FilePolicy;

use super::*;
use crate::state::detail::{Number, Section, Switch};

/// The key that goes behind the last line.
const END_OF_TEXT: &str = if cfg!(target_os = "macos") {
    "cmd-down"
} else {
    "ctrl-end"
};
const FINDER: &str = "Windows.Search.FileFinder";
const SMB: &str = "Windows.Search.SMBFileFinder";
const SRUM: &str = "Windows.Forensics.SRUM";
const MEMORY: &str = "Windows.Memory.Acquisition";
const HYPER_V: &str = "On Hyper-V machines with dynamic memory, Velociraptor may save an empty \
                       memory image without reporting an error. Check its size after collecting.";
const NOT_A_NUMBER: &str = "Enter a whole number, without spaces or other characters.";

fn id(text: impl Into<String>) -> SharedString {
    SharedString::from(text.into())
}

fn artifact(name: &str) -> SharedString {
    id(format!("artifact:{name}"))
}

fn param(artifact: &str, param: &str) -> SharedString {
    id(format!("param:{artifact}:{param}"))
}

fn target(name: &str) -> SharedString {
    id(format!("target:{name}"))
}

impl<'a> Ui<'a> {
    pub(super) fn with_config(cx: &'a mut TestAppContext, config: &CollectorConfig) -> Self {
        Self::tall_with(cx, (0, 74, 5), config)
    }

    /// With the sample open, in a window that has room for every section.
    pub(super) fn tall(cx: &'a mut TestAppContext, version: (u16, u16, u16)) -> Self {
        Self::tall_with(cx, version, &sample())
    }

    pub(super) fn tall_with(
        cx: &'a mut TestAppContext,
        version: (u16, u16, u16),
        config: &CollectorConfig,
    ) -> Self {
        let mut ui = Self::of_height(cx, 3000.);
        let exe = fake_collector(AMD64, Some(version), &config.to_bytes());
        ui.state(|app| {
            app.open_result("collector.exe".into(), open_bytes(&exe, Catalog::builtin()));
        });
        ui
    }

    /// Whether something with this id is drawn, on screen or not.
    pub(super) fn has(&mut self, id: impl Into<ElementId>) -> bool {
        self.frame(|window, _| window.try_find(id).is_some())
    }

    /// Scrolls the artifact list until this can be seen.
    fn reveal(&mut self, id: impl Into<ElementId>) {
        let id = id.into();
        for _ in 0..40 {
            let seen = self.frame(|window, cx| {
                let seen = window.find(id.clone()).visible();
                if !seen {
                    let down = ScrollDelta::Pixels(point(px(0.), px(-120.)));
                    window.scroll("artifact-rows", down, cx);
                }
                seen
            });
            if seen {
                return;
            }
        }
        panic!("{id} can't be scrolled into view");
    }

    /// Opens the section and leaves only what the search finds.
    fn search(&mut self, section: Section, text: &str) {
        self.state(|app| {
            if !app.detail.is_open(section) {
                app.toggle_section(section);
            }
        });
        let field = match section {
            Section::Kape => "kape-search",
            _ => "artifact-search",
        };
        self.retype(field, text);
    }

    /// Replaces what a field holds.
    pub(super) fn retype(&mut self, id: impl Into<ElementId>, text: &str) {
        let id = id.into();
        if self.has("artifact-rows") {
            self.reveal(id.clone());
        }
        self.frame(|window, cx| {
            window.click(id, cx);
            window.press("secondary-a", cx);
            if text.is_empty() {
                window.press("backspace", cx);
            } else {
                window.input(text, cx);
            }
        });
    }

    pub(super) async fn choose(
        &mut self,
        id: impl Into<ElementId>,
        steps: usize,
        value: &'static str,
    ) {
        let id = id.into();
        let field = id.clone();
        if self.has("artifact-rows") {
            self.reveal(id.clone());
        }
        self.frame(|window, cx| {
            window.within(field).click("input", cx);
            window.press("home", cx);
            for _ in 0..steps {
                window.press("down", cx);
            }
            window.press("enter", cx);
        });
        self.cx
            .wait_for(self.window, Duration::from_millis(200), move |window, _| {
                window.find(id.clone()).value() == Some(value)
            })
            .await;
    }

    fn arg(&mut self, artifact: &str, param: &str) -> Option<String> {
        self.settings().args.get(artifact)?.get(param).cloned()
    }

    pub(super) fn can_save(&mut self) -> bool {
        self.app.read_with(self.cx, |app, _| app.can_save())
    }

    pub(super) fn dirty(&mut self) -> bool {
        self.app.read_with(self.cx, |app, _| app.dirty())
    }

    pub(super) fn label(&mut self, id: &'static str) -> String {
        self.frame(|window, _| window.find(id).label().unwrap_or_default().to_owned())
    }

    pub(super) fn value(&mut self, id: impl Into<ElementId>) -> Option<String> {
        self.frame(|window, _| window.find(id).value().map(str::to_owned))
    }
}

#[gpui_kit::test]
fn sections_start_closed_with_counts(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    assert_eq!(ui.label("artifacts"), "Artifacts (17)");
    assert_eq!(ui.label("kape"), "KAPE targets (4)");
    assert_eq!(ui.label("behaviour"), "Collection behaviour");
    assert_eq!(ui.label("limits"), "Limits and format");
    for (section, inside) in [
        ("artifacts", "artifact-search"),
        ("kape", "kape-search"),
        ("behaviour", "policy"),
        ("limits", "level"),
    ] {
        assert!(!ui.has(inside), "{inside}");
        ui.frame(|window, _| assert_eq!(window.find(section).expanded(), Some(false)));
        ui.click(section);
        assert!(ui.has(inside), "{inside}");
        ui.frame(|window, _| assert_eq!(window.find(section).expanded(), Some(true)));
        ui.click(section);
        assert!(!ui.has(inside), "{inside}");
    }
}

#[gpui_kit::test]
fn search_filters_artifacts(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.click("artifacts");
    // The collected ones come first, with the collector's own among them.
    assert_eq!(
        ui.checked(artifact("Custom.TSIR.SystemOverview")),
        Some(true)
    );
    assert!(!ui.has(artifact(FINDER)));
    ui.type_into("artifact-search", "filefinder");
    assert_eq!(ui.checked(artifact(FINDER)), Some(false));
    assert!(ui.has(artifact(SMB)));
    assert!(!ui.has(artifact("Custom.TSIR.SystemOverview")));
    ui.retype("artifact-search", "no such thing");
    assert!(ui.shows("No artifacts match the search."));
    assert_eq!(ui.label("artifacts"), "Artifacts (17)");
    assert!(!ui.dirty());
}

#[gpui_kit::test]
fn only_rows_in_view_are_drawn(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    for (section, prefix) in [("artifacts", "artifact:"), ("kape", "target:")] {
        ui.click(section);
        let rows = ui.frame(|window, _| {
            let all = window.elements();
            all.iter()
                .filter(|e| {
                    let id = e.path().last().map(|id| id.to_string());
                    id.is_some_and(|id| id.starts_with(prefix))
                })
                .count()
        });
        assert!((5..60).contains(&rows), "{section}: {rows}");
        ui.click(section);
    }
}

/// In a window of the usual size, the wheel moves the list first and then the page.
#[gpui_kit::test]
fn the_wheel_moves_the_list_and_then_the_page(cx: &mut TestAppContext) {
    let mut ui = Ui::with_sample(cx);
    ui.click("artifacts");
    ui.state(|app| app.toggle_section(Section::Limits));
    let top = |ui: &mut Ui| ui.frame(|w, _| w.find("artifact-rows").bounds().origin.y);
    let wheel = |ui: &mut Ui, over: &'static str, y: f32| {
        ui.frame(|window, cx| {
            let delta = ScrollDelta::Pixels(point(px(0.), px(y)));
            window.scroll(over, delta, cx);
        });
    };
    let first = artifact("Custom.TSIR.SystemOverview");
    let opened = top(&mut ui);
    // With the pointer above the list, the page moves. Then the whole list is in view.
    wheel(&mut ui, "artifacts", -250.);
    let before = top(&mut ui);
    assert!(before < opened, "the page scrolled");
    assert!(ui.has(first.clone()));

    wheel(&mut ui, "artifact-rows", -600.);
    assert!(!ui.has(first.clone()), "the list scrolled");
    assert_eq!(top(&mut ui), before, "the page did not");
    ui.frame(|window, _| assert!(!window.find("prompt").visible()));

    // To the end of the list, and from there on down the page.
    let mut steps = 0;
    while top(&mut ui) == before {
        wheel(&mut ui, "artifact-rows", -1500.);
        steps += 1;
        assert!(steps < 100, "the page never scrolls");
    }
    assert!(steps > 5, "the list ended after {steps}");
    let last = ui.app.read_with(ui.cx, |app, _| {
        artifact(&app.detail.artifacts.last().unwrap().name)
    });
    assert!(ui.has(last), "the list is at its end");
    for _ in 0..20 {
        if ui.frame(|window, _| window.find("prompt").visible()) {
            break;
        }
        wheel(&mut ui, "limits", -100.);
    }
    let was = ui.settings().limits.prompt;
    ui.click("prompt");
    assert_eq!(ui.settings().limits.prompt, !was);
}

#[gpui_kit::test]
fn selecting_shows_parameters(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.search(Section::Artifacts, FINDER);
    assert!(!ui.has(param(FINDER, "Upload_File")));
    ui.click(artifact(FINDER));
    assert!(ui.settings().artifacts.contains(&FINDER.to_owned()));
    assert_eq!(ui.label("artifacts"), "Artifacts (18)");
    assert_eq!(ui.checked(param(FINDER, "Upload_File")), Some(false));
    ui.reveal(param(FINDER, "Upload_File"));
    ui.click(param(FINDER, "Upload_File"));
    assert_eq!(ui.arg(FINDER, "Upload_File").as_deref(), Some("Y"));

    // Hidden, but not forgotten.
    ui.click(id(format!("params:{FINDER}")));
    assert!(!ui.has(param(FINDER, "Upload_File")));
    ui.click(id(format!("params:{FINDER}")));
    assert_eq!(ui.checked(param(FINDER, "Upload_File")), Some(true));
    ui.click(artifact(FINDER));
    assert!(!ui.has(param(FINDER, "Upload_File")));
    assert!(!ui.dirty());
    ui.click(artifact(FINDER));
    assert_eq!(ui.checked(param(FINDER, "Upload_File")), Some(true));

    // Back at the default, it is not stored.
    ui.reveal(param(FINDER, "Upload_File"));
    ui.click(param(FINDER, "Upload_File"));
    assert!(!ui.settings().args.contains_key(FINDER));
}

#[gpui_kit::test]
async fn control_matches_type(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.search(Section::Artifacts, FINDER);
    ui.click(artifact(FINDER));
    assert_eq!(ui.value(param(FINDER, "Accessor")).as_deref(), Some("auto"));
    ui.choose(param(FINDER, "Accessor"), 2, "file").await;
    assert_eq!(ui.arg(FINDER, "Accessor").as_deref(), Some("file"));
    ui.choose(param(FINDER, "Accessor"), 0, "auto").await;
    assert_eq!(ui.arg(FINDER, "Accessor"), None);

    ui.search(Section::Artifacts, "Windows.EventLogs.EvtxHunter");
    ui.click(artifact("Windows.EventLogs.EvtxHunter"));
    let days = param("Windows.EventLogs.EvtxHunter", "VSSAnalysisAge");
    ui.retype(days.clone(), "abc");
    assert_eq!(ui.value(days.clone()).as_deref(), Some("abc"));
    assert!(ui.shows(NOT_A_NUMBER) && !ui.can_save());
    // Said at the top of the section too, even when it is closed.
    ui.click("artifacts");
    assert!(ui.shows("Correct VSSAnalysisAge of Windows.EventLogs.EvtxHunter."));
    ui.click("artifacts");
    ui.retype(days.clone(), "7");
    assert!(!ui.shows(NOT_A_NUMBER) && ui.can_save());
    let set = ui.arg("Windows.EventLogs.EvtxHunter", "VSSAnalysisAge");
    assert_eq!(set.as_deref(), Some("7"));

    ui.search(Section::Artifacts, SRUM);
    ui.click(artifact(SRUM));
    let table = |name: &str| id(format!("param:{SRUM}:Tables:{name}"));
    let list = param(SRUM, "Tables");
    ui.reveal(list.clone());
    ui.frame(|window, _| {
        assert_eq!(window.find(list.clone()).role(), Some(Role::Group));
        assert_eq!(window.find(list.clone()).label(), Some("Tables"));
        assert!(window.within(list).find(table("Network Usage")).visible());
    });
    assert_eq!(ui.checked(table("Network Usage")), Some(true));
    assert_eq!(ui.checked(table("SruDbIdMapTable")), Some(false));
    ui.click(table("Network Usage"));
    ui.click(table("SruDbIdMapTable"));
    assert_eq!(
        ui.arg(SRUM, "Tables").as_deref(),
        Some(
            r#"["Execution Stats","Application Resource Usage","Network Connections","SruDbIdMapTable"]"#
        )
    );
    // Anything else is text, a date too.
    let date = param(SRUM, "TimeAfter");
    assert_eq!(ui.value(date.clone()).as_deref(), Some("1600-01-01"));
    ui.retype(date, "2026-01-01");
    assert_eq!(ui.arg(SRUM, "TimeAfter").as_deref(), Some("2026-01-01"));
}

#[gpui_kit::test]
fn text_of_several_lines_keeps_them(cx: &mut TestAppContext) {
    const YARA: &str = "Windows.Detection.Yara.Process";
    let def = Catalog::builtin().get(YARA).unwrap();
    let lines = |p: &&ParamDef| p.kind == "yara" && p.default.contains('\n');
    let rule = def.params.iter().find(lines).unwrap();
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.search(Section::Artifacts, YARA);
    ui.click(artifact(YARA));
    assert!(!ui.settings().args.contains_key(YARA));
    ui.reveal(param(YARA, &rule.name));
    ui.frame(|window, cx| {
        window.click(param(YARA, &rule.name), cx);
        window.press(END_OF_TEXT, cx);
        window.input("// more", cx);
    });
    let expected = format!("{}// more", rule.default);
    assert_eq!(ui.arg(YARA, &rule.name), Some(expected));
}

#[gpui_kit::test]
fn tool_artifacts_disabled_with_reason(cx: &mut TestAppContext) {
    const AUTORUNS: &str = "Windows.Sysinternals.Autoruns";
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.search(Section::Artifacts, AUTORUNS);
    assert!(ui.disabled(artifact(AUTORUNS)));
    assert!(ui.shows("Needs tools that VeloRepack can't add: Autorun_386, Autorun_amd64"));
    ui.click(artifact(AUTORUNS));
    assert!(!ui.dirty());
}

#[gpui_kit::test]
fn removing_triage_disables_drives(cx: &mut TestAppContext) {
    const REASON: &str = "KAPE targets need the Windows.Triage.Targets artifact. Tick it under \
                          Artifacts, or turn on IIS logs.";
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.click("behaviour");
    assert!(!ui.disabled("policy") && !ui.disabled("slow"));
    ui.search(Section::Artifacts, TRIAGE);
    // What has its own control elsewhere is not shown twice.
    ui.click(id(format!("params:{TRIAGE}")));
    assert!(ui.has(param(TRIAGE, "MaxFileSize")));
    for name in [
        "Targets",
        "Devices",
        "CollectionPolicy",
        "DropVerySlowRules",
    ] {
        assert!(!ui.has(param(TRIAGE, name)), "{name}");
    }
    assert!(ui.shows(
        "Its targets, drives, file policy and slow searches are set under KAPE targets, Drives \
         and Collection behaviour."
    ));

    let before = ui.settings();
    ui.click(artifact(TRIAGE));
    assert!(ui.disabled("drive-C") && ui.disabled("policy") && ui.disabled("slow"));
    assert_eq!(ui.label("kape"), "KAPE targets (0)");
    assert!(ui.shows(
        "File policy and slow searches need the Windows.Triage.Targets artifact. Tick it under \
         Artifacts, or turn on IIS logs."
    ));
    ui.click(artifact(TRIAGE));
    assert!(ui.settings() == before);
    assert!(!ui.disabled("drive-C") && !ui.disabled("policy"));
    assert_eq!(ui.value("policy").as_deref(), Some("All files"));

    ui.click(artifact(TRIAGE));
    ui.click("artifacts");
    ui.search(Section::Kape, "Chrome");
    assert!(ui.shows(REASON));
    assert!(ui.disabled(target("Chrome")));
}

#[gpui_kit::test]
fn target_checkbox_updates_triage(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.click("kape");
    assert_eq!(ui.checked(target("KapeTriage")), Some(true));
    ui.type_into("kape-search", "iislog");
    assert_eq!(ui.checked(target("IISLogFiles")), Some(false));
    assert!(!ui.has(target("KapeTriage")));
    ui.click(target("IISLogFiles"));
    let targets = ui.settings().triage.unwrap().targets;
    assert_eq!(targets.last().unwrap(), "IISLogFiles");
    assert_eq!(ui.label("kape"), "KAPE targets (5)");
    ui.click(target("IISLogFiles"));
    assert!(!ui.dirty());

    for name in ["KapeTriage", "RemoteAdmin", "ServerTriage", "WSL"] {
        ui.retype("kape-search", name);
        ui.click(target(name));
    }
    assert!(ui.shows("Choose at least one KAPE target, or remove Windows.Triage.Targets."));
    assert!(!ui.can_save());
}

#[gpui_kit::test]
fn a_target_the_list_lacks_is_kept(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    let mut config = ui.app.read_with(ui.cx, |app, _| {
        app.doc.as_ref().unwrap().opened.config.clone()
    });
    let mut args = config.artifact_args();
    args[TRIAGE]["Targets"] = r#"["Theirs","KapeTriage"]"#.into();
    config.set_artifact_args(&args);
    let exe = fake_collector(AMD64, Some((0, 77, 6)), &config.to_bytes());
    ui.state(|app| {
        app.open_result("collector.exe".into(), open_bytes(&exe, Catalog::builtin()));
    });
    ui.click("kape");
    assert_eq!(ui.checked(target("Theirs")), Some(true));
    ui.click(target("KapeTriage"));
    assert_eq!(ui.settings().triage.unwrap().targets, ["Theirs"]);
    ui.click(target("Theirs"));
    assert_eq!(ui.checked(target("Theirs")), Some(false));
}

#[gpui_kit::test]
async fn policy_and_slow_searches_can_be_set(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.click("behaviour");
    assert_eq!(ui.value("policy").as_deref(), Some("All files"));
    ui.choose("policy", 1, "Skip signed executables").await;
    assert_eq!(
        ui.settings().triage.unwrap().policy,
        FilePolicy::ExcludeSigned
    );
    ui.choose("policy", 2, "Hashes only").await;
    assert_eq!(ui.settings().triage.unwrap().policy, FilePolicy::HashOnly);
    assert_eq!(ui.checked("slow"), Some(true));
    ui.click("slow");
    assert!(!ui.settings().triage.unwrap().slow_searches);
}

#[gpui_kit::test]
async fn limits_round_trip(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.click("limits");
    assert_eq!(
        ui.value("filename_template").as_deref(),
        Some("Collection-%FQDN%-%TIMESTAMP%")
    );
    assert_eq!(ui.value("format").as_deref(), Some("csv"));
    ui.retype("filename_template", "Case-%FQDN%");
    ui.choose("format", 1, "jsonl").await;
    let numbers = [
        "level",
        "concurrency",
        "cpu_limit",
        "progress_timeout",
        "timeout",
    ];
    for (i, name) in numbers.into_iter().enumerate() {
        assert_eq!(ui.value(name).as_deref(), Some("0"), "{name}");
        ui.retype(name, &(i + 2).to_string());
    }
    for name in ["delete_on_exit", "require_admin", "verbose", "prompt"] {
        ui.click(name);
    }
    let limits = ui.settings().limits;
    assert_eq!(limits.filename_template, "Case-%FQDN%");
    assert_eq!(limits.format, "jsonl");
    assert_eq!(Number::ALL.map(|n| n.of(&limits).clone()), [2, 3, 4, 5, 6]);
    assert_eq!(
        Switch::ALL.map(|s| s.of(&limits)),
        [true, false, false, true]
    );

    let saved = ui.app.read_with(ui.cx, |app, _| {
        let doc = app.doc.as_ref().unwrap();
        let mut config = doc.opened.config.clone();
        doc.now.apply(&mut config, Catalog::builtin());
        Settings::read(&config, Catalog::builtin())
    });
    assert_eq!(saved.limits, limits);

    ui.retype("timeout", "abc");
    assert_eq!(ui.value("timeout").as_deref(), Some("abc"));
    assert!(ui.shows("Enter a whole number from 0 to 4294967295."));
    assert!(!ui.can_save());
    assert_eq!(ui.settings().limits.timeout, 6);
    ui.click("limits");
    assert!(ui.shows("Correct the overall timeout."));
    ui.click("limits");
    assert_eq!(ui.value("timeout").as_deref(), Some("abc"));
    ui.retype("timeout", "0");
    ui.retype("filename_template", "");
    assert!(ui.shows("Enter a name for the output file."));
}

#[gpui_kit::test]
fn a_limit_that_is_no_number_is_shown(cx: &mut TestAppContext) {
    let mut config = sample();
    config.set_param("Timeout", "1h".into());
    let mut ui = Ui::with_config(cx, &config);
    let warning = "Overall timeout is stored as \"1h\", which is no whole number from 0 to \
                   4294967295. It is kept until you enter another value.";
    assert!(ui.shows(warning));
    ui.click("limits");
    assert_eq!(ui.value("timeout").as_deref(), Some("1h"));
    assert!(ui.shows(warning) && ui.can_save() && !ui.dirty());
    ui.retype("timeout", "0");
    assert!(!ui.shows(warning) && ui.can_save() && ui.dirty());
}

#[gpui_kit::test]
fn unlisted_choice_kept(cx: &mut TestAppContext) {
    let mut config = sample();
    config.set_param("Format", "xml".into());
    let mut artifacts = config.artifacts();
    artifacts.extend([MEMORY.to_owned(), SRUM.to_owned()]);
    config.set_artifacts(&artifacts);
    let mut args = config.artifact_args();
    let object = |name: &str, value: &str| -> serde_json::Value {
        [(name.to_owned(), value.into())]
            .into_iter()
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    args.insert(MEMORY.into(), object("Compression", "LZMA"));
    args.insert(SRUM.into(), object("Tables", r#"["Theirs"]"#));
    config.set_artifact_args(&args);
    let mut ui = Ui::with_config(cx, &config);

    ui.search(Section::Artifacts, MEMORY);
    ui.click(id(format!("params:{MEMORY}")));
    assert_eq!(
        ui.value(param(MEMORY, "Compression")).as_deref(),
        Some("LZMA")
    );
    ui.search(Section::Artifacts, SRUM);
    ui.click(id(format!("params:{SRUM}")));
    assert_eq!(
        ui.checked(id(format!("param:{SRUM}:Tables:Theirs"))),
        Some(true)
    );
    ui.click("artifacts");
    ui.click("limits");
    assert_eq!(ui.value("format").as_deref(), Some("xml"));
    ui.type_into("output", "D:\\Out");

    let (saved, opened) = ui.app.read_with(ui.cx, |app, _| {
        let doc = app.doc.as_ref().unwrap();
        let mut config = doc.opened.config.clone();
        doc.now.apply(&mut config, Catalog::builtin());
        (config, doc.opened.config.clone())
    });
    assert_eq!(saved.artifact_args(), opened.artifact_args());
    assert_eq!(saved.artifact_args()[MEMORY]["Compression"], "LZMA");
    assert_eq!(saved.param_text("Format"), "xml");
}

#[gpui_kit::test]
fn credentials_are_masked(cx: &mut TestAppContext) {
    const SECRET: &str = "hunter2-secret";
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.search(Section::Artifacts, SMB);
    ui.click(artifact(SMB));
    ui.retype(param(SMB, "Password"), SECRET);
    assert_eq!(ui.arg(SMB, "Password").as_deref(), Some(SECRET));
    ui.frame(|window, _| {
        let all = format!("{:?} {:?}", window.elements(), texts(window));
        assert!(!all.contains(SECRET));
        let field = window.find(param(SMB, "Password"));
        assert_eq!(field.role(), Some(Role::PasswordInput));
    });
}

/// A masked field has one line, so it must not flatten a text of several.
#[gpui_kit::test]
fn hidden_text_of_several_lines_is_only_replaced(cx: &mut TestAppContext) {
    const NETSTAT: &str = "Windows.Network.NetstatEnriched";
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.search(Section::Artifacts, NETSTAT);
    ui.click(id(format!("params:{NETSTAT}")));
    let map = param(NETSTAT, "FamilyMap");
    ui.retype(map.clone(), "x");
    assert_eq!(ui.arg(NETSTAT, "FamilyMap").as_deref(), Some("x"));
    ui.retype(map, "");
    assert_eq!(ui.arg(NETSTAT, "FamilyMap"), None);
    assert!(!ui.dirty());
}

#[gpui_kit::test]
fn memory_images_have_a_note(cx: &mut TestAppContext) {
    let mut ui = Ui::tall(cx, (0, 74, 5));
    ui.search(Section::Artifacts, MEMORY);
    assert!(ui.shows(HYPER_V));
    ui.search(Section::Artifacts, FINDER);
    assert!(!ui.shows(HYPER_V));
}

#[gpui_kit::test]
fn view_only_details_can_be_read(cx: &mut TestAppContext) {
    const NETSTAT: &str = "Windows.Network.NetstatEnriched";
    let mut ui = Ui::tall(cx, (0, 78, 0));
    ui.search(Section::Artifacts, NETSTAT);
    assert!(ui.disabled(artifact(NETSTAT)));
    assert_eq!(ui.checked(artifact(NETSTAT)), Some(true));
    ui.click(id(format!("params:{NETSTAT}")));
    assert!(ui.disabled(param(NETSTAT, "Family")));
    ui.reveal(param(NETSTAT, "ProcessNameRegex"));
    ui.type_into(param(NETSTAT, "ProcessNameRegex"), "x");
    ui.click("artifacts");

    ui.click("behaviour");
    assert!(ui.disabled("policy") && ui.disabled("slow"));
    ui.click("behaviour");
    ui.click("limits");
    for name in [
        "format",
        "delete_on_exit",
        "require_admin",
        "verbose",
        "prompt",
    ] {
        assert!(ui.disabled(name), "{name}");
    }
    ui.type_into("level", "1");
    ui.type_into("filename_template", "1");
    assert!(!ui.dirty());
    ui.click("limits");
    ui.click("kape");
    assert!(ui.disabled(target("_BasicCollection")));
    assert!(ui.shows(
        "KAPE targets can't be shown here, because this collector doesn't use the \
         Windows.Triage.Targets artifact. It may collect them with an older one."
    ));
}
