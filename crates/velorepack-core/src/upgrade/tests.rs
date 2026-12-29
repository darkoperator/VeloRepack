//! Tests of the upgrade as a whole; those of one rule set are with it.

use std::collections::HashSet;

use serde_json::json;

use super::fixtures::*;
use super::kape::KAPE;
use super::*;
use crate::catalog::{Destination, TRIAGE};
use crate::config::semantically_equal;
use crate::settings::{Protection, Settings};
use crate::test_support::{sample, upstream_triage};

const PSLIST: &str = "Windows.System.Pslist";
const OLD_INTERFACES: &str = "Windows.Network.InterfaceAddresses";
const INTERFACES: &str = "Generic.Network.InterfaceAddresses";

#[test]
fn sample_upgrade() {
    let (c, notes) = upgraded(|_| {});
    let expected: Vec<String> = sample()
        .artifacts()
        .into_iter()
        .map(|name| match name.as_str() {
            KAPE => TRIAGE.into(),
            OLD_INTERFACES => INTERFACES.into(),
            _ => name,
        })
        .collect();
    assert_eq!(c.artifacts(), expected);
    assert_eq!(c.artifacts().len(), 17);
    assert_eq!(
        triage_list(&c, "Targets"),
        ["KapeTriage", "RemoteAdmin", "ServerTriage", "WSL"]
    );
    assert_eq!(triage_list(&c, "Devices"), ["C:", "D:"]);
    assert_eq!(triage_arg(&c, "CollectionPolicy"), "AllFiles");
    assert_eq!(triage_arg(&c, "DropVerySlowRules"), "N");
    assert!(!c.artifact_args().contains_key(KAPE));
    assert!(c.definition(TRIAGE) == Some(cat().triage()));
    let custom = "Custom.TSIR.SystemOverview";
    assert!(c.definition(custom) == sample().definition(custom));
    assert_eq!(c.collector_query(), cat().collector_query(Destination::Zip));
    assert_eq!(serious(&notes), [""; 0]);
    assert!(has(&notes, "kape-converted"));
    assert!(has(&notes, &format!("renamed:{OLD_INTERFACES}")));
    let settings = Settings::read(&c, cat());
    let problems = settings.validate(&settings);
    assert!(problems.iter().all(|p| !p.blocking), "{problems:?}");
}

#[test]
fn missing_artifact() {
    let (c, notes) = upgraded(|c| {
        select(c, &["Windows.Gone", PSLIST]);
        set_args(c, "Windows.Gone", json!({"Key": "SECRET1"}));
    });
    assert_eq!(c.artifacts(), [PSLIST]);
    assert!(c.artifact_args().is_empty());
    let gone = note(&notes, "missing-artifact:Windows.Gone");
    assert_eq!(gone.severity, Severity::Acknowledge);
    assert!(gone.text.contains("Windows.Gone") && !gone.text.contains("SECRET1"));
}

#[test]
fn missing_parameter() {
    let (c, notes) = upgraded(|c| {
        select(c, &[PSLIST]);
        set_args(c, PSLIST, json!({"ProcessRegex": "abc", "Gone": "SECRET1"}));
    });
    assert_eq!(c.artifact_args()[PSLIST], json!({"ProcessRegex": "abc"}));
    let gone = note(&notes, &format!("missing-parameter:{PSLIST}.Gone"));
    assert_eq!(gone.severity, Severity::Info);
    assert!(gone.text.contains("Gone") && gone.text.contains(PSLIST));
    assert!(!gone.text.contains("SECRET1"));
}

#[test]
fn arguments_of_embedded_artifacts_are_left_alone() {
    let (c, notes) = upgraded(|c| {
        embed(c, "Custom.A", "SELECT 1 FROM scope()");
        select(c, &["Custom.A"]);
        set_args(c, "Custom.A", json!({"Undeclared": 1}));
    });
    assert_eq!(c.artifact_args()["Custom.A"], json!({"Undeclared": 1}));
    assert_eq!(serious(&notes), [""; 0]);
}

/// The base collects whatever `Parameters` names, or fails if it does not know it. Releases
/// before 0.77.4 only collected what `Artifacts` names.
#[test]
fn arguments_of_unselected_artifacts() {
    let edit = |c: &mut CollectorConfig| {
        select(c, &[PSLIST]);
        set_args(c, "Windows.System.Services", json!({"Key": "SECRET1"}));
    };
    let (c, notes) = upgraded(edit);
    assert_eq!(c.artifacts(), [PSLIST]);
    assert!(c.artifact_args().is_empty());
    let unused = note(&notes, "unused-arguments:Windows.System.Services");
    assert_eq!(unused.severity, Severity::Info);
    assert!(unused.text.contains("Key") && !unused.text.contains("SECRET1"));

    let mut c = sample();
    edit(&mut c);
    let (c, _) = upgrade(c, Some((0, 77, 4)), cat());
    assert_eq!(c.artifacts(), [PSLIST, "Windows.System.Services"]);
}

#[test]
fn aliases_take_their_arguments_along() {
    let old = "Windows.Collectors.File";
    let (c, notes) = upgraded(|c| {
        select(c, &[PSLIST, old, "Windows.Sys.Drivers"]);
        set_args(c, old, json!({"Root": "D:"}));
    });
    let new = "Generic.Collectors.File";
    assert_eq!(c.artifacts(), [PSLIST, new, "Windows.Sys.Drivers"]);
    assert_eq!(c.artifact_args()[new], json!({"Root": "D:"}));
    assert!(!c.artifact_args().contains_key(old));
    let renamed = note(&notes, &format!("renamed:{old}"));
    assert!(renamed.text.contains(old) && renamed.text.contains(new));
}

#[test]
fn alias_and_new_name_become_one_entry() {
    let (old, new) = ("Windows.Collectors.File", "Generic.Collectors.File");
    for (old_args, new_args, conflict) in [
        (json!({}), json!({}), false),
        (json!({"Root": "D:"}), json!({"Root": "D:"}), false),
        (json!({"Root": "SECRET1"}), json!({"Root": "E:"}), true),
        (json!({"Root": "SECRET1"}), json!({}), true),
    ] {
        for order in [[old, new], [new, old]] {
            let (c, notes) = upgraded(|c| {
                select(c, &order);
                set_args(c, old, old_args.clone());
                set_args(c, new, new_args.clone());
            });
            assert_eq!(c.artifacts(), [new]);
            assert_eq!(c.artifact_args()[new], new_args);
            let id = format!("duplicate:{old}");
            assert_eq!(serious(&notes), if conflict { vec![id] } else { vec![] });
            assert!(!format!("{notes:?}").contains("SECRET1"));
        }
    }
}

#[test]
fn an_embedded_definition_wins_over_an_alias() {
    let (c, notes) = upgraded(|c| {
        embed(c, OLD_INTERFACES, "SELECT 1 FROM scope()");
        select(c, &[OLD_INTERFACES]);
    });
    assert_eq!(c.artifacts(), [OLD_INTERFACES]);
    assert_eq!(serious(&notes), [""; 0]);
}

#[test]
fn one_source_of_an_artifact_can_be_selected() {
    let (c, notes) = upgraded(|c| {
        select(c, &["Windows.System.Pslist/A", "Windows.Collectors.File/B"]);
    });
    assert_eq!(
        c.artifacts(),
        ["Windows.System.Pslist/A", "Generic.Collectors.File/B"]
    );
    assert_eq!(serious(&notes), [""; 0]);
}

#[test]
fn custom_artifact_calls_removed() {
    let (c, notes) = upgraded(|c| {
        let query = "SELECT * FROM Artifact.Windows.KapeFiles.Targets(Device='C:')";
        embed(c, "Custom.Caller", query);
    });
    let id = format!("custom-artifact-call:Custom.Caller:{KAPE}");
    assert_eq!(serious(&notes), [id.as_str()]);
    let text = &note(&notes, &id).text;
    assert!(text.contains("Custom.Caller") && text.contains(KAPE));
    assert!(c.definition("Custom.Caller").is_some());
}

#[test]
fn custom_artifact_calls_that_still_work() {
    let (_, notes) = upgraded(|c| {
        embed(
            c,
            "Custom.Caller",
            "SELECT * FROM Artifact.Windows.Network.InterfaceAddresses()\n\
             SELECT * FROM Artifact.Windows.System.Pslist(ProcessRegex='.')\n\
             SELECT * FROM Artifact.Custom.Other()\n\
             SELECT * FROM Artifact.Windows.Triage.Targets()\n\
             SELECT MyArtifact.Windows.Nothing FROM scope()",
        );
        embed(c, "Custom.Other", "SELECT 1 FROM scope()");
    });
    assert_eq!(serious(&notes), [""; 0]);
}

/// The shipped triage definition is embedded only when it is collected.
#[test]
fn a_call_to_triage_needs_its_definition() {
    let (_, notes) = upgraded(|c| {
        select(c, &["Custom.Caller"]);
        embed(
            c,
            "Custom.Caller",
            "SELECT * FROM Artifact.Windows.Triage.Targets()",
        );
    });
    let id = format!("custom-artifact-call:Custom.Caller:{TRIAGE}");
    assert_eq!(serious(&notes), [id]);
}

#[test]
fn calls_are_found_in_every_part_that_runs() {
    let call = "SELECT * FROM Artifact.Windows.Gone.";
    for def in [
        json!({"name": "Custom.A", "export": call}),
        json!({"name": "Custom.A", "precondition": call}),
        json!({"name": "Custom.A", "sources": [{"precondition": call}]}),
        json!({"name": "Custom.A", "sources": [{}, {"queries": ["", call]}]}),
    ] {
        let (_, notes) = upgraded(|c| c.put_definition(def.clone()));
        assert_eq!(
            serious(&notes),
            ["custom-artifact-call:Custom.A:Windows.Gone"],
            "{def}"
        );
    }
}

#[test]
fn embedded_shadows_builtin() {
    let (c, notes) = upgraded(|c| embed(c, PSLIST, "SELECT 1 FROM scope()"));
    let id = format!("shadows-builtin:{PSLIST}");
    assert_eq!(serious(&notes), [id.as_str()]);
    assert!(note(&notes, &id).text.contains(PSLIST));
    assert_eq!(
        c.definition(PSLIST).unwrap()["sources"][0]["query"],
        "SELECT 1 FROM scope()"
    );
}

#[test]
fn embedded_triage_of_a_newer_collector_is_kept() {
    let mut c = sample();
    select(&mut c, &[TRIAGE]);
    let own = json!({"name": TRIAGE, "parameters": [{"name": "Targets"}, {"name": "Own"}]});
    c.put_definition(own.clone());
    set_args(&mut c, TRIAGE, json!({"Own": "1"}));
    let (c, notes) = upgrade(c, Some((0, 76, 0)), cat());
    assert!(c.definition(TRIAGE) == Some(&own));
    assert_eq!(c.artifact_args()[TRIAGE], json!({"Own": "1"}));
    assert_eq!(serious(&notes), [""; 0]);
}

#[test]
fn a_kept_triage_definition_that_skips_open_files_is_noted() {
    const ID: &str = "triage-skips-open-files";
    let with = |source: &str, query: &str| {
        let mut c = sample();
        select(&mut c, &[TRIAGE]);
        c.put_definition(json!({"name": TRIAGE, "sources": [{"name": source, "query": query}]}));
        c
    };
    let filter = "SELECT *\nFROM AllResults\n  WHERE Size > 0\nGROUP BY SourceFile";
    for version in [(0, 76, 0), (0, 77, 6)] {
        let own = with("Uploads", filter);
        let (c, notes) = upgrade(own.clone(), Some(version), cat());
        assert!(c.definition(TRIAGE) == own.definition(TRIAGE));
        assert_eq!(note(&notes, ID).severity, Severity::Info);

        for (source, query, noted) in [
            ("Uploads", "SELECT * FROM A where  Size>0 GROUP BY B", true),
            ("Uploads", "SELECT * FROM A\n-- WHERE Size > 0\n", false),
            ("Uploads", "SELECT * FROM A\n// WHERE Size > 0\n", false),
            ("Uploads", "SELECT * FROM A // WHERE Size > 0", false),
            (
                "Uploads",
                "SELECT * FROM A /* it's\nWHERE Size > 0 */",
                false,
            ),
            (
                "Uploads",
                "SELECT '//', \"\\\"--\" FROM A WHERE Size > 0",
                true,
            ),
            (
                "Uploads",
                "SELECT '''it's -- ''' FROM A WHERE Size > 0",
                true,
            ),
            (
                "Uploads",
                "SELECT * FROM A /* x */ WHERE /**/ Size > 0",
                true,
            ),
            ("Uploads", "SELECT 'WHERE Size > 0' FROM A", false),
            ("Uploads", "SELECT `it's` FROM A WHERE Size > 0", true),
            ("Uploads", "SELECT `'WHERE Size > 0'` FROM A", false),
            ("Uploads", "SELECT * FROM A WHERE MaxFileSize > 0", false),
            ("Other", filter, false),
        ] {
            let (_, notes) = upgrade(with(source, query), Some(version), cat());
            assert_eq!(has(&notes, ID), noted, "{source}: {query}");
        }
        let mut c = sample();
        select(&mut c, &[TRIAGE]);
        c.put_definition(upstream_triage());
        let (c, notes) = upgrade(c, Some(version), cat());
        assert!(c.definition(TRIAGE) == Some(&upstream_triage()));
        assert!(has(&notes, ID));
        // Without a definition the older one gets ours.
        let mut ours = sample();
        select(&mut ours, &[TRIAGE]);
        if version == (0, 77, 6) {
            ours.put_definition(cat().triage().clone());
        }
        let (c, notes) = upgrade(ours, Some(version), cat());
        assert!(c.definition(TRIAGE) == Some(cat().triage()));
        assert!(!has(&notes, ID));
    }
}

#[test]
fn triage_without_a_definition_gets_the_shipped_one() {
    let (c, notes) = upgraded(|c| {
        select(c, &[TRIAGE]);
        set_args(c, TRIAGE, json!({"Gone": "1"}));
    });
    assert!(c.definition(TRIAGE) == Some(cat().triage()));
    assert!(has(&notes, &format!("missing-parameter:{TRIAGE}.Gone")));
}

/// Checked with the official exe, which refuses to load such an artifact.
#[test]
fn preconditions_at_both_levels_block() {
    let blocks = |outer: Value, inner: Value| {
        let (_, notes) = upgraded(|c| {
            c.put_definition(
                json!({"name": "Custom.P", "precondition": outer, "sources": [
                {"query": "SELECT 1 FROM scope()"},
                {"query": "SELECT 1 FROM scope()", "precondition": inner}]}),
            );
        });
        let found = notes.iter().find(|n| n.id == "two-preconditions:Custom.P");
        found.map(|note| {
            assert_eq!(note.severity, Severity::Block);
            assert!(note.text.contains("Custom.P"), "{}", note.text);
        })
    };
    assert!(blocks(json!("SELECT SECRET1"), json!("SELECT SECRET2")).is_some());
    for (outer, inner) in [
        (json!("SELECT 1"), json!("")),
        (json!(""), json!("SELECT 1")),
        (json!("SELECT 1"), Value::Null),
        (Value::Null, json!("SELECT 1")),
    ] {
        assert!(blocks(outer, inner).is_none());
    }
}

#[test]
fn tools_block() {
    let (_, notes) = upgraded(|c| {
        c.put_definition(json!({"name": "Custom.T", "tools": [
            {"name": "ToolA", "url": "https://SECRET1"}, {"name": "ToolB"}]}));
        let mut names = c.artifacts();
        names.push("Windows.Sysinternals.Autoruns".into());
        c.set_artifacts(&names);
    });
    assert_eq!(
        serious(&notes),
        [
            "artifact-tools:Custom.T",
            "artifact-tools:Windows.Sysinternals.Autoruns"
        ]
    );
    let block = note(&notes, "artifact-tools:Custom.T");
    assert_eq!(block.severity, Severity::Block);
    assert!(block.text.contains("ToolA, ToolB") && !block.text.contains("SECRET1"));

    // The base version cannot carry them over either.
    let mut c = sample();
    c.put_definition(json!({"name": "Custom.T", "tools": [{"name": "ToolA"}]}));
    let (_, notes) = upgrade(c, Some((0, 77, 6)), cat());
    assert_eq!(serious(&notes), ["artifact-tools:Custom.T"]);
}

#[test]
fn a_tool_without_a_name_blocks() {
    for tools in [json!([{"name": ""}]), json!([{}]), json!(["x"])] {
        let (_, notes) = upgraded(|c| {
            c.put_definition(json!({"name": "Custom.T", "tools": tools}));
        });
        assert_eq!(serious(&notes), ["artifact-tools:Custom.T"]);
        let text = &note(&notes, "artifact-tools:Custom.T").text;
        assert!(text.contains("(unnamed tool)"), "{text}");
    }
}

#[test]
fn tools_of_replaced_definitions_block() {
    for name in [KAPE, "Collector", FETCH_BINARY, TRIAGE] {
        let (_, notes) = upgraded(|c| {
            let mut def = c.definition(name).cloned().unwrap_or(json!({"name": name}));
            def["tools"] = json!([{"name": "ToolA"}]);
            c.put_definition(def);
        });
        let ids: Vec<&Note> = notes
            .iter()
            .filter(|n| n.severity == Severity::Block)
            .collect();
        assert_eq!(ids.len(), 1, "{name}: {notes:#?}");
        assert_eq!(ids[0].id, format!("artifact-tools:{name}"));
        assert!(ids[0].text.contains("ToolA"));
    }
}

#[test]
fn tools_of_a_kept_definition_are_reported_once() {
    let (_, notes) = upgraded(|c| {
        c.put_definition(json!({"name": "Custom.T", "tools": [{"name": "ToolA"}]}));
        select(c, &["Custom.T", "Custom.T/Part"]);
    });
    assert_eq!(serious(&notes), ["artifact-tools:Custom.T"]);
}

#[test]
fn pgp_blocks() {
    let (c, notes) = upgraded(|c| c.set_param("encryption_scheme", json!("PGP")));
    let settings = Settings::read(&c, cat());
    assert_eq!(settings.protection, Protection::Unsupported("PGP".into()));
    assert!(settings.validate(&settings).iter().any(|p| p.blocking));
    // `validate` blocks until another choice is made; a Block note would never go away.
    assert_eq!(note(&notes, "pgp").severity, Severity::Info);
}

#[test]
fn changed_defaults_are_noted_for_selected_artifacts() {
    let name = "Windows.Detection.TemplateInjection";
    let id = format!("changed-defaults:{name}");
    let c = {
        let mut c = sample();
        select(&mut c, &[name]);
        c
    };
    let (_, notes) = upgrade(c.clone(), OLD, cat());
    assert!(note(&notes, &id).text.contains("SearchGlob"));
    assert!(has(&upgrade(c.clone(), None, cat()).1, &id));
    assert!(!has(&upgrade(c, Some((0, 75, 0)), cat()).1, &id));
    assert!(!has(&upgraded(|_| {}).1, &id));
    let (_, notes) = upgraded(|c| {
        select(c, &[name]);
        embed(c, name, "SELECT 1 FROM scope()");
    });
    assert!(!has(&notes, &id));
}

#[test]
fn base_version_untouched() {
    for c in [sample(), upgraded(|_| {}).0] {
        let (after, notes) = upgrade(c.clone(), Some((0, 77, 6)), cat());
        assert_eq!(semantically_equal(&c, &after), Ok(()));
        assert!(after == c);
        assert_eq!(notes, []);
    }
}

#[test]
fn upgrade_twice_is_stable() {
    let (once, _) = upgraded(|_| {});
    let (again, notes) = upgrade(once.clone(), Some((0, 77, 6)), cat());
    assert!(again == once);
    assert_eq!(notes, []);
    // Even if the version is lost, nothing is converted a second time.
    let (again, notes) = upgrade(once.clone(), None, cat());
    assert!(again == once);
    assert_eq!(serious(&notes), [""; 0]);
}

#[test]
fn general_note_always() {
    for version in [None, Some((0, 73, 0)), OLD, Some((0, 77, 5))] {
        let (_, notes) = upgrade(sample(), version, cat());
        let general = note(&notes, "general");
        assert_eq!(general.severity, Severity::Info);
        assert!(general.text.contains("test") && general.text.contains("amd64"));
    }
}

#[test]
fn old_and_unknown_versions_are_noted() {
    let ids = |version| {
        let (_, notes) = upgrade(sample(), version, cat());
        assert_eq!(serious(&notes), [""; 0]);
        (has(&notes, "old-version"), has(&notes, "version-unknown"))
    };
    assert_eq!(ids(None), (false, true));
    assert_eq!(ids(Some((0, 73, 4))), (true, false));
    assert_eq!(ids(Some((0, 74, 0))), (false, false));
}

#[test]
fn note_ids_are_unique() {
    let (_, notes) = upgraded(|c| {
        let query = "SELECT * FROM Artifact.Windows.Gone()\nSELECT * FROM Artifact.Windows.Gone()";
        embed(c, "Custom.A", query);
        select(c, &["Windows.Gone", KAPE, "Windows.Gone", "Custom.A"]);
        set_args(
            c,
            KAPE,
            json!({"NoSuch": "Y", "nosuch": "Y", "NTFS_CACHE_TIME": "1"}),
        );
    });
    let ids: HashSet<&str> = notes.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(ids.len(), notes.len(), "{notes:#?}");
}
