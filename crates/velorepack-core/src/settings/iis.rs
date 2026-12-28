//! IIS log collection, which more than one triage target brings in.

use super::{FilePolicy, HIGH_LEVEL, IisState, Settings, Triage, list_text, string_list};
use crate::catalog::{Catalog, TRIAGE};

const IIS: &str = "IISLogFiles";
/// The targets whose rules include all of `IISLogFiles`; a test checks this against the
/// shipped definition.
const IIS_INCLUDERS: [&str; 2] = ["ServerTriage", "WebServers"];

impl Settings {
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

    /// The meta-targets that triage collects together with `Triage::targets`.
    pub fn high_level_targets(&self) -> Vec<String> {
        self.args
            .get(TRIAGE)
            .and_then(|args| args.get(HIGH_LEVEL))
            .map(|list| string_list(list))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Read;

    use serde_json::json;

    use super::super::fixtures::{arg, cat, read, settings, upgraded};
    use super::*;
    use crate::config::CollectorConfig;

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

    /// Triage with no `Targets`, whose definition defaults the high-level targets to `default`.
    fn defaulted(default: serde_json::Value) -> CollectorConfig {
        let mut c = upgraded();
        let mut definition = cat().triage().clone();
        for p in definition["parameters"].as_array_mut().unwrap() {
            if p["name"] == HIGH_LEVEL {
                p["default"] = default.clone();
            }
        }
        c.put_definition(definition);
        let mut args = c.artifact_args();
        args[TRIAGE]["Targets"] = json!("[]");
        c.set_artifact_args(&args);
        c
    }

    fn stored(c: &CollectorConfig) -> Option<serde_json::Value> {
        c.artifact_args().get(TRIAGE)?.get(HIGH_LEVEL).cloned()
    }

    #[test]
    fn defaulted_high_level_targets_are_in_effect() {
        for default in [json!(r#"["ServerTriage"]"#), json!(["ServerTriage"])] {
            let mut s = read(&defaulted(default));
            assert_eq!(s.iis(), IisState::IncludedBy("ServerTriage"));
            assert!(
                s.validate(&s).iter().all(|p| !p.blocking),
                "{:?}",
                s.validate(&s)
            );
            s.set_iis(false, cat());
            assert!(s.triage.is_some());
            assert_eq!(s.iis(), IisState::IncludedBy("ServerTriage"));
        }
    }

    #[test]
    fn an_untouched_default_stays_out_of_storage() {
        let before = defaulted(json!(r#"["ServerTriage"]"#));
        let mut c = before.clone();
        let mut s = read(&c);
        s.apply(&mut c, cat());
        assert!(c == before);

        s.output_folder = r"D:\Out".into();
        s.triage.as_mut().unwrap().drives = vec!["E:".into()];
        arg(&mut s, TRIAGE, "MaxFileSize", "10");
        s.apply(&mut c, cat());
        assert_eq!(c.artifact_args()[TRIAGE]["MaxFileSize"], "10");
        assert_eq!(stored(&c), None);
    }

    #[test]
    fn cleared_high_level_targets_are_written_as_an_empty_list() {
        let clear: [fn(&mut Settings); 3] = [
            |s| arg(s, TRIAGE, HIGH_LEVEL, "[]"),
            |s| {
                s.args.get_mut(TRIAGE).unwrap().remove(HIGH_LEVEL);
            },
            |s| {
                s.args.remove(TRIAGE);
            },
        ];
        // Whether the collector left the argument to the default or stored it.
        for explicit in [false, true] {
            for clear in clear {
                let mut c = defaulted(json!(r#"["ServerTriage"]"#));
                if explicit {
                    let mut args = c.artifact_args();
                    args[TRIAGE][HIGH_LEVEL] = json!(r#"["WebServers"]"#);
                    c.set_artifact_args(&args);
                }
                let mut s = read(&c);
                clear(&mut s);
                s.apply(&mut c, cat());
                assert_eq!(stored(&c), Some(json!("[]")));
                assert_eq!(read(&c).iis(), IisState::Off);
            }
        }
    }

    #[test]
    fn turning_off_a_defaulted_iis_target_is_stored() {
        let mut c = defaulted(json!(r#"["IISLogFiles","_Live"]"#));
        let mut s = read(&c);
        assert_eq!(s.iis(), IisState::On);
        s.set_iis(false, cat());
        s.apply(&mut c, cat());
        assert_eq!(stored(&c), Some(json!(r#"["_Live"]"#)));
        assert_eq!(read(&c).iis(), IisState::Off);
    }

    #[test]
    fn newly_added_triage_does_not_pick_up_a_leftover_default() {
        let mut c = defaulted(json!(r#"["ServerTriage"]"#));
        let mut artifacts = c.artifacts();
        artifacts.retain(|a| a != TRIAGE);
        c.set_artifacts(&artifacts);
        c.set_artifact_args(&serde_json::Map::new());
        let mut s = read(&c);
        s.set_iis(true, cat());
        s.apply(&mut c, cat());
        assert_eq!(stored(&c), Some(json!("[]")));
        assert_eq!(read(&c).iis(), IisState::On);
    }

    #[test]
    fn the_shipped_default_adds_no_targets() {
        let s = read(&upgraded());
        assert!(!s.args.contains_key(TRIAGE));
        assert_eq!(s.iis(), IisState::Off);
    }
}
