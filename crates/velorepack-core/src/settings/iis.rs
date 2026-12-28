//! IIS log collection, which more than one triage target brings in.

use super::{FilePolicy, IisState, Settings, Triage, list_text, string_list};
use crate::catalog::{Catalog, TRIAGE};

const IIS: &str = "IISLogFiles";
/// The targets whose rules include all of `IISLogFiles`; a test checks this against the
/// shipped definition.
const IIS_INCLUDERS: [&str; 2] = ["ServerTriage", "WebServers"];
/// The triage parameter naming meta-targets, collected together with `Targets`.
const HIGH_LEVEL: &str = "HighLevelTargets";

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

    pub(super) fn high_level_targets(&self) -> Vec<String> {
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

    use super::super::fixtures::{arg, cat, settings};
    use super::*;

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
}
