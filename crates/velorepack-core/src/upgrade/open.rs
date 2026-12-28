//! Opening a collector exe. It is only ever read as bytes, never run.

use std::path::Path;

use super::{Note, Notes, PARAMETERS_SELECT, Severity, shown, upgrade};
use crate::Error;
use crate::catalog::Catalog;
use crate::config::{COLLECTOR, CollectorConfig};
use crate::container::{Arch, ExeInfo, bundled_tools, exe_info, read_block};

/// A collector, ready to edit.
pub struct Opened {
    /// The upgraded settings, or if `view_only` is set the settings as found, without arguments
    /// the collector's version ignored.
    pub config: CollectorConfig,
    pub notes: Vec<Note>,
    pub info: ExeInfo,
    /// Why this collector can be viewed but not saved.
    pub view_only: Option<String>,
}

/// Like `open_bytes`, and also recognises legacy builds, which only the file name gives away.
pub fn open_path(path: &Path, cat: &Catalog) -> Result<Opened, Error> {
    let exe = std::fs::read(path)?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    open(&exe, name.to_lowercase().contains("-legacy"), cat)
}

pub fn open_bytes(exe: &[u8], cat: &Catalog) -> Result<Opened, Error> {
    open(exe, false, cat)
}

fn open(exe: &[u8], legacy: bool, cat: &Catalog) -> Result<Opened, Error> {
    let mut config = CollectorConfig::parse(&read_block(exe)?).map_err(name_other_config)?;
    if config.definition(COLLECTOR).is_none() {
        return Err(Error::NotACollector);
    }
    let info = exe_info(exe)?;
    let view_only = view_only(info, legacy, cat);
    if view_only.is_some() {
        if info.version.is_none_or(|v| v < PARAMETERS_SELECT) {
            drop_dormant_args(&mut config);
        }
        return Ok(Opened {
            config,
            notes: Vec::new(),
            info,
            view_only,
        });
    }

    let mut notes = Notes::default();
    let tools = bundled_tools(exe);
    if !tools.is_empty() {
        notes.add(
            Severity::Block,
            "bundled-tools",
            format!(
                "This collector contains third-party tools ({}), which VeloRepack can't carry \
                 over. It can't be saved.",
                tools.join(", ")
            ),
        );
    }
    let (config, upgrade_notes) = upgrade(config, info.version, cat);
    notes.0.extend(upgrade_notes);
    Ok(Opened {
        config,
        notes: notes.0,
        info,
        view_only,
    })
}

/// Removes arguments for artifacts that are not listed. `Settings::read` takes them as selected,
/// which they are not in a version before `PARAMETERS_SELECT`.
fn drop_dormant_args(c: &mut CollectorConfig) {
    let names = c.artifacts();
    let mut args = c.artifact_args();
    args.retain(|name, _| names.contains(name));
    if args != c.artifact_args() {
        c.set_artifact_args(&args);
    }
}

/// Says which kind of settings a client or server exe holds, without any of its keys.
fn name_other_config(err: Error) -> Error {
    let Error::NoAutoexec { found } = err else {
        return err;
    };
    let has = |key: &str| found.iter().any(|k| k == key);
    // A server's settings include a client section.
    if ["Frontend", "GUI", "CA", "Datastore"].into_iter().any(has) {
        Error::OtherConfig("Velociraptor server settings")
    } else if has("Client") {
        Error::OtherConfig("Velociraptor client settings")
    } else {
        Error::NotACollector
    }
}

fn view_only(info: ExeInfo, legacy: bool, cat: &Catalog) -> Option<String> {
    let build = match info.arch {
        Arch::X86 => Some("a 32-bit build"),
        Arch::Arm64 => Some("an ARM64 build"),
        Arch::Other(_) => Some("not an amd64 build"),
        Arch::Amd64 if legacy => Some("a legacy Windows build"),
        Arch::Amd64 => None,
    };
    if let Some(build) = build {
        return Some(format!(
            "This collector is {build}. You can view it but not save it, because the new \
             collector would be a standard amd64 build and might not run on the same computers."
        ));
    }
    let base = cat.base_version();
    info.version.filter(|v| *v > base).map(|version| {
        format!(
            "This collector uses Velociraptor {}, which is newer than {}. You can view it but \
             not save it, because that would be a downgrade.",
            shown(version),
            shown(base)
        )
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use serde_json::json;

    use super::super::fixtures::*;
    use super::super::{Severity, open_bytes, open_path};
    use crate::Error;
    use crate::catalog::TRIAGE;
    use crate::container::Arch;
    use crate::container::tests::{fake_collector, with_bundled_tool};
    use crate::settings::Settings;
    use crate::test_support::sample;

    const AMD64: u16 = 0x8664;

    fn collector(machine: u16, version: Option<(u16, u16, u16)>) -> Vec<u8> {
        fake_collector(machine, version, &sample().to_bytes())
    }

    fn refusal(plain: &[u8]) -> Error {
        let exe = fake_collector(AMD64, OLD, plain);
        open_bytes(&exe, cat()).err().expect("opened")
    }

    #[test]
    fn supported_collector_is_upgraded() {
        let opened = open_bytes(&collector(AMD64, OLD), cat()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((opened.info.arch, opened.info.version), (Arch::Amd64, OLD));
        assert_eq!(opened.view_only, None);
        assert_eq!(opened.config.artifacts()[1], TRIAGE);
        assert!(has(&opened.notes, "general"));
    }

    #[test]
    fn newer_and_x86_view_only() {
        for (machine, version, reason) in [
            (AMD64, (0, 78, 0), "0.78.0"),
            (AMD64, (0, 77, 7), "0.77.7"),
            (0x14c, (0, 74, 5), "32-bit"),
            (0xaa64, (0, 74, 5), "ARM64"),
            (0x200, (0, 74, 5), "amd64"),
        ] {
            let exe = collector(machine, Some(version));
            let opened = open_bytes(&exe, cat()).unwrap_or_else(|e| panic!("{e}"));
            assert!(opened.view_only.unwrap().contains(reason), "{reason}");
            // Shown as found.
            assert!(opened.config == sample());
            assert_eq!(opened.notes, []);
        }
    }

    /// Collectors before 0.77.4 did not collect what only `Parameters` names.
    #[test]
    fn dormant_arguments_are_not_shown_as_selected() {
        let dormant = "Windows.System.TaskScheduler";
        let mut c = sample();
        set_args(&mut c, dormant, json!({"Key": "x"}));
        for (machine, version, selected) in [
            (0x14c, Some((0, 74, 5)), false),
            (0x14c, Some((0, 77, 3)), false),
            (0x14c, None, false),
            (0x14c, Some((0, 77, 4)), true),
            (AMD64, Some((0, 78, 0)), true),
        ] {
            let exe = fake_collector(machine, version, &c.to_bytes());
            let opened = open_bytes(&exe, cat()).unwrap_or_else(|e| panic!("{e}"));
            assert!(opened.view_only.is_some());
            let shown = Settings::read(&opened.config, cat());
            let listed = shown.artifacts.iter().any(|a| a == dormant);
            assert_eq!(listed, selected, "{version:?}");
            let kept = if selected { &c } else { &sample() };
            assert_eq!(opened.config.artifact_args(), kept.artifact_args());
            assert_eq!(opened.config.artifacts(), sample().artifacts());
        }
    }

    #[test]
    fn a_legacy_collectors_dormant_arguments_are_not_shown() {
        let mut c = sample();
        set_args(&mut c, "Windows.System.TaskScheduler", json!({}));
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("collector-legacy.exe");
        fs::write(&path, fake_collector(AMD64, OLD, &c.to_bytes())).unwrap();
        let opened = open_path(&path, cat()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(opened.config.artifact_args(), sample().artifact_args());
    }

    #[test]
    fn unreadable_version_counts_as_old() {
        let opened = open_bytes(&collector(AMD64, None), cat()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(opened.view_only, None);
        assert!(has(&opened.notes, "version-unknown"));
        assert_eq!(opened.config.artifacts()[1], TRIAGE);
    }

    #[test]
    fn legacy_file_names_are_view_only() {
        let folder = tempfile::tempdir().unwrap();
        // Only the file's own name counts.
        let folder = folder.path().join("x-legacy");
        fs::create_dir(&folder).unwrap();
        for (name, legacy) in [
            (
                "Collector_velociraptor-v0.74.5-windows-amd64-legacy.exe",
                true,
            ),
            ("collector-LEGACY.exe", true),
            ("collector.exe", false),
        ] {
            let path = folder.join(name);
            fs::write(&path, collector(AMD64, OLD)).unwrap();
            let opened = open_path(&path, cat()).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(opened.view_only.is_some(), legacy, "{name}");
            assert_eq!(opened.config == sample(), legacy, "{name}");
        }
        let missing = open_path(&folder.join("none.exe"), cat());
        assert!(matches!(missing, Err(Error::Io(_))));
    }

    #[test]
    fn bundled_tools_block() {
        for version in [OLD, Some((0, 77, 6))] {
            let exe = with_bundled_tool(collector(AMD64, version), "WinPmem");
            let opened = open_bytes(&exe, cat()).unwrap_or_else(|e| panic!("{e}"));
            let block = note(&opened.notes, "bundled-tools");
            assert_eq!(block.severity, Severity::Block);
            assert!(block.text.contains("WinPmem"));
        }
    }

    #[test]
    fn other_configs_are_named_without_keys() {
        for (config, kind) in [
            (
                json!({"version": {}, "Client": {"nonce": "SECRET1"}}),
                "client settings",
            ),
            (
                json!({"Client": {"nonce": "SECRET1"}, "Frontend": {"private_key": "SECRET2"}}),
                "server settings",
            ),
        ] {
            let err = refusal(config.to_string().as_bytes());
            let text = err.to_string();
            assert!(text.starts_with("This isn't a configured offline collector."));
            assert!(text.contains(kind), "{text}");
            for hidden in ["SECRET", "nonce", "private_key", "Frontend"] {
                assert!(!format!("{text} {err:?}").contains(hidden));
            }
        }
        for config in [
            json!({"SECRET1": 1}),
            json!({"autoexec": {"argv": ["gui"]}}),
        ] {
            let err = refusal(config.to_string().as_bytes());
            assert!(matches!(err, Error::NotACollector), "{err:?}");
        }
    }

    #[test]
    fn damaged_files_are_errors() {
        let exe = collector(AMD64, OLD);
        // Up to the last bytes of the settings; cutting the filler after them does no harm.
        for len in (0..exe.len() - 64).step_by(97) {
            assert!(open_bytes(&exe[..len], cat()).is_err(), "{len}");
        }
        let config_only = crate::container::compress(&sample().to_bytes());
        let mut not_pe = b"###<Begin Embedded Config>\n".to_vec();
        not_pe.extend(config_only);
        assert!(matches!(open_bytes(&not_pe, cat()), Err(Error::Damaged(_))));
    }

    /// Reads the file as bytes; nothing is run.
    #[test]
    #[ignore = "needs VELOREPACK_SAMPLE"]
    fn real_sample_opens() {
        let path = std::env::var_os("VELOREPACK_SAMPLE").expect("VELOREPACK_SAMPLE");
        let opened = open_path(Path::new(&path), cat()).unwrap_or_else(|e| panic!("{e}"));
        println!("{:?} view only: {:?}", opened.info, opened.view_only);
        for note in &opened.notes {
            println!("{:?} [{}] {}", note.severity, note.id, note.text);
        }
        assert_eq!(opened.view_only, None);
        assert_eq!(opened.config.artifacts().len(), 17);
        assert_eq!(serious(&opened.notes), [""; 0]);
        let problems = Settings::read(&opened.config, cat()).validate();
        assert!(problems.iter().all(|p| !p.blocking), "{problems:?}");
    }
}
