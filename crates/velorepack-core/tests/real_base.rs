//! Checks against the real v0.77.6 exe. It is only ever run with explicit arguments.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use velorepack_core::base::{BaseExe, BaseStore};
use velorepack_core::catalog::{Catalog, Destination};
use velorepack_core::config::CollectorConfig;
use velorepack_core::save::{IfExists, SaveRequest, Saved, estimate, save};
use velorepack_core::settings::{Protection, Settings, upload_fields};
use velorepack_core::upgrade::{Opened, open_path};

const BASE_SHA256: &str = "7b7e345f920fdb5cce6929f65be94e581d292d6f9d834d9c65b9cacbad732863";

/// The exe named by `VELOREPACK_BASE_EXE`, refused unless it is the pinned release.
fn base_exe() -> PathBuf {
    let path = std::env::var_os("VELOREPACK_BASE_EXE").expect("VELOREPACK_BASE_EXE");
    // Absolute so that a bare file name is never looked up on PATH instead.
    let path = std::path::absolute(path).unwrap();
    let hash: String = Sha256::digest(fs::read(&path).unwrap())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hash, BASE_SHA256, "not the pinned v0.77.6 exe");
    path
}

/// The design rests on `Windows.Search.FileFinder` accepting the typed paths from another
/// artifact. This collects only from a temp folder made here.
#[cfg(windows)]
#[test]
#[ignore = "needs VELOREPACK_BASE_EXE"]
fn extra_paths_collects_exactly_what_was_typed() {
    use std::io::Read;
    use std::process::Command;
    use velorepack_core::catalog::extra_paths_definition;

    let exe = base_exe();
    let temp = tempfile::tempdir().unwrap();
    // A glob matches the names a folder lists, so an 8.3 short name in %TEMP% (`USERNA~1`)
    // would match nothing. Use the long form, without the `\\?\` that `canonicalize` adds.
    let long = temp.path().canonicalize().unwrap().display().to_string();
    let root = PathBuf::from(long.strip_prefix(r"\\?\").unwrap_or(&long));
    let definitions = root.join("definitions");
    let data = root.join("data");
    let sub = data.join("sub");
    fs::create_dir_all(&definitions).unwrap();
    fs::create_dir_all(&sub).unwrap();
    fs::write(
        definitions.join("ExtraPaths.yaml"),
        serde_yaml_ng::to_string(&extra_paths_definition()).unwrap(),
    )
    .unwrap();
    // Windows does not allow `"` in a file name, so the quotes are single ones.
    let plain = data.join("a.txt");
    let awkward = sub.join("b, 'ü'.txt");
    let folder = data.join("folder");
    fs::create_dir(&folder).unwrap();
    for (path, text) in [
        (plain.clone(), "marker-plain"),
        (awkward.clone(), "marker-awkward"),
        (folder.join("c.log"), "marker-in-folder"),
        (data.join("unlisted.txt"), "marker-unlisted"),
    ] {
        fs::write(path, text).unwrap();
    }

    let paths = serde_json::json!([plain, awkward, format!(r"{}\**", folder.display())]);
    let output = root.join("out.zip");
    let run = Command::new(exe)
        .current_dir(&root)
        .args(["artifacts", "collect", "Custom.VeloRepack.ExtraPaths"])
        .arg("--definitions")
        .arg(&definitions)
        .arg("--args")
        .arg(format!("Paths={paths}"))
        .arg("--output")
        .arg(&output)
        .output()
        .unwrap();
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(run.status.success(), "{log}");

    let mut zip = zip::ZipArchive::new(fs::File::open(&output).expect(&log)).unwrap();
    let mut contents = Vec::new();
    let mut names = Vec::new();
    for i in 0..zip.len() {
        let mut file = zip.by_index(i).unwrap();
        names.push(file.name().unwrap().into_owned());
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        contents.push(bytes);
    }
    let holds = |marker: &str| contents.iter().any(|c| c == marker.as_bytes());
    for marker in ["marker-plain", "marker-awkward", "marker-in-folder"] {
        assert!(holds(marker), "{marker} missing from {names:?}\n{log}");
    }
    assert!(!holds("marker-unlisted"), "{names:?}");
}

/// The opened sample, the official exe and a folder to save in, which is deleted at the end.
struct Sample {
    dir: tempfile::TempDir,
    base: BaseExe,
    source: PathBuf,
    opened: Opened,
}

impl Sample {
    fn open() -> Self {
        let source =
            PathBuf::from(std::env::var_os("VELOREPACK_SAMPLE").expect("VELOREPACK_SAMPLE"));
        let dir = tempfile::tempdir().unwrap();
        let store = BaseStore::at(dir.path().join("base"));
        let mut base = store.import(&base_exe()).unwrap();
        if !cfg!(windows) {
            let reader = std::env::var_os("VELOREPACK_READER").expect("VELOREPACK_READER");
            base = store.import(Path::new(&reader)).unwrap();
        }
        let base = base.unwrap();
        let opened = open_path(&source, Catalog::builtin()).unwrap_or_else(|e| panic!("{e}"));
        Self {
            dir,
            base,
            source,
            opened,
        }
    }

    fn settings(&self) -> Settings {
        Settings::read(&self.opened.config, Catalog::builtin())
    }

    /// Saves, checks that the opened file did not change, and returns the settings that the
    /// official exe reads from the new one. The new one is never run.
    fn save(&self, settings: &Settings) -> (Saved, CollectorConfig) {
        let before = Sha256::digest(fs::read(&self.source).unwrap());
        let bytes = self.base.bytes().unwrap();
        let folder = self.dir.path().join("out");
        fs::create_dir_all(&folder).unwrap();
        let dest = folder.join("saved.exe");
        // From an earlier save.
        let _ = fs::remove_file(&dest);
        let expected = estimate(&bytes, &self.opened.config, settings, Catalog::builtin());
        let saved = save(
            &bytes,
            &self.base,
            Catalog::builtin(),
            SaveRequest {
                config: &self.opened.config,
                settings,
                notes: &self.opened.notes,
                acknowledged: &BTreeSet::new(),
                source: &self.source,
                dest: &dest,
                if_exists: IfExists::Refuse,
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
        println!("used {} of {} bytes", saved.used, saved.capacity);
        assert_eq!((saved.used, saved.capacity), expected);
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
        assert!(before == Sha256::digest(fs::read(&self.source).unwrap()));
        let readback = self.read(&dest);
        (saved, readback)
    }

    fn read(&self, collector: &Path) -> CollectorConfig {
        let text = self.base.show_config(collector).unwrap();
        CollectorConfig::parse(&text).unwrap_or_else(|e| panic!("{e}"))
    }
}

#[test]
#[ignore = "needs VELOREPACK_BASE_EXE and VELOREPACK_SAMPLE"]
fn sample_unmodified_fits() {
    let sample = Sample::open();
    let settings = sample.settings();
    let (saved, readback) = sample.save(&settings);
    assert!(saved.used * 100 < saved.capacity * 75);
    assert!(Settings::read(&readback, Catalog::builtin()) == settings);
}

#[test]
#[ignore = "needs VELOREPACK_BASE_EXE and VELOREPACK_SAMPLE"]
fn sample_all_five_changes() {
    const PASSWORD: &str = "p\"w, ü ";
    let paths = [r"D:\Shares\Finance\**", r"E:\Logs, old\'x'\*.log"];
    let sample = Sample::open();
    let mut settings = sample.settings();
    settings.temp_folder = r"E:\Temp".into();
    settings.protection = Protection::Password(PASSWORD.into());
    let triage = settings.triage.as_mut().unwrap();
    triage.drives = ["C:", "D:", "E:"].map(String::from).into();
    triage.targets.push("IISLogFiles".into());
    settings.extra_paths = paths.map(String::from).into();

    let (_, readback) = sample.save(&settings);
    // The raw values, without the code that wrote them.
    let argv = readback.argv();
    let at = argv.iter().position(|a| a == "--tempdir").unwrap();
    assert_eq!(argv[at + 1], r"E:\Temp");
    assert_eq!(readback.param_text("encryption_scheme"), "Password");
    let json = |text: &str| serde_json::from_str::<Value>(text).unwrap();
    let encryption = json(&readback.param_text("encryption_args"));
    assert!(encryption["password"] == PASSWORD);
    let args = readback.artifact_args();
    let arg = |artifact: &str, name: &str| json(args[artifact][name].as_str().unwrap());
    let triage = "Windows.Triage.Targets";
    assert_eq!(arg(triage, "Devices"), json!(["C:", "D:", "E:"]));
    let targets = arg(triage, "Targets");
    assert!(targets.as_array().unwrap().contains(&json!("IISLogFiles")));
    assert_eq!(arg("Custom.VeloRepack.ExtraPaths", "Paths"), json!(paths));
    assert_eq!(readback.artifacts().len(), 18);
    // And everything else.
    assert!(Settings::read(&readback, Catalog::builtin()) == settings);
}

/// A value with characters that JSON or YAML could mangle, in the form that the field needs.
fn awkward(field: &str) -> String {
    const ODD: &str = "ü'\" \\n %TEMP% : # - {x}, 日本\t ";
    // Put together here, so that nothing that looks like a key is in the source.
    let pem = |kind: &str| format!("-----BEGIN {kind}-----\r\nab+/=\r\n-----END {kind}-----\r\n");
    match field {
        "GCSKey" => {
            let key = json!({"project_id": ODD, "private_key": pem(&["PRIVATE", "KEY"].join(" "))});
            serde_json::to_string_pretty(&key).unwrap()
        }
        "privatekey" => {
            // The frame of a key: a sequence that starts with a version.
            let der = [&[0x30, 33, 2, 1, 0][..], &[0xfb; 30]].concat();
            let key = BASE64_STANDARD.encode(der);
            pem(&["PRIVATE", "KEY"].join(" ")).replace("ab+/=", &key)
        }
        "sas_url" | "url" => {
            "https://x.example.com:8443/ü'\"%20\\c?sp=c&sig=a%2Bb%3D&x={y}#z".into()
        }
        "endpoint" => "[2001:db8::1]:2222".into(),
        "server_address" => r"\\10.0.0.1:445\ü 'x', {y}$ #1\ß & (sub)".into(),
        // Velociraptor can't use a colon or a backslash here.
        "username" => format!(" {field} {ODD}").replace([':', '\\'], ";"),
        // The one form that Velociraptor can match, so nothing in it can be awkward.
        "hostkey" => {
            let part = |part: &[u8]| [&(part.len() as u32).to_be_bytes(), part].concat();
            let blob = [part(b"ssh-ed25519"), part(&[0xfb; 32])].concat();
            format!("ssh-ed25519 {}", BASE64_STANDARD.encode(blob))
        }
        "noverifycert" => "true".into(),
        _ => format!(" {field} {ODD}"),
    }
}

/// Only saved and read back: nothing is uploaded or contacted.
#[test]
#[ignore = "needs VELOREPACK_BASE_EXE and VELOREPACK_SAMPLE"]
fn every_destination_survives_awkward_values() {
    let sample = Sample::open();
    let before = sample.settings();
    for destination in Destination::ALL {
        let mut settings = before.clone();
        settings.set_destination(&before, Some(destination));
        let mut expected = json!({});
        for field in upload_fields(destination) {
            let value = awkward(field.name);
            settings.set_upload_arg(&before, field.name, &value);
            expected[field.name] = match field.boolean {
                true => json!(true),
                false => json!(value),
            };
        }
        let (_, readback) = sample.save(&settings);
        let query = Catalog::builtin().collector_query(destination);
        assert_eq!(readback.collector_query().trim(), query.trim());
        if destination != Destination::Zip {
            let args: Value = serde_json::from_str(&readback.param_text("target_args")).unwrap();
            assert!(args == expected, "{destination:?}");
        }
        assert!(Settings::read(&readback, Catalog::builtin()) == settings);
        println!("{destination:?}: read back as intended");
    }
}

/// Velociraptor must hand these fields back as they are, or saving such a collector would be
/// refused.
#[test]
#[ignore = "needs VELOREPACK_BASE_EXE and VELOREPACK_SAMPLE"]
fn custom_artifact_fields_survive() {
    const NAME: &str = "Custom.VeloRepack.Test";
    const PER_SOURCE: &str = "Custom.VeloRepack.PerSource";
    let fields = json!({
        "precondition": "SELECT OS FROM info() WHERE OS = 'windows'",
        "required_permissions": ["EXECVE", "FILESYSTEM_READ"],
        "impersonate": "some-user",
        "resources": {
            "timeout": 600,
            "ops_per_second": 50,
            "cpu_limit": 20,
            "iops_limit": 100,
            "max_rows": 1_000_000,
            "max_upload_bytes": 5_368_709_120_u64,
        },
    });
    let mut definition = json!({
        "name": NAME,
        "type": "CLIENT",
        "sources": [{"name": "One", "query": "SELECT * FROM info()\n"}],
    });
    for (field, value) in fields.as_object().unwrap() {
        definition[field] = value.clone();
    }
    let mut sample = Sample::open();
    sample.opened.config.put_definition(definition);
    // In its own artifact: Velociraptor refuses one with a precondition at both levels.
    let source_precondition = "SELECT OS FROM info()";
    let source = json!({"precondition": source_precondition, "query": "SELECT 1 FROM scope()"});
    sample
        .opened
        .config
        .put_definition(json!({"name": PER_SOURCE, "sources": [source]}));
    let mut names = sample.opened.config.artifacts();
    names.extend([NAME.into(), PER_SOURCE.into()]);
    sample.opened.config.set_artifacts(&names);

    let (_, readback) = sample.save(&sample.settings());
    let theirs = readback.definition(NAME).unwrap();
    for (field, value) in fields.as_object().unwrap() {
        assert_eq!(&theirs[field], value, "{field}");
    }
    let per_source = readback.definition(PER_SOURCE).unwrap();
    assert_eq!(
        per_source["sources"][0]["precondition"],
        source_precondition
    );
}
