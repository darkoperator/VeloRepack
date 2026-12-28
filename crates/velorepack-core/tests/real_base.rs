//! Checks against the real v0.77.6 exe. It is only ever run with explicit arguments.

use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::Command;

use sha2::{Digest, Sha256};
use velorepack_core::catalog::extra_paths_definition;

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
#[test]
#[ignore = "needs VELOREPACK_BASE_EXE"]
fn extra_paths_collects_exactly_what_was_typed() {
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
