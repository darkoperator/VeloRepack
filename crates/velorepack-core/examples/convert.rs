//! A developer tool over the library: converts a collector, mainly to make the ones for the VM
//! test in `docs/vm-checklist.md`. It never runs a collector. Run nothing it writes on a machine
//! where a collection is not wanted.

use std::collections::BTreeSet;
use std::error::Error as StdError;
use std::ffi::OsString;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::Value;
use velorepack_core::Error;
use velorepack_core::base::BaseStore;
use velorepack_core::catalog::{Catalog, Destination, extra_paths_definition};
use velorepack_core::save::{IfExists, SaveRequest, save};
use velorepack_core::settings::{
    IisState, Protection, Settings, changes, normalise_drive, normalise_extra_path, upload_fields,
};
use velorepack_core::upgrade::{Severity, open_path};

const USAGE: &str = r"Usage: convert <in.exe> <out.exe> [options]

  --base <path>        the official Velociraptor exe or .exe.gz (or set VELOREPACK_BASE_EXE)
  --extra-path <path>  also collect this file, folder (ends with \) or glob; repeatable
  --temp <folder>      temp folder on the target
  --output <folder>    folder on the target for the results
  --password-stdin     protect the zip with the first line piped into standard input
  --certificate <file> protect the zip with this certificate instead (PEM, RSA key of at least
                       2048 bits). Only its private key opens the zip
  --upload <type>      send the zip to zip (stay local), s3, gcs, azure, smb, sftp or webdav.
                       Pipe the arguments into standard input as a JSON object, after the
                       password line if there is one. They replace the collector's own.
                       zip has none
  --drives <C,D,E>     drives that the KAPE targets are collected from
  --iis                collect the IIS logs, unless a selected target already does
  --untick <artifact>  do not collect this artifact; repeatable. Unticking
                       Custom.VeloRepack.ExtraPaths removes all extra paths, so it
                       can't be combined with --extra-path
  --ack-all            confirm every note that needs it

A collector starts collecting as soon as it is run. Run <out.exe> only where that is wanted.
";

const UPLOADS: [(&str, Destination); 7] = [
    ("zip", Destination::Zip),
    ("s3", Destination::S3),
    ("gcs", Destination::Gcs),
    ("azure", Destination::Azure),
    ("smb", Destination::Smb),
    ("sftp", Destination::Sftp),
    ("webdav", Destination::WebDav),
];

#[derive(Debug, Default, PartialEq)]
struct Options {
    input: PathBuf,
    output: PathBuf,
    base: PathBuf,
    extra_paths: Vec<String>,
    temp: Option<String>,
    password_stdin: bool,
    upload: Option<Destination>,
    drives: Option<Vec<String>>,
    iis: bool,
    untick: Vec<String>,
    output_folder: Option<String>,
    certificate: Option<PathBuf>,
    ack_all: bool,
}

fn main() -> ExitCode {
    let stdin = io::stdin();
    let mut piped = (!stdin.is_terminal()).then(|| stdin.lock());
    let input = piped.as_mut().map(|i| i as &mut dyn BufRead);
    let env_base = std::env::var_os("VELOREPACK_BASE_EXE");
    let args = std::env::args_os().skip(1);
    ExitCode::from(run(args, env_base, input, &mut io::stdout()))
}

/// Errors never repeat an argument they do not understand, as it could be a password.
fn parse(
    args: impl IntoIterator<Item = OsString>,
    env_base: Option<OsString>,
) -> Result<Options, String> {
    let mut args = args.into_iter();
    let mut options = Options::default();
    let mut files = Vec::new();
    let mut base = env_base;
    let mut at = 0;
    while let Some(arg) = args.next() {
        at += 1;
        let flag = arg.to_str().filter(|a| a.starts_with("--"));
        let Some(flag) = flag else {
            files.push(PathBuf::from(arg));
            continue;
        };
        let mut value = || {
            at += 1;
            args.next()
                .filter(|v| !v.to_string_lossy().starts_with("--"))
                .ok_or_else(|| format!("{flag} needs a value."))
        };
        let mut text = || {
            value()?
                .into_string()
                .map_err(|_| format!("The value of {flag} is not valid text."))
        };
        match flag {
            "--base" => base = Some(value()?),
            "--extra-path" => options.extra_paths.push(text()?),
            "--temp" => options.temp = Some(text()?),
            "--certificate" => options.certificate = Some(value()?.into()),
            "--output" => options.output_folder = Some(text()?),
            "--untick" => options.untick.push(text()?),
            "--drives" => {
                let drives = text()?.split(',').map(normalise_drive).collect();
                options.drives = Some(Option::ok_or(
                    drives,
                    "--drives needs drive letters separated by commas, such as C,D.",
                )?);
            }
            "--upload" => {
                let kind = text()?;
                let found = UPLOADS.iter().find(|(name, _)| *name == kind);
                let names = UPLOADS.map(|(name, _)| name).join(", ");
                options.upload = Some(
                    found
                        .map(|(_, destination)| *destination)
                        .ok_or_else(|| format!("--upload needs one of {names}."))?,
                );
            }
            "--password-stdin" => options.password_stdin = true,
            "--iis" => options.iis = true,
            "--ack-all" => options.ack_all = true,
            _ => return Err(format!("Argument {at} is not a known option.")),
        }
    }
    let Ok([input, output]) = <[PathBuf; 2]>::try_from(files) else {
        return Err("Give one collector to open and one file to save.".into());
    };
    if !options.extra_paths.is_empty() && options.untick.contains(&extra_paths_name()) {
        return Err(format!(
            "--extra-path and --untick {} contradict each other.",
            extra_paths_name()
        ));
    }
    if options.password_stdin && options.certificate.is_some() {
        return Err("--password-stdin and --certificate contradict each other.".into());
    }
    options.input = input;
    options.output = output;
    options.base = base
        .ok_or("Give the official Velociraptor exe with --base or VELOREPACK_BASE_EXE.")?
        .into();
    Ok(options)
}

/// Returns the exit code. `input` is `None` if standard input is a terminal.
fn run(
    args: impl IntoIterator<Item = OsString>,
    env_base: Option<OsString>,
    input: Option<&mut dyn BufRead>,
    out: &mut dyn Write,
) -> u8 {
    let result = match parse(args, env_base) {
        Ok(options) => convert(&options, input, out),
        Err(error) => Err(format!("{error}\n\n{USAGE}").into()),
    };
    match result {
        Ok(()) => 0,
        Err(error) => failure(&*error, out),
    }
}

fn convert(
    options: &Options,
    mut input: Option<&mut dyn BufRead>,
    out: &mut dyn Write,
) -> Result<(), Box<dyn StdError>> {
    let dest = &options.output;
    // Only spares the work: `save` refuses a file that appears later too.
    if dest.try_exists()? {
        return Err(Error::OutputExists { path: dest.clone() }.into());
    }
    let password = if options.password_stdin {
        let input = input.as_deref_mut();
        let input = input.ok_or("Pipe the password in: typed here, it would show on screen.")?;
        Some(read_password(input)?)
    } else {
        None
    };
    let upload = match options.upload {
        None => None,
        Some(Destination::Zip) => Some((Destination::Zip, Vec::new())),
        Some(destination) => {
            let input = input.ok_or(
                "Pipe the upload arguments in: typed here, credentials would show on screen.",
            )?;
            Some((destination, read_upload_args(input, destination)?))
        }
    };

    let cat = Catalog::builtin();
    let opened = open_path(&options.input, cat)
        .map_err(|e| format!("Can't open {}: {e}", options.input.display()))?;
    let before = Settings::read(&opened.config, cat);
    let mut settings = edited(&before, options, password, cat)?;
    if let Some(file) = &options.certificate {
        settings.protection = read_certificate(file)?;
    }
    if let Some((destination, args)) = upload {
        settings.set_destination(&before, Some(destination));
        for field in upload_fields(destination) {
            let given = args.iter().find(|(name, _)| name == field.name);
            let value = given.map_or("", |(_, value)| value);
            settings.set_upload_arg(&before, field.name, value);
        }
    }

    for note in &opened.notes {
        writeln!(out, "Note ({:?}): {}", note.severity, note.text)?;
    }
    // `save` refuses the blocking ones.
    for problem in settings.validate(&before) {
        let kind = if problem.blocking {
            "Problem"
        } else {
            "Warning"
        };
        writeln!(out, "{kind}: {}", problem.text)?;
    }
    if options.iis && settings.triage.is_some() {
        let target = match before.iis() {
            IisState::IncludedBy(name) => Some(name),
            IisState::On => Some("IISLogFiles"),
            IisState::Off => None,
        };
        if let Some(target) = target {
            writeln!(out, "IIS logs: already included by the {target} target")?;
        }
    }
    let changed = changes(&before, &settings, &opened.config, cat);
    if changed.is_empty() {
        writeln!(out, "Changes: none")?;
    }
    for change in changed {
        writeln!(out, "Change: {}: {}", change.label, change.detail)?;
    }
    let mut artifacts = settings.artifacts.clone();
    if !settings.extra_paths.is_empty() {
        artifacts.push(extra_paths_name());
    }
    writeln!(out, "Artifacts ({}):", artifacts.len())?;
    for artifact in artifacts {
        writeln!(out, "  {artifact}")?;
    }

    // A store of its own, so that nothing is left in the app's.
    let store = tempfile::tempdir()?;
    let base = {
        let store = BaseStore::at(store.path().join("base"));
        let import = |path: &Path| {
            store
                .import(path)
                .map_err(|e| format!("Can't use {}: {e}", path.display()))
        };
        let mut base = import(&options.base)?;
        // On a Mac another one reads the result.
        if base.is_none()
            && let Some(reader) = std::env::var_os("VELOREPACK_READER")
        {
            base = import(Path::new(&reader))?;
        }
        base.ok_or(
            "A second official file is needed: set VELOREPACK_READER to the one for macOS arm64.",
        )?
    };
    let acknowledged: BTreeSet<String> = opened
        .notes
        .iter()
        .filter(|note| options.ack_all && note.severity == Severity::Acknowledge)
        .map(|note| note.id.clone())
        .collect();
    let saved = save(
        &base.bytes()?,
        &base,
        cat,
        SaveRequest {
            config: &opened.config,
            settings: &settings,
            notes: &opened.notes,
            acknowledged: &acknowledged,
            source: &options.input,
            dest,
            if_exists: IfExists::Refuse,
        },
    )?;
    let percent = saved.used * 100 / saved.capacity;
    writeln!(
        out,
        "Space used: {} of {} bytes ({percent}%)",
        saved.used, saved.capacity
    )?;
    writeln!(out, "SHA-256: {}", saved.sha256)?;
    writeln!(out, "Saved: {}", saved.path.display())?;
    Ok(())
}

/// The settings with the command line's changes.
fn edited(
    before: &Settings,
    options: &Options,
    password: Option<String>,
    cat: &Catalog,
) -> Result<Settings, String> {
    let mut settings = before.clone();
    if let Some(folder) = &options.temp {
        settings.temp_folder = folder.clone();
    }
    if let Some(folder) = &options.output_folder {
        settings.output_folder = folder.clone();
    }
    if let Some(password) = password {
        settings.protection = Protection::Password(password.into());
    }
    let paths = options.extra_paths.iter();
    settings
        .extra_paths
        .extend(paths.map(|p| normalise_extra_path(p)));
    // `set_iis` would add the target even where another one includes it.
    if options.iis && settings.iis() == IisState::Off {
        settings.set_iis(true, cat);
    }
    if let Some(drives) = &options.drives {
        let triage = settings.triage.as_mut().ok_or(
            "--drives only applies to Windows.Triage.Targets, which this collector does not \
             collect.",
        )?;
        triage.drives = drives.clone();
    }
    for name in &options.untick {
        // This artifact is not in the list: the extra paths stand for it.
        let found = if *name == extra_paths_name() {
            !std::mem::take(&mut settings.extra_paths).is_empty()
        } else {
            let count = settings.artifacts.len();
            settings.artifacts.retain(|a| a != name);
            settings.artifacts.len() < count
        };
        if !found {
            // So that a mistyped name does not pass for an unticked artifact.
            return Err(format!("{name} is not collected, so it can't be unticked."));
        }
        if name == "Windows.Triage.Targets" {
            settings.triage = None;
        }
    }
    Ok(settings)
}

/// Whether it is a certificate that Velociraptor can use is checked with the other settings.
fn read_certificate(file: &Path) -> Result<Protection, String> {
    let pem = std::fs::read_to_string(file)
        .map_err(|e| format!("Can't read the certificate {}: {e}", file.display()))?;
    Ok(Protection::certificate(&pem))
}

/// The artifact that collects the extra paths.
fn extra_paths_name() -> String {
    let definition = extra_paths_definition();
    definition["name"].as_str().unwrap_or_default().into()
}

fn read_password(input: &mut dyn BufRead) -> io::Result<String> {
    let mut line = String::new();
    input.read_line(&mut line)?;
    let line = line.strip_suffix('\n').unwrap_or(&line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    // Some shells put a byte order mark ahead of what they pipe.
    Ok(line.trim_start_matches('\u{feff}').into())
}

/// Reads `target_args`. Errors never repeat what was piped in.
fn read_upload_args(
    input: &mut dyn BufRead,
    destination: Destination,
) -> Result<Vec<(String, String)>, String> {
    let mut json = Vec::new();
    input
        .read_to_end(&mut json)
        .map_err(|e| format!("Can't read the upload arguments: {e}"))?;
    let json = String::from_utf8_lossy(&json);
    let args = serde_json::from_str(json.trim_start_matches('\u{feff}'));
    let Ok(Value::Object(args)) = args else {
        return Err("The upload arguments are not a JSON object.".into());
    };
    let fields = upload_fields(destination);
    args.into_iter()
        .map(|(name, value)| {
            let Some(field) = fields.iter().find(|f| f.name == name) else {
                let names: Vec<_> = fields.iter().map(|f| f.name).collect();
                let names = names.join(", ");
                return Err(format!("The upload arguments can only be {names}."));
            };
            match value {
                Value::Bool(on) if field.boolean => Ok((name, on.to_string())),
                Value::String(text) if !field.boolean => Ok((name, text)),
                _ => {
                    let kind = if field.boolean {
                        "true or false"
                    } else {
                        "text"
                    };
                    Err(format!(
                        "The upload argument {} must be {kind}.",
                        field.name
                    ))
                }
            }
        })
        .collect()
}

/// Says why nothing was saved and returns the exit code.
fn failure(error: &(dyn StdError + 'static), out: &mut dyn Write) -> u8 {
    // Nothing is left to do if the message can't be written.
    match error.downcast_ref::<Error>() {
        Some(Error::NotAcknowledged(notes)) => {
            let _ = writeln!(
                out,
                "Nothing was saved. Read these notes, then run again with --ack-all to confirm \
                 them:"
            );
            for note in notes {
                let _ = writeln!(out, "  {note}");
            }
            2
        }
        _ => {
            let _ = writeln!(out, "{error}");
            1
        }
    }
}

// Not inside `tests`: there the path would lead through a folder `examples/tests`, which has to
// exist on macOS.
#[cfg(test)]
#[allow(dead_code)]
#[path = "../src/test_support/certificates.rs"]
mod certificates;

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Read;

    use velorepack_core::config::CollectorConfig;
    use velorepack_core::settings::IisState;
    use velorepack_core::upgrade::upgrade;

    use super::certificates::{EC_CERTIFICATE, RSA_CERTIFICATE};
    use super::*;

    const EXTRA: &str = "Custom.VeloRepack.ExtraPaths";

    /// The settings of a real 0.74.5 collector, as opening it gives them.
    fn sample() -> Settings {
        let bytes = include_bytes!("../tests/fixtures/sample_0745.json");
        let config = CollectorConfig::parse(bytes).unwrap_or_else(|e| panic!("{e}"));
        let cat = Catalog::builtin();
        Settings::read(&upgrade(config, Some((0, 74, 5)), cat).0, cat)
    }

    fn after(before: &Settings, options: &[&str]) -> Result<Settings, String> {
        let line = [&["in", "out", "--base", "x"][..], options].concat();
        edited(before, &parsed(&line)?, None, Catalog::builtin())
    }

    fn args(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn parsed(line: &[&str]) -> Result<Options, String> {
        parse(args(line), None)
    }

    #[test]
    fn every_option_is_read() {
        let options = parsed(&[
            "in.exe",
            "--extra-path",
            r"D:\a",
            "out.exe",
            "--extra-path",
            r"E:\b\",
            "--temp",
            r"E:\Temp",
            "--password-stdin",
            "--upload",
            "sftp",
            "--drives",
            "c,D:,e:\\",
            "--iis",
            "--untick",
            "One",
            "--untick",
            "Two",
            "--output",
            r"D:\Out",
            "--ack-all",
            "--base",
            "base.exe",
        ]);
        let expected = Options {
            input: "in.exe".into(),
            output: "out.exe".into(),
            base: "base.exe".into(),
            extra_paths: vec![r"D:\a".into(), r"E:\b\".into()],
            temp: Some(r"E:\Temp".into()),
            password_stdin: true,
            upload: Some(Destination::Sftp),
            drives: Some(vec!["C:".into(), "D:".into(), "E:".into()]),
            iis: true,
            untick: vec!["One".into(), "Two".into()],
            certificate: None,
            output_folder: Some(r"D:\Out".into()),
            ack_all: true,
        };
        assert_eq!(options, Ok(expected));
    }

    #[test]
    fn the_certificate_replaces_a_password() {
        let options = parsed(&["a", "b", "--base", "x", "--certificate", "zip.pem"]).unwrap();
        assert_eq!(options.certificate, Some(PathBuf::from("zip.pem")));
        let both = [
            "a",
            "b",
            "--base",
            "x",
            "--certificate",
            "c",
            "--password-stdin",
        ];
        assert!(parsed(&both).unwrap_err().contains("--certificate"));
    }

    #[test]
    fn a_certificate_is_read_from_its_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("zip.pem");
        fs::write(&file, "\u{feff}text").unwrap();
        let expected = Protection::Certificate("text".into());
        assert!(read_certificate(&file) == Ok(expected));
        let missing = read_certificate(&dir.path().join("none.pem")).unwrap_err();
        assert!(missing.contains("none.pem"), "{missing}");
    }

    #[test]
    fn base_comes_from_the_option_or_else_the_environment() {
        let env = Some(OsString::from("env.exe"));
        let from = |line: &[&str]| parse(args(line), env.clone()).unwrap().base;
        assert_eq!(from(&["a", "b"]), PathBuf::from("env.exe"));
        assert_eq!(from(&["a", "b", "--base", "x"]), PathBuf::from("x"));
        assert!(parsed(&["a", "b"]).unwrap_err().contains("--base"));
    }

    #[test]
    fn bad_command_lines_are_refused_without_repeating_them() {
        let base = ["--base", "x"];
        for line in [
            &[][..],
            &["a"],
            &["a", "b", "hunter2"],
            &["a", "b", "--password", "hunter2"],
            &["a", "b", "--password=hunter2"],
            &["a", "b", "--temp"],
            &["a", "b", "--temp", "--iis"],
            &["a", "b", "--drives", "C,hunter2"],
            &["a", "b", "--drives", ""],
            &["a", "b", "--upload", "hunter2"],
            &["a", "b", "--upload"],
        ] {
            let error = parsed(&[&base[..], line].concat()).unwrap_err();
            assert!(!error.contains("hunter2"), "{error}");
        }
    }

    fn printed(line: &[&str], input: Option<&str>) -> (u8, String) {
        let mut out = Vec::new();
        let mut input = input.map(str::as_bytes);
        let input = input.as_mut().map(|i| i as &mut dyn BufRead);
        let code = run(args(line), None, input, &mut out);
        (code, String::from_utf8(out).unwrap())
    }

    #[test]
    fn a_bad_option_prints_usage() {
        let (code, out) = printed(&["a", "b", "--password", "hunter2"], None);
        assert_eq!(code, 1);
        assert!(out.contains("Usage: convert"), "{out}");
        assert!(!out.contains("hunter2"), "{out}");
    }

    #[test]
    fn an_existing_output_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("out.exe");
        fs::write(&existing, "keep").unwrap();
        let existing_text = existing.to_str().unwrap();
        let (code, out) = printed(&["in.exe", existing_text, "--base", "base.exe"], None);
        assert_eq!(code, 1);
        assert!(out.contains("already exists"), "{out}");
        assert_eq!(fs::read(&existing).unwrap(), b"keep");
    }

    #[test]
    fn a_password_is_not_typed_at_a_terminal() {
        let line = ["in.exe", "out.exe", "--base", "x", "--password-stdin"];
        let (code, out) = printed(&line, None);
        assert_eq!(code, 1);
        assert!(out.contains("Pipe"), "{out}");
    }

    #[test]
    fn upload_arguments_are_not_typed_at_a_terminal() {
        let line = ["in.exe", "out.exe", "--base", "x", "--upload", "smb"];
        let (code, out) = printed(&line, None);
        assert_eq!(code, 1);
        assert!(out.contains("Pipe"), "{out}");
    }

    #[test]
    fn upload_arguments_follow_the_password() {
        let mut input = "pw\r\n{\"bucket\": \"b\",\n \"noverifycert\": true}\r\n".as_bytes();
        assert_eq!(read_password(&mut input).unwrap(), "pw");
        let expected = [("bucket", "b"), ("noverifycert", "true")];
        let expected = expected.map(|(n, v)| (n.to_owned(), v.to_owned()));
        assert_eq!(
            read_upload_args(&mut input, Destination::S3),
            Ok(expected.into())
        );
    }

    #[test]
    fn bad_upload_arguments_are_refused_without_repeating_them() {
        for input in [
            "",
            "hunter2",
            r#""hunter2""#,
            r#"["hunter2"]"#,
            r#"{"hunter2": "x"}"#,
            r#"{"username": "hunter2"}"#,
            r#"{"bucket": ["hunter2"]}"#,
            r#"{"bucket": true}"#,
            r#"{"noverifycert": "hunter2"}"#,
            r#"{"bucket": "hunter2""#,
        ] {
            let error = read_upload_args(&mut input.as_bytes(), Destination::S3).unwrap_err();
            assert!(!error.contains("hunter2"), "{error}");
        }
    }

    #[test]
    #[ignore = "needs VELOREPACK_BASE_EXE and VELOREPACK_SAMPLE"]
    fn real_upload_never_prints_its_credentials() {
        const PASSWORD: &str = "not-to-be-printed 7f3a";
        let var = |name| std::env::var_os(name).expect(name);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("converted.exe");
        let mut line = vec![var("VELOREPACK_SAMPLE"), dest.clone().into()];
        line.extend(args(&["--password-stdin", "--upload", "smb"]));
        let upload = serde_json::json!({
            "server_address": r"\\srv\up", "username": "up", "password": PASSWORD,
        });
        let input = format!("{PASSWORD}\n{upload}\n");
        let mut out = Vec::new();
        let base = Some(var("VELOREPACK_BASE_EXE"));
        let code = run(line, base, Some(&mut input.as_bytes()), &mut out);
        let out = String::from_utf8(out).unwrap();
        println!("{out}");
        assert_eq!(code, 0, "{out}");
        assert!(!out.contains(PASSWORD), "{out}");
        for part in [
            "Local zip to SMB share",
            "Upload: Password: set",
            "Zip password: set",
        ] {
            assert!(out.contains(part), "{out}");
        }
        let cat = Catalog::builtin();
        let saved = open_path(&dest, cat).unwrap_or_else(|e| panic!("{e}"));
        let upload = Settings::read(&saved.config, cat).upload.unwrap();
        assert_eq!(upload.destination, Destination::Smb);
        assert!(upload.value("password") == PASSWORD);
    }

    #[test]
    fn password_is_the_first_line_without_its_ending() {
        for (input, password) in [
            ("p w \n", "p w "),
            ("pw\r\nmore\n", "pw"),
            ("pw", "pw"),
            ("\u{feff}pw\n", "pw"),
            ("", ""),
        ] {
            assert_eq!(read_password(&mut input.as_bytes()).unwrap(), password);
        }
    }

    #[test]
    fn unacknowledged_notes_are_listed_with_exit_code_2() {
        let code = |error: Error| {
            let mut out = Vec::new();
            let code = failure(&error, &mut out);
            (code, String::from_utf8(out).unwrap())
        };
        let (two, out) = code(Error::NotAcknowledged(vec![
            "First.".into(),
            "Second.".into(),
        ]));
        assert_eq!(two, 2);
        for part in ["Nothing was saved", "First.", "Second.", "--ack-all"] {
            assert!(out.contains(part), "{out}");
        }
        let (one, out) = code(Error::NotACollector);
        assert_eq!(one, 1);
        assert!(out.contains("configured offline collector"), "{out}");
    }

    #[test]
    fn unticking_the_extra_paths_artifact_removes_the_paths() {
        let mut before = sample();
        before.extra_paths = vec![r"D:\a".into()];
        let settings = after(&before, &["--untick", EXTRA]).unwrap();
        assert!(settings.extra_paths.is_empty());
        assert_eq!(settings.artifacts, before.artifacts);
        let error = after(&sample(), &["--untick", EXTRA]).unwrap_err();
        assert!(error.contains("not collected"), "{error}");
        let both = after(&before, &["--extra-path", r"D:\b", "--untick", EXTRA]);
        assert!(both.unwrap_err().contains("contradict"));
    }

    #[test]
    fn iis_is_only_added_if_no_target_includes_it() {
        let has_iis = |s: &Settings| {
            let targets = &s.triage.as_ref().unwrap().targets;
            targets.iter().any(|t| t == "IISLogFiles")
        };
        let mut before = sample();
        assert_eq!(before.iis(), IisState::IncludedBy("ServerTriage"));
        let settings = after(&before, &["--iis"]).unwrap();
        assert!(!has_iis(&settings));
        assert!(settings == before);

        let targets = &mut before.triage.as_mut().unwrap().targets;
        targets.retain(|t| t != "ServerTriage");
        assert_eq!(before.iis(), IisState::Off);
        assert!(has_iis(&after(&before, &["--iis"]).unwrap()));
    }

    /// Runs a conversion of `source` that must succeed, and reads the result back. Neither file
    /// is run.
    fn converted(source: &OsString, dest: &Path, options: &[&str]) -> (String, Settings) {
        let mut line = vec![source.clone(), dest.into()];
        line.extend(args(options));
        let base = std::env::var_os("VELOREPACK_BASE_EXE").expect("VELOREPACK_BASE_EXE");
        let mut out = Vec::new();
        let code = run(line, Some(base), None, &mut out);
        let out = String::from_utf8(out).unwrap();
        println!("{out}");
        assert_eq!(code, 0, "{out}");
        let cat = Catalog::builtin();
        let saved = open_path(dest, cat).unwrap_or_else(|e| panic!("{e}"));
        (out, Settings::read(&saved.config, cat))
    }

    #[test]
    #[ignore = "needs VELOREPACK_BASE_EXE and VELOREPACK_SAMPLE"]
    fn real_extra_paths_can_be_unticked_again() {
        let sample = std::env::var_os("VELOREPACK_SAMPLE").expect("VELOREPACK_SAMPLE");
        let dir = tempfile::tempdir().unwrap();
        let with = dir.path().join("with.exe");
        let (_, first) = converted(&sample, &with, &["--extra-path", r"D:\a.txt"]);
        assert_eq!(first.extra_paths, [r"D:\a.txt"]);

        let without = dir.path().join("without.exe");
        let (out, second) = converted(&with.into(), &without, &["--untick", EXTRA]);
        assert!(second.extra_paths.is_empty());
        assert_eq!(second.artifacts, first.artifacts);
        assert!(!out.contains(&format!("  {EXTRA}")), "{out}");
        // Neither the artifact's name nor its definition is left.
        let cat = Catalog::builtin();
        let config = open_path(&without, cat)
            .unwrap_or_else(|e| panic!("{e}"))
            .config;
        assert!(config.definition(EXTRA).is_none());
        assert!(!config.artifacts().iter().any(|a| a == EXTRA));
        assert!(!config.artifact_args().contains_key(EXTRA));
    }

    #[test]
    #[ignore = "needs VELOREPACK_BASE_EXE and VELOREPACK_SAMPLE"]
    fn real_certificate_is_stored_and_a_bad_one_refused() {
        let sample = std::env::var_os("VELOREPACK_SAMPLE").expect("VELOREPACK_SAMPLE");
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("zip.pem");
        let option = ["--certificate", file.to_str().unwrap()];
        fs::write(&file, format!("\u{feff}{RSA_CERTIFICATE}")).unwrap();
        let (_, settings) = converted(&sample, &dir.path().join("good.exe"), &option);
        assert!(settings.protection == Protection::Certificate(RSA_CERTIFICATE.into()));

        fs::write(&file, EC_CERTIFICATE).unwrap();
        let bad = dir.path().join("bad.exe");
        let mut line = vec![sample, bad.clone().into()];
        line.extend(args(&option));
        let mut out = Vec::new();
        let base = std::env::var_os("VELOREPACK_BASE_EXE");
        assert_eq!(run(line, base, None, &mut out), 1);
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("no RSA key"), "{out}");
        assert!(!bad.exists());
    }

    /// Piped input that puts a file at `dest` when it is read, which is after `convert` has
    /// looked for one there.
    struct LateFile<'a> {
        dest: &'a Path,
        line: &'a [u8],
    }

    impl Read for LateFile<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.fill_buf()?.read(buf)?;
            self.consume(n);
            Ok(n)
        }
    }

    impl BufRead for LateFile<'_> {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            fs::write(self.dest, "theirs")?;
            Ok(self.line)
        }

        fn consume(&mut self, n: usize) {
            self.line = &self.line[n..];
        }
    }

    #[test]
    #[ignore = "needs VELOREPACK_BASE_EXE and VELOREPACK_SAMPLE"]
    fn real_output_that_appears_meanwhile_is_left_alone() {
        let var = |name| std::env::var_os(name).expect(name);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.exe");
        let mut line = vec![var("VELOREPACK_SAMPLE"), dest.clone().into()];
        line.extend(args(&["--password-stdin"]));
        let mut input = LateFile {
            dest: &dest,
            line: b"pw\n",
        };
        let mut out = Vec::new();
        let base = Some(var("VELOREPACK_BASE_EXE"));
        let code = run(line, base, Some(&mut input), &mut out);
        let out = String::from_utf8(out).unwrap();
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("already exists"), "{out}");
        assert!(!out.contains("SHA-256"), "{out}");
        assert_eq!(fs::read(&dest).unwrap(), b"theirs");
        // Nothing else is left in the folder.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    #[ignore = "needs VELOREPACK_BASE_EXE and VELOREPACK_SAMPLE"]
    fn real_conversion_never_prints_the_password() {
        const PASSWORD: &str = "not-to-be-printed 7f3a";
        const UNTICKED: &str = "Windows.System.Pslist";
        let var = |name| std::env::var_os(name).expect(name);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("converted.exe");
        let mut line = vec![var("VELOREPACK_SAMPLE"), dest.clone().into()];
        line.extend(args(&[
            "--password-stdin",
            "--temp",
            r"E:\Temp",
            "--extra-path",
            r"D:\Shares\",
            "--drives",
            "C,D",
            "--iis",
            "--untick",
            UNTICKED,
            "--output",
            r"D:\Out",
        ]));
        let input = format!("{PASSWORD}\r\n");
        let mut out = Vec::new();
        let code = run(
            line,
            Some(var("VELOREPACK_BASE_EXE")),
            Some(&mut input.as_bytes()),
            &mut out,
        );
        let out = String::from_utf8(out).unwrap();
        println!("{out}");
        assert_eq!(code, 0, "{out}");
        assert!(!out.contains(PASSWORD), "{out}");
        for part in [
            "Zip password: set",
            "SHA-256: ",
            "Space used: ",
            "already included by the ServerTriage target",
        ] {
            assert!(out.contains(part), "{out}");
        }
        // Read as bytes; it is never run.
        let cat = Catalog::builtin();
        let saved = open_path(&dest, cat).unwrap_or_else(|e| panic!("{e}"));
        let settings = Settings::read(&saved.config, cat);
        assert!(settings.protection == Protection::Password(PASSWORD.into()));
        assert!(!settings.artifacts.iter().any(|a| a == UNTICKED));
        assert_eq!(settings.extra_paths, [r"D:\Shares\**"]);
        assert_eq!(settings.temp_folder, r"E:\Temp");
        assert_eq!(settings.output_folder, r"D:\Out");
        let triage = settings.triage.unwrap();
        assert_eq!(triage.drives, ["C:", "D:"]);
        assert!(!triage.targets.iter().any(|t| t == "IISLogFiles"));
    }
}
