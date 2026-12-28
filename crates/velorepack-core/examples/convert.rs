//! A developer tool over the library: converts a collector, mainly to make the ones for the VM
//! test in `docs/vm-checklist.md`. It never runs a collector. Run nothing it writes on a machine
//! where a collection is not wanted.

use std::collections::BTreeSet;
use std::error::Error as StdError;
use std::ffi::OsString;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use velorepack_core::Error;
use velorepack_core::base::BaseStore;
use velorepack_core::catalog::{Catalog, extra_paths_definition};
use velorepack_core::save::{IfExists, SaveRequest, save};
use velorepack_core::settings::{
    Protection, Settings, changes, normalise_drive, normalise_extra_path,
};
use velorepack_core::upgrade::{Severity, open_path};

const USAGE: &str = r"Usage: convert <in.exe> <out.exe> [options]

  --base <path>        the official Velociraptor exe or .exe.gz (or set VELOREPACK_BASE_EXE)
  --extra-path <path>  also collect this file, folder (ends with \) or glob; repeatable
  --temp <folder>      temp folder on the target
  --output <folder>    folder on the target for the results
  --password-stdin     protect the zip with the first line piped into standard input
  --drives <C,D,E>     drives that the KAPE targets are collected from
  --iis                collect the IIS logs
  --untick <artifact>  do not collect this artifact; repeatable
  --ack-all            confirm every note that needs it

A collector starts collecting as soon as it is run. Run <out.exe> only where that is wanted.
";

#[derive(Debug, Default, PartialEq)]
struct Options {
    input: PathBuf,
    output: PathBuf,
    base: PathBuf,
    extra_paths: Vec<String>,
    temp: Option<String>,
    password_stdin: bool,
    drives: Option<Vec<String>>,
    iis: bool,
    untick: Vec<String>,
    output_folder: Option<String>,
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
            "--output" => options.output_folder = Some(text()?),
            "--untick" => options.untick.push(text()?),
            "--drives" => {
                let drives = text()?.split(',').map(normalise_drive).collect();
                options.drives = Some(Option::ok_or(
                    drives,
                    "--drives needs drive letters separated by commas, such as C,D.",
                )?);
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
    input: Option<&mut dyn BufRead>,
    out: &mut dyn Write,
) -> Result<(), Box<dyn StdError>> {
    let dest = &options.output;
    if dest.try_exists()? {
        return Err(format!("{} already exists. Choose another name.", dest.display()).into());
    }
    let password = if options.password_stdin {
        let input = input.ok_or("Pipe the password in: typed here, it would show on screen.")?;
        Some(read_password(input)?)
    } else {
        None
    };

    let cat = Catalog::builtin();
    let opened = open_path(&options.input, cat)
        .map_err(|e| format!("Can't open {}: {e}", options.input.display()))?;
    let before = Settings::read(&opened.config, cat);
    let settings = edited(&before, options, password, cat)?;

    for note in &opened.notes {
        writeln!(out, "Note ({:?}): {}", note.severity, note.text)?;
    }
    // Blocking problems are left to `save`, which names the setting.
    for problem in settings.validate().iter().filter(|p| !p.blocking) {
        writeln!(out, "Warning: {}", problem.text)?;
    }
    let changed = changes(&before, &settings);
    if changed.is_empty() {
        writeln!(out, "Changes: none")?;
    }
    for change in changed {
        writeln!(out, "Change: {}: {}", change.label, change.detail)?;
    }
    let mut artifacts = settings.artifacts.clone();
    if !settings.extra_paths.is_empty() {
        let definition = extra_paths_definition();
        artifacts.extend(definition["name"].as_str().map(String::from));
    }
    writeln!(out, "Artifacts ({}):", artifacts.len())?;
    for artifact in artifacts {
        writeln!(out, "  {artifact}")?;
    }

    // A store of its own, so that nothing is left in the app's.
    let store = tempfile::tempdir()?;
    let base = BaseStore::at(store.path().join("base"))
        .import(&options.base)
        .map_err(|e| format!("Can't use {}: {e}", options.base.display()))?;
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
    if options.iis {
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
        let count = settings.artifacts.len();
        settings.artifacts.retain(|a| a != name);
        if settings.artifacts.len() == count {
            // So that a mistyped name does not pass for an unticked artifact.
            return Err(format!("{name} is not collected, so it can't be unticked."));
        }
        if name == "Windows.Triage.Targets" {
            settings.triage = None;
        }
    }
    Ok(settings)
}

fn read_password(input: &mut dyn BufRead) -> io::Result<String> {
    let mut line = String::new();
    input.read_line(&mut line)?;
    let line = line.strip_suffix('\n').unwrap_or(&line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    // Some shells put a byte order mark ahead of what they pipe.
    Ok(line.trim_start_matches('\u{feff}').into())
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

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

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
            drives: Some(vec!["C:".into(), "D:".into(), "E:".into()]),
            iis: true,
            untick: vec!["One".into(), "Two".into()],
            output_folder: Some(r"D:\Out".into()),
            ack_all: true,
        };
        assert_eq!(options, Ok(expected));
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
        for part in ["Zip password: set", "SHA-256: ", "Space used: "] {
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
        assert_eq!(settings.triage.unwrap().drives, ["C:", "D:"]);
    }
}
