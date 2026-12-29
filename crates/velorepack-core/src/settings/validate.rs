//! What is wrong with the settings, and the accepted forms of drives and paths.

use super::{FilePolicy, IisState, Limit, Protection, Settings, certificate, upload};
use crate::catalog::{EXTRA_PATHS_NAME as EXTRA, TRIAGE};

/// Something wrong with the settings. A blocking problem prevents saving.
#[derive(Clone, PartialEq, Debug)]
pub struct Problem {
    pub field: Field,
    pub blocking: bool,
    pub text: String,
}

/// The control a problem belongs to.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Field {
    Output,
    Temp,
    Protection,
    Drives,
    /// The index in `extra_paths`.
    ExtraPath(usize),
    Artifacts,
    Limits,
    Iis,
    /// The field of the upload destination.
    Upload(&'static str),
}

const TEMP_WARNING: &str = "This folder must already exist on the target, on an NTFS drive, with \
                            free space for the target's RAM. Otherwise Velociraptor uses the \
                            system temp folder.";

impl Settings {
    /// `before` are the settings the collector came with. What it came with is not refused for
    /// its form alone: it may work all the same.
    pub fn validate(&self, before: &Settings) -> Vec<Problem> {
        let mut problems = Vec::new();
        let mut add = |field, blocking, text: &str| {
            problems.push(Problem {
                field,
                blocking,
                text: text.into(),
            })
        };

        if let Some(text) = folder_fault(&self.output_folder, false) {
            add(Field::Output, true, text);
        }
        if let Some(text) = folder_fault(&self.temp_folder, true) {
            add(Field::Temp, true, text);
        }
        if !self.temp_folder.is_empty() {
            add(Field::Temp, false, TEMP_WARNING);
        }

        match &self.protection {
            Protection::Password(password) if password.expose().is_empty() => {
                add(Field::Protection, true, "Enter a password for the zip.");
            }
            Protection::Certificate(pem) if has_private_key(pem) => add(
                Field::Protection,
                true,
                "This file also contains a private key. Choose a file that holds only the \
                 certificate.",
            ),
            Protection::Certificate(pem) if certificate_blocks(pem).is_empty() => {
                add(
                    Field::Protection,
                    true,
                    "Choose a certificate file in PEM format. It starts with \
                     \"-----BEGIN CERTIFICATE-----\" and ends with \
                     \"-----END CERTIFICATE-----\".",
                );
            }
            // Also if the collector came with it: nobody could open its zips.
            Protection::Certificate(pem) => match certificate::check(pem) {
                Err(text) => add(Field::Protection, true, &text),
                Ok(certificate) if certificate.is_expired => add(
                    Field::Protection,
                    false,
                    "This certificate has expired. Velociraptor uses it all the same. Make sure \
                     that you still have its private key.",
                ),
                Ok(_) => {}
            },
            Protection::Unsupported(scheme) => add(
                Field::Protection,
                true,
                &format!(
                    "The zip protection \"{scheme}\" is not supported. Choose None, Password \
                     or Certificate."
                ),
            ),
            _ => {}
        }

        if let Some(triage) = &self.triage {
            if triage.drives.is_empty() {
                add(
                    Field::Drives,
                    true,
                    "Add at least one drive to collect from.",
                );
            }
            if triage.targets.is_empty() && self.high_level_targets().is_empty() {
                add(
                    Field::Artifacts,
                    true,
                    "Choose at least one KAPE target, or remove Windows.Triage.Targets.",
                );
            }
            if triage.policy == FilePolicy::HashOnly {
                if self.iis() != IisState::Off {
                    add(
                        Field::Iis,
                        false,
                        "With the file policy \"Hashes only\", these logs are only listed with \
                         their hashes. The files are not collected.",
                    );
                }
                add(
                    Field::Artifacts,
                    false,
                    "With the file policy \"Hashes only\", the files that the KAPE targets match \
                     are only listed with their hashes, not collected. Extra paths are still \
                     collected.",
                );
            }
        }
        if self.triage.is_none()
            && self.extra_paths.is_empty()
            && self.artifacts.iter().all(|a| a == TRIAGE || a == EXTRA)
        {
            add(
                Field::Artifacts,
                true,
                "Nothing would be collected. Choose an artifact or add an extra path.",
            );
        }

        for (i, path) in self.extra_paths.iter().enumerate() {
            let field = Field::ExtraPath(i);
            if let Some(text) = extra_path_fault(path) {
                add(field, true, text);
                continue;
            }
            let parts: Vec<&str> = path.split(is_separator).collect();
            if parts.iter().any(|part| is_short_name(part)) {
                add(
                    field,
                    false,
                    "This looks like an 8.3 short name (such as USERNA~1). The search ignores \
                     short names and would collect nothing. Use the full name.",
                );
            }
            if has_pattern_marks(path, &parts) {
                add(
                    field,
                    false,
                    r"[abc] stands for one of these characters and {a,b} for a or b. If a name really has [ ] or { } in it, type ? in place of each, such as D:\?Name?\**.",
                );
            }
            if parts
                .iter()
                .any(|part| part.ends_with([' ', '.']) && *part != ".")
            {
                add(
                    field,
                    false,
                    "A name in this path ends with a space or a dot. Windows leaves those out of \
                     names, so the search finds nothing. Remove them.",
                );
            }
            if parts.last().is_some_and(|last| is_bare(last)) {
                add(
                    field,
                    false,
                    r"If this is a folder, end it with \ to collect its contents.",
                );
            }
        }

        let limits = &self.limits;
        if limits.filename_template.is_empty() {
            add(Field::Limits, true, "Enter a name for the output file.");
        }
        for (name, limit) in limits.numbers() {
            if let Limit::Other(stored) = limit {
                let shown: String = stored.chars().take(40).collect();
                let text = format!(
                    "{name} is stored as \"{shown}\", which is no whole number from 0 to {}. It is \
                     kept until you enter another value.",
                    u32::MAX
                );
                add(Field::Limits, false, &text);
            }
        }
        if matches!(limits.cpu_limit, Limit::Number(101..)) {
            add(
                Field::Limits,
                limits.cpu_limit != before.limits.cpu_limit,
                "Set the CPU limit from 0 to 100. Velociraptor ignores a higher one.",
            );
        }
        if matches!(limits.level, Limit::Number(10..)) {
            add(
                Field::Limits,
                true,
                "Set the compression level from 0 to 9.",
            );
        }
        if !matches!(limits.format.as_str(), "csv" | "jsonl") {
            add(
                Field::Limits,
                false,
                "The output format is not csv or jsonl. It is kept as it is.",
            );
        }
        upload::check(self, before, &mut add);
        problems
    }
}

/// `E`, `E:` or `E:\` as `E:`; anything else is not a drive.
pub fn normalise_drive(s: &str) -> Option<String> {
    let mut chars = s.chars();
    let letter = chars.next().filter(char::is_ascii_alphabetic)?;
    matches!(chars.as_str(), "" | ":" | ":\\" | ":/")
        .then(|| format!("{}:", letter.to_ascii_uppercase()))
}

/// A path ending in a separator means everything under that folder.
pub fn normalise_extra_path(s: &str) -> String {
    if s.ends_with(is_separator) {
        format!("{s}**")
    } else {
        s.into()
    }
}

/// Any kind of PEM private key: plain, RSA, EC or encrypted.
pub(super) fn has_private_key(pem: &str) -> bool {
    pem.contains("PRIVATE KEY")
}

/// The complete `CERTIFICATE` blocks in `pem` that hold no private key, and nothing else.
pub(super) fn certificate_blocks(pem: &str) -> String {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    pem.split_inclusive(END)
        .filter(|part| part.ends_with(END))
        .filter_map(|part| part.rfind(BEGIN).map(|at| &part[at..]))
        .filter(|block| !has_private_key(block))
        .map(|block| format!("{block}\n"))
        .collect()
}

fn is_separator(c: char) -> bool {
    c == '\\' || c == '/'
}

/// `X:\...` or `\\server\share...`.
fn is_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    if let [drive, b':', b'\\' | b'/', ..] = bytes {
        return drive.is_ascii_alphabetic();
    }
    let Some(unc) = path
        .strip_prefix(is_separator)
        .and_then(|p| p.strip_prefix(is_separator))
    else {
        return false;
    };
    let mut parts = unc.split(is_separator);
    parts.next().is_some_and(|server| !server.is_empty())
        && parts.next().is_some_and(|share| !share.is_empty())
}

fn has_forbidden_chars(path: &str) -> bool {
    path.chars()
        .any(|c| matches!(c, '"' | '<' | '>' | '|') || c.is_control())
}

/// The length of a `%NAME%` reference at the start of `path`.
fn variable_at_start(path: &str) -> Option<usize> {
    let end = path.strip_prefix('%')?.find(['%', '\\', '/'])?;
    (end > 0 && path.as_bytes()[end + 1] == b'%').then_some(end + 2)
}

fn has_variable(path: &str) -> bool {
    path.match_indices('%')
        .any(|(at, _)| variable_at_start(&path[at..]).is_some())
}

/// Why an output or temp folder cannot be used; empty means the default and is fine.
fn folder_fault(path: &str, allows_variables: bool) -> Option<&'static str> {
    if path.is_empty() {
        None
    } else if has_forbidden_chars(path) || path.contains(['*', '?']) {
        Some("Remove the characters \" < > | * ? and any line breaks or tabs from the folder.")
    } else if !allows_variables && has_variable(path) {
        Some("Variables such as %TEMP% are not expanded here. Type the full folder path.")
    } else if is_absolute(path) || (allows_variables && variable_at_start(path).is_some()) {
        None
    } else {
        Some(r"Enter a full path, such as D:\Folder or \\server\share\folder.")
    }
}

fn extra_path_fault(path: &str) -> Option<&'static str> {
    if path.is_empty() {
        Some("Enter a path, or remove this entry.")
    } else if has_forbidden_chars(path) {
        Some("Remove the characters \" < > | and any line breaks or tabs from the path.")
    } else if has_variable(path) {
        Some("Variables such as %USERPROFILE% are not expanded here. Type the full path.")
    } else if path.starts_with(is_separator) && path[1..].starts_with(is_separator) {
        // The search starts at the list of drives, where none of these is.
        Some(
            r"The search finds nothing under a network path or one that starts with \\?\ or \\.\. Start with a drive letter, such as D:\Folder\*.log.",
        )
    } else if !is_absolute(path) {
        Some(r"Enter a full path, such as D:\Folder\file.txt or D:\Folder\*.log.")
    } else {
        None
    }
}

/// Whether `[ ]` or `{ }` in this path could be meant as part of a real name, which they never are
/// for Velociraptor. Only a list of extensions such as `*.{evtx,log}` is surely a pattern. A
/// bracket without its other half stands for itself.
fn has_pattern_marks(path: &str, parts: &[&str]) -> bool {
    let has_set = |part: &&str| {
        part.split_once('[')
            .is_some_and(|(_, rest)| rest.contains(']'))
    };
    let has_list = |part: &&str| part.contains('{') && !is_extension_list(part);
    parts.iter().any(|part| has_set(part) || has_list(part)) || !has_only_lists(path)
}

/// Whether it is `*.` and one list, with nothing behind that.
fn is_extension_list(part: &str) -> bool {
    let Some(list) = part.strip_prefix("*.").filter(|l| l.starts_with('{')) else {
        return false;
    };
    let mut depth = 0_usize;
    let end = list.find(|c| {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        depth == 0
    });
    end == Some(list.len() - 1)
}

/// Whether every brace belongs to a pair with a comma in it. Velociraptor drops the braces of any
/// other pair, and refuses a path with one that has no other half.
fn has_only_lists(path: &str) -> bool {
    let mut rest = path.to_owned();
    while let Some(end) = rest.find('}') {
        let start = rest[..end].rfind('{');
        let Some(start) = start.filter(|start| rest[*start..end].contains(',')) else {
            return false;
        };
        rest.replace_range(start..=end, "");
    }
    !rest.contains('{')
}

/// Like `USERNA~1` or `LONGFI~1.TXT`.
fn is_short_name(part: &str) -> bool {
    let (base, extension) = part.split_once('.').unwrap_or((part, ""));
    base.chars().count() <= 8
        && extension.chars().count() <= 3
        && base.rsplit_once('~').is_some_and(|(stem, number)| {
            !stem.is_empty() && !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
        })
}

/// A last component that could as well name a folder: no wildcard and no extension.
fn is_bare(last: &str) -> bool {
    !last.is_empty() && !last.contains(['*', '?', '.'])
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::fixtures::{
        KEY_KINDS, PEM, arg, cat, edit, private_key, read, settings, upgraded,
    };
    use super::super::{FilePolicy, Limit, Secret};
    use super::*;
    use crate::test_support::{EC_CERTIFICATE, EXPIRED_CERTIFICATE, SHORT_RSA_CERTIFICATE};

    /// The problems found after `change`, as (blocking, text), for one field.
    fn problems(field: Field, change: impl FnOnce(&mut Settings)) -> Vec<(bool, String)> {
        settings(change)
            .validate(&settings(|_| {}))
            .into_iter()
            .filter(|p| p.field == field)
            .map(|p| (p.blocking, p.text))
            .collect()
    }

    fn blocks(field: Field, change: impl FnOnce(&mut Settings)) -> bool {
        problems(field, change).iter().any(|p| p.0)
    }

    fn path_problems(path: &str) -> Vec<(bool, String)> {
        problems(Field::ExtraPath(0), |s| s.extra_paths = vec![path.into()])
    }

    #[test]
    fn drive_forms() {
        for s in ["e", "E", "E:", "e:\\"] {
            assert_eq!(normalise_drive(s).as_deref(), Some("E:"), "{s}");
        }
        for s in ["", "EE", "1:", "\\\\srv\\c$", ":", "E:\\x", "\u{e9}:"] {
            assert_eq!(normalise_drive(s), None, "{s}");
        }
    }

    #[test]
    fn folder_forms() {
        assert_eq!(normalise_extra_path(r"D:\Shares\"), r"D:\Shares\**");
        assert_eq!(normalise_extra_path("D:/Shares/"), "D:/Shares/**");
        assert_eq!(normalise_extra_path(r"D:\a\*.log"), r"D:\a\*.log");
        let c = edit(|s| s.extra_paths = vec![r"D:\Shares\".into()]);
        assert_eq!(read(&c).extra_paths, [r"D:\Shares\**"]);
    }

    #[test]
    fn bare_folder_warns() {
        let found = path_problems(r"D:\Shares\Finance");
        assert_eq!(
            found,
            [(
                false,
                r"If this is a folder, end it with \ to collect its contents.".to_owned()
            )]
        );
        for path in [r"D:\a.txt", r"D:\Shares\**", r"D:\Sh*", r"D:\Shares\"] {
            assert!(path_problems(path).is_empty(), "{path}");
        }
    }

    #[test]
    fn extra_path_rules() {
        for path in [
            "",
            "Shares\\a.txt",
            "D:a.txt",
            r"\a.txt",
            r"\\srv",
            r"\\srv\share\**",
            r"//srv/share/a.txt",
            r"\/srv\share\a.txt",
            r"\\?\C:\Logs\**",
            r"\\.\C:\Logs\**",
            r"D:\a|b.txt",
            r"D:\a<b.txt",
            r"D:\a>b.txt",
            "D:\\a\"b.txt",
            "D:\\a\nb.txt",
            r"%USERPROFILE%\a.txt",
            r"C:\Users\%USERNAME%\a.txt",
        ] {
            let found = path_problems(path);
            assert!(found.iter().any(|p| p.0), "{path}: {found:?}");
        }
        for path in ["D:/a/b.txt", r"D:\100%\a.txt", r"D:\a?.txt"] {
            assert!(path_problems(path).is_empty(), "{path}");
        }
        for path in [
            r"C:\Users\USERNA~1\a.txt",
            r"C:\PROGRA~2\**",
            r"D:\LONGFI~1.TXT",
        ] {
            let found = path_problems(path);
            assert!(
                matches!(&found[..], [(false, text)] if text.contains("short name")),
                "{path}: {found:?}"
            );
        }
        assert!(path_problems(r"D:\backup~old\a.txt").is_empty());
        let second = problems(Field::ExtraPath(1), |s| {
            s.extra_paths = vec![r"D:\a.txt".into(), "bad".into()];
        });
        assert_eq!(second.len(), 1);
    }

    /// Velociraptor starts at the list of drives, where these are not.
    #[test]
    fn a_network_or_device_path_is_named_as_such() {
        for path in [r"\\srv\share\**", r"\\?\C:\Logs\**", r"\\.\C:\Logs\**"] {
            assert_eq!(
                path_problems(path),
                [(
                    true,
                    r"The search finds nothing under a network path or one that starts with \\?\ or \\.\. Start with a drive letter, such as D:\Folder\*.log."
                        .to_owned()
                )],
                "{path}"
            );
        }
        let found = path_problems("Logs");
        assert!(
            matches!(&found[..], [(true, text)] if !text.contains(r"\\")),
            "{found:?}"
        );
    }

    /// Checked with the official exe: which names each of these finds.
    #[test]
    fn pattern_characters_that_a_name_can_hold_warn() {
        for path in [
            r"D:\Shares\[Finance]\**",
            r"D:\Shares\{0A1B-2C3D}\**",
            r"D:\a[0-9].log",
            r"D:\[a]\*.{evtx,log}",
            r"D:\{x}\*.{evtx,log}",
            r"D:\{Finance,Legal}\**",
            r"D:\{Logs,Old\Logs}\**",
            r"D:\{a,b{c,d}}\**",
            r"D:\Logs\{a,b}*.log",
            r"D:\{a,b}\*.{evtx,log}",
            r"D:\*.{evtx,log} Report{Finance,Legal}\**",
            // These make Velociraptor refuse the whole path.
            r"D:\a{b\**",
            r"D:\a}b\**",
            r"D:\{}\**",
        ] {
            let found = path_problems(path);
            assert!(
                matches!(&found[..], [(false, text)] if text.contains(r"D:\?Name?\")),
                "{path}: {found:?}"
            );
        }
        for path in [
            r"D:\Logs\*.{evtx,log}",
            r"D:\Logs\*.{evtx,log{,x}}",
            r"D:\?Finance?\**",
            // Without the other half these stand for themselves.
            r"D:\[open\**",
            r"D:\close]\**",
            r"D:\close]\[open\**",
        ] {
            assert_eq!(path_problems(path), [], "{path}");
        }
    }

    #[test]
    fn names_that_end_with_a_space_or_a_dot_warn() {
        for path in [
            r"D:\Shares\a.txt ",
            r"D:\Shares \a.txt",
            r"D:\Shares.\a.txt",
            r"D:\Shares\*.",
            r"D:\a\..\b\**",
            "D:/Shares /**",
        ] {
            let found = path_problems(path);
            assert!(
                matches!(&found[..], [(false, text)] if text.contains("a space or a dot")),
                "{path}: {found:?}"
            );
        }
        for path in [r"D:\a b\ c.txt", r"D:\.\a.txt", r"D:\a.b\**"] {
            assert_eq!(path_problems(path), [], "{path}");
        }
    }

    #[test]
    fn output_folder_rules() {
        let output = |v: &str| blocks(Field::Output, |s| s.output_folder = v.into());
        for bad in [
            r"%TEMP%\x",
            r"D:\%USERNAME%",
            "Out",
            r"D:\a*",
            r"D:\a?",
            r"D:\a|",
            "D:\\a\t",
        ] {
            assert!(output(bad), "{bad}");
        }
        for good in ["", r"D:\Out", r"\\srv\share\out", "E:/x"] {
            assert!(!output(good), "{good}");
        }
    }

    #[test]
    fn temp_folder_rules() {
        let temp = |v: &str| problems(Field::Temp, |s| s.temp_folder = v.into());
        let warning = "This folder must already exist on the target, on an NTFS drive, with \
                       free space for the target's RAM. Otherwise Velociraptor uses the system \
                       temp folder.";
        for good in [
            r"%SystemDrive%\T",
            r"E:\T",
            r"D:\%COMPUTERNAME%\T",
            "%TEMP%",
        ] {
            assert_eq!(temp(good), [(false, warning.to_owned())], "{good}");
        }
        for bad in ["Temp", r"\Temp", r"%%\T", r"E:\a*", r"E:\a?", r"E:\a<"] {
            let found = temp(bad);
            assert!(found.iter().any(|p| p.0), "{bad}");
            assert!(found.contains(&(false, warning.to_owned())), "{bad}");
        }
        assert!(temp("").is_empty());
    }

    #[test]
    fn protection_rules() {
        for protection in [
            Protection::Password(Secret::default()),
            Protection::Certificate("not a certificate".into()),
            Protection::Unsupported("PGP".into()),
        ] {
            assert!(
                blocks(Field::Protection, |s| s.protection = protection.clone()),
                "{protection:?}"
            );
        }
        for protection in [
            Protection::None,
            Protection::Password("x".into()),
            Protection::Certificate(PEM.into()),
        ] {
            assert!(!blocks(Field::Protection, |s| s.protection = protection));
        }
    }

    #[test]
    fn a_private_key_beside_the_certificate_blocks() {
        for kind in KEY_KINDS {
            let key = private_key(kind);
            for pem in [format!("{PEM}{key}"), format!("{key}{PEM}"), key.clone()] {
                let found = problems(Field::Protection, |s| {
                    s.protection = Protection::Certificate(pem);
                });
                assert_eq!(
                    found,
                    [(
                        true,
                        "This file also contains a private key. Choose a file that holds only \
                         the certificate."
                            .to_owned()
                    )],
                    "{kind}"
                );
            }
        }
    }

    #[test]
    fn an_unfinished_certificate_blocks() {
        for pem in [
            "-----BEGIN CERTIFICATE-----\nMIIB\n",
            "-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n",
        ] {
            assert!(blocks(Field::Protection, |s| {
                s.protection = Protection::Certificate(pem.into());
            }));
        }
    }

    /// A collector with one of these would make zips that nobody can open, so it makes no
    /// difference that it came with it.
    #[test]
    fn a_certificate_that_velociraptor_cannot_use_blocks() {
        let bom = format!("\u{feff}{PEM}");
        for (pem, part) in [
            (EC_CERTIFICATE, "no RSA key"),
            (SHORT_RSA_CERTIFICATE, "1024 bits"),
            (
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
                "damaged",
            ),
            (&bom, "damaged"),
        ] {
            let s = settings(|s| s.protection = Protection::Certificate(pem.into()));
            for before in [&settings(|_| {}), &s] {
                let found: Vec<Problem> = s.validate(before);
                let found: Vec<_> = found
                    .iter()
                    .filter(|p| p.field == Field::Protection)
                    .collect();
                let [problem] = found[..] else {
                    panic!("{part}: {found:?}")
                };
                assert!(
                    problem.blocking && problem.text.contains(part),
                    "{problem:?}"
                );
                assert!(problem.text.contains("at least 2048 bits"), "{problem:?}");
            }
        }
        let read = Protection::certificate(&bom);
        assert!(read == Protection::Certificate(PEM.into()));
    }

    #[test]
    fn an_expired_certificate_only_warns() {
        let found = problems(Field::Protection, |s| {
            s.protection = Protection::Certificate(EXPIRED_CERTIFICATE.into());
        });
        assert!(
            matches!(&found[..], [(false, text)] if text.contains("expired")),
            "{found:?}"
        );
    }

    #[test]
    fn hashes_only_says_which_files_are_not_collected() {
        let hashes = |s: &mut Settings| s.triage.as_mut().unwrap().policy = FilePolicy::HashOnly;
        for policy in [FilePolicy::AllFiles, FilePolicy::ExcludeSigned] {
            for field in [Field::Iis, Field::Artifacts] {
                let found = problems(field, |s| {
                    s.triage.as_mut().unwrap().policy = policy.clone();
                    s.set_iis(true, cat());
                });
                assert_eq!(found, [], "{field:?}");
            }
        }
        let iis = problems(Field::Iis, |s| {
            hashes(s);
            s.set_iis(true, cat());
        });
        assert!(
            matches!(&iis[..], [(false, text)] if text.contains("not collected")),
            "{iis:?}"
        );
        assert_eq!(problems(Field::Iis, hashes), [], "there are no IIS logs");
        // Extra paths have an artifact of their own that knows no policy.
        let kape = problems(Field::Artifacts, |s| {
            hashes(s);
            s.extra_paths = vec![r"D:\a.txt".into()];
        });
        assert!(
            matches!(&kape[..], [(false, text)] if text.contains("not collected")
                && text.contains("Extra paths are still collected")),
            "{kape:?}"
        );
    }

    #[test]
    fn no_artifacts_blocks() {
        let none = |s: &mut Settings| {
            s.artifacts.clear();
            s.triage = None;
        };
        assert!(blocks(Field::Artifacts, none));
        assert!(!blocks(Field::Artifacts, |s| {
            none(s);
            s.extra_paths = vec![r"D:\a.txt".into()];
        }));
    }

    #[test]
    fn triage_needs_drives_and_targets() {
        assert!(blocks(Field::Drives, |s| s
            .triage
            .as_mut()
            .unwrap()
            .drives
            .clear()));
        let no_targets = |s: &mut Settings| s.triage.as_mut().unwrap().targets.clear();
        assert!(blocks(Field::Artifacts, no_targets));
        assert!(!blocks(Field::Artifacts, |s| {
            no_targets(s);
            arg(s, TRIAGE, "HighLevelTargets", r#"["_SANS_Triage"]"#);
        }));
    }

    /// Velociraptor ignores a limit above 100.
    #[test]
    fn a_cpu_limit_is_a_percentage() {
        let with = |n: u32| settings(|s| s.limits.cpu_limit = n.into());
        let check = |now: &Settings, before: &Settings| -> Vec<bool> {
            let found = now.validate(before).into_iter();
            let found = found.filter(|p| p.field == Field::Limits);
            found.map(|p| p.blocking).collect()
        };
        assert_eq!(check(&with(101), &with(0)), [true]);
        assert_eq!(check(&with(101), &with(101)), [false]);
        assert!(check(&with(100), &with(0)).is_empty());
    }

    #[test]
    fn a_limit_that_is_no_number_is_shown_and_kept() {
        let mut c = upgraded();
        c.set_param("Timeout", json!("1h"));
        c.set_param("CpuLimit", json!(-5));
        c.set_param("Level", json!(""));
        let stored = c.clone();
        let mut s = read(&c);
        assert_eq!(s.limits.timeout, Limit::Other("1h".into()));
        assert_eq!(s.limits.cpu_limit, Limit::Other("-5".into()));
        assert_eq!(s.limits.level, 0);
        let texts = |s: &Settings| -> Vec<(bool, String)> {
            let found = s.validate(&read(&stored)).into_iter();
            let found = found.filter(|p| p.field == Field::Limits);
            found.map(|p| (p.blocking, p.text)).collect()
        };
        let found = texts(&s);
        assert!(
            matches!(&found[..], [(false, cpu), (false, timeout)]
                if cpu.contains("CPU limit") && cpu.contains("\"-5\"")
                && timeout.contains("Overall timeout") && timeout.contains("\"1h\"")),
            "{found:?}"
        );
        s.apply(&mut c, cat());
        assert!(c == stored);

        // Zero is a value like any other now.
        s.limits.timeout = 0.into();
        s.apply(&mut c, cat());
        assert_eq!(c.param("Timeout"), Some(&json!(0)));
        assert_eq!(c.param("CpuLimit"), Some(&json!(-5)));
        assert_eq!(texts(&s).len(), 1);
    }

    #[test]
    fn limit_rules() {
        assert!(blocks(Field::Limits, |s| s
            .limits
            .filename_template
            .clear()));
        assert!(blocks(Field::Limits, |s| s.limits.level = 10.into()));
        assert!(!blocks(Field::Limits, |s| s.limits.level = 9.into()));
        let odd = problems(Field::Limits, |s| s.limits.format = "xml".into());
        assert!(matches!(&odd[..], [(false, _)]), "{odd:?}");
        let c = {
            let mut c = upgraded();
            c.set_param("Format", json!("xml"));
            let s = read(&c);
            s.apply(&mut c, cat());
            c
        };
        assert_eq!(c.param_text("Format"), "xml");
    }
}
