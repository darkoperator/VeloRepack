//! What is wrong with the settings, and the accepted forms of drives and paths.

use super::{Protection, Settings, upload};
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
        if limits.level > 9 {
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
    } else if !is_absolute(path) {
        Some(r"Enter a full path, such as D:\Folder\file.txt or \\server\share\*.log.")
    } else {
        None
    }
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

    use super::super::Secret;
    use super::super::fixtures::{
        KEY_KINDS, PEM, arg, cat, edit, private_key, read, settings, upgraded,
    };
    use super::*;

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
        for path in [
            r"D:\a.txt",
            r"D:\Shares\**",
            r"D:\Sh*",
            r"D:\Shares\",
            r"\\srv\share\a.log",
        ] {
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
        for path in [
            "D:/a/b.txt",
            r"\\srv\share\*.log",
            r"D:\100%\a.txt",
            r"D:\a?.txt",
        ] {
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

    #[test]
    fn limit_rules() {
        assert!(blocks(Field::Limits, |s| s
            .limits
            .filename_template
            .clear()));
        assert!(blocks(Field::Limits, |s| s.limits.level = 10));
        assert!(!blocks(Field::Limits, |s| s.limits.level = 9));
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
