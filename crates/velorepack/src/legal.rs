//! The licence and the notices that have to go with the app. They are inside the exe, as that is
//! often passed on alone.

use std::path::{Path, PathBuf};
use std::{fs, io};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LegalText {
    Licence,
    ThirdParties,
}

impl LegalText {
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Licence => "LICENSE.txt",
            Self::ThirdParties => "THIRD-PARTY-NOTICES.txt",
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Self::Licence => include_str!("../../../LICENSE"),
            Self::ThirdParties => include_str!("../../../THIRD-PARTY-NOTICES.txt"),
        }
    }

    /// Puts the text into `folder`, for another program to show it.
    pub fn write_to(self, folder: &Path) -> io::Result<PathBuf> {
        let path = folder.join(self.file_name());
        // It may be open in a program that doesn't let others write to it.
        if fs::read(&path).is_ok_and(|there| there == self.text().as_bytes()) {
            return Ok(path);
        }
        fs::create_dir_all(folder)?;
        fs::write(&path, self.text())?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_are_the_expected_ones() {
        let licence = LegalText::Licence.text();
        assert!(licence.contains("GNU AFFERO GENERAL PUBLIC LICENSE"));
        assert!(licence.contains("END OF TERMS AND CONDITIONS"));
        let notices = LegalText::ThirdParties.text();
        for part in [
            "Copyright (C) 2019-2025 Rapid7 Inc.",
            "Copyright (c) 2025 Mike Cohen, Rapid7",
            "Copyright (c) 2023 Eric Zimmerman",
            "Lucide Icons and Contributors",
            "The Rust Project Developers",
            "Copyright (c) 1999-2019, Arm Limited.",
            "Author: Felix Bilstein",
            "Mozilla Public License Version 2.0",
            "\n  gpui-kit ",
        ] {
            assert!(notices.contains(part), "{part}");
        }
        // The notices name the authors of these, as they come without a licence text. Any other
        // crate needs its own text, see about.toml.
        let (before, _) = notices.split_once("<year>").unwrap();
        let (_, users) = before.rsplit_once("Used by:").unwrap();
        let mut users: Vec<&str> = users
            .lines()
            .filter_map(|line| line.strip_prefix("  ")?.split(' ').next())
            .collect();
        users.dedup();
        users.sort_unstable();
        let named = [
            "block2",
            "objc-sys",
            "objc2",
            "objc2-app-kit",
            "objc2-encode",
            "objc2-foundation",
            "seahash",
        ];
        assert_eq!(users, named);
        assert_eq!(notices.matches("<year>").count(), 1);
    }

    #[test]
    fn a_changed_file_is_written_again() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("licences");
        for text in [LegalText::Licence, LegalText::ThirdParties] {
            let path = text.write_to(&folder).unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), text.text());
            fs::write(&path, "changed").unwrap();
            assert_eq!(text.write_to(&folder).unwrap(), path);
            assert_eq!(fs::read_to_string(&path).unwrap(), text.text());
        }
    }

    #[test]
    fn a_file_that_is_right_is_not_touched() {
        let dir = tempfile::tempdir().unwrap();
        let path = LegalText::Licence.write_to(dir.path()).unwrap();
        let mut rights = fs::metadata(&path).unwrap().permissions();
        rights.set_readonly(true);
        fs::set_permissions(&path, rights.clone()).unwrap();
        let again = LegalText::Licence.write_to(dir.path());
        #[expect(clippy::permissions_set_readonly_false, reason = "Windows only")]
        rights.set_readonly(false);
        fs::set_permissions(&path, rights).unwrap();
        assert_eq!(again.unwrap(), path);
    }
}
