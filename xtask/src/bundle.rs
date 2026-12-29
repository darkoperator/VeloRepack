//! `cargo xtask bundle-mac` builds `target/release/VeloRepack.app` for this Mac.
//!
//! `cargo xtask release-mac` makes the disk image for others: signed as a registered developer
//! and notarised, which sends it to Apple.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Result, sha256};

const PLIST: &str = include_str!("../../crates/velorepack/resources/Info.plist");
const MANIFEST: &str = include_str!("../../crates/velorepack/Cargo.toml");

/// Always named to cargo, which puts the program elsewhere if the user's settings name one.
const TARGET: &str = "aarch64-apple-darwin";

/// The sizes that macOS asks for. Each is there twice, for normal and for sharp displays.
const ICON_SIZES: [u32; 5] = [16, 32, 128, 256, 512];

/// Who signs: the name or hash of a "Developer ID Application" certificate in the keychain.
const IDENTITY: &str = "APPLE_SIGNING_IDENTITY";
/// What `xcrun notarytool store-credentials` saved the login under.
const PROFILE: &str = "APPLE_NOTARY_PROFILE";

pub fn run() -> Result<()> {
    build(None).map(drop)
}

pub fn release() -> Result<()> {
    let setting = |name| std::env::var(name).map_err(|_| format!("{name} is not set"));
    let (identity, profile) = (setting(IDENTITY)?, setting(PROFILE)?);
    let changed = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()?;
    if !changed.status.success() || !changed.stdout.is_empty() {
        return Err("a release needs a checkout without uncommitted changes".into());
    }

    let app = build(Some(&identity))?;
    let dist = app.with_file_name("dist");
    let work = app.with_file_name("dmg");
    for folder in [&dist, &work] {
        if folder.exists() {
            fs::remove_dir_all(folder)?;
        }
        fs::create_dir_all(folder)?;
    }

    // The app carries its own ticket, so that it also opens on a Mac without internet access.
    let zip = work.join("VeloRepack.zip");
    call(
        Command::new("/usr/bin/ditto")
            .args(["-c", "-k", "--keepParent"])
            .arg(&app)
            .arg(&zip),
    )?;
    notarise(&zip, &app, &profile)?;

    let content = work.join("content");
    fs::create_dir(&content)?;
    call(
        Command::new("/usr/bin/ditto")
            .arg(&app)
            .arg(content.join("VeloRepack.app")),
    )?;
    #[cfg(unix)]
    std::os::unix::fs::symlink("/Applications", content.join("Applications"))?;
    let name = format!("VeloRepack-{}-macos-arm64.dmg", version()?);
    let image = dist.join(&name);
    call(
        Command::new("/usr/bin/hdiutil")
            .args(["create", "-quiet", "-volname", "VeloRepack", "-fs", "HFS+"])
            .args(["-format", "UDZO", "-srcfolder"])
            .arg(&content)
            .arg(&image),
    )?;
    call(
        Command::new("/usr/bin/codesign")
            .args(["--force", "--timestamp", "--sign", &identity])
            .arg(&image),
    )?;
    notarise(&image, &image, &profile)?;

    // What Gatekeeper says on the Mac of someone who downloaded it.
    let gatekeeper = "/usr/sbin/spctl";
    call(
        Command::new(gatekeeper)
            .args(["--assess", "--type", "execute", "--verbose"])
            .arg(content.join("VeloRepack.app")),
    )?;
    call(
        Command::new(gatekeeper)
            .args(["--assess", "--type", "open", "--verbose"])
            .args(["--context", "context:primary-signature"])
            .arg(&image),
    )?;
    fs::remove_dir_all(&work)?;
    let line = format!("{}  {name}\n", sha256(&fs::read(&image)?));
    fs::write(dist.join("SHA256SUMS-macos-arm64.txt"), &line)?;
    println!("{}\n{line}", image.display());
    Ok(())
}

/// Has Apple check `upload` and attaches the answer to `item`.
fn notarise(upload: &Path, item: &Path, profile: &str) -> Result<()> {
    println!("Notarising {}", upload.display());
    let answer = Command::new("/usr/bin/xcrun")
        .args(["notarytool", "submit"])
        .arg(upload)
        .args(["--keychain-profile", profile, "--wait"])
        .output()?;
    let said = String::from_utf8_lossy(&answer.stdout);
    if !answer.status.success() || !accepted(&said) {
        let error = String::from_utf8_lossy(&answer.stderr);
        return Err(format!("not notarised:\n{said}{error}").into());
    }
    call(
        Command::new("/usr/bin/xcrun")
            .args(["stapler", "staple"])
            .arg(item),
    )
}

/// Whether the last status in the answer of `notarytool submit` is the good one. It ends without
/// an error even if Apple refuses.
fn accepted(answer: &str) -> bool {
    let mut status = answer
        .lines()
        .filter_map(|line| line.trim().strip_prefix("status: "));
    status.next_back() == Some("Accepted")
}

/// What codesign needs for the app. Notarising asks for a time stamp and the hardened runtime.
fn signing(identity: Option<&str>) -> Vec<&str> {
    match identity {
        // Apple silicon runs nothing that has no signature at all.
        None => vec!["--force", "--sign", "-"],
        Some(identity) => vec![
            "--force",
            "--timestamp",
            "--options",
            "runtime",
            "--sign",
            identity,
        ],
    }
}

/// Builds the app, signed with the certificate `identity` or without one.
fn build(identity: Option<&str>) -> Result<PathBuf> {
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        return Err("bundle-mac needs a Mac with Apple silicon".into());
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .canonicalize()?;
    // The oldest macOS that the program runs on is in .cargo/config.toml.
    call(
        Command::new(env!("CARGO"))
            .current_dir(&root)
            .args(["build", "--release", "--locked", "-p", "velorepack"])
            .args(["--target", TARGET, "--target-dir", "target"]),
    )?;

    let built = root.join("target").join(TARGET).join("release/velorepack");
    let info = Command::new("/usr/bin/xcrun")
        .args(["vtool", "-show-build"])
        .arg(&built)
        .output()?;
    if !needs_macos_12(&String::from_utf8_lossy(&info.stdout)) {
        return Err(format!("{} is not made for macOS 12.0", built.display()).into());
    }

    let release = root.join("target/release");
    let app = release.join("VeloRepack.app");
    if app.exists() {
        fs::remove_dir_all(&app)?;
    }
    let contents = app.join("Contents");
    let program = contents.join("MacOS/velorepack");
    fs::create_dir_all(contents.join("MacOS"))?;
    fs::create_dir_all(contents.join("Resources"))?;
    fs::copy(&built, &program)?;
    fs::write(contents.join("Info.plist"), plist()?)?;
    icon(
        &root.join("crates/velorepack/resources/icon.png"),
        &release.join("icon.iconset"),
        &contents.join("Resources/icon.icns"),
    )?;

    // codesign refuses what iCloud and the Finder attach to files.
    call(Command::new("/usr/bin/xattr").arg("-cr").arg(&app))?;
    call(
        Command::new("/usr/bin/codesign")
            .args(signing(identity))
            .arg(&app),
    )?;
    call(
        Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg(&app),
    )?;

    println!("{}", app.display());
    println!("SHA-256 of the program: {}", sha256(&fs::read(&program)?));
    Ok(app)
}

/// Whether `vtool -show-build` names the oldest system that Info.plist does.
fn needs_macos_12(build: &str) -> bool {
    build
        .lines()
        .any(|line| line.split_whitespace().eq(["minos", "12.0"]))
}

fn version() -> Result<&'static str> {
    let version = MANIFEST
        .lines()
        .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'));
    Ok(version.ok_or("crates/velorepack/Cargo.toml has no version")?)
}

fn plist() -> Result<String> {
    Ok(PLIST.replace("@VERSION@", version()?))
}

/// Makes the icon from a picture of 1024 x 1024 pixels.
fn icon(picture: &Path, set: &Path, icon: &Path) -> Result<()> {
    fs::create_dir_all(set)?;
    for size in ICON_SIZES {
        for (scale, suffix) in [(1, ""), (2, "@2x")] {
            let pixels = (size * scale).to_string();
            call(
                Command::new("/usr/bin/sips")
                    .args(["-z", &pixels, &pixels])
                    .arg(picture)
                    .arg("--out")
                    .arg(set.join(format!("icon_{size}x{size}{suffix}.png")))
                    // It names each file that it writes.
                    .stdout(std::process::Stdio::null()),
            )?;
        }
    }
    call(
        Command::new("/usr/bin/iconutil")
            .args(["-c", "icns"])
            .arg(set)
            .arg("-o")
            .arg(icon),
    )
}

fn call(command: &mut Command) -> Result<()> {
    let status = command
        .status()
        .map_err(|e| format!("{}: {e}", command.get_program().display()))?;
    if !status.success() {
        return Err(format!("{} failed ({status})", command.get_program().display()).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_system_is_read() {
        let build = |version| format!("Load command 10\n  platform MACOS\n    minos {version}\n");
        assert!(needs_macos_12(&build("12.0")));
        assert!(!needs_macos_12(&build("14.0")));
        assert!(!needs_macos_12(""));
    }

    #[test]
    fn only_an_accepted_notarisation_counts() {
        // notarytool ends without an error even if Apple refuses.
        let answer = |status| format!("  id: 1234\n  status: In Progress\n  status: {status}\n");
        assert!(accepted(&answer("Accepted")));
        assert!(!accepted(&answer("Invalid")));
        assert!(!accepted(&answer("In Progress")));
        assert!(!accepted("Error: Accepted is not a status line"));
        assert!(!accepted(""));
    }

    #[test]
    fn a_release_is_signed_for_notarising() {
        assert_eq!(signing(None), ["--force", "--sign", "-"]);
        let release = signing(Some("ABC"));
        assert!(release.ends_with(&["--sign", "ABC"]));
        for needed in ["--timestamp", "runtime"] {
            assert!(release.contains(&needed), "{needed}");
        }
    }

    #[test]
    fn the_plist_is_filled_in() {
        let plist = plist().unwrap();
        let value = |key: &str| {
            let (_, rest) = plist.split_once(&format!("<key>{key}</key>")).unwrap();
            let (_, rest) = rest.split_once("<string>").unwrap();
            rest.split_once("</string>").unwrap().0
        };
        let version = value("CFBundleShortVersionString");
        assert!(MANIFEST.contains(&format!("\nversion = \"{version}\"")));
        assert_eq!(value("CFBundleVersion"), version);
        assert_eq!(value("CFBundleIdentifier"), "org.velorepack.app");
        assert_eq!(value("LSMinimumSystemVersion"), "12.0");
        assert!(!plist.contains('@'));

        // The program has to be built for the same system.
        let config = include_str!("../../.cargo/config.toml");
        assert!(config.contains("MACOSX_DEPLOYMENT_TARGET = { value = \"12.0\", force = true }"));
    }
}
