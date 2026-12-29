//! `cargo xtask bundle-mac` builds `target/release/VeloRepack.app`.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::{Result, sha256};

const PLIST: &str = include_str!("../../crates/velorepack/resources/Info.plist");
const MANIFEST: &str = include_str!("../../crates/velorepack/Cargo.toml");

/// Always named to cargo, which puts the program elsewhere if the user's settings name one.
const TARGET: &str = "aarch64-apple-darwin";

/// The sizes that macOS asks for. Each is there twice, for normal and for sharp displays.
const ICON_SIZES: [u32; 5] = [16, 32, 128, 256, 512];

pub fn run() -> Result<()> {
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
    // Without a certificate. Apple silicon runs nothing that has no signature at all.
    call(
        Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-"])
            .arg(&app),
    )?;
    call(
        Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg(&app),
    )?;

    println!("{}", app.display());
    println!("SHA-256 of the program: {}", sha256(&fs::read(&program)?));
    Ok(())
}

/// Whether `vtool -show-build` names the oldest system that Info.plist does.
fn needs_macos_12(build: &str) -> bool {
    build
        .lines()
        .any(|line| line.split_whitespace().eq(["minos", "12.0"]))
}

fn plist() -> Result<String> {
    let version = MANIFEST
        .lines()
        .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
        .ok_or("crates/velorepack/Cargo.toml has no version")?;
    Ok(PLIST.replace("@VERSION@", version))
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
