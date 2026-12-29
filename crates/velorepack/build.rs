//! Gives the exe its icon and version information. gpui adds the manifest.

use std::path::Path;
use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=resources/icon.ico");
    let var = |name: &str| env::var(name).unwrap();
    if var("CARGO_CFG_TARGET_OS") != "windows" {
        return;
    }
    let version = var("CARGO_PKG_VERSION");
    let numbers = ["MAJOR", "MINOR", "PATCH"].map(|part| var(&format!("CARGO_PKG_VERSION_{part}")));
    let numbers = numbers.join(",");
    let description = var("CARGO_PKG_DESCRIPTION");
    // gpui loads the window's icon by the number 1.
    let script = format!(
        r#"1 ICON "icon.ico"
1 VERSIONINFO
FILEVERSION {numbers},0
PRODUCTVERSION {numbers},0
FILEOS 0x40004
FILETYPE 1
{{
  BLOCK "StringFileInfo"
  {{
    BLOCK "040904B0"
    {{
      VALUE "FileDescription", "{description}"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "velorepack"
      VALUE "LegalCopyright", "(C) 2026 the VeloRepack authors. AGPL-3.0-or-later, see About."
      VALUE "OriginalFilename", "velorepack.exe"
      VALUE "ProductName", "VeloRepack"
      VALUE "ProductVersion", "{version}"
    }}
  }}
  BLOCK "VarFileInfo"
  {{
    VALUE "Translation", 0x409, 1200
  }}
}}
"#
    );
    let rc = Path::new(&var("OUT_DIR")).join("velorepack.rc");
    fs::write(&rc, script).unwrap();
    embed_resource::compile(&rc, embed_resource::ParamsIncludeDirs(["resources"]))
        .manifest_required()
        .unwrap();
}
