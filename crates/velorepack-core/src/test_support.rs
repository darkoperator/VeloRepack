//! Collectors in miniature for tests, here and in crates that enable `test-support`.

mod certificates;

use std::io::{Cursor, Write};

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use memchr::memmem;
#[cfg(test)]
use serde_json::Value;

use crate::Error;
use crate::catalog::Catalog;
use crate::config::CollectorConfig;
use crate::container::compress;
use crate::save::{SaveRequest, Saved, Verifier};

type Version = (u16, u16, u16);

pub use certificates::*;

/// The PE machine number of a 64-bit collector.
pub const AMD64: u16 = 0x8664;
pub(crate) const MARKER_LINE: &[u8] = b"###<Begin Embedded Config>\n";

#[cfg(test)]
/// Upstream's triage definition, which has one line more than the shipped one.
pub(crate) fn upstream_triage() -> Value {
    const FROM: &str = "   FROM AllResults\n";
    let mut def = Catalog::builtin().triage().clone();
    let sources = def["sources"].as_array_mut().unwrap();
    let uploads = sources.iter_mut().find(|s| s["name"] == "Uploads").unwrap();
    let query = uploads["query"].as_str().unwrap();
    assert_eq!(query.matches(FROM).count(), 1);
    assert!(!query.contains("Size > 0"));
    uploads["query"] = query
        .replace(FROM, &format!("{FROM}   WHERE Size > 0\n"))
        .into();
    def
}

/// The settings of a real 0.74.5 collector.
pub fn sample() -> CollectorConfig {
    CollectorConfig::parse(include_bytes!("../tests/fixtures/sample_0745.json"))
        .unwrap_or_else(|e| panic!("fixture does not parse: {e}"))
}

/// Part of the text of every key from `private_key`, to find out where one shows up.
pub const KEY_TEXT: &str = "hunter2SecretKey";

/// `content` as a PEM file.
pub fn pem(label: &str, content: &[u8]) -> String {
    let text = BASE64_STANDARD.encode(content);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|line| str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

/// The binary form of a made-up private key. It has the frame of a real one, and nothing in it.
pub fn private_key_der() -> Vec<u8> {
    // A sequence that starts with a version. The last byte puts what follows on a base64 border.
    let inner = [
        &[2, 1, 0, 4][..],
        &BASE64_STANDARD.decode(KEY_TEXT).unwrap(),
    ]
    .concat();
    [&[0x30, inner.len() as u8][..], &inner].concat()
}

/// A made-up private key as a PEM file.
pub fn private_key() -> String {
    pem(&["PRIVATE", "KEY"].join(" "), &private_key_der())
}

pub(crate) fn with_zip(mut exe: Vec<u8>, name: &str, content: &[u8]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file(name, zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(content).unwrap();
    exe.extend(zip.finish().unwrap().into_inner());
    exe
}

/// File offset of the one section in `fake_pe`; the gap before it holds no headers.
pub(crate) const RSRC_AT: usize = 0x400;
pub(crate) const RSRC_RVA: u32 = 0x1000;

pub(crate) fn put(exe: &mut [u8], at: usize, bytes: &[u8]) {
    exe[at..at + bytes.len()].copy_from_slice(bytes);
}

pub(crate) fn fixed_file_info() -> Vec<u8> {
    [0xfeef_04bd_u32, 0x0001_0000, 0x0000_004d, 0x0006_0000]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .chain([0; 36])
        .collect()
}

/// A `.rsrc` section holding one resource of type `kind`: a VS_VERSIONINFO for 0.77.6.
pub(crate) fn resources(kind: u32) -> Vec<u8> {
    const SUBDIRECTORY: u32 = 0x8000_0000;
    let mut rsrc = vec![0u8; 88];
    // Three directory levels (type, name, language) of one entry each.
    for (at, id, target) in [
        (0, kind, SUBDIRECTORY | 24),
        (24, 1, SUBDIRECTORY | 48),
        (48, 0x409, 72),
    ] {
        put(&mut rsrc, at + 14, &1u16.to_le_bytes());
        put(&mut rsrc, at + 16, &id.to_le_bytes());
        put(&mut rsrc, at + 20, &target.to_le_bytes());
    }
    put(&mut rsrc, 72, &(RSRC_RVA + 88).to_le_bytes());
    put(&mut rsrc, 76, &92u32.to_le_bytes());
    // wLength, wValueLength, wType, then the key padded to four bytes.
    for word in [92u16, 52, 0] {
        rsrc.extend(word.to_le_bytes());
    }
    rsrc.extend(
        "VS_VERSION_INFO\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    rsrc.extend([0, 0]);
    rsrc.extend(fixed_file_info());
    rsrc
}

/// A minimal PE32+ (or PE32) image, with `rsrc` as its resource section.
pub(crate) fn pe_image(machine: u16, pe32_plus: bool, rsrc: Option<&[u8]>) -> Vec<u8> {
    // Size of the optional header before its 16 data directories.
    let (magic, fixed): (u16, usize) = if pe32_plus { (0x20b, 112) } else { (0x10b, 96) };
    let optional = 0x58;
    let section = optional + fixed + 128;
    let mut exe = vec![0u8; RSRC_AT];
    put(&mut exe, 0, b"MZ");
    put(&mut exe, 0x3c, &0x40u32.to_le_bytes());
    put(&mut exe, 0x40, b"PE\0\0");
    put(&mut exe, 0x44, &machine.to_le_bytes());
    put(&mut exe, 0x46, &1u16.to_le_bytes());
    put(&mut exe, 0x54, &((fixed + 128) as u16).to_le_bytes());
    put(&mut exe, optional, &magic.to_le_bytes());
    put(&mut exe, optional + fixed - 4, &16u32.to_le_bytes());
    let size = rsrc.map_or(0, <[u8]>::len) as u32;
    if rsrc.is_some() {
        // Data directory 2 is the resource table.
        put(&mut exe, optional + fixed + 16, &RSRC_RVA.to_le_bytes());
        put(&mut exe, optional + fixed + 20, &size.to_le_bytes());
    }
    put(&mut exe, section, b".rsrc");
    for (at, value) in [(8, size), (12, RSRC_RVA), (16, size), (20, RSRC_AT as u32)] {
        put(&mut exe, section + at, &value.to_le_bytes());
    }
    exe.extend_from_slice(rsrc.unwrap_or_default());
    exe
}

/// A collector exe in miniature: a PE image of this version with `plain` as its settings.
pub fn fake_collector(machine: u16, version: Option<Version>, plain: &[u8]) -> Vec<u8> {
    let mut exe = match version {
        Some((major, minor, patch)) => {
            let mut exe = fake_pe(machine);
            let at = memmem::find(&exe, &0xfeef_04bd_u32.to_le_bytes()).unwrap();
            for (offset, word) in [(8, minor), (10, major), (12, 0), (14, patch)] {
                put(&mut exe, at + offset, &word.to_le_bytes());
            }
            exe
        }
        None => pe_image(machine, true, None),
    };
    exe.extend_from_slice(MARKER_LINE);
    exe.extend(compress(plain));
    exe.extend([b'#'; 64]);
    exe
}

/// An unpacked base exe in miniature: `filler` bytes of slot in 64-byte lines.
pub fn fake_base(filler: usize) -> Vec<u8> {
    let mut exe = b"JUNK".to_vec();
    exe.extend_from_slice(MARKER_LINE);
    exe.extend((0..filler).map(|i| if i % 64 == 63 { b'\n' } else { b'#' }));
    exe.extend_from_slice(b"\0TAIL");
    exe
}

/// `save::save` onto such an exe instead of the official one.
pub fn save_onto(base: &[u8], verifier: &dyn Verifier, req: SaveRequest) -> Result<Saved, Error> {
    crate::save::save_onto(base, None, verifier, Catalog::builtin(), req)
}

/// Adds an inventory that lists one bundled tool.
pub fn with_bundled_tool(exe: Vec<u8>, tool: &str) -> Vec<u8> {
    let csv = format!("ToolName,Filename\n{tool},uploads/{tool}\n");
    with_zip(exe, "uploads/inventory.csv", csv.as_bytes())
}

pub(crate) fn fake_pe(machine: u16) -> Vec<u8> {
    pe_image(machine, true, Some(&resources(16)))
}
