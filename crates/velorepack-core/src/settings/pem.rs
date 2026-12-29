//! PEM files as Velociraptor reads them, by the rules of Go's `pem.Decode`.

use base64::Engine as _;
use base64::alphabet::STANDARD;
use base64::engine::{GeneralPurpose, GeneralPurposeConfig};

/// Like Go's `base64.StdEncoding`, which ignores bits that are left over at the end.
const GO_BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

pub(super) struct Block<'a> {
    pub label: &'a str,
    /// Whether its headers say so.
    pub is_encrypted: bool,
    body: &'a str,
    /// What follows it.
    pub rest: &'a str,
}

/// Finds the block that ends first, by the rules of Go's `pem.Decode`. Go skips a malformed
/// block and looks for another one; this gives up.
pub(super) fn first_block(pem: &str) -> Option<Block<'_>> {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "\n-----END ";
    let end = pem.find(END)?;
    // The last BEGIN ahead of it counts, so one without an END is no more than text.
    let begin = pem[..end].rfind(BEGIN)?;
    if begin > 0 && !pem[..begin].ends_with('\n') {
        return None;
    }
    let (first, mut body) = split_line(&pem[begin + BEGIN.len()..end]);
    let label = first.strip_suffix("-----")?;
    let after = pem[end + END.len()..].strip_prefix(label)?;
    let (after_end, rest) = split_line(after.strip_prefix("-----")?);
    if !after_end.is_empty() {
        return None;
    }

    // Each line with a colon is a header, up to the first one without. There the body starts,
    // whether that line is blank or not.
    let mut is_encrypted = false;
    loop {
        let (line, below) = split_line(body);
        let Some((name, value)) = line.split_once(':') else {
            break;
        };
        if name.trim() == "Proc-Type" {
            is_encrypted = value.contains("ENCRYPTED");
        }
        body = below;
    }
    Some(Block {
        label,
        is_encrypted,
        body,
        rest,
    })
}

/// The first line without its end and the blanks before that, and what follows it.
fn split_line(text: &str) -> (&str, &str) {
    let (line, rest) = match text.split_once('\n') {
        Some((line, rest)) => (line.strip_suffix('\r').unwrap_or(line), rest),
        None => (text, ""),
    };
    (line.trim_end_matches([' ', '\t']), rest)
}

/// The content of a block, if it is sound base64.
pub(super) fn decoded(block: &Block) -> Option<Vec<u8>> {
    let body = block.body.replace([' ', '\t', '\r', '\n'], "");
    GO_BASE64.decode(body).ok()
}

/// What is inside a DER sequence of exactly this length.
pub(super) fn der_sequence(bytes: &[u8]) -> Option<&[u8]> {
    const SEQUENCE: u8 = 0x30;
    let (&[SEQUENCE, first], rest) = bytes.split_first_chunk::<2>()? else {
        return None;
    };
    let (len, inner) = match first {
        0..=0x7f => (usize::from(first), rest),
        // The length follows in this many bytes. No key or certificate needs more.
        0x81..=0x83 => {
            let (len, inner) = rest.split_at_checked(usize::from(first & 0x7f))?;
            let len = len.iter().fold(0, |len, b| (len << 8) | usize::from(*b));
            (len, inner)
        }
        _ => return None,
    };
    (inner.len() == len).then_some(inner)
}
