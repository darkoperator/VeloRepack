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

/// One value in DER.
pub(super) struct Der<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    /// What follows it.
    pub rest: &'a [u8],
}

/// Whether the first byte says that the tag goes on in the next ones.
fn has_long_tag(bytes: &[u8]) -> bool {
    const LONG_TAG: u8 = 0x1f;
    bytes.first().is_some_and(|tag| tag & LONG_TAG == LONG_TAG)
}

/// The value that `bytes` start with. Like Go, this refuses tags of more than one byte and lengths
/// that are written longer than they need to be, which Windows accepts.
pub(super) fn der_value(bytes: &[u8]) -> Option<Der<'_>> {
    let (&[tag, first], rest) = bytes.split_first_chunk::<2>()?;
    if has_long_tag(bytes) {
        return None;
    }
    let (len, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        // The length follows in this many bytes. No key or certificate needs more.
        0x81..=0x83 => {
            let (digits, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
            let len = digits.iter().fold(0, |len, b| (len << 8) | usize::from(*b));
            if digits[0] == 0 || len < 0x80 {
                return None;
            }
            (len, rest)
        }
        _ => return None,
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some(Der { tag, content, rest })
}

/// What is inside a DER sequence of exactly this length.
pub(super) fn der_sequence(bytes: &[u8]) -> Option<&[u8]> {
    const SEQUENCE: u8 = 0x30;
    der_value(bytes)
        .filter(|value| value.tag == SEQUENCE && value.rest.is_empty())
        .map(|value| value.content)
}

/// Whether `bytes` are DER values, one after another, with nothing but such values inside those
/// that consist of others.
pub(super) fn is_der(bytes: &[u8]) -> bool {
    is_der_within(bytes, MAX_DEPTH, false)
}

/// The same for the content of a certificate's extension. A name in there can hold values of any
/// kind, which Go passes over, so one with a longer tag is no fault. What follows it in the same
/// part is not looked at.
pub(super) fn is_der_extension(bytes: &[u8]) -> bool {
    is_der_within(bytes, MAX_DEPTH, true)
}

/// Deeper than any certificate.
const MAX_DEPTH: u8 = 32;

fn is_der_within(mut bytes: &[u8], depth: u8, allows_long_tags: bool) -> bool {
    const CONSTRUCTED: u8 = 0x20;
    while !bytes.is_empty() {
        if allows_long_tags && has_long_tag(bytes) {
            return true;
        }
        let Some(value) = der_value(bytes) else {
            return false;
        };
        if value.tag & CONSTRUCTED != 0
            && (depth == 0 || !is_der_within(value.content, depth - 1, allows_long_tags))
        {
            return false;
        }
        bytes = value.rest;
    }
    true
}
