//! What the keys for SFTP must look like. Only their form is checked, not whether they work.

use base64::Engine as _;
use base64::alphabet::STANDARD;
use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
use base64::prelude::BASE64_STANDARD;

const NOT_A_KEY: &str = "This is not a private key in PEM format. It starts with \"-----BEGIN\" \
                         and \"PRIVATE KEY-----\".";
const PASSPHRASE: &str = "This private key has a passphrase, which Velociraptor can't use. Choose \
                          a key without one.";
const UNUSABLE: &str = "This private key is damaged, or of a kind that Velociraptor can't use.";

/// Like Go's `base64.StdEncoding`, which ignores bits that are left over at the end.
const GO_BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

/// Why a private key can't work. Velociraptor has no place for a passphrase.
pub(super) fn private_key_fault(pem: &str) -> Option<&'static str> {
    let block = first_block(pem).filter(|block| block.label.ends_with("PRIVATE KEY"));
    let Some(block) = block else {
        return Some(NOT_A_KEY);
    };
    let body = block.body.replace([' ', '\t', '\r', '\n'], "");
    let Ok(key) = GO_BASE64.decode(body) else {
        return Some(UNUSABLE);
    };
    if block.is_encrypted || block.label == "ENCRYPTED PRIVATE KEY" {
        return Some(PASSPHRASE);
    }
    match block.label {
        "OPENSSH PRIVATE KEY" => openssh_fault(&key),
        "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" => {
            (!is_der_key(&key)).then_some(UNUSABLE)
        }
        _ => Some(UNUSABLE),
    }
}

struct Block<'a> {
    label: &'a str,
    /// Whether its headers say so.
    is_encrypted: bool,
    body: &'a str,
}

/// Finds the block that ends first, by the rules of Go's `pem.Decode`. Go skips a malformed
/// block and looks for another one; this gives up.
fn first_block(pem: &str) -> Option<Block<'_>> {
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
    if !split_line(after.strip_prefix("-----")?).0.is_empty() {
        return None;
    }

    // Each line with a colon is a header, up to the first one without. There the body starts,
    // whether that line is blank or not.
    let mut is_encrypted = false;
    loop {
        let (line, rest) = split_line(body);
        let Some((name, value)) = line.split_once(':') else {
            break;
        };
        if name.trim() == "Proc-Type" {
            is_encrypted = value.contains("ENCRYPTED");
        }
        body = rest;
    }
    Some(Block {
        label,
        is_encrypted,
        body,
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

/// Whether it is a DER sequence of exactly this length that starts with a version, as all these
/// kinds of keys do.
fn is_der_key(key: &[u8]) -> bool {
    const SEQUENCE: u8 = 0x30;
    const INTEGER: u8 = 2;
    let Some((&[SEQUENCE, first], rest)) = key.split_first_chunk::<2>() else {
        return false;
    };
    let (len, inner) = match first {
        0..=0x7f => (usize::from(first), rest),
        // The length follows in this many bytes. No key needs more.
        0x81..=0x83 => {
            let Some((len, inner)) = rest.split_at_checked(usize::from(first & 0x7f)) else {
                return false;
            };
            let len = len.iter().fold(0, |len, b| (len << 8) | usize::from(*b));
            (len, inner)
        }
        _ => return false,
    };
    inner.len() == len && inner.first() == Some(&INTEGER)
}

fn openssh_fault(key: &[u8]) -> Option<&'static str> {
    let parts = || {
        let rest = key.strip_prefix(b"openssh-key-v1\0")?;
        let (cipher, rest) = split_part(rest)?;
        let (derivation, rest) = split_part(rest)?;
        let (options, rest) = split_part(rest)?;
        let (count, rest) = rest.split_first_chunk::<4>()?;
        let (public, rest) = split_part(rest)?;
        let (private, _) = split_part(rest)?;
        let is_one = u32::from_be_bytes(*count) == 1 && !public.is_empty() && !private.is_empty();
        is_one.then_some((cipher, derivation, options))
    };
    match parts() {
        Some((b"none", b"none", b"")) => None,
        Some((cipher, derivation, _)) if (cipher, derivation) != (b"none", b"none") => {
            Some(PASSPHRASE)
        }
        _ => Some(UNUSABLE),
    }
}

/// Splits off the first part, which comes behind its length. `None` if it was cut off.
fn split_part(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = bytes.split_first_chunk::<4>()?;
    rest.split_at_checked(u32::from_be_bytes(*len) as usize)
}

/// Whether it is `<key type> <base64>` and nothing else. Velociraptor compares the whole text
/// with what the server sends, so any other form never matches.
pub(super) fn is_host_key(value: &str) -> bool {
    let Some((kind, key)) = value.split_once(' ') else {
        return false;
    };
    // This refuses blanks, and base64 that Velociraptor would write differently.
    let Ok(blob) = BASE64_STANDARD.decode(key) else {
        return false;
    };
    let mut parts = Vec::new();
    let mut rest = &blob[..];
    while !rest.is_empty() {
        let Some((part, after)) = split_part(rest) else {
            return false;
        };
        parts.push(part);
        rest = after;
    }
    let Some((inner_kind, values)) = parts.split_first() else {
        return false;
    };
    *inner_kind == kind.as_bytes() && has_values_of(kind, values)
}

/// Whether these are what a public key of this type consists of.
fn has_values_of(kind: &str, values: &[&[u8]]) -> bool {
    let is_point = |curve: &[u8], point: &[u8], name: &str, len: usize| {
        // 4 stands for a point that is written in full, the only form in use.
        curve == name.as_bytes() && point.len() == len && point[0] == 4
    };
    match (kind, values) {
        ("ssh-ed25519", [key]) => key.len() == 32,
        ("ssh-rsa", [exponent, modulus]) => {
            let is_odd = exponent.last().is_some_and(|b| b % 2 == 1);
            let has_size = bits(exponent).is_some_and(|bits| (2..=24).contains(&bits));
            is_odd && has_size && bits(modulus).is_some_and(|bits| bits >= 1024)
        }
        ("ssh-dss", [p, q, g, y]) => {
            let fits = |n| bits(n).is_some_and(|bits| (1..=1024).contains(&bits));
            bits(p) == Some(1024) && bits(q) == Some(160) && fits(g) && fits(y)
        }
        ("ecdsa-sha2-nistp256", [curve, point]) => is_point(curve, point, "nistp256", 65),
        ("ecdsa-sha2-nistp384", [curve, point]) => is_point(curve, point, "nistp384", 97),
        ("ecdsa-sha2-nistp521", [curve, point]) => is_point(curve, point, "nistp521", 133),
        _ => false,
    }
}

/// The size of a positive number. `None` if it is zero, negative or has needless bytes ahead:
/// Velociraptor would write it differently.
fn bits(number: &[u8]) -> Option<usize> {
    let digits = match number {
        [0, rest @ ..] if rest.first().is_some_and(|b| *b >= 0x80) => rest,
        [1..0x80, ..] => number,
        _ => return None,
    };
    Some(digits.len() * 8 - digits[0].leading_zeros() as usize)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::*;

    fn keygen(folder: &Path, args: &[&str]) -> (String, String) {
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let file = folder.join("key");
        let _ = std::fs::remove_file(&file);
        let done = Command::new(system.join(r"System32\OpenSSH\ssh-keygen.exe"))
            .args(["-q", "-C", "made for a test"])
            .args(args)
            .arg("-f")
            .arg(&file)
            .output()
            .unwrap();
        assert!(done.status.success(), "{args:?}: {done:?}");
        let read = |file: &Path| std::fs::read_to_string(file).unwrap();
        (read(&file), read(&file.with_extension("pub")))
    }

    /// Keys as they really are, made here and thrown away.
    #[test]
    #[ignore = "needs ssh-keygen"]
    fn keys_of_ssh_keygen_are_accepted() {
        let folder = tempfile::tempdir().unwrap();
        for (kind, bits) in [
            ("ed25519", ""),
            ("ecdsa", "256"),
            ("ecdsa", "384"),
            ("ecdsa", "521"),
            ("rsa", "1024"),
            ("rsa", "2048"),
            ("rsa", "3072"),
            ("dsa", "1024"),
        ] {
            for format in ["RFC4716", "PEM", "PKCS8"] {
                // It has no such form of an ed25519 key.
                if (kind, format) == ("ed25519", "PKCS8") {
                    continue;
                }
                for passphrase in ["", "a passphrase"] {
                    let mut args = vec!["-t", kind, "-m", format, "-N", passphrase];
                    if !bits.is_empty() {
                        args.extend(["-b", bits]);
                    }
                    let (private, public) = keygen(folder.path(), &args);
                    let label = private.lines().next().unwrap();
                    println!("{kind} {bits} {format} {passphrase:?}: {label}");
                    let crlf = private.replace("\r\n", "\n").replace('\n', "\r\n");
                    for private in [&private, &crlf] {
                        let fault = private_key_fault(private);
                        if label.contains("DSA PRIVATE") && passphrase.is_empty() {
                            assert_eq!(fault, Some(UNUSABLE), "Velociraptor can't read it");
                        } else if passphrase.is_empty() {
                            assert_eq!(fault, None);
                        } else {
                            assert!(fault.unwrap().contains("passphrase"), "{fault:?}");
                        }
                    }
                    let line = public.trim_end();
                    assert!(!is_host_key(line), "it has a comment");
                    let key = line.strip_suffix(" made for a test").unwrap();
                    assert!(is_host_key(key), "{key}");
                }
            }
        }
    }
}
