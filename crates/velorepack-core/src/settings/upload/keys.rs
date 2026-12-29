//! What the keys for SFTP must look like. Only their form is checked, not whether they work.

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;

use super::super::pem::{decoded, der_sequence, der_value, first_block};

const NOT_A_KEY: &str = "This is not a private key in PEM format. It starts with \"-----BEGIN\" \
                         and \"PRIVATE KEY-----\".";
const PASSPHRASE: &str = "This private key has a passphrase, which Velociraptor can't use. Choose \
                          a key without one.";
const UNUSABLE: &str = "This private key is damaged, or of a kind that Velociraptor can't use.";

/// Why a private key can't work. Velociraptor has no place for a passphrase.
pub(super) fn private_key_fault(pem: &str) -> Option<&'static str> {
    let block = first_block(pem).filter(|block| block.label.ends_with("PRIVATE KEY"));
    let Some(block) = block else {
        return Some(NOT_A_KEY);
    };
    let Some(key) = decoded(&block) else {
        return Some(UNUSABLE);
    };
    if block.is_encrypted || block.label == "ENCRYPTED PRIVATE KEY" {
        return Some(PASSPHRASE);
    }
    match block.label {
        "OPENSSH PRIVATE KEY" => openssh_fault(&key),
        "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" => {
            (!is_der_key(&key) || is_pkcs8_dsa(&key)).then_some(UNUSABLE)
        }
        _ => Some(UNUSABLE),
    }
}

/// Whether it is a DER sequence of exactly this length that starts with a version, as all these
/// kinds of keys do.
fn is_der_key(key: &[u8]) -> bool {
    const INTEGER: u8 = 2;
    der_sequence(key).is_some_and(|inner| inner.first() == Some(&INTEGER))
}

/// Whether the algorithm after the version is DSA, which Velociraptor can't use.
fn is_pkcs8_dsa(key: &[u8]) -> bool {
    const DSA: &[u8] = b"\x06\x07\x2a\x86\x48\xce\x38\x04\x01";
    der_sequence(key)
        .and_then(der_value)
        .and_then(|version| der_value(version.rest))
        .is_some_and(|algorithm| algorithm.content.starts_with(DSA))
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
        let is_dsa = split_part(public).is_some_and(|(kind, _)| kind == b"ssh-dss");
        is_one.then_some((cipher, derivation, options, is_dsa))
    };
    match parts() {
        Some((b"none", b"none", b"", false)) => None,
        Some((cipher, derivation, ..)) if (cipher, derivation) != (b"none", b"none") => {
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

/// A server shows only one of its keys, the first in the client's order that it has. For
/// Velociraptor 0.77.6 that is the default of `golang.org/x/crypto` v0.59.0: ECDSA (256, 384, 521),
/// then RSA, then Ed25519. DSA is not in it.
pub(super) fn host_key_caution(key: &str) -> Option<&'static str> {
    match key.split(' ').next()? {
        "ssh-rsa" | "ssh-ed25519" => Some(
            "If the server has an ECDSA key, it shows Velociraptor that one, and the upload fails. \
             Enter the ECDSA key then.",
        ),
        "ssh-dss" => Some(
            "Velociraptor doesn't accept host keys of this type, so the upload always fails. \
             Enter another key of the server, ECDSA if it has one.",
        ),
        _ => None,
    }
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
    use std::path::Path;
    #[cfg(windows)]
    use std::path::PathBuf;
    use std::process::Command;

    use super::*;

    #[cfg(windows)]
    fn ssh_keygen() -> Command {
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        Command::new(system.join(r"System32\OpenSSH\ssh-keygen.exe"))
    }

    #[cfg(target_os = "macos")]
    fn ssh_keygen() -> Command {
        Command::new("/usr/bin/ssh-keygen")
    }

    fn keygen(folder: &Path, args: &[&str]) -> (String, String) {
        let file = folder.join("key");
        let _ = std::fs::remove_file(&file);
        let done = ssh_keygen()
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
            // Newer versions, such as that of macOS, no longer make such keys.
            if kind == "dsa" && cfg!(target_os = "macos") {
                continue;
            }
            for format in ["RFC4716", "PEM", "PKCS8"] {
                // It has no such form of an ed25519 key.
                if (kind, format) == ("ed25519", "PKCS8") {
                    continue;
                }
                // That of macOS is built with LibreSSL, which can't write this one either.
                if (kind, format) == ("ed25519", "PEM") && cfg!(target_os = "macos") {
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
                        if kind == "dsa" && passphrase.is_empty() {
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
