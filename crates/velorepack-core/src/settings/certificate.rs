//! Whether Velociraptor can use a certificate.
//!
//! It encrypts the zip with a password it makes up, and stores that only encrypted for the
//! certificate. If that fails it goes on without, and nobody can ever open the zip.

use std::ptr::null;

use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_INFO, CertCreateCertificateContext, CertFreeCertificateContext,
    CertGetPublicKeyLength, CertVerifyTimeValidity, X509_ASN_ENCODING,
};

use super::pem::{decoded, der_sequence, first_block, is_der, is_der_names};

/// Below some 1440 bits the password doesn't fit. 2048 is the smallest size in general use.
const MIN_BITS: u32 = 2048;
const NOT_RSA: &str = "This certificate has no RSA key, and Velociraptor can only encrypt for RSA. \
                       Nobody could open the zip.";
const DAMAGED: &str = "This certificate is damaged, or in a form that Velociraptor can't read. \
                       Nobody could open the zip.";

pub(super) struct Certificate {
    pub is_expired: bool,
}

/// Reads the certificate that Velociraptor uses, the first one in `pem`. `Err` says why it can't
/// use it, and what to choose instead.
pub(super) fn check(pem: &str) -> Result<Certificate, String> {
    read(pem).map_err(|fault| {
        format!("{fault} Choose a certificate with an RSA key of at least {MIN_BITS} bits.")
    })
}

fn read(pem: &str) -> Result<Certificate, String> {
    let der = first_certificate(pem).ok_or(DAMAGED)?;
    let certificate = Context::new(&der).ok_or(DAMAGED)?;
    if !certificate.is_rsa() {
        return Err(NOT_RSA.into());
    }
    if !certificate.suits_go() {
        return Err(DAMAGED.into());
    }
    let bits = certificate.key_bits();
    if bits < MIN_BITS {
        return Err(format!(
            "The RSA key of this certificate has only {bits} bits. That can be too short to \
             encrypt the password of the zip, and then nobody could open it."
        ));
    }
    Ok(Certificate {
        is_expired: certificate.is_expired(),
    })
}

/// Go passes over blocks of other kinds. It also passes over malformed ones, which are refused
/// here.
fn first_certificate(mut pem: &str) -> Option<Vec<u8>> {
    loop {
        let block = first_block(pem)?;
        if block.label == "CERTIFICATE" {
            // Windows doesn't mind what follows the certificate or how lengths are written, but Go
            // does.
            return decoded(&block).filter(|der| der_sequence(der).is_some() && is_der(der));
        }
        pem = block.rest;
    }
}

/// A certificate as Windows reads it.
struct Context(*const CERT_CONTEXT);

impl Context {
    fn new(der: &[u8]) -> Option<Self> {
        let len = der.len().try_into().ok()?;
        // SAFETY: the pointer and the length describe `der`, of which Windows makes a copy.
        let context = unsafe { CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), len) };
        (!context.is_null()).then_some(Self(context))
    }

    fn info(&self) -> &CERT_INFO {
        // SAFETY: the context is valid until it is dropped, and always has this part.
        unsafe { &*(*self.0).pCertInfo }
    }

    /// Whether the key is of the kind that can encrypt; RSA-PSS keys only sign.
    fn is_rsa(&self) -> bool {
        const RSA: &[u8] = b"1.2.840.113549.1.1.1\0";
        let kind = self.info().SubjectPublicKeyInfo.Algorithm.pszObjId;
        // SAFETY: Windows ends the text with a zero, at which the comparison stops at the latest.
        !kind.is_null()
            && RSA
                .iter()
                .enumerate()
                .all(|(i, byte)| unsafe { *kind.add(i) } == *byte)
    }

    /// Go refuses an RSA key whose algorithm lacks the empty parameters or whose numbers are not
    /// in DER, a serial number below zero, and extensions that it can't read.
    fn suits_go(&self) -> bool {
        let info = self.info();
        let parameters = &info.SubjectPublicKeyInfo.Algorithm.Parameters;
        let key = &info.SubjectPublicKeyInfo.PublicKey;
        // SAFETY: each pointer is valid for the length beside it as long as the context is, and
        // is not used if that is zero.
        let bytes = |data: *const u8, len: u32| match len {
            0 => &[][..],
            _ => unsafe { std::slice::from_raw_parts(data, len as usize) },
        };
        let extensions = match info.cExtension {
            0 => &[][..],
            // SAFETY: as above.
            count => unsafe { std::slice::from_raw_parts(info.rgExtension, count as usize) },
        };
        // The content of an extension of the standard is DER as well. Others can hold anything, and
        // Go doesn't look inside.
        let has_sound_extensions = extensions.iter().all(|extension| {
            // SAFETY: Windows ends the text with a zero.
            let kind = unsafe { std::ffi::CStr::from_ptr(extension.pszObjId.cast()) };
            let value = bytes(extension.Value.pbData, extension.Value.cbData);
            match kind.to_bytes() {
                // The other names of the subject.
                b"2.5.29.17" => is_der_names(value),
                b"1.3.6.1.5.5.7.1.1" => is_der(value),
                kind => !kind.starts_with(b"2.5.29.") || is_der(value),
            }
        });
        // Windows turns the number around, so its sign is in the last byte.
        let serial = bytes(info.SerialNumber.pbData, info.SerialNumber.cbData);
        bytes(parameters.pbData, parameters.cbData) == [5, 0]
            && is_der(bytes(key.pbData, key.cbData))
            && has_sound_extensions
            && serial.last().is_none_or(|byte| *byte < 0x80)
    }

    fn key_bits(&self) -> u32 {
        // SAFETY: the key belongs to the context, which is valid.
        unsafe { CertGetPublicKeyLength(X509_ASN_ENCODING, &self.info().SubjectPublicKeyInfo) }
    }

    fn is_expired(&self) -> bool {
        // SAFETY: the context is valid. Without a time, Windows compares with the present.
        unsafe { CertVerifyTimeValidity(null(), self.info()) > 0 }
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: the context was made in `new` and is freed only here.
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::prelude::BASE64_STANDARD;

    use super::*;
    use crate::test_support::{
        EC_CERTIFICATE, EXPIRED_CERTIFICATE, RSA_CERTIFICATE, SHORT_RSA_CERTIFICATE, pem,
    };

    fn der(pem: &str) -> Vec<u8> {
        let lines = pem.lines().filter(|line| !line.starts_with('-'));
        BASE64_STANDARD.decode(lines.collect::<String>()).unwrap()
    }

    /// The good certificate with `from` replaced where it is found last.
    fn changed(from: &[u8], to: &[u8]) -> String {
        let mut der = der(RSA_CERTIFICATE);
        let at = der.windows(from.len()).rposition(|w| w == from).unwrap();
        der[at..at + to.len()].copy_from_slice(to);
        pem("CERTIFICATE", &der)
    }

    /// The algorithm of the key, without the parameters behind it.
    const RSA_KEY: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";

    /// The good certificate with a needless zero ahead of the length of one part. `outer` are the
    /// parts around it, which grow with it.
    fn padded(outer: &[usize], part: usize) -> String {
        let mut der = der(RSA_CERTIFICATE);
        for &at in outer {
            match der[at + 1] {
                0x82 => {
                    let len = u16::from_be_bytes([der[at + 2], der[at + 3]]) + 1;
                    der[at + 2..at + 4].copy_from_slice(&len.to_be_bytes());
                }
                len => {
                    assert!(len < 0x7f);
                    der[at + 1] += 1;
                }
            }
        }
        match der[part + 1] {
            0x82 => der.splice(part + 1..part + 2, [0x83, 0]),
            len => {
                assert!(len < 0x80);
                der.splice(part + 1..part + 2, [0x81, len])
            }
        };
        pem("CERTIFICATE", &der)
    }

    /// The good certificate with its last extension turned into another name of a made-up kind,
    /// whose value has a tag of two bytes. `outer` are the parts around that extension.
    fn with_long_tag(outer: &[usize], extension: usize) -> String {
        let name = b"\x30\x0f\xa0\x0d\x06\x03\x2a\x03\x04\xa0\x06\xbf\x1f\x03\x02\x01\x05";
        let value = [&b"\x06\x03\x55\x1d\x11\x04\x11"[..], name].concat();
        let new = [&[0x30, value.len() as u8][..], &value].concat();
        let mut der = der(RSA_CERTIFICATE);
        let old = usize::from(der[extension + 1]) + 2;
        let more = new.len() - old;
        der.splice(extension..extension + old, new);
        for &at in outer {
            if der[at + 1] == 0x82 {
                let len = u16::from_be_bytes([der[at + 2], der[at + 3]]) + more as u16;
                der[at + 2..at + 4].copy_from_slice(&len.to_be_bytes());
            } else {
                der[at + 1] += more as u8;
                assert!(der[at + 1] < 0x80);
            }
        }
        pem("CERTIFICATE", &der)
    }

    /// Certificates and whether `pk_encrypt` can use them.
    fn cases() -> Vec<(&'static str, String, bool)> {
        let good = der(RSA_CERTIFICATE);
        let with_params = [RSA_KEY, &[5, 0]].concat();
        // The version, then the tag and the length of the serial number, then its first byte.
        let serial = good
            .windows(5)
            .position(|w| w == [0xa0, 3, 2, 1, 2])
            .unwrap()
            + 7;
        // The whole, what is signed, the key with its algorithm, the bits of the key, and in those
        // the sequence of its numbers.
        let algorithm = good.windows(9).rposition(|w| w == RSA_KEY).unwrap();
        let parts = [0, 4, algorithm - 8, algorithm + 11, algorithm + 16];
        // All extensions, their sequence, the one that says what the certificate is for, and in
        // that the value with its own sequence.
        let find = |bytes: &[u8]| good.windows(bytes.len()).position(|w| w == bytes).unwrap();
        let (all, basic) = (find(&[0xa3, 0x53, 0x30, 0x51]), find(&[0x55, 0x1d, 0x13]));
        let extension = [0, 4, all, all + 2, basic - 4, basic + 6];
        let mut negative = good.clone();
        negative[serial] |= 0x80;
        vec![
            ("good", RSA_CERTIFICATE.into(), true),
            ("CRLF", RSA_CERTIFICATE.replace('\n', "\r\n"), true),
            ("text ahead", format!("subject=x\n{RSA_CERTIFICATE}"), true),
            ("expired", EXPIRED_CERTIFICATE.into(), true),
            (
                "a chain",
                format!("{RSA_CERTIFICATE}{EC_CERTIFICATE}"),
                true,
            ),
            (
                "another block ahead",
                format!("{}{RSA_CERTIFICATE}", pem("X509 CRL", &[0x30, 0])),
                true,
            ),
            ("EC", EC_CERTIFICATE.into(), false),
            (
                "EC first",
                format!("{EC_CERTIFICATE}{RSA_CERTIFICATE}"),
                false,
            ),
            ("RSA-1024", SHORT_RSA_CERTIFICATE.into(), false),
            (
                "byte order mark",
                format!("\u{feff}{RSA_CERTIFICATE}"),
                false,
            ),
            (
                "cut off",
                pem("CERTIFICATE", &good[..good.len() - 20]),
                false,
            ),
            (
                "more behind it",
                pem("CERTIFICATE", &[&good[..], &[0]].concat()),
                false,
            ),
            (
                "no certificate",
                pem("CERTIFICATE", b"\x30\x03\x02\x01\x01"),
                false,
            ),
            ("needless byte in a length", padded(&[], 0), false),
            ("the same further in", padded(&parts[..2], parts[2]), false),
            ("the same in the key", padded(&parts[..4], parts[4]), false),
            (
                "long tag in a name",
                with_long_tag(&extension[..4], extension[4]),
                true,
            ),
            (
                "extension that is no DER",
                changed(&[0x30, 3, 1, 1, 0xff], &[0x1f]),
                false,
            ),
            (
                "the same in an extension",
                padded(&extension, basic + 8),
                false,
            ),
            ("no base64", RSA_CERTIFICATE.replace("MII", "M*I"), false),
            (
                "negative serial number",
                pem("CERTIFICATE", &negative),
                false,
            ),
            // Another RSA algorithm, which only signs.
            (
                "RSA-PSS",
                changed(RSA_KEY, &[RSA_KEY[..8].to_vec(), vec![10]].concat()),
                false,
            ),
            (
                "key without parameters",
                changed(&with_params, &[RSA_KEY, &[4, 0]].concat()),
                false,
            ),
        ]
    }

    #[test]
    fn only_what_velociraptor_can_encrypt_for_is_accepted() {
        for (name, pem, is_usable) in cases() {
            assert_eq!(check(&pem).is_ok(), is_usable, "{name}");
        }
    }

    #[test]
    fn expired_is_no_fault() {
        let is_expired = |pem| check(pem).ok().unwrap().is_expired;
        assert!(is_expired(EXPIRED_CERTIFICATE));
        assert!(!is_expired(RSA_CERTIFICATE));
    }

    /// The same cases, judged by the official exe. It only evaluates one function here.
    #[test]
    #[ignore = "needs VELOREPACK_BASE_EXE"]
    fn velociraptor_agrees() {
        let exe = std::env::var_os("VELOREPACK_BASE_EXE").expect("VELOREPACK_BASE_EXE");
        let exe = std::path::absolute(exe).unwrap();
        let store = tempfile::tempdir().unwrap();
        let base = crate::base::BaseStore::at(store.path().into());
        base.import(&exe).unwrap_or_else(|e| panic!("{e}"));
        for (name, pem, is_usable) in cases() {
            // As long as the password that a collector makes up.
            let query = format!(
                "SELECT pk_encrypt(data='{}', public_key=base64decode(string='{}'), \
                 scheme='x509') || 'none' AS Pass FROM scope()",
                "ab".repeat(25),
                BASE64_STANDARD.encode(&pem)
            );
            let run = std::process::Command::new(&exe)
                .args(["query", "--format", "jsonl", &query])
                .output()
                .unwrap();
            let out = String::from_utf8(run.stdout).unwrap();
            println!("{name}: {} characters", out.len());
            assert!(out.contains("Pass"), "{name}: {out}");
            assert_eq!(!out.contains("none"), is_usable, "{name}: {out}");
        }
    }
}
