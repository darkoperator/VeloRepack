//! A certificate as read without help from the system.

use std::time::SystemTime;

use x509_cert::certificate::{CertificateInner, Raw};
use x509_cert::der::asn1::UintRef;
use x509_cert::der::{Decode, Encode, Error, Reader, SliceReader};

use super::Facts;

pub(super) fn facts(der: &[u8]) -> Option<Facts> {
    // `Raw` accepts serial numbers of any length, as Go does.
    let certificate = CertificateInner::<Raw>::from_der(der).ok()?;
    let certificate = certificate.tbs_certificate();
    let public = certificate.subject_public_key_info();
    let key = public.subject_public_key.as_bytes()?.to_vec();
    let parameters = match &public.algorithm.parameters {
        Some(parameters) => parameters.to_der().ok()?,
        None => Vec::new(),
    };
    let serial = certificate.serial_number().as_bytes();
    let extensions = certificate.extensions().into_iter().flatten();
    Some(Facts {
        algorithm: public.algorithm.oid.to_string(),
        parameters,
        key_bits: rsa_bits(&key).unwrap_or(0),
        key,
        is_serial_negative: serial.first().is_some_and(|byte| *byte >= 0x80),
        extensions: extensions
            .map(|e| (e.extn_id.to_string(), e.extn_value.as_bytes().to_vec()))
            .collect(),
        is_expired: certificate.validity().not_after.to_system_time() < SystemTime::now(),
    })
}

/// The length of the first of the two numbers in the key.
fn rsa_bits(key: &[u8]) -> Option<u32> {
    let mut reader = SliceReader::new(key).ok()?;
    let modulus = reader
        .sequence(|numbers| {
            let modulus = UintRef::decode(numbers)?;
            UintRef::decode(numbers)?;
            Ok::<_, Error>(modulus)
        })
        .ok()?;
    let bytes = modulus.as_bytes();
    let bits = bytes.len() as u32 * 8;
    Some(bits - bytes.first()?.leading_zeros())
}
