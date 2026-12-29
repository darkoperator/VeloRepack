//! A certificate as Windows reads it.

use std::ffi::CStr;
use std::ptr::null;

use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_INFO, CertCreateCertificateContext, CertFreeCertificateContext,
    CertGetPublicKeyLength, CertVerifyTimeValidity, X509_ASN_ENCODING,
};
use windows_sys::core::PSTR;

use super::Facts;

pub(super) fn facts(der: &[u8]) -> Option<Facts> {
    let context = Context::new(der)?;
    let info = context.info();
    let public = &info.SubjectPublicKeyInfo;
    // SAFETY: each pointer is valid for the length beside it as long as the context is, and is not
    // used if that is zero.
    let bytes = |data: *const u8, len: u32| match len {
        0 => Vec::new(),
        _ => unsafe { std::slice::from_raw_parts(data, len as usize) }.to_vec(),
    };
    let extensions = match info.cExtension {
        0 => &[][..],
        // SAFETY: as above.
        count => unsafe { std::slice::from_raw_parts(info.rgExtension, count as usize) },
    };
    let serial = bytes(info.SerialNumber.pbData, info.SerialNumber.cbData);
    Some(Facts {
        algorithm: text(public.Algorithm.pszObjId),
        parameters: bytes(
            public.Algorithm.Parameters.pbData,
            public.Algorithm.Parameters.cbData,
        ),
        key: bytes(public.PublicKey.pbData, public.PublicKey.cbData),
        // SAFETY: the key belongs to the context, which is valid.
        key_bits: unsafe { CertGetPublicKeyLength(X509_ASN_ENCODING, public) },
        // Windows turns the number around, so its sign is in the last byte.
        is_serial_negative: serial.last().is_some_and(|byte| *byte >= 0x80),
        extensions: extensions
            .iter()
            .map(|e| (text(e.pszObjId), bytes(e.Value.pbData, e.Value.cbData)))
            .collect(),
        // SAFETY: the context is valid. Without a time, Windows compares with the present.
        is_expired: unsafe { CertVerifyTimeValidity(null(), info) > 0 },
    })
}

/// The kind of something, which belongs to a context that is still there.
fn text(kind: PSTR) -> String {
    if kind.is_null() {
        return String::new();
    }
    // SAFETY: Windows ends the text with a zero.
    let kind = unsafe { CStr::from_ptr(kind.cast()) };
    kind.to_string_lossy().into_owned()
}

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
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: the context was made in `new` and is freed only here.
        unsafe { CertFreeCertificateContext(self.0) };
    }
}
