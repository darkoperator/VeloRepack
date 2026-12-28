//! Authenticode checking through WinVerifyTrust. The only unsafe code in the crate.

use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::Cryptography::{
    CERT_NAME_ATTR_TYPE, CertGetNameStringW, szOID_ORGANIZATION_NAME,
};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_NONE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust,
};

/// The organisation (O) that signed the file, or `None` if its embedded signature is
/// missing or not valid. `path` must name `file`, which needs read access.
pub(super) fn signer_organisation(file: &File, path: &Path) -> Option<String> {
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut subject = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        hFile: file.as_raw_handle(),
        pgKnownSubject: null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: null_mut(),
        pSIPClientData: null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut subject,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: null_mut(),
        pwszURLReference: null_mut(),
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4,
        dwUIContext: 0,
        pSignatureSettings: null_mut(),
    };
    let trusted = call_win_verify_trust(&mut data) == 0;
    let organisation = trusted
        .then(|| organisation_in_state(data.hWVTStateData))
        .flatten();
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    call_win_verify_trust(&mut data);
    organisation
}

/// `data` must be filled in as `signer_organisation` does.
fn call_win_verify_trust(data: &mut WINTRUST_DATA) -> i32 {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: both pointers are valid for the call. `data` has its size set, and its file
    // info, NUL-terminated path and open handle outlive the call in `signer_organisation`.
    // No window is needed because the UI is off.
    unsafe { WinVerifyTrust(null_mut(), &mut action, (&raw mut *data).cast()) }
}

/// The subject's O of the certificate that signed the file. `state` must come from a
/// successful verification that has not been closed yet.
fn organisation_in_state(state: HANDLE) -> Option<String> {
    // SAFETY: the state is open, so everything reached from it stays valid until it is
    // closed after this function returns. Each pointer is checked before its next use.
    let certificate = unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        if signer.is_null() {
            return None;
        }
        let entry = WTHelperGetProvCertFromChain(signer, 0);
        if entry.is_null() || (*entry).pCert.is_null() {
            return None;
        }
        (*entry).pCert
    };
    // Organisation names are limited to 64 characters; a longer one is cut and won't match.
    let mut name = [0u16; 256];
    // SAFETY: the certificate is valid as above, the attribute is a static C string as this
    // name type requires, and the length passed is that of the buffer.
    let written = unsafe {
        CertGetNameStringW(
            certificate,
            CERT_NAME_ATTR_TYPE,
            0,
            szOID_ORGANIZATION_NAME.cast(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    // The count includes the terminating NUL, and is 1 when there is no such attribute.
    let name = name.get(..(written as usize).checked_sub(1)?)?;
    (!name.is_empty()).then(|| String::from_utf16_lossy(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    fn signer(path: &Path) -> Option<String> {
        signer_organisation(&File::open(path).unwrap(), path)
    }

    #[test]
    fn an_unsigned_file_has_no_signer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain.exe");
        std::fs::write(&path, b"MZ not a real program").unwrap();
        assert_eq!(signer(&path), None);
        // This test program is a complete PE file without a signature.
        assert_eq!(signer(&std::env::current_exe().unwrap()), None);
    }

    #[test]
    #[ignore = "needs VELOREPACK_BASE_EXE"]
    fn the_real_exe_is_signed_until_one_byte_changes() {
        let real = std::env::var_os("VELOREPACK_BASE_EXE").expect("VELOREPACK_BASE_EXE");
        assert_eq!(signer(Path::new(&real)).as_deref(), Some("Rapid7 LLC"));

        let mut bytes = std::fs::read(real).unwrap();
        // Far past the headers and far before the certificate table at the end.
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("changed.exe");
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(signer(&path), None);
    }

    #[test]
    #[ignore = "needs VELOREPACK_BASE_EXE"]
    fn checks_a_file_that_is_still_open_for_writing() {
        let real = std::env::var_os("VELOREPACK_BASE_EXE").expect("VELOREPACK_BASE_EXE");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("copy.exe");
        std::fs::copy(real, &path).unwrap();
        let file = File::options()
            .read(true)
            .write(true)
            .share_mode(super::super::FILE_SHARE_READ)
            .open(&path)
            .unwrap();
        assert_eq!(
            signer_organisation(&file, &path).as_deref(),
            Some("Rapid7 LLC")
        );
    }
}
