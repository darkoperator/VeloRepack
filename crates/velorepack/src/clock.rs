//! Times on the user's clock.

use std::ptr;

use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};

/// The year, month, day, hour and minute.
pub fn now() -> (i32, u8, u8, u8, u8) {
    let mut now = SYSTEMTIME::default();
    // SAFETY: the pointer is valid for the whole call, which only writes a SYSTEMTIME to it.
    unsafe { GetLocalTime(&raw mut now) };
    (
        now.wYear.into(),
        now.wMonth as u8,
        now.wDay as u8,
        now.wHour as u8,
        now.wMinute as u8,
    )
}

/// `2026-12-28 14:12:05` for a time as Windows keeps it for files, in units of 100 ns.
pub fn show(file_time: u64) -> Option<String> {
    let file_time = FILETIME {
        dwLowDateTime: file_time as u32,
        dwHighDateTime: (file_time >> 32) as u32,
    };
    let (mut utc, mut local) = (SYSTEMTIME::default(), SYSTEMTIME::default());
    // SAFETY: the pointers are valid for the whole of both calls, which read the first structure
    // and write the other. No time zone means the one that is set.
    let known = unsafe {
        FileTimeToSystemTime(&raw const file_time, &raw mut utc) != 0
            && SystemTimeToTzSpecificLocalTime(ptr::null(), &raw const utc, &raw mut local) != 0
    };
    known.then(|| {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute, local.wSecond
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_time_is_shown_as_a_date() {
        // Noon UTC on 2026-06-15, which is that day or the next everywhere.
        let shown = show(134_259_984_000_000_000).unwrap();
        assert!(shown.starts_with("2026-06-1"), "{shown}");
        assert_eq!(shown.len(), "2026-06-15 12:00:00".len());
        assert_eq!(show(u64::MAX), None);
    }
}
