//! Times on the user's clock.

use std::ptr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

/// Seconds from 1601, where Windows starts to count, to 1970.
const TO_1970: Duration = Duration::from_secs(11_644_473_600);

/// `2026-12-28 14:12:05`
pub fn show(at: SystemTime) -> Option<String> {
    let since_1601 = at.duration_since(UNIX_EPOCH.checked_sub(TO_1970)?).ok()?;
    // Windows counts in units of 100 ns.
    let file_time = u64::try_from(since_1601.as_nanos() / 100).ok()?;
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
        let shown = show(UNIX_EPOCH + Duration::from_secs(1_781_524_800)).unwrap();
        assert!(shown.starts_with("2026-06-1"), "{shown}");
        assert_eq!(shown.len(), "2026-06-15 12:00:00".len());
        // Earlier than Windows can tell.
        let early = UNIX_EPOCH.checked_sub(TO_1970 + Duration::from_secs(86_400));
        assert_eq!(early.and_then(show), None);
    }
}
