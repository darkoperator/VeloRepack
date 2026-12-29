use std::time::{SystemTime, UNIX_EPOCH};

/// The year, month, day, hour and minute.
pub fn now() -> (i32, u8, u8, u8, u8) {
    let now = local(SystemTime::now()).expect("the clock shows a time that has a date");
    (
        now.tm_year + 1900,
        now.tm_mon as u8 + 1,
        now.tm_mday as u8,
        now.tm_hour as u8,
        now.tm_min as u8,
    )
}

/// `2026-12-28 14:12:05`
pub fn show(at: SystemTime) -> Option<String> {
    let at = local(at)?;
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        at.tm_year + 1900,
        at.tm_mon + 1,
        at.tm_mday,
        at.tm_hour,
        at.tm_min,
        at.tm_sec
    ))
}

fn local(at: SystemTime) -> Option<libc::tm> {
    let seconds = at.duration_since(UNIX_EPOCH).ok()?.as_secs();
    let seconds = libc::time_t::try_from(seconds).ok()?;
    // SAFETY: a `tm` of zeros is valid: numbers and an empty pointer.
    let mut local: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the whole call, which reads the first and writes the
    // other.
    let known = unsafe { !libc::localtime_r(&raw const seconds, &raw mut local).is_null() };
    known.then_some(local)
}
