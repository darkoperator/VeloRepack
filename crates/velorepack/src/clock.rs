//! Times on the user's clock.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "macos")]
pub use macos::{now, show};
#[cfg(windows)]
pub use windows::{now, show};

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    #[test]
    fn a_file_time_is_shown_as_a_date() {
        // Noon UTC on 2026-06-15, which is that day or the next everywhere.
        let shown = show(UNIX_EPOCH + Duration::from_secs(1_781_524_800)).unwrap();
        assert!(shown.starts_with("2026-06-1"), "{shown}");
        assert_eq!(shown.len(), "2026-06-15 12:00:00".len());
        // Earlier than Windows can tell.
        let early = UNIX_EPOCH.checked_sub(Duration::from_secs(11_644_473_600 + 86_400));
        assert_eq!(early.and_then(show), None);
    }

    #[test]
    fn now_is_the_present() {
        let (year, month, day, hour, minute) = now();
        let shown = show(std::time::SystemTime::now()).unwrap();
        let expected = format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}");
        // Unless a minute has just ended.
        assert!(
            shown.starts_with(&expected) || shown.ends_with(":00"),
            "{shown} {expected}"
        );
    }
}
