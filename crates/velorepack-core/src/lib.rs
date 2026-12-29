//! Everything VeloRepack does except drawing.

pub mod base;
pub mod catalog;
pub mod config;
pub mod container;
pub mod platform;
pub mod save;
pub mod settings;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod upgrade;

use std::path::PathBuf;

/// One variant per way an operation can fail. Messages never include config contents.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("This isn't a configured offline collector.")]
    NotACollector,
    /// An unpacked Velociraptor exe. Reads the same to the user as `NotACollector`.
    #[error("This isn't a configured offline collector.")]
    NotConfigured,
    /// Settings of another kind; the text says which, never what they hold.
    #[error("This isn't a configured offline collector. It holds {0}.")]
    OtherConfig(&'static str),
    #[error("The settings are too large: {used} bytes, but only {capacity} fit.")]
    TooLarge { used: usize, capacity: usize },
    #[error("The settings are larger than the 10 MB limit.")]
    ConfigTooBig,
    /// Holds the top-level key names only, never values.
    #[error("These aren't collector settings: there is no autoexec section (top-level keys: {}).", .found.join(", "))]
    NoAutoexec { found: Vec<String> },
    /// Names the field, never its value.
    #[error("The settings are malformed at {0}.")]
    Malformed(String),
    #[error("The settings define {0} more than once.")]
    DuplicateDefinition(String),
    #[error("The file is damaged: {0}.")]
    Damaged(&'static str),
    #[cfg_attr(
        windows,
        error("This isn't the official Velociraptor 0.77.6 Windows amd64 exe.")
    )]
    #[cfg_attr(
        not(windows),
        error("This isn't one of the two official Velociraptor 0.77.6 files that are needed.")
    )]
    NotOfficialBase,
    #[error("The Velociraptor exe does not carry a valid Rapid7 signature.")]
    BaseSignature,
    #[error("The stored Velociraptor exe is damaged or was changed. Import or download it again.")]
    BaseTampered,
    #[error("The stored Velociraptor exe is gone. Import or download it again.")]
    BaseMissing,
    /// Fixed text only: addresses and server answers may hold credentials.
    #[error("The download failed: {0}.")]
    Download(&'static str),
    #[error("The download failed: the server answered with HTTP status {0}.")]
    DownloadStatus(u16),
    #[error("Cancelled.")]
    Cancelled,
    #[cfg_attr(
        windows,
        error("Windows does not say where to keep app data: LOCALAPPDATA is not set.")
    )]
    #[cfg_attr(
        not(windows),
        error("macOS does not say where to keep app data: HOME is not set.")
    )]
    NoAppData,
    /// Holds the exit code only: the output may contain passwords.
    #[error(
        "Nothing was saved, because Velociraptor itself could not read the new collector (exit \
         code {0})."
    )]
    ShowConfigFailed(i32),
    #[error("Velociraptor took too long to read the collector's settings.")]
    ShowConfigTimeout,
    /// Why the opened collector can only be viewed.
    #[error("{0}")]
    ViewOnly(String),
    #[error("The opened collector can't be read any more: {0}")]
    SourceUnreadable(std::io::Error),
    /// Names the settings, never what they hold.
    #[error("Correct these settings before saving: {}.", .0.join(", "))]
    InvalidSettings(Vec<String>),
    /// The texts of the notes that prevent saving.
    #[error("This collector can't be saved. {}", .0.join(" "))]
    Blocked(Vec<String>),
    /// The texts of the notes that the user has not ticked.
    #[error("Confirm these notes before saving: {}", .0.join(" "))]
    NotAcknowledged(Vec<String>),
    #[error("The new collector can't replace the one that was opened. Choose another name.")]
    ReplacesSource,
    #[error(
        "The new collector can't replace the official Velociraptor exe or go in its folder. \
         Choose another place."
    )]
    ReplacesBase,
    #[error("The folder {} doesn't exist. Create it or choose another one.", .path.display())]
    NoFolder { path: PathBuf },
    #[error("{} already exists. Choose another name.", .path.display())]
    OutputExists { path: PathBuf },
    #[error(
        "{} has changed since you agreed to replace it, so it was kept. Nothing was saved.",
        .path.display()
    )]
    OutputChanged { path: PathBuf },
    /// Says where the difference is, never what either side holds.
    #[error("The new collector was not saved, because checking it failed: {0}.")]
    Mismatch(String),
    #[error(
        "The new collector {} was removed or blocked, most likely by antivirus software. \
         Check its history, allow the file and save again.", .path.display()
    )]
    OutputRemoved { path: PathBuf },
    #[cfg_attr(windows, error(
        "{} can't be saved, because another program is using it or Windows denies access. Close \
         the program or choose another name.", .path.display()
    ))]
    #[cfg_attr(not(windows), error(
        "{} can't be saved, because macOS denies access. Check that the file isn't locked and \
         that VeloRepack may use this folder (System Settings, Privacy & Security), or choose \
         another place.", .path.display()
    ))]
    OutputLocked { path: PathBuf },
    #[error(
        "Another program changed the new collector {} right after it was saved.",
        .path.display()
    )]
    ChangedAfterSave { path: PathBuf },
    #[error(
        "The new collector {} was saved, but could not be read for the last check.",
        .path.display()
    )]
    UnreadableAfterSave { path: PathBuf },
    /// The last check failed when the new file already had its name.
    #[error(
        "{cause} The new collector may still be at {}. Don't use it. It may contain the zip \
         password.", .path.display()
    )]
    Unconfirmed { path: PathBuf, cause: Box<Error> },
    #[error("{cause} The file that was at {} before was put back.", .path.display())]
    Restored { path: PathBuf, cause: Box<Error> },
    #[error(
        "{cause} The unfinished file {} could not be deleted. It can contain passwords, so delete \
         it yourself.", .path.display()
    )]
    Leftover { path: PathBuf, cause: Box<Error> },
    #[error(
        "{cause} {} is still the file that was at {} when VeloRepack began to replace it. Check \
         what is at that place now before you delete it.",
        .previous.display(), .path.display()
    )]
    SecondName {
        path: PathBuf,
        previous: PathBuf,
        cause: Box<Error>,
    },
    #[error(
        "{cause} The file that was at {} before could not be put back. It is now {}.",
        .path.display(), .previous.display()
    )]
    NotRestored {
        path: PathBuf,
        previous: PathBuf,
        cause: Box<Error>,
    },
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
