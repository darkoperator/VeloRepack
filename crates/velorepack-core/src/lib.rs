//! Everything VeloRepack does except drawing.

pub mod base;
pub mod catalog;
pub mod config;
pub mod container;
pub mod settings;
pub mod upgrade;

#[cfg(test)]
pub(crate) mod test_support {
    use crate::config::CollectorConfig;

    /// The settings of a real 0.74.5 collector.
    pub(crate) fn sample() -> CollectorConfig {
        CollectorConfig::parse(include_bytes!("../tests/fixtures/sample_0745.json"))
            .unwrap_or_else(|e| panic!("fixture does not parse: {e}"))
    }
}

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
    #[error("This isn't the official Velociraptor 0.77.6 Windows amd64 exe.")]
    NotOfficialBase,
    #[error("The Velociraptor exe does not carry a valid Rapid7 signature.")]
    BaseSignature,
    #[error("The stored Velociraptor exe is damaged or was changed. Import or download it again.")]
    BaseTampered,
    /// Fixed text only: addresses and server answers may hold credentials.
    #[error("The download failed: {0}.")]
    Download(&'static str),
    #[error("The download failed: the server answered with HTTP status {0}.")]
    DownloadStatus(u16),
    #[error("Cancelled.")]
    Cancelled,
    #[error("Windows does not say where to keep app data: LOCALAPPDATA is not set.")]
    NoAppData,
    /// Holds the exit code only: the output may contain passwords.
    #[error("Velociraptor could not read the collector's settings (exit code {0}).")]
    ShowConfigFailed(i32),
    #[error("Velociraptor took too long to read the collector's settings.")]
    ShowConfigTimeout,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
