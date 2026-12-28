//! Everything VeloRepack does except drawing.

pub mod container;

/// One variant per way an operation can fail. Messages never include config contents.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("This isn't a configured offline collector.")]
    NotACollector,
    /// An unpacked Velociraptor exe. Reads the same to the user as `NotACollector`.
    #[error("This isn't a configured offline collector.")]
    NotConfigured,
    #[error("The settings are too large: {used} bytes, but only {capacity} fit.")]
    TooLarge { used: usize, capacity: usize },
    #[error("The settings are larger than the 10 MB limit.")]
    ConfigTooBig,
    #[error("The file is damaged: {0}.")]
    Damaged(&'static str),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
