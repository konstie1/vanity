//! Errors. None of them carries key material: only kinds, formats and counts.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MinerError {
    #[error("unknown address format")]
    UnknownFormat,
    #[error("pattern is invalid: {0}")]
    Pattern(String),
    #[error("thread count must be 1 to 4")]
    Threads,
    #[error("the operating system's random generator failed")]
    Randomness,
    #[error("could not encode an address")]
    Encoding,
    #[error("public key of the account is invalid")]
    AccountKey,
    #[error("sealing the key failed")]
    Seal,
    #[error("hardening the process failed: {0}")]
    Hardening(&'static str),
    /// The fast search and the independent check disagree. A bug: the job must stop.
    #[error("independent check disagrees with the search for format {0}")]
    CheckFailed(&'static str),
}
