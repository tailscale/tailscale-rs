use std::{
    fmt,
    fmt::{Display, Formatter},
};

use reqwest::header::InvalidHeaderValue;

/// Errors that may occur while interacting with logtail
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// An internal error. Callers aren't expected to handle these errors.
    #[error("{0}")]
    Internal(InternalErrorKind),
}

/// What kind of internal error has occurred.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum InternalErrorKind {
    /// An error in URL parsing.
    Url,
    /// An unsuccessful HTTP request or upgrade.
    Http,
    /// An error in serialization or deserialization.
    SerDe,
    /// An error in I/O.
    Io,
}

impl Display for InternalErrorKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            InternalErrorKind::Url => write!(f, "URL parsing error"),
            InternalErrorKind::Http => write!(f, "unsuccessful HTTP request or upgrade"),
            InternalErrorKind::SerDe => write!(f, "serialization/deserialization error"),
            InternalErrorKind::Io => write!(f, "I/O error"),
        }
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        tracing::error!(%error, "json error");
        Error::Internal(InternalErrorKind::SerDe)
    }
}

impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        tracing::error!(%error, "http error");
        Error::Internal(InternalErrorKind::Http)
    }
}

impl From<InvalidHeaderValue> for Error {
    fn from(error: InvalidHeaderValue) -> Self {
        tracing::error!(%error, "invalid header value");
        Error::Internal(InternalErrorKind::SerDe)
    }
}
