//! Classifies connection endings and limits error details in logs.

use std::io;

pub(crate) fn idle_end(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

pub(crate) const LOG_DETAIL_LIMIT: usize = 200;

pub(crate) fn log_detail(value: impl std::fmt::Display) -> String {
    value
        .to_string()
        .escape_debug()
        .take(LOG_DETAIL_LIMIT)
        .collect()
}

// Preserves the result for callers without logging an already reported request again.
#[derive(Debug)]
struct Reported(io::Error);

impl std::fmt::Display for Reported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Reported {}

pub(crate) fn reported(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), Reported(error))
}

pub(crate) fn is_reported(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|cause| cause.is::<Reported>())
}
