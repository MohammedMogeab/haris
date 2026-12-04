use std::fmt;

use crate::json;

/// An error from parsing a lockfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The file is not valid JSON.
    Json(json::Error),
    /// The file is valid syntax but a field has the wrong shape.
    Format { line: usize, message: String },
}

impl Error {
    pub(crate) fn format(node: &json::Node, message: impl Into<String>) -> Error {
        Error::Format {
            line: node.start_line,
            message: message.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Json(e) => write!(f, "decode error: {e}"),
            Error::Format { line, message } => write!(f, "decode error at line {line}: {message}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Json(e) => Some(e),
            Error::Format { .. } => None,
        }
    }
}

impl From<json::Error> for Error {
    fn from(e: json::Error) -> Self {
        Error::Json(e)
    }
}
