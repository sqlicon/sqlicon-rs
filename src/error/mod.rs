pub mod catalog;
pub use catalog::lookup_error_message;

use std::fmt;
use std::time::Duration;
use thiserror::Error;

/// Status codes corresponding to C libsqli's `sqli_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Status {
    Ok = 0,
    Err = 1,
    Eof = 2,
    Timeout = 3,
    AuthFail = 4,
    ProtoError = 5,
    IoError = 6,
    AllocFail = 7,
    InvalidState = 8,
    InvalidArgument = 9,
    OutOfRange = 10,
    Inexact = 11,
    BufferTooSmall = 12,
    NullValue = 13,
    LimitExceeded = 14,
    MetadataUnavailable = 15,
    TypeMismatch = 16,
    Canceled = 17,
    Unsupported = 18,
    Unknown = 255,
}

impl Status {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Ok => "SQLI_OK",
            Self::Err => "SQLI_ERR",
            Self::Eof => "SQLI_EOF",
            Self::Timeout => "SQLI_TIMEOUT",
            Self::AuthFail => "SQLI_AUTH_FAIL",
            Self::ProtoError => "SQLI_PROTO_ERROR",
            Self::IoError => "SQLI_IO_ERROR",
            Self::AllocFail => "SQLI_ALLOC_FAIL",
            Self::InvalidState => "SQLI_INVALID_STATE",
            Self::InvalidArgument => "SQLI_INVALID_ARGUMENT",
            Self::OutOfRange => "SQLI_OUT_OF_RANGE",
            Self::Inexact => "SQLI_INEXACT",
            Self::BufferTooSmall => "SQLI_BUFFER_TOO_SMALL",
            Self::NullValue => "SQLI_NULL_VALUE",
            Self::LimitExceeded => "SQLI_LIMIT_EXCEEDED",
            Self::MetadataUnavailable => "SQLI_METADATA_UNAVAILABLE",
            Self::TypeMismatch => "SQLI_TYPE_MISMATCH",
            Self::Canceled => "SQLI_CANCELED",
            Self::Unsupported => "SQLI_UNSUPPORTED",
            Self::Unknown => "SQLI_UNKNOWN_STATUS",
        }
    }

    pub const fn description(&self) -> &'static str {
        match self {
            Self::Ok => "Success",
            Self::Err => "Operation failed",
            Self::Eof => "End of result",
            Self::Timeout => "Operation timed out",
            Self::AuthFail => "Authentication failed",
            Self::ProtoError => "Invalid protocol data",
            Self::IoError => "Input/output failure",
            Self::AllocFail => "Memory allocation failed",
            Self::InvalidState => "Operation is invalid in the current state",
            Self::InvalidArgument => "Invalid argument",
            Self::OutOfRange => "Value or index is outside the supported range",
            Self::Inexact => "Conversion would discard nonzero digits",
            Self::BufferTooSmall => "Output buffer is too small",
            Self::NullValue => "Value is SQL NULL",
            Self::LimitExceeded => "Resource limit exceeded",
            Self::MetadataUnavailable => "Requested metadata is unavailable",
            Self::TypeMismatch => "Column type does not support this conversion",
            Self::Canceled => "Execution canceled; inspect cancellation outcome",
            Self::Unsupported => "Operation or transport is not supported",
            Self::Unknown => "Unknown library status",
        }
    }

    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Ok,
            1 => Self::Err,
            2 => Self::Eof,
            3 => Self::Timeout,
            4 => Self::AuthFail,
            5 => Self::ProtoError,
            6 => Self::IoError,
            7 => Self::AllocFail,
            8 => Self::InvalidState,
            9 => Self::InvalidArgument,
            10 => Self::OutOfRange,
            11 => Self::Inexact,
            12 => Self::BufferTooSmall,
            13 => Self::NullValue,
            14 => Self::LimitExceeded,
            15 => Self::MetadataUnavailable,
            16 => Self::TypeMismatch,
            17 => Self::Canceled,
            18 => Self::Unsupported,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.name(), self.description())
    }
}

/// Rich diagnostic information returned by Informix database server errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerErrorInfo {
    pub sqlcode: i32,
    pub isamcode: i32,
    pub sqlstate: String,
    pub opcode: Option<u16>,
    pub message: String,
}

/// Idiomatic Rust error type for sqlicon.
#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Buffer too small: needed {needed}, available {available}")]
    BufferTooSmall { needed: usize, available: usize },

    #[error("Server error (SQLCODE {sqlcode}, ISAM {isamcode}): {message}")]
    Server {
        sqlcode: i32,
        isamcode: i32,
        sqlstate: String,
        message: String,
    },

    #[error("Authentication failed: {0}")]
    Authentication(String),

    #[error("Connection invalid state: {0}")]
    InvalidState(String),

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),

    #[error("Value out of range: {0}")]
    OutOfRange(String),

    #[error("Conversion is inexact: {0}")]
    Inexact(String),

    #[error("Type mismatch: expected {expected}, found {found}")]
    TypeMismatch {
        expected: &'static str,
        found: &'static str,
    },

    #[error("SQL NULL value encountered")]
    NullValue,

    #[error("Operation canceled")]
    Canceled,

    #[error("Unsupported operation: {0}")]
    Unsupported(String),

    #[error("Configuration error: {0}")]
    Configuration(String),

    #[error("No more rows available")]
    Eof,
}

/// High-level error classification mirroring `libsqli`'s `sqli_error_class`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorClass {
    /// No error / end-of-stream.
    None,
    /// Authentication or authorization failure.
    Auth,
    /// Transient transport, timeout, or socket I/O error.
    Network,
    /// Wire framing or protocol state error.
    Protocol,
    /// Database engine SQL/ISAM error.
    Server,
    /// Value conversion, type mismatch, range, or NULL error.
    Data,
    /// Other local configuration or unsupported-operation error.
    Unknown,
}

/// Retry recommendation computed for a failed operation (mirrors `sqli_retry_recommend`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryRecommendation {
    /// Whether retrying the operation is recommended.
    pub should_retry: bool,
    /// Suggested backoff delay before the next attempt.
    pub delay: Duration,
}

/// Base backoff delay in milliseconds for retryable errors.
const RETRY_BASE_DELAY_MS: u64 = 50;
/// Maximum backoff delay in milliseconds (capped exponential backoff).
const RETRY_MAX_DELAY_MS: u64 = 5_000;

impl Error {
    /// Classifies this error into a high-level [`ErrorClass`], mirroring `sqli_error_classify`.
    pub fn classify(&self) -> ErrorClass {
        match self {
            Self::Eof => ErrorClass::None,
            Self::Authentication(_) => ErrorClass::Auth,
            Self::Io(_) => ErrorClass::Network,
            Self::Protocol(_) | Self::InvalidState(_) => ErrorClass::Protocol,
            Self::Server { sqlcode, .. } => {
                if matches!(*sqlcode, -951 | -952 | -956 | -27000 | -27001) {
                    ErrorClass::Auth
                } else if matches!(*sqlcode, -908 | -930 | -25580 | -25582 | -25587) {
                    ErrorClass::Network
                } else {
                    ErrorClass::Server
                }
            }
            Self::BufferTooSmall { .. }
            | Self::InvalidArgument(_)
            | Self::OutOfRange(_)
            | Self::Inexact(_)
            | Self::TypeMismatch { .. }
            | Self::NullValue => ErrorClass::Data,
            Self::Canceled | Self::Unsupported(_) | Self::Configuration(_) => ErrorClass::Unknown,
        }
    }

    /// Returns `true` if this error is typically transient and safe to retry (e.g. lock/deadlock
    /// contention, network timeout, or interrupted socket I/O), mirroring `sqli_error_is_retryable`.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Io(io_err) => matches!(
                io_err.kind(),
                std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::Interrupted
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
            ),
            Self::Server { sqlcode, isamcode, .. } => {
                // Informix transient lock/deadlock/timeout SQLCODEs & ISAM codes.
                matches!(
                    *sqlcode,
                    -243 | -244 | -245 | -246 | -250 | -263 | -271 | -908 | -25580 | -25582
                ) || matches!(*isamcode, -107 | -113 | -134 | -143 | -144 | -154)
            }
            Self::Protocol(_)
            | Self::BufferTooSmall { .. }
            | Self::Authentication(_)
            | Self::InvalidState(_)
            | Self::InvalidArgument(_)
            | Self::OutOfRange(_)
            | Self::Inexact(_)
            | Self::TypeMismatch { .. }
            | Self::NullValue
            | Self::Canceled
            | Self::Unsupported(_)
            | Self::Configuration(_)
            | Self::Eof => false,
        }
    }

    /// Computes a capped exponential backoff [`RetryRecommendation`] for 0-based `attempt`,
    /// mirroring `sqli_retry_recommend`.
    pub fn retry_recommendation(&self, attempt: u32) -> RetryRecommendation {
        if !self.is_retryable() {
            return RetryRecommendation {
                should_retry: false,
                delay: Duration::ZERO,
            };
        }
        let shift = attempt.min(10);
        let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        let delay_ms = RETRY_BASE_DELAY_MS
            .saturating_mul(factor)
            .min(RETRY_MAX_DELAY_MS);
        RetryRecommendation {
            should_retry: true,
            delay: Duration::from_millis(delay_ms),
        }
    }

    pub fn status(&self) -> Status {
        match self {
            Self::Io(_) => Status::IoError,
            Self::Protocol(_) => Status::ProtoError,
            Self::BufferTooSmall { .. } => Status::BufferTooSmall,
            Self::Server { .. } => Status::Err,
            Self::Authentication(_) => Status::AuthFail,
            Self::InvalidState(_) => Status::InvalidState,
            Self::InvalidArgument(_) => Status::InvalidArgument,
            Self::OutOfRange(_) => Status::OutOfRange,
            Self::Inexact(_) => Status::Inexact,
            Self::TypeMismatch { .. } => Status::TypeMismatch,
            Self::NullValue => Status::NullValue,
            Self::Canceled => Status::Canceled,
            Self::Unsupported(_) => Status::Unsupported,
            Self::Configuration(_) => Status::InvalidArgument,
            Self::Eof => Status::Eof,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_classification_and_retry_backoff() {
        let lock_err = Error::Server {
            sqlcode: -244,
            isamcode: -107,
            sqlstate: "IX000".into(),
            message: "Could not do a physical-order read to fetch next row.".into(),
        };
        assert_eq!(lock_err.classify(), ErrorClass::Server);
        assert!(lock_err.is_retryable());
        assert_eq!(
            lock_err.retry_recommendation(0),
            RetryRecommendation {
                should_retry: true,
                delay: Duration::from_millis(50),
            }
        );
        assert_eq!(
            lock_err.retry_recommendation(10).delay,
            Duration::from_millis(RETRY_MAX_DELAY_MS)
        );

        let syntax_err = Error::Server {
            sqlcode: -201,
            isamcode: 0,
            sqlstate: "42000".into(),
            message: "A syntax error has occurred.".into(),
        };
        assert_eq!(syntax_err.classify(), ErrorClass::Server);
        assert!(!syntax_err.is_retryable());
        assert!(!syntax_err.retry_recommendation(0).should_retry);

        let auth_err = Error::Server {
            sqlcode: -951,
            isamcode: 0,
            sqlstate: "28000".into(),
            message: "Incorrect password or user".into(),
        };
        assert_eq!(auth_err.classify(), ErrorClass::Auth);
        assert!(!auth_err.is_retryable());

        let timeout_err = Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out",
        ));
        assert_eq!(timeout_err.classify(), ErrorClass::Network);
        assert!(timeout_err.is_retryable());
    }
}
