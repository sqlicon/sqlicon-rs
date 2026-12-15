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

/// Formats the readable text of a server error like libsqli's
/// `format_informix_error_message`: the catalog text for `sqlcode` with the server's
/// `param` in place of its `%s` (or appended in parentheses), the bare `param` if the code
/// is not in the catalog, and "server error" if there is neither.
fn server_detail(sqlcode: i32, param: &str) -> String {
    match (lookup_error_message(sqlcode), param.is_empty()) {
        (Some(template), true) => template,
        (Some(template), false) => match template.split_once("%s") {
            Some((head, tail)) => format!("{head}{param}{tail}"),
            None => format!("{template} ({param})"),
        },
        (None, false) => param.to_string(),
        (None, true) => "server error".to_string(),
    }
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

    /// An error reported by the server. `message` is the text the server sent, which for
    /// most codes is only the argument of the catalog message (e.g. a table name) or empty;
    /// `Display` shows the catalog text with it filled in.
    #[error("Server error (SQLCODE {sqlcode}, ISAM {isamcode}): {}", server_detail(*sqlcode, message))]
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

/// SQLCODEs libsqli treats as transient connection-level failures (`sqlcode_is_retryable_network`).
const RETRYABLE_NETWORK_SQLCODES: [i32; 5] = [-908, -912, -913, -932, -936];
/// SQLCODEs libsqli treats as permanent data/schema errors (`sqlcode_is_nonretryable_data`):
/// syntax, table not found, and locale mismatches.
const NONRETRYABLE_DATA_SQLCODES: [i32; 4] = [-201, -206, -23101, -23197];
/// ISAM codes (either sign) libsqli treats as transient lock contention
/// (`isamcode_is_retryable`): record locked, deadlock, lock timeout, and 7351.
const RETRYABLE_ISAMCODES: [u32; 4] = [107, 143, 154, 7351];

/// Backoff `(base, max)` in milliseconds per class, from `sqli_retry_recommend`.
const NETWORK_BACKOFF_MS: (u64, u64) = (250, 60_000);
const SERVER_BACKOFF_MS: (u64, u64) = (100, 5_000);
const OTHER_BACKOFF_MS: (u64, u64) = (200, 30_000);
/// Largest backoff exponent (`attempt` is clamped to this, as in libsqli).
const MAX_BACKOFF_SHIFT: u32 = 12;

impl Error {
    /// Returns `(class, retryable)`; the rules are documented on [`Error::classify`].
    fn classification(&self) -> (ErrorClass, bool) {
        match self {
            Self::Eof => (ErrorClass::None, false),
            Self::Authentication(_) => (ErrorClass::Auth, false),
            Self::Io(_) => (ErrorClass::Network, true),
            Self::Protocol(_) | Self::InvalidState(_) => (ErrorClass::Protocol, false),
            Self::Server {
                sqlcode,
                isamcode,
                sqlstate,
                ..
            } => {
                if RETRYABLE_NETWORK_SQLCODES.contains(sqlcode)
                    || RETRYABLE_ISAMCODES.contains(&isamcode.unsigned_abs())
                {
                    (ErrorClass::Network, true)
                } else if sqlstate.starts_with("40") {
                    (ErrorClass::Server, true)
                } else if NONRETRYABLE_DATA_SQLCODES.contains(sqlcode) {
                    (ErrorClass::Data, false)
                } else {
                    (ErrorClass::Server, false)
                }
            }
            Self::BufferTooSmall { .. }
            | Self::InvalidArgument(_)
            | Self::OutOfRange(_)
            | Self::Inexact(_)
            | Self::TypeMismatch { .. }
            | Self::NullValue => (ErrorClass::Data, false),
            Self::Canceled | Self::Unsupported(_) | Self::Configuration(_) => {
                (ErrorClass::Unknown, false)
            }
        }
    }

    /// Classifies this error into a high-level [`ErrorClass`], following
    /// `sqli_error_classify` rule by rule and in the same order:
    ///
    /// 1. authentication failures: `Auth`, not retryable;
    /// 2. any I/O error (incl. timeouts): `Network`, retryable;
    /// 3. protocol errors: `Protocol`, not retryable;
    /// 4. server errors with SQLCODE -908/-912/-913/-932/-936 or ISAM 107/143/154/7351
    ///    (either sign): `Network`, retryable;
    /// 5. server errors with SQLSTATE class `40` (transaction rollback): `Server`, retryable;
    /// 6. server errors with SQLCODE -201/-206/-23101/-23197: `Data`, not retryable;
    /// 7. any other server error: `Server`, not retryable.
    ///
    /// Variants that only exist on the Rust side keep their own class and are never
    /// retryable.
    pub fn classify(&self) -> ErrorClass {
        self.classification().0
    }

    /// Returns `true` if this error is transient, mirroring `sqli_error_is_retryable`:
    /// every I/O error, lock contention (ISAM 107/143/154/7351), connection-level SQLCODEs
    /// -908/-912/-913/-932/-936, and SQLSTATE class `40`.
    ///
    /// A retry hint does not establish that replaying a particular operation is safe; the
    /// connection's retry helpers additionally refuse statements that are not read-only.
    pub fn is_retryable(&self) -> bool {
        self.classification().1
    }

    /// Computes a capped exponential backoff [`RetryRecommendation`] for 0-based `attempt`,
    /// mirroring `sqli_retry_recommend`: `base << min(attempt, 12)` capped at `max`, with
    /// `(base, max)` of 250 ms / 60 s for network, 100 ms / 5 s for server, and
    /// 200 ms / 30 s for other errors.
    pub fn retry_recommendation(&self, attempt: u32) -> RetryRecommendation {
        let (class, retryable) = self.classification();
        if !retryable {
            return RetryRecommendation {
                should_retry: false,
                delay: Duration::ZERO,
            };
        }
        let (base_ms, max_ms) = match class {
            ErrorClass::Network => NETWORK_BACKOFF_MS,
            ErrorClass::Server => SERVER_BACKOFF_MS,
            _ => OTHER_BACKOFF_MS,
        };
        let factor = 1u64 << attempt.min(MAX_BACKOFF_SHIFT);
        let delay_ms = base_ms.saturating_mul(factor).min(max_ms);
        RetryRecommendation {
            should_retry: true,
            delay: Duration::from_millis(delay_ms),
        }
    }

    /// Returns the catalog text for the SQLCODE of a server error, with its `%s`
    /// placeholder unfilled, or `None` for other errors and codes not in the catalog.
    pub fn sql_message(&self) -> Option<String> {
        match self {
            Self::Server { sqlcode, .. } => lookup_error_message(*sqlcode),
            _ => None,
        }
    }

    /// Returns the catalog text for the ISAM code of a server error, or `None` for other
    /// errors, ISAM code 0 and codes not in the catalog.
    pub fn isam_message(&self) -> Option<String> {
        match self {
            Self::Server { isamcode, .. } if *isamcode != 0 => lookup_error_message(*isamcode),
            _ => None,
        }
    }

    /// Maps the error to the libsqli status code; an I/O timeout is [`Status::Timeout`].
    pub fn status(&self) -> Status {
        match self {
            Self::Io(e) if e.kind() == std::io::ErrorKind::TimedOut => Status::Timeout,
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

    fn server(sqlcode: i32, isamcode: i32, sqlstate: &str) -> Error {
        Error::Server {
            sqlcode,
            isamcode,
            sqlstate: sqlstate.into(),
            message: String::new(),
        }
    }

    #[test]
    fn server_error_display_fills_in_the_catalog_text() {
        let with_param = Error::Server {
            sqlcode: -206,
            isamcode: -111,
            sqlstate: "42000".into(),
            message: "nosuchtab".into(),
        };
        assert_eq!(
            with_param.to_string(),
            "Server error (SQLCODE -206, ISAM -111): The specified table (nosuchtab) is not in the database."
        );
        assert_eq!(
            with_param.sql_message().as_deref(),
            Some("The specified table (%s) is not in the database.")
        );
        assert!(with_param.isam_message().is_some());

        // A catalog text without `%s` gets the server text appended.
        let appended = Error::Server {
            sqlcode: -329,
            isamcode: 0,
            sqlstate: String::new(),
            message: "nosuchdb".into(),
        };
        assert!(
            appended
                .to_string()
                .ends_with("no system permission. (nosuchdb)"),
            "{appended}"
        );

        let template = lookup_error_message(-13).expect("catalog has -13");
        assert_eq!(
            server(-13, 0, "").to_string(),
            format!("Server error (SQLCODE -13, ISAM 0): {template}")
        );
        assert_eq!(server(-13, 0, "").isam_message(), None);

        let udr = Error::Server {
            sqlcode: -937,
            isamcode: 0,
            sqlstate: "U0001".into(),
            message: "blobinput: bad".into(),
        };
        assert_eq!(
            udr.to_string(),
            "Server error (SQLCODE -937, ISAM 0): User Defined Routine error. (blobinput: bad)"
        );

        let unknown = Error::Server {
            sqlcode: -1_999_999,
            isamcode: 0,
            sqlstate: String::new(),
            message: "raw text".into(),
        };
        assert!(unknown.to_string().ends_with("): raw text"));
        assert!(
            server(-1_999_999, 0, "")
                .to_string()
                .ends_with("): server error")
        );
    }

    #[test]
    fn io_timeout_maps_to_timeout_status() {
        let timeout = Error::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "t"));
        assert_eq!(timeout.status(), Status::Timeout);
        let reset = Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "r",
        ));
        assert_eq!(reset.status(), Status::IoError);
    }

    /// Every row of the libsqli `sqli_error_classify` table, incl. the cases where the
    /// earlier Rust rules disagreed.
    #[test]
    fn classification_matches_libsqli() {
        use ErrorClass::{Data, Network, Server};
        let cases: &[(i32, i32, &str, ErrorClass, bool)] = &[
            // Connection-level SQLCODEs: network, retryable.
            (-908, 0, "IX000", Network, true),
            (-912, 0, "IX000", Network, true),
            (-913, 0, "IX000", Network, true),
            (-932, 0, "IX000", Network, true),
            (-936, 0, "IX000", Network, true),
            // Lock contention via ISAM code, either sign, whatever the SQLCODE.
            (-244, -107, "IX000", Network, true),
            (-244, 107, "IX000", Network, true),
            (-243, -143, "IX000", Network, true),
            (-263, -154, "IX000", Network, true),
            (-271, 7351, "IX000", Network, true),
            // Lock SQLCODEs without a lock ISAM code are not retried.
            (-243, 0, "IX000", Server, false),
            (-250, 0, "IX000", Server, false),
            // ISAM codes libsqli does not retry.
            (-271, -113, "IX000", Server, false),
            (-271, -134, "IX000", Server, false),
            (-271, -144, "IX000", Server, false),
            // Codes the earlier Rust rules treated as network or auth.
            (-930, 0, "IX000", Server, false),
            (-25580, 0, "IX000", Server, false),
            (-25582, 0, "IX000", Server, false),
            (-25587, 0, "IX000", Server, false),
            (-951, 0, "28000", Server, false),
            (-27001, 0, "IX000", Server, false),
            // SQLSTATE class 40: transaction rollback, retryable.
            (-999, 0, "40001", Server, true),
            // Permanent data/schema errors.
            (-201, 0, "42000", Data, false),
            (-206, -111, "42S02", Data, false),
            (-23101, 0, "IX000", Data, false),
            (-23197, 0, "IX000", Data, false),
            // Anything else.
            (-329, -111, "IX000", Server, false),
        ];
        for &(sqlcode, isamcode, sqlstate, class, retryable) in cases {
            let err = server(sqlcode, isamcode, sqlstate);
            assert_eq!(err.classify(), class, "SQLCODE {sqlcode} ISAM {isamcode}");
            assert_eq!(
                err.is_retryable(),
                retryable,
                "SQLCODE {sqlcode} ISAM {isamcode}"
            );
        }
    }

    #[test]
    fn every_io_error_is_a_retryable_network_error() {
        for kind in [
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::ConnectionRefused,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::ConnectionAborted,
        ] {
            let err = Error::Io(std::io::Error::new(kind, "x"));
            assert_eq!(err.classify(), ErrorClass::Network, "{kind:?}");
            assert!(err.is_retryable(), "{kind:?}");
        }
        assert_eq!(
            Error::Authentication("x".into()).classify(),
            ErrorClass::Auth
        );
        assert!(!Error::Authentication("x".into()).is_retryable());
        assert_eq!(Error::Protocol("x".into()).classify(), ErrorClass::Protocol);
        assert!(!Error::Protocol("x".into()).is_retryable());
    }

    #[test]
    fn backoff_matches_libsqli_per_class() {
        let ms = |err: &Error, attempt| err.retry_recommendation(attempt).delay.as_millis();
        let network = server(-908, 0, "IX000");
        assert_eq!(ms(&network, 0), 250);
        assert_eq!(ms(&network, 3), 2_000);
        assert_eq!(ms(&network, 8), 60_000);
        assert_eq!(ms(&network, u32::MAX), 60_000);

        let rollback = server(-999, 0, "40001");
        assert_eq!(ms(&rollback, 0), 100);
        assert_eq!(ms(&rollback, 5), 3_200);
        assert_eq!(ms(&rollback, 6), 5_000);

        let syntax = server(-201, 0, "42000");
        let rec = syntax.retry_recommendation(0);
        assert!(!rec.should_retry);
        assert_eq!(rec.delay, Duration::ZERO);
    }
}
