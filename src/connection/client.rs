//! Asynchronous Informix SQLI Connection.

use crate::connection::cancel::{CancelOperation, CancelOutcome, CancelSnapshot, LC_DISCARDED};
use crate::connection::capabilities::ServerCapabilities;
use crate::connection::handshake::*;
use crate::connection::params::ConnectParams;
use crate::connection::secret::SecretPacket;
use crate::connection::sblob::{
    build_ifx_lo_spec, SblobHandle, SblobOpenMode, SblobOptions, SblobReadCursor, SblobSeekWhence,
    SblobType, SblobWriteStreamError, IFX_LO_SPEC_SIZE, SBLOB_LOCATOR_MAX,
};
use crate::error::{Error, Result};
use crate::protocol::constants::*;
use crate::protocol::opcodes::Opcode;
use crate::result::column::ColumnInfo;
use crate::result::descriptor::DescriptorSnapshot;
use crate::result::resultset::{ExecuteResult, QueryCost, QueryResult};
use crate::result::row::Row;
use crate::statement::insert_cursor::{
    validate_insert_cursor_statement, InsertCursor, InsertFlushResult,
};
use crate::statement::sql_lexer::is_read_only_sql;
use crate::statement::{CallResult, CallStatement, PreparedStatement};
use crate::transport::SqliStream;
use crate::transport::stream::resolve_io_timeout;
use crate::types::column_type::ColumnType;
use bytes::{BufMut, BytesMut};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use tracing::{debug, info, trace, warn};
use zeroize::Zeroize;

/// Local classification of a dispatch outcome, used only to drive
/// [`Connection::execute_stmt_cancelable`]'s outcome/discard decision -- mirrors the kinds of
/// `sqli_status` that `sqli_cancel_operation_finish` distinguishes (OK, server error, I/O,
/// timeout, protocol-with-no-SQLCODE, other).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusKind {
    Ok,
    Server,
    IoError,
    Timeout,
    ProtoError,
    Other,
}

/// Connection state matching Informix client lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Closed,
    Connecting,
    Handshake,
    Ready,
    InTransaction,
    Error,
}

/// Informix DESCRIBE statement types (`sqlstype.h`) of SQL-text transaction statements.
const STMT_BEGIN_WORK: u16 = 34;
const STMT_COMMIT_WORK: u16 = 35;
const STMT_ROLLBACK_WORK: u16 = 36;

/// Data-access statement types that open an implicit transaction when autocommit is off,
/// exactly the set libsqli's `sqli_autobegin` uses (2..=8, 32, 33, 56; 2 is SELECT,
/// 4..=6 are UPDATE/DELETE/INSERT).
fn starts_implicit_transaction(statement_type: u16) -> bool {
    matches!(statement_type, 2..=8 | 32 | 33 | 56)
}

/// Combines the CONACC capability words with the feature bits negotiated via `SQ_PROTOCOLS`.
fn merge_protocol_capabilities(
    conacc: ServerCapabilities,
    protocols: ServerCapabilities,
) -> ServerCapabilities {
    ServerCapabilities {
        cap_1: conacc.cap_1,
        cap_2: conacc.cap_2,
        cap_3: conacc.cap_3,
        ..protocols
    }
}

/// Runs the PAM challenge-response exchange (libsqli `do_pam_handshake`): sends
/// `SQ_ACK SQ_EOT`, answers `SQ_CHALLENGE` prompts, and returns once the server sends
/// `SQ_ACCEPT`, with that group's closing `SQ_EOT` consumed.
///
/// # Errors
/// Returns [`Error::Authentication`] on `SQ_EXIT`, [`Error::Protocol`] on an unexpected
/// opcode, and any I/O error from the exchange.
/// PAM message styles that ask for input (`PAM_PROMPT_ECHO_OFF`, `PAM_PROMPT_ECHO_ON`);
/// `_sqpamverify` answers only these. Errors (3) and text (4) get no reply.
const PAM_PROMPT_ECHO_OFF: u16 = 1;
const PAM_PROMPT_ECHO_ON: u16 = 2;

async fn pam_handshake(stream: &mut SqliStream, password: &str) -> Result<()> {
    debug!("Starting PAM challenge-response authentication");
    // Send SQ_ACK + SQ_EOT
    let ack_eot = [0x00, Opcode::Ack as u8, 0x00, Opcode::Eot as u8];
    stream.write_all(&ack_eot).await?;
    stream.flush().await?;

    loop {
        let op = stream.read_u16().await?;
        if op == Opcode::Accept as u16 {
            // SQ_ACCEPT closes its group with SQ_EOT. Left unread, that EOT is taken as the
            // SQ_INFO reply, and SQ_INFO's own EOT then ends the first PREPARE turn early.
            if stream.peek_u16(PAM_ACCEPT_EOT_WAIT_MS).await? == Some(Opcode::Eot as u16) {
                let _ = stream.read_u16().await?;
            }
            break;
        } else if op == Opcode::Eot as u16 {
            // End of a challenge group: the next message follows.
            continue;
        } else if op == Opcode::Exit as u16 {
            return Err(Error::Authentication("Server rejected credentials (SQ_EXIT)".into()));
        } else if op == Opcode::Challenge as u16 {
            // SQ_CHALLENGE as the Informix client's _sqpamverify reads it: style, prompt
            // length, the prompt padded to an even size, then the group's SQ_EOT.
            let style = stream.read_u16().await?;
            let prompt_len = usize::from(stream.read_u16().await?);
            stream
                .drain(prompt_len + usize::from(!prompt_len.is_multiple_of(2)))
                .await?;
            let eot = stream.read_u16().await?;
            if eot != Opcode::Eot as u16 {
                return Err(Error::Protocol(format!(
                    "SQ_CHALLENGE not closed by SQ_EOT (got {eot})"
                )));
            }

            if !matches!(style, PAM_PROMPT_ECHO_OFF | PAM_PROMPT_ECHO_ON) {
                // Error or informational text: _sqpamverify shows it and waits for the next
                // message without replying.
                continue;
            }
            // Password prompt: SQ_RESPONSE <len> <password> [pad] SQ_EOT, as the Informix
            // client's _sqpamverify sends it: the length counts the password only (no
            // NUL), padded to an even size.
            let pass_bytes = password.as_bytes();
            let pass_len = u16::try_from(pass_bytes.len()).map_err(|_| {
                Error::InvalidArgument("password exceeds the PAM response limit".into())
            })?;
            // Exact final size (opcode, length, password, pad, EOT) so the buffer
            // never reallocates and leaves a stray copy of the password.
            let mut resp = bytes::BytesMut::with_capacity(pass_bytes.len() + 7);
            resp.extend_from_slice(&[0x00, Opcode::Response as u8]);
            resp.extend_from_slice(&pass_len.to_be_bytes());
            resp.extend_from_slice(pass_bytes);
            if !pass_bytes.len().is_multiple_of(2) {
                resp.extend_from_slice(&[0x00]); // Pad
            }
            resp.extend_from_slice(&[0x00, Opcode::Eot as u8]);
            let resp = SecretPacket::from(resp);
            stream.write_all(resp.as_slice()).await?;
            stream.flush().await?;
        } else {
            return Err(Error::Protocol(format!("Unexpected opcode in PAM handshake: {op}")));
        }
    }
    Ok(())
}

/// How long to wait for the `SQ_EOT` that follows `SQ_ACCEPT` (sent in the same packet by
/// Informix 14.10).
const PAM_ACCEPT_EOT_WAIT_MS: u64 = 1000;

/// Abandons a registered [`CancelOperation`] if the cancelable call is dropped before it
/// finished; a no-op once the call reached `finish`/`abort_unregistered`.
struct AbandonOnDrop<'a>(&'a CancelOperation);

impl Drop for AbandonOnDrop<'_> {
    fn drop(&mut self) {
        self.0.abandon();
    }
}

/// `SQ_DONE` warning flag reported when opening an ANSI-compliant database (sqlca
/// `sqlwarn2`). Observed on Informix 14.10: 0x0014 without logging, 0x0015 with logging,
/// 0x0017 for an ANSI database.
const DBOPEN_WARN_ANSI: u16 = 0x0002;

/// Longest wait for the server's reply to `SQ_EXIT` in [`Connection::close`].
pub const CLOSE_FAREWELL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Largest tuple accepted from the server (libsqli `SQLI_MAX_TUPLE_BYTES`).
const MAX_TUPLE_BYTES: usize = 64 * 1024 * 1024;
/// Largest DESCRIBE column-name block accepted (libsqli `SQLI_DESCRIPTOR_MAX_BYTES`).
const MAX_DESCRIBE_NAMES_BYTES: usize = 16 * 1024 * 1024;

/// Converts a length announced by the server, rejecting it with [`Error::Protocol`] above
/// `limit` before any of the payload is buffered.
fn server_length(announced: u32, limit: usize, what: &str) -> Result<usize> {
    match usize::try_from(announced) {
        Ok(len) if len <= limit => Ok(len),
        _ => Err(Error::Protocol(format!(
            "{what} too large: {announced} bytes (limit {limit})"
        ))),
    }
}

/// `SQ_SFETCH` direction for sequential forward fetching (libsqli `sqli_send_scroll_fetch`
/// with scroll type 1).
const SFETCH_NEXT: u16 = 1;

/// Overrides the strict protocol mode at connect time, as libsqli's `SQLI_STRICT_PROTOCOL`.
const STRICT_PROTOCOL_ENV: &str = "SQLI_STRICT_PROTOCOL";

/// Strict protocol mode from `SQLI_STRICT_PROTOCOL`: on unless the variable is `0`,
/// `false`, `no` or `off`. Unlike libsqli, strict is the default: an unknown opcode has a
/// payload of unknown length, and skipping only its two opcode bytes reads that payload
/// as further messages (live: `LOTOFILE(..., 'client')` hung on `SQ_FILE`).
fn strict_protocol_from(value: Option<&str>) -> bool {
    value.is_none_or(|v| {
        !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        )
    })
}

fn strict_protocol_from_env() -> bool {
    strict_protocol_from(std::env::var(STRICT_PROTOCOL_ENV).ok().as_deref())
}
/// `SQ_REASSOC`: reassociation notice without payload; libsqli logs and ignores it.
const SQ_REASSOC: u16 = 86;

/// How long to wait for the `SQ_EOT` that closes an error turn (libsqli `sqli_receive_error`).
const SQ_ERR_EOT_WAIT_MS: u64 = 50;

/// Minimum fetch buffer size sent in `SQ_NFETCH`/`SQ_SFETCH` requests, matching `libsqli`.
const MIN_FETCH_BUF_SIZE: u32 = 1024;
/// Maximum fetch buffer size when the server did not negotiate `remove_64k_limit`.
const LEGACY_MAX_FETCH_BUF_SIZE: u32 = 32_767;

/// Environment variable overriding how long an idle `SQ_EOT` waits for more group data.
const EOT_WAIT_ENV: &str = "SQLI_EOT_WAIT_MS";
/// Default `SQ_EOT` grace period in milliseconds, matching libsqli's `sqli_eot_wait_ms`.
const DEFAULT_EOT_WAIT_MS: u64 = 1;
/// Upper bound accepted for `SQLI_EOT_WAIT_MS`; larger values fall back to the default.
const MAX_EOT_WAIT_MS: u64 = 1000;

/// Parses an `SQLI_EOT_WAIT_MS` value with libsqli's rules: unset, empty, malformed or
/// out-of-range (above [`MAX_EOT_WAIT_MS`]) values yield [`DEFAULT_EOT_WAIT_MS`].
fn parse_eot_wait_ms(value: Option<&str>) -> u64 {
    let Some(text) = value else {
        return DEFAULT_EOT_WAIT_MS;
    };
    match text.parse::<u64>() {
        Ok(ms) if ms <= MAX_EOT_WAIT_MS => ms,
        _ => DEFAULT_EOT_WAIT_MS,
    }
}

/// libsqli's trailing-space default: on, then `SQLI_TRIM_TRAILING_SPACES`, then
/// `IFX_TRIMTRAILINGSPACES`; each overrides only with a recognised boolean value.
fn trim_trailing_spaces_from_env() -> bool {
    ["SQLI_TRIM_TRAILING_SPACES", "IFX_TRIMTRAILINGSPACES"]
        .iter()
        .fold(true, |current, name| {
            std::env::var(name)
                .ok()
                .and_then(|v| parse_bool_value(&v))
                .unwrap_or(current)
        })
}

/// Parses `1/true/yes/on` and `0/false/no/off` (case-insensitive), as libsqli's
/// `parse_bool_env_default`; anything else is `None`.
fn parse_bool_value(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn eot_wait_ms_from_env() -> u64 {
    let value = std::env::var(EOT_WAIT_ENV).ok();
    parse_eot_wait_ms(value.as_deref())
}

/// What a dispatch turn must have received before an idle `SQ_EOT` may end it.
///
/// The server can emit a lone `SQ_EOT` ahead of the actual reply (observed after
/// `SQ_DBOPEN`), so ending every turn at the first idle `SQ_EOT` leaves the real reply on
/// the wire for the next request. Mirrors libsqli's `can_end_group` guard in
/// `sqli_receive_dispatch`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum TurnCompletion {
    /// An idle `SQ_EOT` ends the turn.
    #[default]
    EndWhenIdle,
    /// The turn ends only after `SQ_DONE` (or an error) has been received.
    AwaitDone,
    /// The turn ends only after `SQ_DONE` or at least one new tuple (fetch replies).
    AwaitDoneOrRows,
}

#[derive(Default, Debug)]
pub struct TurnResult {
    pub statement_type: u16,
    pub statement_id: u16,
    pub tuple_size: u16,
    pub columns: Vec<ColumnInfo>,
    pub rows: Vec<Row>,
    pub rows_affected: i64,
    pub row_id: i64,
    pub warnings: u16,
    pub saw_done: bool,
    pub saw_describe: bool,
    pub saw_eot: bool,
    pub require_eot: bool,
    /// Minimum content required before an idle `SQ_EOT` may end this turn.
    pub completion: TurnCompletion,
    pub saw_insert_error: bool,
    /// Optimizer cost estimate reported via `SQ_COST` (opcode 55), if received.
    pub cost: Option<QueryCost>,
    /// Generated SERIAL/SERIAL8/BIGSERIAL id, from the DONE `errd1` field or
    /// a trailing SQ_INSERTDONE (opcode 94) payload.
    pub generated_serial: Option<i64>,
    /// Input parameter descriptor returned by `SQ_IDESCRIBE` (opcode 125).
    pub input_descriptor: Option<DescriptorSnapshot>,
    /// Multi-column server-generated keys metadata/rows (`SQ_SGKDESCRIBE` / `SQ_SGKTUPLE`).
    pub generated_keys_columns: Option<Vec<ColumnInfo>>,
    pub generated_keys_rows: Vec<Row>,
    /// Server error captured on `SQ_PUTERROR` (opcode 18) when `capture_put_error` is set.
    pub capture_put_error: bool,
    pub put_error: Option<Error>,
}

impl TurnResult {
    /// Whether an idle `SQ_EOT` may end this turn, given the row count at turn start.
    fn may_end_at_idle_eot(&self, start_rows: usize) -> bool {
        match self.completion {
            TurnCompletion::EndWhenIdle => true,
            TurnCompletion::AwaitDone => self.saw_done,
            TurnCompletion::AwaitDoneOrRows => self.saw_done || self.rows.len() > start_rows,
        }
    }

    /// Builds the buffered generated-keys [`QueryResult`] if `SQ_SGKDESCRIBE` was received.
    pub(crate) fn take_generated_keys(&mut self) -> Option<QueryResult> {
        let cols = self.generated_keys_columns.take()?;
        let rows = std::mem::take(&mut self.generated_keys_rows);
        let count = i64::try_from(rows.len()).unwrap_or(i64::MAX);
        Some(QueryResult::new(cols, rows, count, None, 0))
    }
}

/// Decodes the 10-byte Informix INT8 wire format used by SQ_INSERTDONE's
/// The 16-bit descriptor field of `SQ_LODATA` for a smart-LOB descriptor.
///
/// # Errors
/// Returns [`Error::InvalidArgument`] if `lofd` is negative or above 65535: such a value
/// cannot name an open descriptor, and truncating it would address another one.
fn lofd_wire(lofd: i32) -> Result<u16> {
    u16::try_from(lofd)
        .map_err(|_| Error::InvalidArgument(format!("invalid smart-LOB descriptor {lofd}")))
}

/// The 32-bit request length of `SQ_LODATA`, capped at `i32::MAX` like libsqli.
fn lodata_request_len(len: usize) -> i32 {
    i32::try_from(len).unwrap_or(i32::MAX)
}

/// Converts the length of a payload this client builds to its 32-bit wire prefix.
///
/// # Errors
/// Returns [`Error::OutOfRange`] if `len` does not fit in 32 bits.
fn wire_len_u32(len: usize, what: &str) -> Result<u32> {
    u32::try_from(len).map_err(|_| Error::OutOfRange(format!("{what} exceeds 4 GiB")))
}

/// SERIAL8 payload: `[sign: i16 BE][lo32: u32 BE][hi32: u32 BE]`. Mirrors
/// libsqli's `sqli_decode_ifx_int8` (sqli_dispatch.c). Returns `None` when
/// `sign == 0`, matching the C function's `is_null` output for that case.
fn decode_ifx_int8_serial(buf: &[u8; 10]) -> Option<i64> {
    let sign = i16::from_be_bytes([buf[0], buf[1]]);
    if sign == 0 {
        return None;
    }
    let lo = u64::from(u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]));
    let hi = u64::from(u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]));
    let mag = (hi << 32) | lo;
    // A magnitude beyond i64 clamps to i64::MIN / i64::MAX, as in libsqli.
    Some(match i64::try_from(mag) {
        Ok(v) if sign < 0 => -v,
        Ok(v) => v,
        Err(_) if sign < 0 => i64::MIN,
        Err(_) => i64::MAX,
    })
}

/// The key an `SQ_INSERTDONE` reports: the BIGSERIAL value if set, else the SERIAL8 value
/// if set. Serial keys are never 0, so 0 means the field belongs to the other serial type.
fn insertdone_generated_key(serial8: &[u8; 10], bigserial: i64) -> Option<i64> {
    if bigserial != 0 {
        return Some(bigserial);
    }
    decode_ifx_int8_serial(serial8).filter(|&v| v != 0)
}

pub fn is_likely_opcode(v: u16) -> bool {
    matches!(
        v,
        0   // SQLI_SQ_DBOPEN_FLAGS
        | 1 // SQLI_SQ_COMMAND
        | 2 // SQLI_SQ_PREPARE
        | 3 // SQLI_SQ_CURNAME
        | 4 // SQLI_SQ_ID
        | 5 // SQLI_SQ_BIND
        | 6 // SQLI_SQ_OPEN
        | 7 // SQLI_SQ_EXECUTE
        | 8 // SQLI_SQ_DESCRIBE
        | 9 // SQLI_SQ_NFETCH
        | 10 // SQLI_SQ_CLOSE
        | 11 // SQLI_SQ_RELEASE
        | 12 // SQLI_SQ_EOT
        | 13 // SQLI_SQ_ERR
        | 14 // SQLI_SQ_TUPLE
        | 15 // SQLI_SQ_DONE
        | 18 // SQLI_SQ_PUTERROR
        | 35 // SQLI_SQ_BEGIN
        | 19 // SQLI_SQ_RET_TYPE
        | 22 // SQLI_SQ_NDESCRIBE
        | 25 // SQLI_SQ_TUPID
        | 36 // SQLI_SQ_DBOPEN
        | 37 // SQLI_SQ_DBCLOSE
        | 49 // SQLI_SQ_WANTDONE
        | 55 // SQLI_SQ_COST
        | 56 // SQLI_SQ_EXIT
        | 81 // SQLI_SQ_INFO
        | 94 // SQLI_SQ_INSERTDONE
        | 99 // SQLI_SQ_XACTSTAT
        | 125 // SQLI_SQ_IDESCRIBE
        | 135 // SQLI_SQ_SGKDESCRIBE
        | 136 // SQLI_SQ_SGKTUPLE
    )
}

/// Represents an active, asynchronous connection to an IBM Informix Dynamic Server.
///
/// `Connection` manages the low-level TCP/TLS stream, protocol handshake, statement preparation,
/// query execution, transaction states, and Smart-LOB descriptors.
///
/// All socket I/O is asynchronous and non-blocking using Tokio.
pub struct Connection {
    stream: SqliStream,
    params: ConnectParams,
    capabilities: ServerCapabilities,
    state: ConnectionState,
    in_transaction: bool,
    autocommit: bool,
    in_batch: bool,
    /// The level last set with `set_isolation_level`; `None` until then.
    isolation_level: Option<IsolationLevel>,
    cursor_holdability: CursorHoldability,
    trim_trailing_spaces: bool,
    strict_protocol: bool,
    /// Grace period an idle `SQ_EOT` waits for more data of the same group.
    eot_wait_ms: u64,
    /// Cached `SQ_GETROUTINE` handle for `function informix.ifx_lo_create(...)` plus the
    /// database name it was resolved for, as in libsqli's `sqli_conn_t` fastpath cache.
    lo_create_fphandle: i32,
    /// The database name from `SQ_GETROUTINE`, kept as the server's raw bytes: it is sent
    /// back unchanged in every `SQ_EXFPROUTINE`.
    lo_create_dbname: Vec<u8>,
    /// Shared with any in-flight [`CancelOperation`]: bit `LC_PINNED` while a cancelable
    /// execute owns this connection, bit `LC_DISCARDED` permanently once a cancellation
    /// attempt has touched it. Persists for the connection's whole lifetime so a discarded
    /// connection can never be re-pinned by a later cancel operation.
    lifecycle: Arc<AtomicU8>,
    /// Statements whose cursor this connection opened and has not closed yet, with the
    /// holdability the cursor was opened with (libsqli `cursor_open` plus its commit/rollback
    /// epochs): a commit closes non-hold cursors, a rollback closes all of them.
    open_cursors: HashMap<u16, CursorHoldability>,
    /// Statements of row streams and scroll cursors dropped before their end, with whether
    /// the statement itself is released too (`true`) or only its cursor closed. The next
    /// operation sends the close/release (Drop cannot await).
    abandoned_statements: Vec<(u16, bool)>,
    /// Set while a cursor fetch is on the wire. Still set at the next operation means a
    /// fetch future was dropped mid-reply: the stream is out of step and the connection
    /// is discarded.
    fetch_in_flight: bool,
    /// Statements once opened with `SQ_SCROLL`: the server keeps that cursor type for the
    /// statement and rejects a later plain OPEN with -285, so they are always reopened
    /// scrollable.
    scroll_statements: HashSet<u16>,
    /// The database opened at connect time is ANSI-compliant: a transaction is always open,
    /// and a new one starts implicitly after every commit or rollback.
    ansi_mode: bool,
}

/// Cursor holdability across transaction commit (`sqli_cursor_holdability`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorHoldability {
    /// Cursor is closed when the transaction commits (default).
    CloseAtCommit,
    /// Cursor remains open across transaction commits (`WITH HOLD` / `SQ_HOLD`).
    HoldOverCommit,
}

/// Transaction isolation levels supported by Informix engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationLevel {
    /// Committed Read (dirty reads not allowed, reads committed data only).
    CommittedRead = 0,
    /// Repeatable Read (re-reading rows within a transaction yields identical results).
    RepeatableRead = 1,
    /// Serializable isolation level.
    Serializable = 3,
    /// Cursor Stability (shared lock held on the current row of an active cursor).
    CursorStability = 4,
}

impl Connection {
    /// Establishes an asynchronous connection to the Informix engine using the supplied parameters.
    ///
    /// Performs the initial three-way handshake:
    /// 1. Sends an SL-framed `CONREQ` session request (`SL_HEADER`).
    /// 2. Validates server acceptance (`SL_TYPE_CONACC`).
    /// 3. Negotiates protocols and server capabilities via `SQ_PROTOCOLS`.
    /// 4. Opens the target database (`SQ_DBOPEN`) and authenticates credentials.
    ///
    /// Establishes an asynchronous connection parsing parameters from an Informix URI.
    pub async fn connect_uri(uri: &str) -> Result<Self> {
        let params = ConnectParams::from_uri(uri)?;
        Self::connect(params).await
    }

    pub async fn connect(params: ConnectParams) -> Result<Self> {
        let timeout_opt = params.connect_timeout;
        if let Some(timeout) = timeout_opt {
            tokio::time::timeout(timeout, Self::connect_inner(params))
                .await
                .map_err(|_| {
                    Error::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "connection handshake timed out",
                    ))
                })?
        } else {
            Self::connect_inner(params).await
        }
    }

    async fn connect_inner(params: ConnectParams) -> Result<Self> {
        params.check_lengths()?;
        let is_unix_socket = params.service.starts_with('/');

        // libsqli (sqli_handshake.c) unconditionally clears the password for
        // onipcstr connections before any downstream auth step (local Unix
        // sockets authenticate via OS credentials, not a transmitted
        // password), so a PAM challenge received over this transport must
        // not echo back whatever password the caller happened to supply.
        let mut params = params;
        if is_unix_socket {
            params.password.zeroize();
        }
        let io_timeout = resolve_io_timeout(params.io_timeout)?;

        // Set when the server answered with a CONREJ carrying svcError 0, which libsqli (and
        // this port) treat as a soft accept. If the server then hangs up, the error says so.
        let mut soft_conrej = false;
        let (mut stream, mut caps) = if is_unix_socket {
            #[cfg(unix)]
            {
                debug!("Connecting to Unix socket: {}", params.service);
                let mut stream =
                    SqliStream::connect_unix_with_timeout(&params.service, io_timeout).await?;
                debug!("Connected Unix socket, initiating onipcstr handshake");

                // Step 2a: Read 12-byte server greeting
                let mut greeting = [0u8; 12];
                stream.read_exact(&mut greeting).await?;
                debug!("Received IPC greeting: {:02x?}", greeting);

                // Step 2b: Send "sqAZ" IPC preamble
                let preamble = build_ipc_preamble(&params)?;
                debug!("Sending IPC preamble ({} bytes)", preamble.len());
                stream.write_all(&preamble).await?;
                stream.flush().await?;

                // Step 2c: Read raw CONACC response: frame_len(2) + body
                let frame_len = stream.read_u16().await? as usize;
                if frame_len < 2 {
                    return Err(Error::Protocol(format!(
                        "Invalid CONACC frame length: {frame_len}"
                    )));
                }
                let body_len = frame_len - 2;
                let body = stream.read_bytes(body_len).await?;
                let caps = parse_conacc_body(&body)?;
                debug!("IPC CONACC accepted, cap_1={}", caps.cap_1);
                (stream, caps)
            }
            #[cfg(not(unix))]
            {
                return Err(Error::InvalidArgument(
                    "Unix domain sockets (onipcstr) are only supported on Unix systems".into(),
                ));
            }
        } else {
            let port = crate::transport::stream::resolve_service_port(&params.service)?;

            let ssl_enabled = params.ssl_enable || std::env::var("SQLI_SSL_ENABLE").is_ok_and(|v| {
                matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
            });
            let mut stream = if ssl_enabled {
                debug!("Connecting to {}:{} over TLS", params.hostname, port);
                SqliStream::connect_tls(&params.hostname, port, &params).await?
            } else {
                debug!("Connecting to {}:{}", params.hostname, port);
                SqliStream::connect_with_timeout(&params.hostname, port, io_timeout).await?
            };
            // The SL/CONREQ handshake and everything after it is identical whether or not TLS
            // wraps the socket: libsqli sends the same "tlitcp" transport tag for both
            // onsoctcp and onsocssl, since the TLS session is transparent below the SQLI
            // protocol (sqli_handshake.c).
            debug!("Connected TCP socket, initiating SL/CONREQ handshake");

            // Step 1: Send SL-framed CONREQ
            let conreq = SecretPacket::from(build_conreq_packet(&params, "tlitcp")?);
            stream.write_all(conreq.as_slice()).await?;
            stream.flush().await?;

            // Step 2: Read SL response header & body
            let (header, body) = stream.read_sl_pdu().await?;
            debug!("Received SL response: type={}, attr={}", header.sl_type, header.sl_attr);

            let caps = match header.sl_type {
                SL_TYPE_CONACC => parse_conacc_body(&body)?,
                SL_TYPE_CONREJ => {
                    let caps = parse_conacc_body(&body)?;
                    warn!("server returned CONREJ with svcError=0, continuing");
                    soft_conrej = true;
                    caps
                }
                SL_TYPE_REDIRECT => return Err(Error::Protocol("Server returned redirect".into())),
                other => return Err(Error::Protocol(format!("Unexpected SL type: {other}"))),
            };
            (stream, caps)
        };

        // Step 3: SQ_PROTOCOLS exchange
        debug!("Sending SQ_PROTOCOLS");
        let proto_pkt = build_sq_protocols_packet();
        stream.write_all(&proto_pkt).await?;
        stream.flush().await?;

        let after_conrej = |e: Error| match e {
            Error::Io(io) if soft_conrej => Error::Io(std::io::Error::new(
                io.kind(),
                format!("server sent CONREJ (svcError=0), then: {io}"),
            )),
            other => other,
        };
        let proto_op = stream.read_u16().await.map_err(after_conrej)?;
        if proto_op != Opcode::Protocols as u16 {
            return Err(Error::Protocol(format!(
                "SQ_PROTOCOLS expected opcode {}, got {}",
                Opcode::Protocols as u16,
                proto_op
            )));
        }
        let proto_len = stream.read_u16().await? as usize;
        let proto_bytes = stream.read_bytes(proto_len).await?;
        // Take every negotiated SQ_PROTOCOLS bit; only the CONACC capability words come from
        // the earlier handshake step. Copying a subset left named_parameters and
        // narrow_tuple at false, so SQ_IDESCRIBE was misparsed on servers that negotiate
        // named parameters.
        caps = merge_protocol_capabilities(caps, ServerCapabilities::parse_protocols(&proto_bytes));

        // Drain padding if length was odd
        if !proto_len.is_multiple_of(2) {
            stream.drain(1).await?;
        }

        // Drain trailing SQ_EOT
        let trailing_eot = stream.read_u16().await?;
        if trailing_eot != Opcode::Eot as u16 {
            return Err(Error::Protocol(format!(
                "SQ_PROTOCOLS expected trailing EOT, got {trailing_eot}"
            )));
        }

        // Step 4: PAM Handshake if required
        if caps.has_pam {
            pam_handshake(&mut stream, &params.password).await?;
        }

        // Step 5: Send SQ_INFO
        debug!("Sending SQ_INFO environment variables");
        let info_pkt = build_sq_info_packet();
        stream.write_all(&info_pkt).await?;
        stream.flush().await?;

        let info_resp = stream.read_u16().await?;
        if info_resp != Opcode::Eot as u16 {
            return Err(Error::Protocol(format!(
                "SQ_INFO expected EOT, got {info_resp}"
            )));
        }

        // Step 6: Send SQ_DBOPEN if database name was specified
        if let Some(ref db_name) = params.database {
            debug!("Opening database: {}", db_name);
            let dbopen_pkt = build_sq_dbopen_packet(db_name)?;
            stream.write_all(&dbopen_pkt).await?;
            stream.flush().await?;

            let mut conn = Self {
                stream,
                params: params.clone(),
                capabilities: caps,
                state: ConnectionState::Connecting,
                in_transaction: false,
                autocommit: true,
                in_batch: false,
                isolation_level: None,
                cursor_holdability: CursorHoldability::CloseAtCommit,
                trim_trailing_spaces: trim_trailing_spaces_from_env(),
                strict_protocol: strict_protocol_from_env(),
                eot_wait_ms: eot_wait_ms_from_env(),
                lo_create_fphandle: 0,
                lo_create_dbname: Vec::new(),
                lifecycle: Arc::new(AtomicU8::new(0)),
                open_cursors: HashMap::new(),
                abandoned_statements: Vec::new(),
                fetch_in_flight: false,
                scroll_statements: HashSet::new(),
                ansi_mode: false,
            };

            // First turn for DBOPEN (reads DBOPEN_FLAGS, COMMAND, DONE, COST, etc. up to EOT).
            // The server may send a lone SQ_EOT before the DONE, so the turn must wait for it.
            let dbopen_turn = TurnResult {
                completion: TurnCompletion::AwaitDone,
                ..TurnResult::default()
            };
            let opened = conn.dispatch_turn(dbopen_turn).await?;
            if opened.warnings & DBOPEN_WARN_ANSI != 0 {
                conn.ansi_mode = true;
                conn.in_transaction = true;
            }

            // Drain any pending data from second turn if available
            conn.drain_pending_turns().await?;

            conn.state = if conn.ansi_mode {
                ConnectionState::InTransaction
            } else {
                ConnectionState::Ready
            };
            info!("Informix connection successfully established");
            return Ok(conn);
        }

        info!("Informix connection successfully established");
        Ok(Self {
            stream,
            params,
            capabilities: caps,
            state: ConnectionState::Ready,
            in_transaction: false,
            autocommit: true,
            in_batch: false,
            isolation_level: None,
            cursor_holdability: CursorHoldability::CloseAtCommit,
            trim_trailing_spaces: trim_trailing_spaces_from_env(),
            strict_protocol: strict_protocol_from_env(),
            eot_wait_ms: eot_wait_ms_from_env(),
            lo_create_fphandle: 0,
            lo_create_dbname: Vec::new(),
            lifecycle: Arc::new(AtomicU8::new(0)),
            open_cursors: HashMap::new(),
            abandoned_statements: Vec::new(),
            fetch_in_flight: false,
            scroll_statements: HashSet::new(),
            ansi_mode: false,
        })
    }

    /// Returns the negotiated server capabilities for this connection session.
    pub fn capabilities(&self) -> &ServerCapabilities {
        &self.capabilities
    }

    /// Returns the configured cursor holdability for newly opened cursors.
    pub fn cursor_holdability(&self) -> CursorHoldability {
        self.cursor_holdability
    }

    /// Configures cursor holdability across transaction commits (`SQ_HOLD`).
    pub fn set_cursor_holdability(&mut self, holdability: CursorHoldability) {
        self.cursor_holdability = holdability;
    }

    /// Returns whether the text getters of rows fetched from now on remove trailing spaces
    /// from CHAR, NCHAR, VARCHAR, NVARCHAR and LVARCHAR values. Defaults to on, overridable
    /// with `SQLI_TRIM_TRAILING_SPACES` and then `IFX_TRIMTRAILINGSPACES`, as libsqli.
    pub fn trim_trailing_spaces(&self) -> bool {
        self.trim_trailing_spaces
    }

    /// Configures whether rows fetched from now on trim trailing spaces of character values
    /// (see [`trim_trailing_spaces`](Self::trim_trailing_spaces)).
    pub fn set_trim_trailing_spaces(&mut self, enabled: bool) {
        self.trim_trailing_spaces = enabled;
    }

    /// Returns whether strict protocol validation is enabled.
    pub fn strict_protocol(&self) -> bool {
        self.strict_protocol
    }

    /// Configures strict protocol validation (mirrors `sqli_set_strict_protocol`). When
    /// enabled (the default unless `SQLI_STRICT_PROTOCOL` is `0`, `false`, `no` or `off`),
    /// an unknown opcode in a server reply fails the request with [`Error::Protocol`] and
    /// discards the connection, since the rest of the reply can no longer be framed. When
    /// disabled, it is logged and only its two opcode bytes are skipped, as in libsqli's
    /// default; a payload behind it is then misread as further messages.
    pub fn set_strict_protocol(&mut self, enabled: bool) {
        self.strict_protocol = enabled;
    }

    /// Lazily starts a transaction (`SQ_BEGIN`) before a data-access statement when
    /// `autocommit` is disabled and no transaction is active, mirroring `libsqli`'s
    /// `sqli_autobegin`. `statement_type` is the Informix DESCRIBE statement type from the
    /// PREPARE reply: session settings (`SET ...`), DDL and transaction statements never
    /// open a transaction.
    async fn autobegin_if_needed(&mut self, statement_type: u16) -> Result<()> {
        if self.autocommit || self.in_transaction || !starts_implicit_transaction(statement_type) {
            return Ok(());
        }
        self.begin().await
    }

    /// Follows a successfully executed `BEGIN WORK` / `COMMIT WORK` / `ROLLBACK WORK` sent as
    /// SQL text, so [`in_transaction`](Self::in_transaction) stays accurate (libsqli
    /// `sqli_track_transaction_statement`).
    fn track_transaction_statement(&mut self, statement_type: u16) {
        match statement_type {
            STMT_BEGIN_WORK => {
                self.in_transaction = true;
                self.state = ConnectionState::InTransaction;
            }
            STMT_COMMIT_WORK | STMT_ROLLBACK_WORK => self.end_transaction(statement_type),
            _ => {}
        }
    }

    /// Prepares `sql` and opens a transaction first if the statement type needs one,
    /// releasing the statement again if that fails.
    async fn prepare_with_autobegin(&mut self, sql: &str) -> Result<PreparedStatement> {
        let stmt = self.prepare(sql).await?;
        if let Err(err) = self.autobegin_if_needed(stmt.statement_type()).await {
            // Best-effort release; the autobegin failure is the error worth reporting.
            let _ = self.close_statement(stmt.id()).await;
            return Err(err);
        }
        Ok(stmt)
    }

    /// Returns `true` if this connection has been permanently discarded after a cancellation
    /// attempt via [`execute_stmt_cancelable`](Self::execute_stmt_cancelable). Matches
    /// `libsqli`'s `SQLI_CONN_DISCARDED` lifecycle bit.
    pub fn is_discarded(&self) -> bool {
        self.lifecycle.load(Ordering::SeqCst) & LC_DISCARDED != 0
    }

    fn ensure_not_discarded(&self) -> Result<()> {
        if self.is_discarded() {
            return Err(Error::InvalidState(
                "connection was discarded (after a cancellation attempt, a dropped cancelable \
                 call, or a protocol desynchronization) and can no longer be used"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Entry check of every operation: the connection must not be discarded, no fetch may
    /// have been interrupted mid-reply, and statements of dropped streams and cursors are
    /// closed/released first.
    async fn begin_op(&mut self) -> Result<()> {
        self.ensure_not_discarded()?;
        self.ensure_no_interrupted_fetch()?;
        self.release_abandoned_statements().await
    }

    /// Discards the connection if a fetch future was dropped before its reply was read.
    fn ensure_no_interrupted_fetch(&mut self) -> Result<()> {
        if self.fetch_in_flight {
            self.abandoned_statements.clear();
            self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
            return Err(Error::InvalidState(
                "a cursor fetch was interrupted before its reply was read; the connection \
                 was discarded"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Records the statement of a row stream or scroll cursor dropped before its end, for
    /// [`release_abandoned_statements`](Self::release_abandoned_statements). `release`
    /// also releases the statement; otherwise only its cursor is closed.
    pub(crate) fn abandon_statement(&mut self, stmt_id: u16, release: bool) {
        self.abandoned_statements.push((stmt_id, release));
    }

    /// Closes the cursors and releases the statements of dropped streams and cursors. A
    /// server rejection (for example a cursor a commit already closed) is logged and
    /// ignored; transport and protocol errors end the operation.
    async fn release_abandoned_statements(&mut self) -> Result<()> {
        for (stmt_id, release) in std::mem::take(&mut self.abandoned_statements) {
            self.open_cursors.remove(&stmt_id);
            let mut opcodes = vec![Opcode::Close];
            if release {
                self.scroll_statements.remove(&stmt_id);
                opcodes.push(Opcode::Release);
            }
            for opcode in opcodes {
                match self.send_stmt_control(stmt_id, opcode).await {
                    Ok(()) => {}
                    Err(err @ Error::Server { .. }) => {
                        debug!("{opcode:?} of abandoned statement {stmt_id} rejected: {err}");
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(())
    }

    /// Marks a cursor fetch as started; fails (and discards) if an earlier one was dropped
    /// mid-reply.
    fn start_fetch(&mut self) -> Result<()> {
        self.ensure_not_discarded()?;
        self.ensure_no_interrupted_fetch()?;
        self.fetch_in_flight = true;
        Ok(())
    }

    /// Returns the current connection state.
    pub fn state(&self) -> ConnectionState {
        self.state
    }

    /// Returns a reference to the parameters used to establish this connection.
    pub fn params(&self) -> &ConnectParams {
        &self.params
    }

    /// Returns a mutable reference to the parameters used for this connection.
    pub fn params_mut(&mut self) -> &mut ConnectParams {
        &mut self.params
    }

    /// Sets the currently active database name in the connection parameters.
    pub fn set_current_database(&mut self, db: String) {
        self.params.database = Some(db);
    }

    /// Ends the session gracefully: sends `SQ_EXIT`, reads the server's reply (skipping
    /// `SQ_XACTSTAT` notices) for at most [`CLOSE_FAREWELL_TIMEOUT`], then shuts the socket
    /// down, which sends TLS `close_notify` on encrypted connections. The server rolls back
    /// a transaction that is still open.
    ///
    /// libsqli's `sqli_close` sends `SQ_DBCLOSE SQ_EXIT`; with a transaction open, Informix
    /// 14.10 does not answer that at all, so only `SQ_EXIT` is sent, which the server
    /// answers with `SQ_EXIT` in either case.
    ///
    /// A discarded or broken connection skips the farewell and is only shut down. Problems
    /// during the farewell are logged, since the server may drop the connection right after
    /// `SQ_EXIT`.
    ///
    /// # Errors
    /// Returns an I/O error if shutting the socket down fails.
    pub async fn close(mut self) -> Result<()> {
        if self.is_alive() {
            let farewell = (Opcode::Exit as u16).to_be_bytes();
            let exchange = async {
                self.stream.write_all(&farewell).await?;
                self.stream.flush().await?;
                loop {
                    let op = self.stream.read_u16().await?;
                    if op == Opcode::Xactstat as u16 {
                        self.stream.drain(6).await?;
                        continue;
                    }
                    return Ok::<u16, Error>(op);
                }
            };
            match tokio::time::timeout(CLOSE_FAREWELL_TIMEOUT, exchange).await {
                Ok(Ok(op)) => debug!("close: server ended the session with opcode {op}"),
                Ok(Err(err)) => debug!("close: farewell failed: {err}"),
                Err(_) => debug!("close: no farewell from the server in time"),
            }
        }
        self.stream.shutdown().await
    }

    /// Checks that the server still answers on this connection with one PREPARE round trip.
    ///
    /// Any reply proves the session alive and in step, including a server error: the probe
    /// fails with -349 before a database is selected and with -206 in an ANSI database where
    /// `systables` needs its owner. Nothing is executed and no transaction is started.
    ///
    /// # Errors
    /// Returns [`Error::InvalidState`] for a discarded connection and any I/O or protocol
    /// error of the round trip.
    pub async fn ping(&mut self) -> Result<()> {
        self.begin_op().await?;
        match self.prepare("SELECT FIRST 1 1 FROM systables").await {
            Ok(stmt) => self.close_statement(stmt.id()).await,
            Err(Error::Server { sqlcode, .. }) => {
                debug!("ping: server answered with SQLCODE {sqlcode}; connection is alive");
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// Returns `true` if the connection is usable: it is [`ConnectionState::Ready`] or
    /// [`ConnectionState::InTransaction`] (an open transaction does not make a connection
    /// unusable, as in libsqli where it stays `READY`), has not been permanently discarded
    /// after a cancellation or protocol error, and no I/O operation on it has timed out.
    pub fn is_alive(&self) -> bool {
        matches!(
            self.state,
            ConnectionState::Ready | ConnectionState::InTransaction
        ) && !self.is_discarded()
            && !self.stream.is_poisoned()
    }

    async fn read_str(&mut self) -> Result<String> {
        let len = self.stream.read_u16().await? as usize;
        if len == 0 {
            return Ok(String::new());
        }
        let bytes = self.stream.read_bytes(len).await?;
        if !len.is_multiple_of(2) {
            self.stream.drain(1).await?;
        }
        Ok(self.server_text(&bytes))
    }

    /// Decodes server text (column, type and owner names, error message arguments) from the
    /// database codeset. Bytes that are not valid there fall back to lossy UTF-8 rather than
    /// an error, so a reply is never left half read.
    fn server_text(&self, bytes: &[u8]) -> String {
        match crate::types::charset::decode_wire_string(bytes, Some(&self.params.db_locale)) {
            Ok(text) => text.into_owned(),
            Err(err) => {
                debug!("server text is not valid in DB_LOCALE ({err}); decoding it lossily");
                String::from_utf8_lossy(bytes).into_owned()
            }
        }
    }

    /// Returns the effective fetch buffer size clamped to `[MIN_FETCH_BUF_SIZE, max]`
    /// according to negotiated server capabilities (`remove_64k_limit`).
    fn effective_fetch_buf_size(&self) -> u32 {
        let configured = self.params.fetch_buf_size.max(MIN_FETCH_BUF_SIZE);
        if self.capabilities.remove_64k_limit {
            configured
        } else {
            configured.min(LEGACY_MAX_FETCH_BUF_SIZE)
        }
    }

    async fn handle_cost(&mut self) -> Result<QueryCost> {
        // SQ_COST always carries two 32-bit big-endian integers (estimated_rows, cost).
        // Never peek-guess message boundaries from their numeric bytes (mirrors libsqli 7d4909c).
        let estimated_rows = self.stream.read_u32().await?;
        let cost = self.stream.read_u32().await?;
        Ok(QueryCost {
            estimated_rows,
            cost,
        })
    }

    async fn drain_info(&mut self) -> Result<()> {
        loop {
            let item_type = self.stream.read_u16().await?;
            if item_type == 0 {
                break;
            }
            let data_len = self.stream.read_u16().await? as usize;
            let pad = usize::from(!data_len.is_multiple_of(2));
            self.stream.drain(data_len + pad).await?;
        }
        Ok(())
    }

    /// Parses a received `SQ_ERR` (opcode 13) payload (already past the opcode itself) into
    /// an [`Error::Server`], matching the sqlcode-dependent trailing-field layouts `libsqli`'s
    /// dispatcher handles (`-619`, `-368`, `0`/`-937`/`100`, and the default case), and drains
    /// the immediately-following `SQ_EOT` if already buffered. Shared by [`dispatch_turn`]'s
    /// own SQ_ERR case and [`fetchblob_materialize`](Self::fetchblob_materialize)'s response
    /// loop, which can also receive a server error mid-materialization.
    async fn read_sq_err(&mut self) -> Result<Error> {
        Ok(self.read_sq_err_and_eot().await?.0)
    }

    /// Reads an `SQ_ERR` payload and, like libsqli's `sqli_receive_error`, consumes the
    /// `SQ_EOT` that normally closes an error turn if it arrives within
    /// [`SQ_ERR_EOT_WAIT_MS`]. Returns the error and whether that `SQ_EOT` was consumed.
    async fn read_sq_err_and_eot(&mut self) -> Result<(Error, bool)> {
        let sqlcode = self.stream.read_u16().await?.cast_signed();
        let isamcode = self.stream.read_u16().await?.cast_signed();
        let remove64k = self.capabilities.remove_64k_limit;
        let (sqlstate, message) = if sqlcode == -619 {
            self.stream.drain(if remove64k { 6 } else { 4 }).await?;
            let msg = self.read_str().await?;
            ("".to_string(), msg)
        } else if sqlcode == -368 {
            ("".to_string(), "".to_string())
        } else if sqlcode == -937 {
            // User-defined routine error, as captured from Informix 14.10: statement offset,
            // routine name, SQLSTATE (5 bytes + 1 pad), message. libsqli reads only the last
            // two and then waits for a phantom message length.
            self.stream.drain(if remove64k { 4 } else { 2 }).await?;
            let routine = self.read_str().await?;
            let mut st = [0u8; 5];
            self.stream.read_exact(&mut st).await?;
            self.stream.drain(1).await?;
            let msg = self.read_str().await?;
            let msg = if routine.is_empty() {
                msg
            } else {
                format!("{routine}: {msg}")
            };
            (String::from_utf8_lossy(&st).to_string(), msg)
        } else if sqlcode == 0 || sqlcode == 100 {
            let mut st = [0u8; 5];
            self.stream.read_exact(&mut st).await?;
            let msg = self.read_str().await?;
            (String::from_utf8_lossy(&st).to_string(), msg)
        } else {
            self.stream.drain(if remove64k { 4 } else { 2 }).await?;
            let msg = self.read_str().await?;
            ("".to_string(), msg)
        };

        let saw_eot = self.stream.peek_u16(SQ_ERR_EOT_WAIT_MS).await? == Some(Opcode::Eot as u16);
        if saw_eot {
            let _ = self.stream.read_u16().await?;
        }

        let err = Error::Server {
            sqlcode: i32::from(sqlcode),
            isamcode: i32::from(isamcode),
            sqlstate,
            message,
        };
        Ok((err, saw_eot))
    }

    /// Materializes a legacy `BYTE`/`TEXT` column's actual bytes via a dedicated
    /// `SQ_FETCHBLOB` round-trip, given the raw 56-byte locator descriptor already present
    /// in the fetched row's tuple data. Matches `libsqli`'s `sqli_fetchblob_materialize`:
    /// sends `SQ_ID` + `SQ_FETCHBLOB`(38) + the locator bytes (padded if odd) + `SQ_EOT`, then
    /// reads a response made of `SQ_COST`/`SQ_INFO` (ignored), `SQ_BLOB`(39) chunks and/or
    /// `SQ_LODATA`(97) chunk groups (both accumulated), and a trailing `SQ_DONE` -- looping
    /// until `SQ_EOT` ends the exchange. Must be called with the statement/cursor this
    /// locator came from still open, and before any other message is sent on the connection.
    async fn fetchblob_materialize(&mut self, stmt_id: u16, locator: &[u8]) -> Result<Vec<u8>> {
        let mut req = BytesMut::with_capacity(8 + locator.len() + 1);
        req.put_u16(Opcode::Id as u16);
        req.put_u16(stmt_id);
        req.put_u16(Opcode::Fetchblob as u16);
        req.put_slice(locator);
        if !locator.len().is_multiple_of(2) {
            req.put_u8(0);
        }
        req.put_u16(Opcode::Eot as u16);
        self.stream.write_all(&req).await?;
        self.stream.flush().await?;

        let mut accum: Vec<u8> = Vec::new();
        loop {
            let opcode = self.stream.read_u16().await?;
            match opcode {
                x if x == Opcode::Cost as u16 => {
                    let _ = self.handle_cost().await?;
                }
                x if x == Opcode::Info as u16 => self.drain_info().await?,
                x if x == Opcode::Blob as u16 => {
                    let chunk_len = self.stream.read_u16().await? as usize;
                    let chunk = self.stream.read_bytes(chunk_len).await?;
                    accum.extend_from_slice(&chunk);
                    if !chunk_len.is_multiple_of(2) {
                        self.stream.drain(1).await?;
                    }
                }
                97 => {
                    // SQ_LODATA: op_type(2, ignored) + file_size(4, BE i32) + chunked data
                    let _op_type = self.stream.read_u16().await?;
                    let file_size = self.stream.read_u32().await?.cast_signed();
                    let mut remaining = usize::try_from(file_size)
                        .map_err(|_| Error::Protocol("SQ_LODATA negative file size".into()))?;
                    while remaining > 0 {
                        let chunk_len = self.stream.read_u16().await? as usize;
                        if chunk_len > remaining {
                            return Err(Error::Protocol("SQ_LODATA chunk exceeds file size".into()));
                        }
                        let chunk = self.stream.read_bytes(chunk_len).await?;
                        accum.extend_from_slice(&chunk);
                        if !chunk_len.is_multiple_of(2) {
                            self.stream.drain(1).await?;
                        }
                        remaining -= chunk_len;
                    }
                }
                x if x == Opcode::Done as u16 => {
                    self.stream.drain(22).await?;
                }
                x if x == Opcode::Eot as u16 => break,
                x if x == Opcode::Err as u16 => return Err(self.read_sq_err().await?),
                other => {
                    return Err(Error::Protocol(format!(
                        "fetchblob_materialize: unexpected opcode {other}"
                    )));
                }
            }
        }

        Ok(accum)
    }

    /// Materializes every non-NULL legacy `BYTE`/`TEXT` column across `rows`, replacing each
    /// one's effective value (via [`Row::set_materialized_lob`]) with the real data fetched
    /// through [`fetchblob_materialize`](Self::fetchblob_materialize). A no-op when `columns`
    /// has no `BYTE`/`TEXT` entries, so ordinary result sets pay no extra round-trips. Must be
    /// called with `stmt_id`'s cursor/statement still open -- callers should materialize
    /// before closing a statement whose result set contained legacy LOB columns.
    async fn materialize_lob_columns(&mut self, stmt_id: u16, rows: &mut [Row]) -> Result<()> {
        let lob_indices: Vec<usize> = rows
            .first()
            .map(|r| {
                (0..r.column_count())
                    .filter(|&i| matches!(r.column(i).map(|c| c.col_type), Some(ColumnType::Byte) | Some(ColumnType::Text)))
                    .collect()
            })
            .unwrap_or_default();

        if lob_indices.is_empty() {
            return Ok(());
        }

        for row in rows.iter_mut() {
            for &idx in &lob_indices {
                let locator = match row.get_raw_column(idx)? {
                    Some(bytes) => bytes.to_vec(),
                    None => continue, // NULL -- nothing to materialize
                };
                let data = self.fetchblob_materialize(stmt_id, &locator).await?;
                row.set_materialized_lob(idx, data);
            }
        }
        Ok(())
    }

    async fn read_describe_payload(&mut self) -> Result<(u16, u16, u16, Vec<ColumnInfo>)> {
        let statement_type = self.stream.read_u16().await?;
        let statement_id = self.stream.read_u16().await?;
        let _cost_raw = self.stream.read_u32().await?;
        let tuple_size = self.stream.read_u16().await?;
        let field_count = usize::from(self.stream.read_u16().await?);

        let names_length = if self.capabilities.extended_describe {
            server_length(
                self.stream.read_u32().await?,
                MAX_DESCRIBE_NAMES_BYTES,
                "DESCRIBE names",
            )?
        } else {
            usize::from(self.stream.read_u16().await?)
        };

        let mut fields_meta = Vec::with_capacity(field_count);
        for _ in 0..field_count {
            let field_idx = i32::from_be_bytes(self.stream.read_u32().await?.to_be_bytes());
            let tuple_offset = self.stream.read_u32().await?;
            let type_raw = self.stream.read_u16().await?;

            let (encoded_len, extended_type, type_owner, type_name) =
                if !self.capabilities.extended_describe {
                    let len = u32::from(self.stream.read_u16().await?);
                    (len, None, None, None)
                } else {
                    let extended_info = self.stream.read_u32().await?;
                    let o_len = usize::from(self.stream.read_u16().await?);
                    let t_owner = if o_len > 0 {
                        let bytes = self.stream.read_bytes(o_len).await?;
                        Some(self.server_text(&bytes))
                    } else {
                        None
                    };
                    if o_len % 2 != 0 {
                        self.stream.drain(1).await?;
                    }
                    let n_len = usize::from(self.stream.read_u16().await?);
                    let t_name = if n_len > 0 {
                        let bytes = self.stream.read_bytes(n_len).await?;
                        Some(self.server_text(&bytes))
                    } else {
                        None
                    };
                    if n_len % 2 != 0 {
                        self.stream.drain(1).await?;
                    }
                    let _reference = self.stream.read_u16().await?;
                    let _alignment = self.stream.read_u16().await?;
                    let _source_type = self.stream.read_u32().await?;
                    let len = self.stream.read_u32().await?;
                    (len, Some(extended_info), t_owner, t_name)
                };

            fields_meta.push((
                field_idx,
                tuple_offset,
                type_raw,
                encoded_len,
                extended_type,
                type_owner,
                type_name,
            ));
        }

        let names_buf = if names_length > 0 {
            self.stream.read_bytes(names_length).await?
        } else {
            BytesMut::new()
        };
        if names_length % 2 != 0 {
            self.stream.drain(1).await?;
        }

        let mut columns = Vec::with_capacity(field_count);
        let mut name_offset = 0;
        for (field_idx, tuple_offset, type_raw, encoded_len, extended_type, type_owner, type_name) in
            fields_meta
        {
            let rest = names_buf.get(name_offset..).unwrap_or_default();
            let col_name = if !rest.is_empty() {
                // Every name is NUL-terminated; libsqli rejects a table without the NUL.
                let name = rest
                    .split(|&b| b == 0)
                    .next()
                    .filter(|name| name.len() < rest.len())
                    .ok_or_else(|| {
                        Error::Protocol("DESCRIBE column name is not NUL-terminated".into())
                    })?;
                let n = self.server_text(name);
                name_offset += name.len() + 1;
                n
            } else {
                format!("col_{field_idx}")
            };

            let col_type = match extended_type {
                Some(10) => ColumnType::Blob,
                Some(11) => ColumnType::Clob,
                Some(1) => ColumnType::LVarChar,
                Some(5) => ColumnType::Bool,
                _ => ColumnType::from_raw(type_raw).unwrap_or(ColumnType::Unknown),
            };

            let mut col_info = ColumnInfo::new(
                col_name,
                col_type,
                type_raw,
                encoded_len,
                tuple_offset,
                field_idx,
            );
            if let Some(owner) = type_owner {
                col_info = col_info.with_type_owner(owner);
            }
            if let Some(tn) = type_name {
                col_info = col_info.with_type_name(tn);
            }
            columns.push(col_info);
        }

        Ok((statement_type, statement_id, tuple_size, columns))
    }

    async fn read_input_describe_payload(&mut self) -> Result<DescriptorSnapshot> {
        let count = self.stream.read_u16().await?;
        if count > u16::try_from(i16::MAX).unwrap_or(32_767) {
            return Err(Error::OutOfRange(format!(
                "SQ_IDESCRIBE field count {count} exceeds limit"
            )));
        }
        let mut flags: u16 = 0;
        if count != 0 && self.capabilities.named_parameters {
            flags = self.stream.read_u16().await?;
            if (flags & 1) != 0 {
                let _argument_count = self.stream.read_u16().await?;
            }
        }

        let field_count = usize::from(count);
        let mut columns = Vec::with_capacity(field_count);
        for idx in 0..field_count {
            let name = if (flags & 1) != 0 {
                let mut arg_flags = [0u8; 1];
                self.stream.read_exact(&mut arg_flags).await?;
                self.read_str().await?
            } else {
                String::new()
            };
            let type_raw = self.stream.read_u16().await?;
            let extended_info = self.stream.read_u32().await?;
            let o_len = usize::from(self.stream.read_u16().await?);
            let type_owner = if o_len > 0 {
                let bytes = self.stream.read_bytes(o_len).await?;
                Some(self.server_text(&bytes))
            } else {
                None
            };
            if o_len % 2 != 0 {
                self.stream.drain(1).await?;
            }
            let n_len = usize::from(self.stream.read_u16().await?);
            let type_name = if n_len > 0 {
                let bytes = self.stream.read_bytes(n_len).await?;
                Some(self.server_text(&bytes))
            } else {
                None
            };
            if n_len % 2 != 0 {
                self.stream.drain(1).await?;
            }
            let _reference = self.stream.read_u16().await?;
            let _alignment = self.stream.read_u16().await?;
            let _source_type = self.stream.read_u32().await?;
            let encoded_len = self.stream.read_u32().await?;

            let col_type = match extended_info {
                10 => ColumnType::Blob,
                11 => ColumnType::Clob,
                1 => ColumnType::LVarChar,
                5 => ColumnType::Bool,
                _ => ColumnType::from_raw(type_raw).unwrap_or(ColumnType::Unknown),
            };
            let field_idx = i32::try_from(idx + 1).unwrap_or(i32::MAX);
            let mut col_info =
                ColumnInfo::new(name, col_type, type_raw, encoded_len, 0, field_idx);
            if let Some(owner) = type_owner {
                col_info = col_info.with_type_owner(owner);
            }
            if let Some(tn) = type_name {
                col_info = col_info.with_type_name(tn);
            }
            columns.push(col_info);
        }

        Ok(DescriptorSnapshot::from_columns(&columns, 0, true))
    }

    pub async fn drain_pending_turns(&mut self) -> Result<()> {
        self.ensure_not_discarded()?;
        for _ in 0..8 {
            // Non-blocking poll (0ms): inspect only already-available optional response groups
            // without stalling before PREPARE/fastpath calls (mirrors libsqli e949a81).
            if let Some(_next) = self.stream.peek_u16(0).await? {
                self.dispatch_turn(TurnResult::default()).await?;
            } else {
                break;
            }
        }
        Ok(())
    }

    /// Central dispatch loop for an Informix SQLI message turn.
    pub async fn dispatch_turn(&mut self, mut turn: TurnResult) -> Result<TurnResult> {
        let mut eof = false;
        let start_rows = turn.rows.len();
        // A server error whose closing SQ_EOT has not been read yet; reported once the turn
        // reached its SQ_EOT so the stream stays in step (libsqli require_eot handling).
        let mut pending_error: Option<Error> = None;

        while !eof {
            let opcode = self.stream.read_u16().await?;
            trace!("dispatch read opcode: {opcode}");

            match opcode {
                0 => {
                    // SQ_DBOPEN_FLAGS
                    let _flags = self.stream.read_u16().await?;
                }
                1 => {
                    // SQ_COMMAND
                    if let Some(next) = self.stream.peek_u16(10).await? {
                        if !is_likely_opcode(next) {
                            let _payload = self.stream.read_u32().await?;
                        }
                    } else {
                        let _payload = self.stream.read_u32().await?;
                    }
                }
                2 => {
                    // SQ_PREPARE ack
                }
                6 => {
                    // SQ_OPEN ack
                }
                8 => {
                    // SQ_DESCRIBE
                    let (stmt_type, stmt_id, tuple_size, columns) =
                        self.read_describe_payload().await?;
                    turn.saw_describe = true;
                    turn.statement_type = stmt_type;
                    turn.statement_id = stmt_id;
                    turn.tuple_size = tuple_size;
                    turn.columns = columns;
                }
                10 | 11 => {
                    // SQ_CLOSE, SQ_RELEASE
                }
                12 => {
                    // SQ_EOT
                    turn.saw_eot = true;
                    if turn.require_eot {
                        eof = true;
                    } else if self.stream.peek_u16(self.eot_wait_ms).await?.is_some() {
                        // More data of this turn arrived within the grace period.
                    } else if turn.may_end_at_idle_eot(start_rows) {
                        eof = true;
                    } else {
                        trace!("idle SQ_EOT before required turn content; continuing to read");
                    }
                }
                13 => {
                    // SQ_ERR
                    let (err, saw_eot) = self.read_sq_err_and_eot().await?;
                    if saw_eot || !turn.require_eot {
                        return Err(err);
                    }
                    pending_error = Some(err);
                }
                14 => {
                    // SQ_TUPLE
                    let _warn = self.stream.read_u16().await?;
                    let tuple_size =
                        server_length(self.stream.read_u32().await?, MAX_TUPLE_BYTES, "SQ_TUPLE")?;
                    let tuple_bytes = self.stream.read_bytes(tuple_size).await?;
                    if tuple_size % 2 != 0 {
                        self.stream.drain(1).await?;
                    }
                    let mut row = Row::with_locale(
                        tuple_bytes.to_vec(),
                        turn.columns.clone(),
                        Some(self.params.db_locale.clone()),
                    );
                    row.set_trim_trailing_spaces(self.trim_trailing_spaces);
                    turn.rows.push(row);
                }
                15 => {
                    // SQ_DONE
                    turn.warnings = self.stream.read_u16().await?;
                    if self.capabilities.long_row_id {
                        let mut b8 = [0u8; 8];
                        self.stream.read_exact(&mut b8).await?;
                        turn.rows_affected = i64::from_be_bytes(b8);
                        self.stream.read_exact(&mut b8).await?;
                        turn.row_id = i64::from_be_bytes(b8);
                    } else {
                        let mut b4 = [0u8; 4];
                        self.stream.read_exact(&mut b4).await?;
                        turn.rows_affected = i64::from(i32::from_be_bytes(b4));
                        self.stream.read_exact(&mut b4).await?;
                        turn.row_id = i64::from(i32::from_be_bytes(b4));
                    }
                    let errd1 = self.stream.read_u32().await?;
                    if errd1 != 0 && turn.rows_affected > 0 {
                        turn.generated_serial = Some(i64::from(errd1.cast_signed()));
                    }

                    // Adaptive tail peek for errd2, errd3
                    if let Some(next) = self.stream.peek_u16(10).await?
                        && !is_likely_opcode(next)
                        && next != 0
                    {
                        let _errd2 = self.stream.read_u32().await?;
                        let _errd3 = self.stream.read_u32().await?;
                    }

                    // Drain trailing SQ_COST, SQ_INFO, SQ_DBOPEN_FLAGS, SQ_EOT if already buffered
                    while let Some(next) = self.stream.peek_u16(0).await? {
                        match next {
                            55 => {
                                self.stream.read_u16().await?;
                                turn.cost = Some(self.handle_cost().await?);
                            }
                            81 => {
                                self.stream.read_u16().await?;
                                self.drain_info().await?;
                            }
                            0 => {
                                self.stream.read_u16().await?;
                                let _ = self.stream.read_u16().await?;
                            }
                            12 => {
                                self.stream.read_u16().await?;
                                turn.saw_eot = true;
                                break;
                            }
                            _ => break,
                        }
                    }

                    turn.saw_done = true;
                    if !turn.require_eot || turn.saw_eot {
                        eof = true;
                    }
                }
                18 => {
                    // SQ_PUTERROR: 4-byte BE rows inserted count followed by standard SQ_ERR payload.
                    let inserted = self.stream.read_u32().await?;
                    turn.rows_affected = i64::from(inserted);
                    turn.saw_insert_error = true;
                    let (err, saw_eot) = self.read_sq_err_and_eot().await?;
                    if turn.capture_put_error {
                        turn.put_error = Some(err);
                        // Only claim the turn's SQ_EOT if it was actually read; otherwise
                        // keep reading until it arrives.
                        turn.saw_eot = saw_eot;
                        if saw_eot || !turn.require_eot {
                            eof = true;
                        }
                    } else if saw_eot || !turn.require_eot {
                        return Err(err);
                    } else {
                        pending_error = Some(err);
                    }
                }
                25 => {
                    // SQ_TUPID
                    let _tupid = self.stream.read_u32().await?;
                }
                36 => {
                    // SQ_DBOPEN echo
                    let name_len = self.stream.read_u16().await? as usize;
                    self.stream.drain(name_len + 2).await?;
                    let _eot = self.stream.read_u16().await?;
                }
                37 => {
                    // SQ_DBCLOSE
                }
                55 => {
                    // SQ_COST
                    turn.cost = Some(self.handle_cost().await?);
                }
                56 => {
                    // SQ_EXIT: the server ends the session. libsqli reports this as
                    // SQLI_IO_ERROR (a lost connection), not as a protocol violation.
                    return Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "server ended the session (SQ_EXIT)",
                    )));
                }
                81 => {
                    // SQ_INFO
                    self.drain_info().await?;
                }
                94 => {
                    // SQ_INSERTDONE: the SERIAL8 value (10 bytes, Informix INT8 layout),
                    // then the BIGSERIAL value (8-byte BE i64), as the Informix client's
                    // _sqg_insertdone reads it. 14.10 always sends both; the field of the
                    // other serial type is 0. Either overrides the 32-bit SERIAL value
                    // from DONE's errd1.
                    let mut serial8 = [0u8; 10];
                    self.stream.read_exact(&mut serial8).await?;
                    let mut bigserial = [0u8; 8];
                    self.stream.read_exact(&mut bigserial).await?;
                    let bigserial = i64::from_be_bytes(bigserial);
                    if let Some(generated) = insertdone_generated_key(&serial8, bigserial) {
                        turn.generated_serial = Some(generated);
                    }
                }
                99 => self.read_xactstat().await?,
                125 => {
                    // SQ_IDESCRIBE (server input parameter descriptor)
                    turn.input_descriptor = Some(self.read_input_describe_payload().await?);
                }
                135 => {
                    // SQ_SGKDESCRIBE (server generated keys descriptor)
                    let (_stmt_type, _stmt_id, _tuple_size, cols) =
                        self.read_describe_payload().await?;
                    turn.generated_keys_columns = Some(cols);
                    turn.generated_keys_rows.clear();
                }
                136 => {
                    // SQ_SGKTUPLE (server generated keys tuple)
                    let Some(cols) = turn.generated_keys_columns.as_ref() else {
                        return Err(Error::Protocol(
                            "received SQ_SGKTUPLE before SQ_SGKDESCRIBE".into(),
                        ));
                    };
                    let _warn = self.stream.read_u16().await?;
                    let tuple_size = server_length(
                        self.stream.read_u32().await?,
                        MAX_TUPLE_BYTES,
                        "SQ_SGKTUPLE",
                    )?;
                    let tuple_bytes = self.stream.read_bytes(tuple_size).await?;
                    if tuple_size % 2 != 0 {
                        self.stream.drain(1).await?;
                    }
                    let mut row = Row::with_locale(
                        tuple_bytes.to_vec(),
                        cols.clone(),
                        Some(self.params.db_locale.clone()),
                    );
                    row.set_trim_trailing_spaces(self.trim_trailing_spaces);
                    turn.generated_keys_rows.push(row);
                }
                SQ_REASSOC => {
                    debug!("dispatch: SQ_REASSOC ignored");
                }
                other => {
                    // The payload length of an unknown opcode is unknown, so in strict mode
                    // (the default) the stream position is lost and the connection goes.
                    // Permissive mode skips the opcode alone, as libsqli's default.
                    if self.strict_protocol {
                        self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
                        return Err(Error::Protocol(format!(
                            "unhandled opcode {other} (0x{other:04x}); connection discarded"
                        )));
                    }
                    warn!("dispatch: unknown opcode {other} (0x{other:04x}) ignored");
                }
            }
        }

        if let Some(err) = pending_error {
            return Err(err);
        }
        Ok(turn)
    }

    /// Prepares an SQL statement on the server.
    ///
    /// Sends `SQ_PREPARE` along with parameter placeholder count, query string,
    /// `SQ_NDESCRIBE`, and `SQ_WANTDONE`. The returned [`PreparedStatement`] contains
    /// metadata about the statement (ID, parameter count, and output column descriptors).
    ///
    /// # Errors
    /// Returns [`Error::Server`] if syntax error, missing table, or permission denied occurs.
    pub async fn prepare(&mut self, sql: &str) -> Result<PreparedStatement> {
        self.begin_op().await?;
        self.prepare_internal(sql, false).await
    }

    /// Prepares an SQL statement and requests all server-generated key columns
    /// (`SQ_SGKPREPARE` mode 1, mirroring `libsqli`'s `sqli_prepare_generated_keys`).
    ///
    /// When the prepared statement is executed via [`execute_stmt`](Self::execute_stmt),
    /// any generated keys returned by the server (`SQ_SGKDESCRIBE`/`SQ_SGKTUPLE`) are
    /// attached to [`ExecuteResult::generated_keys`].
    ///
    /// # Errors
    /// Returns [`Error::Server`] or [`Error::Protocol`] if preparation fails.
    pub async fn prepare_generated_keys(&mut self, sql: &str) -> Result<PreparedStatement> {
        self.begin_op().await?;
        self.prepare_internal(sql, true).await
    }

    async fn prepare_internal(
        &mut self,
        sql: &str,
        request_generated_keys: bool,
    ) -> Result<PreparedStatement> {
        self.begin_op().await?;
        self.drain_pending_turns().await?;

        let qmarks = crate::statement::sql_lexer::count_sql_placeholders(sql)?;
        let sql_bytes =
            crate::types::charset::encode_string_to_db(sql, Some(&self.params.db_locale))?;

        let mut pkt = BytesMut::with_capacity(20 + sql_bytes.len());
        pkt.put_u16(Opcode::Prepare as u16); // 2
        pkt.put_u16(qmarks);

        if self.capabilities.remove_64k_limit {
            let len32 = u32::try_from(sql_bytes.len())
                .map_err(|_| Error::OutOfRange("SQL statement exceeds 4 GiB wire limit".into()))?;
            pkt.put_u32(len32);
        } else {
            let len16 = u16::try_from(sql_bytes.len()).map_err(|_| {
                Error::OutOfRange("SQL statement exceeds 64 KiB wire limit".into())
            })?;
            pkt.put_u16(len16);
        }
        pkt.put_slice(&sql_bytes);
        if sql_bytes.len() % 2 != 0 {
            pkt.put_u8(0); // Pad
        }

        if request_generated_keys {
            // Mode 1 requests all server-generated columns (mirrors libsqli sqli_send_prepare_keys).
            pkt.put_u16(Opcode::SgkPrepare as u16); // 134
            pkt.put_u16(1);
        }

        // Chained tail: SQ_NDESCRIBE + SQ_WANTDONE + SQ_EOT
        pkt.put_u16(Opcode::Ndescribe as u16); // 22
        pkt.put_u16(Opcode::Wantdone as u16); // 49
        pkt.put_u16(Opcode::Eot as u16); // 12

        self.stream.write_all(&pkt).await?;
        self.stream.flush().await?;

        let initial_turn = TurnResult {
            require_eot: true,
            ..TurnResult::default()
        };
        let turn = self.dispatch_turn(initial_turn).await?;
        if !turn.saw_describe || !turn.saw_eot {
            self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
            return Err(Error::Protocol(
                "incomplete PREPARE response: expected DESCRIBE and EOT".into(),
            ));
        }

        Ok(PreparedStatement::new(
            turn.statement_id,
            turn.statement_type,
            usize::from(qmarks),
            turn.columns,
        )
        .with_tuple_size(turn.tuple_size)
        .with_cost(turn.cost)
        .with_read_only(is_read_only_sql(sql)))
    }

    /// Queries the server for input parameter metadata of a prepared statement via
    /// `SQ_CIDESCRIBE` (`DESCRIBE INPUT`, mirroring `libsqli`'s `sqli_stmt_describe_parameters`).
    ///
    /// Unlike [`PreparedStatement::param_types`], this works for both DML and `SELECT`
    /// statements containing `?` placeholders.
    ///
    /// # Errors
    /// - [`Error::InvalidState`] if the connection is not ready or was discarded.
    /// - [`Error::Protocol`] if the server did not return `SQ_IDESCRIBE` or `SQ_EOT`
    ///   (discarding the connection if the response was unsynchronized).
    pub async fn describe_parameters(
        &mut self,
        stmt: &PreparedStatement,
    ) -> Result<DescriptorSnapshot> {
        self.begin_op().await?;
        if !self.is_alive() {
            return Err(Error::InvalidState(
                "connection is not ready for parameter description".into(),
            ));
        }

        let mut req = BytesMut::with_capacity(10);
        req.put_u16(Opcode::Id as u16);
        req.put_u16(stmt.id());
        req.put_u16(Opcode::CiDescribe as u16); // 124
        req.put_u16(Opcode::Wantdone as u16); // 49
        req.put_u16(Opcode::Eot as u16); // 12

        if let Err(err) = self.stream.write_all(&req).await {
            self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
            return Err(err);
        }
        if let Err(err) = self.stream.flush().await {
            self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
            return Err(err);
        }

        let initial_turn = TurnResult {
            require_eot: true,
            ..TurnResult::default()
        };
        let turn = match self.dispatch_turn(initial_turn).await {
            Ok(t) => t,
            Err(err) => {
                // Only discard on non-server errors where the wire stream may be unsynchronized.
                if !matches!(err, Error::Server { .. }) {
                    self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
                }
                return Err(err);
            }
        };

        if !turn.saw_eot {
            self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
            return Err(Error::Protocol(
                "input parameter description did not reach EOT".into(),
            ));
        }

        turn.input_descriptor.ok_or_else(|| {
            Error::Protocol("server did not return input parameter metadata".into())
        })
    }

    /// Opens a buffered fixed-row `INSERT` cursor (`SQ_PUT`, opcode 17) mirroring `libsqli`'s
    /// `sqli_insert_cursor_open`.
    ///
    /// Supports positional `INTEGER`, `SMALLINT`, `CHAR`, and `NULL` parameters up to
    /// `buffer_bytes` (capped at [`crate::MAX_INSERT_BUFFER_BYTES`]).
    ///
    /// # Errors
    /// - [`Error::InvalidArgument`] / [`Error::OutOfRange`] if `buffer_bytes` is invalid.
    /// - [`Error::Unsupported`] if the statement is not a fixed-row `INSERT` with supported types.
    /// - [`Error::Protocol`] / [`Error::Io`] / [`Error::Server`] on server or wire errors.
    pub async fn open_insert_cursor<'a>(
        &'a mut self,
        sql: &str,
        buffer_bytes: usize,
    ) -> Result<InsertCursor<'a>> {
        self.begin_op().await?;
        let stmt = self.prepare(sql).await?;
        let row_size = match validate_insert_cursor_statement(&stmt, buffer_bytes) {
            Ok(sz) => sz,
            Err(err) => {
                // Best-effort release of the prepared statement handle before returning validation error.
                let _ = self.close_statement(stmt.id()).await;
                return Err(err);
            }
        };
        if let Err(err) = self.autobegin_if_needed(stmt.statement_type()).await {
            // Best-effort release; the autobegin failure is the error worth reporting.
            let _ = self.close_statement(stmt.id()).await;
            return Err(err);
        }

        let stmt_id = stmt.id();
        let curname = b"_ifxc000000000000";
        let cur_len = u16::try_from(curname.len())
            .map_err(|_| Error::OutOfRange("cursor name exceeds u16 wire limit".into()))?;
        let mut open_pkt = BytesMut::with_capacity(32);
        open_pkt.put_u16(Opcode::Id as u16);
        open_pkt.put_u16(stmt_id);
        open_pkt.put_u16(Opcode::Curname as u16);
        open_pkt.put_u16(cur_len);
        open_pkt.put_slice(curname);
        if !curname.len().is_multiple_of(2) {
            open_pkt.put_u8(0);
        }
        open_pkt.put_u16(Opcode::Open as u16);
        open_pkt.put_u16(Opcode::Eot as u16);

        if let Err(err) = self.stream.write_all(&open_pkt).await {
            self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
            return Err(err);
        }
        if let Err(err) = self.stream.flush().await {
            self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
            return Err(err);
        }

        let initial_turn = TurnResult {
            require_eot: true,
            ..TurnResult::default()
        };
        let turn = match self.dispatch_turn(initial_turn).await {
            Ok(t) => t,
            Err(err) => {
                if !matches!(err, Error::Server { .. }) {
                    self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
                } else {
                    // Best-effort release after server open failure.
                    let _ = self.close_statement(stmt_id).await;
                }
                return Err(err);
            }
        };

        if !turn.saw_eot {
            self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
            return Err(Error::Protocol(
                "insert cursor OPEN did not reach EOT".into(),
            ));
        }

        Ok(InsertCursor::new(self, stmt, buffer_bytes, row_size))
    }

    pub(crate) async fn flush_insert_cursor(
        &mut self,
        stmt_id: u16,
        row_size: usize,
        row_count: usize,
        payload: &[u8],
    ) -> Result<InsertFlushResult> {
        self.begin_op().await?;
        let size_u16 = u16::try_from(row_size)
            .map_err(|_| Error::OutOfRange("insert row_size exceeds u16".into()))?;
        let count_u16 = u16::try_from(row_count)
            .map_err(|_| Error::OutOfRange("insert row_count exceeds u16".into()))?;

        let mut pkt = BytesMut::with_capacity(16 + payload.len());
        pkt.put_u16(Opcode::Id as u16);
        pkt.put_u16(stmt_id);
        pkt.put_u16(Opcode::Put as u16); // 17
        if !self.capabilities.narrow_tuple {
            pkt.put_u16(0);
        }
        pkt.put_u16(size_u16);
        pkt.put_u16(count_u16);
        pkt.put_slice(payload);
        if !payload.len().is_multiple_of(2) {
            pkt.put_u8(0);
        }
        pkt.put_u16(Opcode::Eot as u16);

        if let Err(err) = self.stream.write_all(&pkt).await {
            self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
            return Err(err);
        }
        if let Err(err) = self.stream.flush().await {
            self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
            return Err(err);
        }

        let initial_turn = TurnResult {
            require_eot: true,
            capture_put_error: true,
            ..TurnResult::default()
        };
        let turn = match self.dispatch_turn(initial_turn).await {
            Ok(t) => t,
            Err(err) => {
                if !matches!(err, Error::Server { .. }) {
                    self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
                }
                return Err(err);
            }
        };

        let rows_known = turn.saw_done || turn.saw_insert_error;
        let rows_inserted = turn.rows_affected;
        let submitted_i64 = i64::try_from(row_count).unwrap_or(i64::MAX);
        if !turn.saw_eot || (rows_known && (rows_inserted < 0 || rows_inserted > submitted_i64)) {
            self.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
            return Err(Error::Protocol(
                "unsynchronized or invalid SQ_PUT flush response".into(),
            ));
        }
        if let Some(put_err) = turn.put_error {
            return Err(put_err);
        }
        if !rows_known {
            return Err(Error::Protocol(
                "SQ_PUT flush response omitted SQ_DONE row count".into(),
            ));
        }

        Ok(InsertFlushResult {
            submitted: row_count,
            rows_inserted,
            rows_known: true,
        })
    }

    /// Executes a non-query DDL or DML statement (INSERT, UPDATE, DELETE, CREATE, DROP, etc.)
    /// and returns the number of affected rows plus any generated `SERIAL` value.
    ///
    /// Automatically prepares the statement, executes it via `SQ_EXECUTE`, reads the
    /// resulting `SQ_DONE` message for rows affected, and frees the statement on the server.
    ///
    /// # Example
    /// ```no_run
    /// # use sqlicon_rs::Connection;
    /// # async fn run(conn: &mut Connection) -> Result<(), Box<dyn std::error::Error>> {
    /// let result = conn.execute("UPDATE customers SET status = 'ACTIVE' WHERE balance > 0").await?;
    /// println!("Updated {} rows", result.rows_affected);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn execute(&mut self, sql: &str) -> Result<ExecuteResult> {
        self.begin_op().await?;
        let stmt = self.prepare_with_autobegin(sql).await?;
        let stmt_id = stmt.id();

        let turn_res = match self.send_execute_group(&stmt, &[]).await {
            Ok(()) => self.receive_execute_result().await,
            Err(err) => Err(err),
        };
        match turn_res {
            Ok(mut turn) => {
                self.track_transaction_statement(stmt.statement_type());
                self.close_statement(stmt_id).await?;
                Ok(ExecuteResult {
                    rows_affected: turn.rows_affected,
                    generated_serial: turn.generated_serial,
                    generated_keys: turn.take_generated_keys(),
                })
            }
            Err(err) => {
                // Best-effort release of the server statement handle; the primary execution
                // error takes precedence if closing also fails.
                let _ = self.close_statement(stmt_id).await;
                Err(err)
            }
        }
    }

    /// Encodes `SQ_ID <id> SQ_BIND <count> <params>` without a terminating `SQ_EOT`.
    fn encode_bind(
        &self,
        stmt: &PreparedStatement,
        params: &[crate::statement::ParameterValue],
    ) -> Result<BytesMut> {
        let param_count = u16::try_from(params.len())
            .map_err(|_| Error::OutOfRange("parameter count exceeds u16 wire limit".into()))?;
        let mut pkt = BytesMut::with_capacity(params.len().saturating_mul(16).saturating_add(16));
        pkt.put_u16(Opcode::Id as u16);
        pkt.put_u16(stmt.id());
        pkt.put_u16(Opcode::Bind as u16);
        pkt.put_u16(param_count);
        for (i, p) in params.iter().enumerate() {
            p.encode_bind_entry(&mut pkt, Some(&self.params.db_locale), stmt.param_server_type(i))?;
        }
        Ok(pkt)
    }

    /// Sends the execute group of a non-cursor statement as libsqli does: one group
    /// `SQ_ID <id> SQ_BIND <params> [SQ_BBIND chunks] SQ_EXECUTE SQ_EOT`, or
    /// `SQ_ID <id> SQ_EXECUTE SQ_EOT` without parameters. Sending BIND as a group of its own
    /// draws an extra `SQ_EOT` reply that could end the result turn before `SQ_DONE`.
    async fn send_execute_group(
        &mut self,
        stmt: &PreparedStatement,
        params: &[crate::statement::ParameterValue],
    ) -> Result<()> {
        if params.is_empty() {
            let mut head = BytesMut::with_capacity(4);
            head.put_u16(Opcode::Id as u16);
            head.put_u16(stmt.id());
            self.stream.write_all(&head).await?;
        } else {
            let bind = self.encode_bind(stmt, params)?;
            self.stream.write_all(&bind).await?;
            self.send_legacy_lob_stream(stmt, params).await?;
        }
        let mut exec = BytesMut::with_capacity(4);
        exec.put_u16(Opcode::Execute as u16);
        exec.put_u16(Opcode::Eot as u16);
        self.stream.write_all(&exec).await?;
        self.stream.flush().await
    }

    /// Encodes the execute group sent by [`send_execute_group`](Self::send_execute_group) for
    /// parameters that need no LOB streaming.
    fn encode_execute_group(
        &self,
        stmt: &PreparedStatement,
        params: &[crate::statement::ParameterValue],
    ) -> Result<BytesMut> {
        let mut group = if params.is_empty() {
            let mut head = BytesMut::with_capacity(8);
            head.put_u16(Opcode::Id as u16);
            head.put_u16(stmt.id());
            head
        } else {
            self.encode_bind(stmt, params)?
        };
        group.put_u16(Opcode::Execute as u16);
        group.put_u16(Opcode::Eot as u16);
        Ok(group)
    }

    /// Reads the reply to an execute group: the turn ends only once `SQ_DONE` (or an error)
    /// arrived, then optional trailing reply groups are drained (libsqli
    /// `sqli_stmt_receive_execute_result`).
    async fn receive_execute_result(&mut self) -> Result<TurnResult> {
        let turn = self
            .dispatch_turn(TurnResult {
                completion: TurnCompletion::AwaitDone,
                ..TurnResult::default()
            })
            .await?;
        self.drain_pending_turns().await?;
        Ok(turn)
    }

    /// Binds parameters for a cursor statement: sends `SQ_ID <id> SQ_BIND <params> SQ_EOT`
    /// and reads the server's reply before the cursor is opened, as libsqli does, so the
    /// bind acknowledgement is not mistaken for the OPEN reply.
    async fn bind_cursor_params(
        &mut self,
        stmt: &PreparedStatement,
        params: &[crate::statement::ParameterValue],
    ) -> Result<()> {
        if params.is_empty() {
            return Ok(());
        }
        let mut bind = self.encode_bind(stmt, params)?;
        bind.put_u16(Opcode::Eot as u16);
        self.stream.write_all(&bind).await?;
        self.stream.flush().await?;
        self.send_legacy_lob_stream(stmt, params).await?;
        let _ = self
            .dispatch_turn(TurnResult {
                require_eot: true,
                ..TurnResult::default()
            })
            .await?;
        Ok(())
    }

    /// Streams the actual bytes for any parameter bound against a server-declared legacy
    /// `BYTE`/`TEXT` placeholder, via `SQ_BBIND` (opcode 41) followed by one or more data
    /// chunks (opcode 39, max 1024 bytes each, odd lengths padded) and a zero-length
    /// terminator chunk per parameter. Matches `libsqli`'s `sqli_stmt_execute_bound_params`:
    /// the main `SQ_BIND` message only carries a 56-byte placeholder descriptor for such
    /// parameters (see [`ParameterValue::encode_bind_entry`]); the real data follows here.
    /// Must be sent after the `SQ_BIND` message and before `SQ_EXECUTE`. A no-op if no
    /// parameter needs streaming.
    async fn send_legacy_lob_stream(
        &mut self,
        stmt: &PreparedStatement,
        params: &[crate::statement::ParameterValue],
    ) -> Result<()> {
        let streaming: Vec<(usize, &crate::statement::ParameterValue, ColumnType)> = params
            .iter()
            .enumerate()
            .filter_map(|(i, p)| {
                let server_type = stmt.param_server_type(i)?;
                p.needs_lob_streaming(Some(server_type)).then_some((i, p, server_type))
            })
            .collect();

        if streaming.is_empty() {
            return Ok(());
        }

        let mut hdr = BytesMut::with_capacity(4);
        hdr.put_u16(Opcode::Bbind as u16);
        let streaming_count = u16::try_from(streaming.len())
            .map_err(|_| Error::OutOfRange("too many streamed LOB parameters".into()))?;
        hdr.put_u16(streaming_count);
        self.stream.write_all(&hdr).await?;

        for (_, p, server_type) in streaming {
            let data = p.lob_stream_bytes(Some(&self.params.db_locale), server_type)?;
            let mut remaining = data.as_slice();
            while !remaining.is_empty() {
                let (chunk, rest) = remaining.split_at(remaining.len().min(1024));
                remaining = rest;
                let chunk_len = chunk.len();
                let wire_len = u16::try_from(chunk_len)
                    .map_err(|_| Error::OutOfRange("BLOB chunk exceeds 64 KiB".into()))?;

                let mut ch = BytesMut::with_capacity(4 + chunk_len + 1);
                ch.put_u16(Opcode::Blob as u16);
                ch.put_u16(wire_len);
                ch.put_slice(chunk);
                if !chunk_len.is_multiple_of(2) {
                    ch.put_u8(0);
                }
                self.stream.write_all(&ch).await?;
            }

            // Zero-length terminator chunk for this parameter.
            let mut term = BytesMut::with_capacity(4);
            term.put_u16(Opcode::Blob as u16);
            term.put_u16(0);
            self.stream.write_all(&term).await?;
        }

        self.stream.flush().await?;
        Ok(())
    }

    /// Executes a previously prepared DML/DDL statement with bound parameters.
    ///
    /// Binds parameter values via `SQ_BIND` and executes the statement with `SQ_EXECUTE`.
    /// Does not close the prepared statement, allowing it to be reused multiple times.
    ///
    /// # Arguments
    /// * `stmt` - Reference to a [`PreparedStatement`] obtained from [`prepare`](Self::prepare).
    /// * `params` - Slice of [`crate::statement::ParameterValue`] arguments to bind.
    ///
    /// # Errors
    /// Returns [`Error::InvalidState`] for a statement that produces result rows (a SELECT or
    /// a routine call returning values); the server rejects `SQ_EXECUTE` for those (-260,
    /// -684), so use [`query_stmt`](Self::query_stmt) or a stream instead. Otherwise returns
    /// any error from binding, execution, or server communication.
    pub async fn execute_stmt(
        &mut self,
        stmt: &PreparedStatement,
        params: &[crate::statement::ParameterValue],
    ) -> Result<ExecuteResult> {
        self.begin_op().await?;
        if stmt.is_query() {
            return Err(Error::InvalidState(
                "execute_stmt cannot run a statement that returns rows; use query_stmt".into(),
            ));
        }
        self.autobegin_if_needed(stmt.statement_type()).await?;

        self.send_execute_group(stmt, params).await?;
        let mut turn = self.receive_execute_result().await?;
        self.track_transaction_statement(stmt.statement_type());
        Ok(ExecuteResult {
            rows_affected: turn.rows_affected,
            generated_serial: turn.generated_serial,
            generated_keys: turn.take_generated_keys(),
        })
    }

    /// Prepares a callable statement (`EXECUTE PROCEDURE`/`EXECUTE FUNCTION`/`CALL`) for use
    /// with [`call_execute`](Self::call_execute).
    ///
    /// This is a thin wrapper around [`prepare`](Self::prepare) -- matching `libsqli`'s
    /// `sqli_call_prepare`, which has no wire protocol of its own -- so any SQL text `prepare`
    /// accepts works here too. The returned [`CallStatement`] defaults every placeholder to
    /// [`ParamMode::In`](crate::statement::ParamMode::In); use
    /// [`CallStatement::set_param_mode`] beforehand if some placeholders are `OUT`/`INOUT`.
    pub async fn call_prepare(&mut self, sql: &str) -> Result<CallStatement> {
        self.begin_op().await?;
        let stmt = self.prepare(sql).await?;
        Ok(CallStatement::new(stmt))
    }

    /// Executes a previously prepared callable statement, binding `params` positionally --
    /// every placeholder (`IN` and `INOUT` alike) must still be bound with a value, since the
    /// wire protocol has no distinct `OUT`-parameter encoding.
    ///
    /// Branches on [`PreparedStatement::is_query`] exactly like `libsqli`'s
    /// `sqli_call_execute`: a call whose `DESCRIBE` reported output columns is executed via
    /// the ordinary cursor path and its single output row is returned in
    /// [`CallResult::row`](crate::statement::CallResult::row) (mirroring `sqli_result_fetch`'s
    /// one-row pull after execute); a call with no output columns is just executed for its
    /// rows-affected count.
    pub async fn call_execute(
        &mut self,
        call: &CallStatement,
        params: &[crate::statement::ParameterValue],
    ) -> Result<CallResult> {
        self.begin_op().await?;
        if call.stmt().is_query() {
            let qr = self.query_stmt(call.stmt(), params).await?;
            Ok(CallResult {
                rows_affected: qr.rows_affected,
                generated_serial: qr.generated_serial,
                row: qr.rows.into_iter().next(),
                columns: qr.columns,
            })
        } else {
            let result = self.execute_stmt(call.stmt(), params).await?;
            Ok(CallResult {
                rows_affected: result.rows_affected,
                generated_serial: result.generated_serial,
                row: None,
                columns: Vec::new(),
            })
        }
    }

    /// Executes a previously prepared SELECT statement with bound parameters and returns results.
    ///
    /// Binds parameters, opens a cursor (`SQ_OPEN`), and drains all rows using batched `SQ_NFETCH`
    /// turns until `SQ_DONE` or EOF. Does not close the prepared statement.
    pub async fn query_stmt(
        &mut self,
        stmt: &PreparedStatement,
        params: &[crate::statement::ParameterValue],
    ) -> Result<QueryResult> {
        self.begin_op().await?;
        self.close_cursor_if_open(stmt.id()).await?;
        self.autobegin_if_needed(stmt.statement_type()).await?;
        let stmt_id = stmt.id();
        let columns = stmt.columns_unchecked().to_vec();

        self.bind_cursor_params(stmt, params).await?;
        self.open_cursor(stmt_id, false).await?;

        // 3. Fetch rows loop
        let mut all_rows = Vec::new();
        let rows_affected;
        let last_warnings;
        let mut generated_serial: Option<i64> = None;

        loop {
            let prev_count = all_rows.len();

            self.send_forward_fetch(stmt_id, prev_count).await?;

            let mut turn = TurnResult {
                columns: columns.clone(),
                completion: TurnCompletion::AwaitDoneOrRows,
                ..TurnResult::default()
            };
            turn = self.dispatch_turn(turn).await?;

            all_rows.extend(turn.rows);
            if turn.generated_serial.is_some() {
                generated_serial = turn.generated_serial;
            }

            if all_rows.len() == prev_count || turn.saw_done {
                rows_affected = turn.rows_affected;
                last_warnings = turn.warnings;
                break;
            }
        }

        self.materialize_lob_columns(stmt_id, &mut all_rows).await?;
        Ok(QueryResult::new(columns, all_rows, rows_affected, generated_serial, last_warnings))
    }

    /// Executes a SELECT query and returns the complete [`QueryResult`].
    ///
    /// Prepares the query, opens a cursor, fetches all rows until exhaustion, and closes
    /// the statement handle on the server.
    ///
    /// # Example
    /// ```no_run
    /// # use sqlicon_rs::Connection;
    /// # async fn run(conn: &mut Connection) -> Result<(), Box<dyn std::error::Error>> {
    /// let res = conn.query("SELECT tabid, tabname FROM systables").await?;
    /// for row in &res.rows {
    ///     println!("Table: {}", row.get_str(1)?.unwrap_or_default());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn query(&mut self, sql: &str) -> Result<QueryResult> {
        self.begin_op().await?;
        let stmt = self.prepare_with_autobegin(sql).await?;
        let stmt_id = stmt.id();
        let columns = stmt.columns_unchecked().to_vec();
        match self.query_prepared(stmt_id, columns).await {
            Ok(result) => {
                self.close_statement(stmt_id).await?;
                Ok(result)
            }
            Err(err) => {
                // Best-effort release of the server statement handle, as in execute(); the
                // query error takes precedence if closing also fails.
                let _ = self.close_statement(stmt_id).await;
                Err(err)
            }
        }
    }

    /// Opens the cursor of the prepared statement `stmt_id`, fetches every row and
    /// materializes legacy LOB columns; the caller closes and releases the statement.
    async fn query_prepared(
        &mut self,
        stmt_id: u16,
        columns: Vec<ColumnInfo>,
    ) -> Result<QueryResult> {
        // 1. Open cursor
        self.open_cursor(stmt_id, false).await?;

        // 2. Fetch rows loop
        let mut all_rows = Vec::new();
        let rows_affected;
        let last_warnings;
        let mut generated_serial: Option<i64> = None;

        loop {
            let prev_count = all_rows.len();

            let fetch_bufsize = self.effective_fetch_buf_size();
            let mut fetch_pkt = BytesMut::with_capacity(16);
            fetch_pkt.put_u16(Opcode::Id as u16);
            fetch_pkt.put_u16(stmt_id);
            fetch_pkt.put_u16(Opcode::Nfetch as u16); // 9
            fetch_pkt.put_u32(fetch_bufsize);
            fetch_pkt.put_u16(0); // array_size = 0
            fetch_pkt.put_u16(Opcode::Eot as u16);

            self.stream.write_all(&fetch_pkt).await?;
            self.stream.flush().await?;

            let mut turn = TurnResult {
                columns: columns.clone(),
                completion: TurnCompletion::AwaitDoneOrRows,
                ..TurnResult::default()
            };
            turn = self.dispatch_turn(turn).await?;

            all_rows.extend(turn.rows);
            if turn.generated_serial.is_some() {
                generated_serial = turn.generated_serial;
            }

            if all_rows.len() == prev_count || turn.saw_done {
                rows_affected = turn.rows_affected;
                last_warnings = turn.warnings;
                break;
            }
        }

        // Materialize legacy BYTE/TEXT locators while the cursor is still open (matching
        // libsqli's `has_lobs` guard that defers `sqli_stmt_close_release`), then close.
        self.materialize_lob_columns(stmt_id, &mut all_rows).await?;
        Ok(QueryResult::new(columns, all_rows, rows_affected, generated_serial, last_warnings))
    }

    /// Prepares an SQL query, opens a cursor, and returns a [`crate::result::RowStream`]
    /// for fetching rows incrementally one-by-one or in chunks.
    ///
    /// This avoids loading entire million-row result sets into memory at once.
    ///
    /// # Example
    /// ```no_run
    /// # use sqlicon_rs::Connection;
    /// # async fn run(conn: &mut Connection) -> Result<(), Box<dyn std::error::Error>> {
    /// let mut stream = conn.query_stream("SELECT tabid, tabname FROM systables").await?;
    /// while let Some(row) = stream.next().await? {
    ///     println!("Table: {}", row.get_str(1)?.unwrap_or_default());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn query_stream(&mut self, sql: &str) -> Result<crate::result::RowStream<'_>> {
        self.begin_op().await?;
        let stmt = self.prepare_with_autobegin(sql).await?;
        let stmt_id = stmt.id();
        let columns = stmt.columns_unchecked().to_vec();

        // 1. Open cursor
        self.open_cursor(stmt_id, false).await?;

        Ok(crate::result::RowStream::new(self, stmt_id, columns))
    }

    /// Binds `params` to a prepared query statement, opens a forward-only cursor, and returns
    /// a [`crate::result::RowStream`] for incremental row fetching.
    ///
    /// Unlike [`query_stream`](Self::query_stream), closing or exhausting the returned stream
    /// only closes the cursor (`SQ_CLOSE`) and keeps `stmt` prepared for reuse.
    ///
    /// # Errors
    /// Returns any error from parameter binding, cursor opening, or server communication.
    pub async fn query_stmt_stream<'a>(
        &'a mut self,
        stmt: &PreparedStatement,
        params: &[crate::statement::ParameterValue],
    ) -> Result<crate::result::RowStream<'a>> {
        self.begin_op().await?;
        self.close_cursor_if_open(stmt.id()).await?;
        self.autobegin_if_needed(stmt.statement_type()).await?;
        let stmt_id = stmt.id();
        let columns = stmt.columns_unchecked().to_vec();

        self.bind_cursor_params(stmt, params).await?;

        self.open_cursor(stmt_id, false).await?;

        Ok(crate::result::RowStream::with_ownership(
            self, stmt_id, columns, false,
        ))
    }

    /// Fetches the next batch of rows from an open cursor; `fetched` is the number of rows
    /// this cursor has delivered so far.
    pub(crate) async fn fetch_turn(
        &mut self,
        stmt_id: u16,
        columns: &[crate::result::ColumnInfo],
        fetched: usize,
    ) -> Result<TurnResult> {
        self.start_fetch()?;
        let turn = self.fetch_turn_on_wire(stmt_id, columns, fetched).await;
        self.fetch_in_flight = false;
        turn
    }

    async fn fetch_turn_on_wire(
        &mut self,
        stmt_id: u16,
        columns: &[crate::result::ColumnInfo],
        fetched: usize,
    ) -> Result<TurnResult> {
        self.send_forward_fetch(stmt_id, fetched).await?;

        let turn = TurnResult {
            columns: columns.to_vec(),
            completion: TurnCompletion::AwaitDoneOrRows,
            ..TurnResult::default()
        };
        let mut turn = self.dispatch_turn(turn).await?;

        // Legacy BYTE/TEXT tuple data carries only the 56-byte locator descriptor. The cursor
        // is still open at this point, so materialize the actual bytes now — matching libsqli's
        // `has_lobs` guard in `sqli_query.c`, which deliberately keeps the cursor open for
        // `sqli_fetchblob_materialize` when the result set contains legacy LOB columns.
        self.materialize_lob_columns(stmt_id, &mut turn.rows).await?;
        Ok(turn)
    }

    /// Requests the next rows of an open cursor. A statement opened scrollable only accepts
    /// `SQ_SFETCH` (`SQ_NFETCH` fails with -285), so it is fetched forward the way libsqli
    /// does for scroll cursors: `SQ_SFETCH` direction 1 from row `fetched + 1`. Otherwise
    /// `SQ_NFETCH` is sent.
    async fn send_forward_fetch(&mut self, stmt_id: u16, fetched: usize) -> Result<()> {
        let fetch_bufsize = self.effective_fetch_buf_size();
        let mut pkt = BytesMut::with_capacity(20);
        pkt.put_u16(Opcode::Id as u16);
        pkt.put_u16(stmt_id);
        if self.scroll_statements.contains(&stmt_id) {
            let next_row = fetched
                .checked_add(1)
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| Error::OutOfRange("scroll cursor row index exceeds i32".into()))?;
            pkt.put_u16(Opcode::Sfetch as u16);
            pkt.put_u16(SFETCH_NEXT);
            pkt.put_i32(next_row);
            pkt.put_u32(fetch_bufsize);
        } else {
            pkt.put_u16(Opcode::Nfetch as u16);
            pkt.put_u32(fetch_bufsize);
            pkt.put_u16(0); // array_size = 0
        }
        pkt.put_u16(Opcode::Eot as u16);
        self.stream.write_all(&pkt).await?;
        self.stream.flush().await
    }

    /// Sends one positioned fetch (`SQ_SFETCH`) and returns the resulting batch.
    ///
    /// Mirrors `libsqli`'s `sqli_send_scroll_fetch` (`sqli_protocol_write.c`):
    /// `SQ_ID + SQ_SFETCH(direction: u16 BE, index: i32 BE, bufsize: u32 BE) + SQ_EOT`. The
    /// response is framed identically to an ordinary `SQ_NFETCH` reply (TUPLE/BLOB/DONE/EOT),
    /// so it's read with the same [`dispatch_turn`](Self::dispatch_turn) used by
    /// [`fetch_turn`](Self::fetch_turn). `direction` is one of
    /// [`SFETCH_LAST`]/[`SFETCH_ABSOLUTE`]; `index` is the 1-based target row for `ABSOLUTE`
    /// and unused (sent as `0`) for `LAST`. Deliberately omits the `SQ_RET_TYPE` variable-
    /// column preamble C conditionally sends here, consistent with `fetch_turn`/`query_stmt`
    /// already omitting it for ordinary `SQ_NFETCH` fetches in this port.
    pub(crate) async fn sfetch_turn(
        &mut self,
        stmt_id: u16,
        columns: &[crate::result::ColumnInfo],
        direction: u16,
        index: i32,
    ) -> Result<TurnResult> {
        self.start_fetch()?;
        let turn = self
            .sfetch_turn_on_wire(stmt_id, columns, direction, index)
            .await;
        self.fetch_in_flight = false;
        turn
    }

    async fn sfetch_turn_on_wire(
        &mut self,
        stmt_id: u16,
        columns: &[crate::result::ColumnInfo],
        direction: u16,
        index: i32,
    ) -> Result<TurnResult> {
        let fetch_bufsize = self.effective_fetch_buf_size();
        let mut pkt = BytesMut::with_capacity(20);
        pkt.put_u16(Opcode::Id as u16);
        pkt.put_u16(stmt_id);
        pkt.put_u16(Opcode::Sfetch as u16);
        pkt.put_u16(direction);
        pkt.put_i32(index);
        pkt.put_u32(fetch_bufsize);
        pkt.put_u16(Opcode::Eot as u16);

        self.stream.write_all(&pkt).await?;
        self.stream.flush().await?;

        let turn = TurnResult {
            columns: columns.to_vec(),
            ..TurnResult::default()
        };
        let mut turn = self.dispatch_turn(turn).await?;

        self.materialize_lob_columns(stmt_id, &mut turn.rows).await?;
        Ok(turn)
    }

    /// Opens a cursor for `stmt_id`, optionally marking it scrollable.
    ///
    /// Mirrors `libsqli`'s `sqli_send_open` (`sqli_protocol_write.c:156-202`): when
    /// `scrollable` is set, a bare `SQ_SCROLL` (opcode 24, no payload) is inserted between
    /// the `SQ_CURNAME` header and `SQ_OPEN`; `SQ_HOLD` follows the cursor holdability. A
    /// statement once opened scrollable is always reopened scrollable, since the server
    /// keeps that cursor type for it.
    async fn open_cursor(&mut self, stmt_id: u16, scrollable: bool) -> Result<()> {
        if scrollable {
            self.scroll_statements.insert(stmt_id);
        }
        let scrollable = self.scroll_statements.contains(&stmt_id);
        let open_pkt = self.encode_open(stmt_id, scrollable)?;
        self.stream.write_all(&open_pkt).await?;
        self.stream.flush().await?;
        // Marked before the reply is read, as in libsqli, so a failed OPEN is closed again.
        self.open_cursors.insert(stmt_id, self.cursor_holdability);

        if let Err(err) = self.dispatch_turn(TurnResult::default()).await {
            if matches!(err, Error::Server { .. })
                && let Err(close_err) = self.close_cursor_if_open(stmt_id).await
            {
                debug!("closing cursor {stmt_id} after a failed OPEN failed: {close_err}");
            }
            return Err(err);
        }
        Ok(())
    }

    /// Encodes `SQ_ID <id> SQ_CURNAME <name> [SQ_SCROLL] [SQ_HOLD] SQ_OPEN SQ_EOT` as libsqli's
    /// `sqli_send_open` does; `SQ_HOLD` follows the connection's cursor holdability.
    fn encode_open(&self, stmt_id: u16, scrollable: bool) -> Result<BytesMut> {
        let curname = b"_ifxc000000000000";
        let cur_len = u16::try_from(curname.len())
            .map_err(|_| Error::OutOfRange("cursor name exceeds u16 wire limit".into()))?;
        let mut pkt = BytesMut::with_capacity(32);
        pkt.put_u16(Opcode::Id as u16);
        pkt.put_u16(stmt_id);
        pkt.put_u16(Opcode::Curname as u16);
        pkt.put_u16(cur_len);
        pkt.put_slice(curname);
        if !curname.len().is_multiple_of(2) {
            pkt.put_u8(0);
        }
        if scrollable {
            pkt.put_u16(Opcode::Scroll as u16);
        }
        if self.cursor_holdability == CursorHoldability::HoldOverCommit {
            pkt.put_u16(Opcode::Hold as u16);
        }
        pkt.put_u16(Opcode::Open as u16);
        pkt.put_u16(Opcode::Eot as u16);
        Ok(pkt)
    }

    /// Closes the statement's cursor if this connection still has it open, before the
    /// statement is executed again (libsqli `sqli_stmt_close_cursor_if_open`). Reopening an
    /// open cursor fails with -586 in ANSI-mode databases. A server rejection of the close is
    /// logged and ignored; the following OPEN reports any real problem.
    async fn close_cursor_if_open(&mut self, stmt_id: u16) -> Result<()> {
        if self.open_cursors.remove(&stmt_id).is_none() {
            return Ok(());
        }
        match self.send_stmt_control(stmt_id, Opcode::Close).await {
            Ok(()) => Ok(()),
            Err(err @ Error::Server { .. }) => {
                debug!("SQ_CLOSE before reopening cursor {stmt_id} rejected: {err}");
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// Reads an `SQ_XACTSTAT` notice (event, new level, old level; the Informix client's
    /// `_sqg_txstate`) and follows the server's transaction state, see
    /// [`apply_xactstat`](Self::apply_xactstat).
    async fn read_xactstat(&mut self) -> Result<()> {
        let event = self.stream.read_u16().await?;
        let new_level = self.stream.read_u16().await?;
        let _old_level = self.stream.read_u16().await?;
        self.apply_xactstat(event, new_level);
        Ok(())
    }

    /// Follows a transaction change the server reports in `SQ_XACTSTAT`: event 0 begins a
    /// transaction (new level 1), 1 commits and 2 rolls back (new level 0), as captured
    /// from 14.10. This catches changes the client did not ask for, such as a `ROLLBACK
    /// WORK` inside a procedure or a rollback the server forces; otherwise `in_transaction`
    /// stays `true` and the next `commit()` fails with -255. An ANSI database always has a
    /// transaction open, so its bookkeeping is left alone.
    fn apply_xactstat(&mut self, event: u16, new_level: u16) {
        const XACT_ROLLBACK: u16 = 2;
        debug!("SQ_XACTSTAT: event {event}, new level {new_level}");
        if self.ansi_mode {
            return;
        }
        if new_level == 0 {
            if self.in_transaction {
                self.in_transaction = false;
                self.state = ConnectionState::Ready;
                self.forget_cursors_closed_by(if event == XACT_ROLLBACK {
                    STMT_ROLLBACK_WORK
                } else {
                    STMT_COMMIT_WORK
                });
            }
        } else if !self.in_transaction {
            self.in_transaction = true;
            self.state = ConnectionState::InTransaction;
        }
    }

    /// Records the end of a transaction by COMMIT (`STMT_COMMIT_WORK`) or ROLLBACK. In an
    /// ANSI-compliant database the next transaction starts implicitly, so the connection
    /// stays in a transaction.
    fn end_transaction(&mut self, statement_type: u16) {
        self.in_transaction = self.ansi_mode;
        self.state = if self.ansi_mode {
            ConnectionState::InTransaction
        } else {
            ConnectionState::Ready
        };
        self.forget_cursors_closed_by(statement_type);
    }

    /// Drops the bookkeeping of cursors the server closed by itself: a commit closes cursors
    /// not opened `WITH HOLD`, a rollback closes all of them.
    fn forget_cursors_closed_by(&mut self, statement_type: u16) {
        if statement_type == STMT_ROLLBACK_WORK {
            self.open_cursors.clear();
        } else {
            self.open_cursors
                .retain(|_, holdability| *holdability == CursorHoldability::HoldOverCommit);
        }
    }

    /// Prepares `sql` and opens a scrollable cursor on it, returning a [`ScrollCursor`] for
    /// positioned navigation (`first`/`last`/`absolute`/`relative`/`previous`/`next`).
    ///
    /// Only meaningful for statements that produce result rows; returns
    /// [`Error::InvalidState`] otherwise (mirroring `libsqli`'s scrollability being gated on
    /// `statement_type == 2` in `sqli_result_is_server_scrollable`).
    pub async fn query_scrollable(&mut self, sql: &str) -> Result<crate::result::ScrollCursor<'_>> {
        self.begin_op().await?;
        let stmt = self.prepare(sql).await?;
        if !stmt.is_query() {
            // Best-effort release; the misuse is the error worth reporting.
            let _ = self.close_statement(stmt.id()).await;
            return Err(Error::InvalidState(
                "query_scrollable requires a statement that produces result rows".into(),
            ));
        }
        if let Err(err) = self.autobegin_if_needed(stmt.statement_type()).await {
            // Best-effort release; the autobegin failure is the error worth reporting.
            let _ = self.close_statement(stmt.id()).await;
            return Err(err);
        }
        let stmt_id = stmt.id();
        let columns = stmt.columns_unchecked().to_vec();
        self.open_cursor(stmt_id, true).await?;
        Ok(crate::result::ScrollCursor::new(self, stmt_id, columns))
    }

    /// Like [`query_scrollable`](Self::query_scrollable), but for a previously prepared
    /// statement with bound parameters.
    pub async fn query_stmt_scrollable(
        &mut self,
        stmt: &PreparedStatement,
        params: &[crate::statement::ParameterValue],
    ) -> Result<crate::result::ScrollCursor<'_>> {
        self.begin_op().await?;
        if !stmt.is_query() {
            return Err(Error::InvalidState(
                "query_stmt_scrollable requires a statement that produces result rows".into(),
            ));
        }
        self.close_cursor_if_open(stmt.id()).await?;
        self.autobegin_if_needed(stmt.statement_type()).await?;
        let stmt_id = stmt.id();
        let columns = stmt.columns_unchecked().to_vec();

        self.bind_cursor_params(stmt, params).await?;

        self.open_cursor(stmt_id, true).await?;
        Ok(crate::result::ScrollCursor::with_ownership(
            self, stmt_id, columns, false,
        ))
    }

    /// Prepares `sql`, retrying transient retryable errors up to `max_retries` times with
    /// capped exponential backoff (mirrors `sqli_prepare_with_retry`).
    ///
    /// # Errors
    /// Returns the last error encountered once retries are exhausted or a non-retryable error occurs.
    pub async fn prepare_with_retry(
        &mut self,
        sql: &str,
        max_retries: u32,
    ) -> Result<PreparedStatement> {
        self.begin_op().await?;
        let mut attempt: u32 = 0;
        loop {
            match self.prepare(sql).await {
                Ok(stmt) => return Ok(stmt),
                Err(err) => {
                    if attempt >= max_retries || !self.is_alive() {
                        return Err(err);
                    }
                    let rec = err.retry_recommendation(attempt);
                    if !rec.should_retry {
                        return Err(err);
                    }
                    tokio::time::sleep(rec.delay).await;
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }

    /// Executes `sql` as a query, retrying transient retryable errors up to `max_retries`
    /// times with capped exponential backoff (mirrors `sqli_query_with_retry`).
    ///
    /// Only read-only statements (leading `SELECT`, `WITH`, `SHOW`, `DESCRIBE`, `EXPLAIN`,
    /// `VALUES`) are retried; any other statement fails after its first attempt, because a
    /// failed attempt may already have changed data.
    ///
    /// # Errors
    /// Returns the last error encountered once retries are exhausted or a non-retryable error occurs.
    pub async fn query_with_retry(&mut self, sql: &str, max_retries: u32) -> Result<QueryResult> {
        self.begin_op().await?;
        let read_only = is_read_only_sql(sql);
        let mut attempt: u32 = 0;
        loop {
            match self.query(sql).await {
                Ok(res) => return Ok(res),
                Err(err) => {
                    if attempt >= max_retries || !self.is_alive() {
                        return Err(err);
                    }
                    if !read_only {
                        warn!("query retry skipped for non-read-only statement");
                        return Err(err);
                    }
                    let rec = err.retry_recommendation(attempt);
                    if !rec.should_retry {
                        return Err(err);
                    }
                    tokio::time::sleep(rec.delay).await;
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }

    /// Executes a prepared statement with `params`, retrying transient retryable errors up to
    /// `max_retries` times with capped exponential backoff (mirrors `sqli_execute_with_retry`).
    ///
    /// Only statements whose SQL text is read-only ([`PreparedStatement::is_read_only`]) are
    /// retried; DML and other statements fail after their first attempt.
    ///
    /// # Errors
    /// Returns the last error encountered once retries are exhausted or a non-retryable error occurs.
    pub async fn execute_stmt_with_retry(
        &mut self,
        stmt: &PreparedStatement,
        params: &[crate::statement::ParameterValue],
        max_retries: u32,
    ) -> Result<ExecuteResult> {
        self.begin_op().await?;
        let mut attempt: u32 = 0;
        loop {
            match self.execute_stmt(stmt, params).await {
                Ok(res) => return Ok(res),
                Err(err) => {
                    if attempt >= max_retries || !self.is_alive() {
                        return Err(err);
                    }
                    if !stmt.is_read_only() {
                        warn!("statement retry skipped for non-read-only statement");
                        return Err(err);
                    }
                    let rec = err.retry_recommendation(attempt);
                    if !rec.should_retry {
                        return Err(err);
                    }
                    tokio::time::sleep(rec.delay).await;
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }

    /// Sends one statement control request (`SQ_ID id <opcode> SQ_EOT`) and consumes its
    /// reply up to `SQ_EOT`, then any optional tail groups that are already available.
    ///
    /// Leaving the reply unread would let the next request's dispatch consume it as its own
    /// response. Mirrors libsqli's `sqli_send_stmt_control`.
    async fn send_stmt_control(&mut self, stmt_id: u16, opcode: Opcode) -> Result<()> {
        let mut pkt = BytesMut::with_capacity(8);
        pkt.put_u16(Opcode::Id as u16);
        pkt.put_u16(stmt_id);
        pkt.put_u16(opcode as u16);
        pkt.put_u16(Opcode::Eot as u16);

        self.stream.write_all(&pkt).await?;
        self.stream.flush().await?;

        let reply = TurnResult {
            require_eot: true,
            ..TurnResult::default()
        };
        self.dispatch_turn(reply).await?;
        self.drain_pending_turns().await
    }

    /// Closes an open cursor (`SQ_CLOSE`) without releasing the prepared statement handle.
    ///
    /// # Errors
    /// Returns an I/O or protocol error from the exchange, or the server error if the
    /// server rejects the close.
    pub async fn close_cursor(&mut self, stmt_id: u16) -> Result<()> {
        self.begin_op().await?;
        self.open_cursors.remove(&stmt_id);
        self.send_stmt_control(stmt_id, Opcode::Close).await
    }

    /// Closes and releases a statement on the server.
    ///
    /// Sends `SQ_CLOSE` and then `SQ_RELEASE`, each as its own request whose reply is read
    /// before continuing, to deallocate cursor buffers and the statement handle on the
    /// Informix engine. Like libsqli's `sqli_stmt_close_release`, a server rejection of the
    /// close (for example a statement that never opened a cursor) does not prevent the
    /// release.
    ///
    /// # Errors
    /// Returns an I/O or protocol error from either exchange, or the server error if the
    /// server rejects the release.
    pub async fn close_statement(&mut self, stmt_id: u16) -> Result<()> {
        self.begin_op().await?;
        self.open_cursors.remove(&stmt_id);
        self.scroll_statements.remove(&stmt_id);
        match self.send_stmt_control(stmt_id, Opcode::Close).await {
            Ok(()) => {}
            Err(err @ Error::Server { .. }) => {
                debug!("SQ_CLOSE for statement {stmt_id} rejected, releasing anyway: {err}");
            }
            Err(err) => return Err(err),
        }
        self.send_stmt_control(stmt_id, Opcode::Release).await
    }

    /// Whether the connection currently has an active transaction. Always `true` for an
    /// ANSI-compliant database, where a transaction is always open.
    pub fn in_transaction(&self) -> bool {
        self.in_transaction
    }

    /// Whether the database opened at connect time is ANSI-compliant, as reported by the
    /// server when the database was opened. A database selected later with a `DATABASE`
    /// statement is not tracked.
    pub fn is_ansi_database(&self) -> bool {
        self.ansi_mode
    }

    /// Returns `true` between a successful [`batch_begin`](Self::batch_begin) and
    /// [`batch_end`](Self::batch_end) (libsqli `sqli_in_batch`).
    pub fn in_batch(&self) -> bool {
        self.in_batch
    }

    /// Get current autocommit mode (default true).
    pub fn autocommit(&self) -> bool {
        self.autocommit
    }

    /// Set autocommit mode. Changing to true while in transaction returns InvalidState.
    pub fn set_autocommit(&mut self, on: bool) -> Result<()> {
        if on && !self.autocommit && self.in_transaction {
            return Err(Error::InvalidState(
                "commit or roll back the active transaction before enabling autocommit".into(),
            ));
        }
        self.autocommit = on;
        Ok(())
    }

    /// Starts a transaction and returns a [`Transaction`] scope that must be finished with
    /// [`Transaction::commit`] or [`Transaction::rollback`] -- a `#[must_use]`-enforced
    /// alternative to calling [`begin`](Self::begin)/[`commit`](Self::commit)/
    /// [`rollback`](Self::rollback) directly. See [`Transaction`]'s docs for why dropping it
    /// unfinished only logs a warning rather than rolling back automatically. In an
    /// ANSI-compliant database the scope is the transaction that is already open.
    ///
    /// # Errors
    /// Returns [`Error::InvalidState`] if a transaction is already in progress (outside ANSI
    /// mode) and any error from `BEGIN WORK`.
    pub async fn transaction(&mut self) -> Result<crate::connection::Transaction<'_>> {
        self.begin_op().await?;
        if !self.ansi_mode {
            self.begin().await?;
        }
        Ok(crate::connection::Transaction::new(self))
    }

    /// Starts a transaction using native `SQ_EOT` + `SQ_BEGIN` (opcode 35).
    ///
    /// # Errors
    /// Returns [`Error::InvalidState`] if a transaction is already in progress.
    pub async fn begin(&mut self) -> Result<()> {
        self.begin_op().await?;
        if self.in_transaction {
            return Err(Error::InvalidState("Transaction already in progress".into()));
        }

        let mut pkt = BytesMut::with_capacity(4);
        pkt.put_u16(Opcode::Eot as u16);
        pkt.put_u16(Opcode::Begin as u16);

        self.stream.write_all(&pkt).await?;
        self.stream.flush().await?;

        let _ = self.dispatch_turn(TurnResult::default()).await?;
        self.in_transaction = true;
        self.state = ConnectionState::InTransaction;
        Ok(())
    }

    /// Commits the active transaction using native `SQ_EOT` + `SQ_CMMTWORK` (opcode 19).
    ///
    /// # Errors
    /// Returns [`Error::InvalidState`] if no transaction is active.
    pub async fn commit(&mut self) -> Result<()> {
        self.begin_op().await?;
        if !self.in_transaction {
            return Err(Error::InvalidState("No active transaction to commit".into()));
        }

        let mut pkt = BytesMut::with_capacity(4);
        pkt.put_u16(Opcode::Eot as u16);
        pkt.put_u16(Opcode::Cmmtwork as u16);

        self.stream.write_all(&pkt).await?;
        self.stream.flush().await?;

        let _ = self.dispatch_turn(TurnResult::default()).await?;
        self.end_transaction(STMT_COMMIT_WORK);
        Ok(())
    }

    /// Rolls back the active transaction using native `SQ_EOT` + `SQ_RBWORK` (opcode 20).
    ///
    /// # Errors
    /// Returns [`Error::InvalidState`] if no transaction is active.
    pub async fn rollback(&mut self) -> Result<()> {
        self.begin_op().await?;
        if !self.in_transaction {
            return Err(Error::InvalidState("No active transaction to roll back".into()));
        }

        let mut pkt = BytesMut::with_capacity(6);
        pkt.put_u16(Opcode::Eot as u16);
        pkt.put_u16(Opcode::Rbwork as u16);
        pkt.put_u16(0x0000); // 2 bytes padding required by protocol

        self.stream.write_all(&pkt).await?;
        self.stream.flush().await?;

        let _ = self.dispatch_turn(TurnResult::default()).await?;
        self.end_transaction(STMT_ROLLBACK_WORK);
        Ok(())
    }

    /// Sets the transaction isolation level for subsequent operations.
    ///
    /// Corresponds to `SET ISOLATION TO ...` in Informix SQL.
    ///
    /// # Errors
    /// Returns [`Error::InvalidState`] if called while inside an active transaction.
    pub async fn set_isolation_level(&mut self, level: IsolationLevel) -> Result<()> {
        self.begin_op().await?;
        if self.in_transaction {
            return Err(Error::InvalidState(
                "Isolation level cannot be changed in active transaction".into(),
            ));
        }

        let sql = match level {
            IsolationLevel::CommittedRead => "set isolation to committed read",
            IsolationLevel::RepeatableRead | IsolationLevel::Serializable => {
                "set isolation to repeatable read"
            }
            IsolationLevel::CursorStability => "set isolation to cursor stability",
        };

        self.execute(sql).await?;
        self.isolation_level = Some(level);
        Ok(())
    }

    /// Returns the isolation level last set with
    /// [`set_isolation_level`](Self::set_isolation_level), or `None` if it was never set
    /// on this connection and the server default applies (`sqli_get_isolation_level`, which
    /// reports COMMITTED READ in that case). A `SET ISOLATION` statement sent as SQL is not
    /// tracked.
    pub fn isolation_level(&self) -> Option<IsolationLevel> {
        self.isolation_level
    }

    /// Sets lock wait behavior in seconds (negative for `NOT WAIT`).
    ///
    /// Corresponds to `SET LOCK MODE TO WAIT [n]` or `NOT WAIT`.
    pub async fn set_lock_wait(&mut self, seconds: i32) -> Result<()> {
        self.begin_op().await?;
        let sql = if seconds < 0 {
            "set lock mode to not wait".to_string()
        } else {
            format!("set lock mode to wait {}", seconds)
        };

        self.execute(&sql).await?;
        Ok(())
    }

    /// Ensures a transaction is active before a savepoint set/release/rollback is sent,
    /// matching `libsqli`'s `savepoint_send_core` guard (applied uniformly to all three
    /// savepoint operations): auto-begins when not in autocommit, otherwise errors.
    async fn ensure_savepoint_txn(&mut self, name: &str) -> Result<()> {
        self.begin_op().await?;
        if name.is_empty() {
            return Err(Error::InvalidArgument(
                "savepoint name must not be empty".into(),
            ));
        }
        if !self.in_transaction {
            if !self.autocommit {
                self.begin().await?;
            } else {
                return Err(Error::InvalidState(
                    "Savepoint requires an active transaction".into(),
                ));
            }
        }
        Ok(())
    }

    /// Sends one savepoint request (`opcode`, name, optional unique flag, `SQ_EOT`) and reads
    /// the reply, like libsqli's `savepoint_send_core`. The name is converted to the
    /// database code set and its length must fit the 16-bit wire field.
    async fn send_savepoint(
        &mut self,
        opcode: Opcode,
        name: &str,
        unique: Option<bool>,
    ) -> Result<()> {
        self.ensure_savepoint_txn(name).await?;

        let encoded =
            crate::types::charset::encode_string_to_db(name, Some(&self.params.db_locale))?;
        let name_len = u16::try_from(encoded.len()).map_err(|_| {
            Error::InvalidArgument(format!(
                "savepoint name is {} bytes in the database code set, at most 65535 allowed",
                encoded.len()
            ))
        })?;

        let mut pkt = BytesMut::with_capacity(encoded.len().saturating_add(10));
        pkt.put_u16(opcode as u16);
        pkt.put_u16(name_len);
        pkt.put_slice(&encoded);
        if encoded.len() % 2 != 0 {
            pkt.put_u8(0);
        }
        if let Some(unique) = unique {
            pkt.put_u16(u16::from(unique));
        }
        pkt.put_u16(Opcode::Eot as u16);

        self.stream.write_all(&pkt).await?;
        self.stream.flush().await?;

        let _ = self.dispatch_turn(TurnResult::default()).await?;
        Ok(())
    }

    /// Creates a transaction savepoint with the given name.
    ///
    /// Uses native wire opcode `SQ_SQLISETSVPT`.
    ///
    /// # Arguments
    /// * `name` - Identifier for the savepoint.
    /// * `unique` - Whether the savepoint name must be unique within the transaction.
    pub async fn savepoint_set(&mut self, name: &str, unique: bool) -> Result<()> {
        self.begin_op().await?;
        self.send_savepoint(Opcode::Sqlisetsvpt, name, Some(unique))
            .await
    }

    /// Releases a transaction savepoint previously established with [`savepoint_set`](Self::savepoint_set).
    ///
    /// Uses native wire opcode `SQ_SQLIRELSVPT`.
    pub async fn savepoint_release(&mut self, name: &str) -> Result<()> {
        self.begin_op().await?;
        self.send_savepoint(Opcode::Sqlirelsvpt, name, None).await
    }

    /// Rolls back changes to a transaction savepoint previously established with [`savepoint_set`](Self::savepoint_set).
    ///
    /// Uses native wire opcode `SQ_SQLIRBACKSVPT`.
    pub async fn savepoint_rollback(&mut self, name: &str) -> Result<()> {
        self.begin_op().await?;
        self.send_savepoint(Opcode::Sqlirbacksvpt, name, None).await
    }

    /// Begins a batch execution block using Informix `SQ_BATCHSTART` (opcode 141).
    ///
    /// # Errors
    /// Returns [`Error::InvalidState`] if a batch is already active (batches do not nest,
    /// as in libsqli), and an I/O error if sending fails.
    pub async fn batch_begin(&mut self) -> Result<()> {
        self.begin_op().await?;
        if self.in_batch {
            return Err(Error::InvalidState("batch already active".into()));
        }
        let mut pkt = BytesMut::with_capacity(4);
        pkt.put_u16(Opcode::Batchstart as u16);
        self.stream.write_all(&pkt).await?;
        self.stream.flush().await?;
        self.in_batch = true;
        Ok(())
    }

    /// Ends a batch execution block using Informix `SQ_BATCHEND` (opcode 142).
    ///
    /// # Errors
    /// Returns [`Error::InvalidState`] if no batch is active, and an I/O error if sending
    /// fails.
    pub async fn batch_end(&mut self) -> Result<()> {
        self.begin_op().await?;
        if !self.in_batch {
            return Err(Error::InvalidState("no active batch".into()));
        }
        let mut pkt = BytesMut::with_capacity(4);
        pkt.put_u16(Opcode::Batchend as u16);
        self.stream.write_all(&pkt).await?;
        self.stream.flush().await?;
        self.in_batch = false;
        Ok(())
    }

    /// Executes a batch of SQL statements sequentially, collecting results for each statement.
    ///
    /// Wraps execution within `batch_begin` and `batch_end` framing.
    ///
    /// # Example
    /// ```no_run
    /// # use sqlicon_rs::Connection;
    /// # async fn run(conn: &mut Connection) -> Result<(), Box<dyn std::error::Error>> {
    /// let stmts = [
    ///     "INSERT INTO t1 VALUES (1, 'A')",
    ///     "INSERT INTO t1 VALUES (2, 'B')",
    ///     "INSERT INTO t1 VALUES (3, 'C')",
    /// ];
    /// let batch_res = conn.execute_batch(&stmts).await?;
    /// println!("Executed {} stmts ({} successful)", batch_res.len(), batch_res.success_count());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn execute_batch(&mut self, sql_statements: &[&str]) -> Result<BatchResult> {
        self.begin_op().await?;
        self.batch_begin().await?;

        let mut items = Vec::with_capacity(sql_statements.len());
        for &sql in sql_statements {
            let outcome = if sql.trim().is_empty() {
                Err(Error::InvalidArgument("empty SQL statement".into()))
            } else {
                self.execute_batch_item(sql).await
            };
            items.push(match outcome {
                Ok(rows_affected) => BatchItemResult {
                    status: Ok(()),
                    rows_affected,
                },
                Err(e) => BatchItemResult {
                    status: Err(e),
                    rows_affected: 0,
                },
            });
        }

        self.batch_end().await?;
        Ok(BatchResult { items })
    }

    /// Runs one batch item like libsqli's `sqli_query`: a statement that returns rows goes
    /// through a cursor (an `SQ_EXECUTE` of a SELECT fails with -260), anything else is
    /// executed. Returns the rows affected or fetched.
    async fn execute_batch_item(&mut self, sql: &str) -> Result<i64> {
        let stmt = self.prepare(sql).await?;
        let outcome = if stmt.is_query() {
            self.query_stmt(&stmt, &[]).await.map(|r| r.rows_affected)
        } else {
            self.execute_stmt(&stmt, &[]).await.map(|r| r.rows_affected)
        };
        match outcome {
            Ok(rows) => {
                self.close_statement(stmt.id()).await?;
                Ok(rows)
            }
            Err(err) => {
                // Best-effort release; the execution error takes precedence.
                let _ = self.close_statement(stmt.id()).await;
                Err(err)
            }
        }
    }

    /// Executes a prepared DML statement with multiple parameter sets (parameter batching).
    ///
    /// Runs each row of parameters against the prepared statement, collecting individual execution outcomes.
    ///
    /// Matches `libsqli`'s `sqli_stmt_batch_execute`: a genuine per-row SQL error returned by
    /// the server (`Error::Server`) is recorded as that row's failure and the batch continues,
    /// but any other failure (I/O, protocol, local validation, etc.) means the connection may be
    /// desynchronized or the row never reached the server — the whole batch is aborted immediately
    /// and that error is propagated, discarding results collected so far (not reported as a
    /// per-item failure).
    pub async fn execute_stmt_batch(
        &mut self,
        stmt: &PreparedStatement,
        param_rows: &[Vec<crate::statement::ParameterValue>],
    ) -> Result<BatchResult> {
        self.begin_op().await?;
        let mut items = Vec::with_capacity(param_rows.len());
        for params in param_rows {
            match self.execute_stmt(stmt, params).await {
                Ok(result) => {
                    items.push(BatchItemResult {
                        status: Ok(()),
                        rows_affected: result.rows_affected,
                    });
                }
                Err(e @ Error::Server { .. }) => {
                    items.push(BatchItemResult {
                        status: Err(e),
                        rows_affected: 0,
                    });
                }
                Err(e) => {
                    // Non-SQL failure (I/O, protocol, local validation): the connection may be
                    // desynced or this row's SQ_EXECUTE never completed. Abort the whole batch
                    // rather than silently continuing, matching libsqli's fail-fast behavior.
                    return Err(e);
                }
            }
        }
        Ok(BatchResult { items })
    }

    /// Executes a previously prepared `UPDATE`/`DELETE`/`INSERT` with a fresh, single-use
    /// cancellation capability, matching `libsqli`'s `sqli_execute_cancelable`.
    ///
    /// Call [`operation.requester()`](CancelOperation::requester) *before* calling this method
    /// and hand the resulting [`CancelRequester`] to whichever task or thread should be able to
    /// interrupt the call -- once this method returns, the operation is terminal and the
    /// requester can no longer affect anything.
    ///
    /// Unlike plain [`execute_stmt`](Self::execute_stmt), this:
    /// - runs on a TCP connection only, for every prepared statement that
    ///   [`execute_stmt`](Self::execute_stmt) runs as `SQ_EXECUTE`, as ESQL/C's `sqlbreak()`
    ///   allows: DML including `UPDATE`/`DELETE` without `WHERE` (the classic long runners),
    ///   `SELECT ... INTO TEMP`, DDL, `UPDATE STATISTICS`, procedures without result columns
    ///   and transaction statements. Statements that return rows
    ///   ([`PreparedStatement::is_query`]), batches and LOB streaming are refused;
    /// - requires an active transaction when autocommit is off (call [`begin`](Self::begin)
    ///   first);
    /// - **always discards the connection after any cancellation request is actually sent** --
    ///   the out-of-band `MSG_OOB` byte can desynchronize the wire even when the DML completes
    ///   successfully first, so the connection must never be reused afterwards. Every other
    ///   method on this `Connection` returns `Err(Error::InvalidState)` once that happens.
    ///
    /// Returns `Err` only for a precondition failure before the cancel operation was ever
    /// registered (no SQL was sent in that case). Once registered, this returns `Ok(snapshot)`
    /// regardless of whether the DML succeeded, was interrupted, or failed -- inspect
    /// [`CancelSnapshot::outcome`] to tell those apart. A failed send also ends there, with
    /// outcome `Unknown` and the connection discarded.
    ///
    /// Dropping the returned future before it completes (for example under a timeout)
    /// discards the connection and makes the operation terminal with outcome `Unknown`;
    /// later requests no longer touch the socket.
    ///
    /// # Errors
    /// Returns [`Error::Unsupported`] or [`Error::InvalidState`] for unmet preconditions and
    /// any error from encoding the parameters; nothing was sent in those cases.
    pub async fn execute_stmt_cancelable(
        &mut self,
        stmt: &PreparedStatement,
        params: &[crate::statement::ParameterValue],
        operation: &CancelOperation,
    ) -> Result<CancelSnapshot> {
        self.begin_op().await?;

        // Only cursor statements are refused, as in libsqli's sqli_execute_cancelable: every
        // other statement type runs as SQ_EXECUTE and can be interrupted.
        if stmt.is_query() {
            return Err(Error::Unsupported(
                "cancelable execute does not support statements that return rows".into(),
            ));
        }
        if self.in_batch {
            return Err(Error::Unsupported(
                "cancelable execute is not supported inside a batch".into(),
            ));
        }
        if !self.autocommit && !self.in_transaction {
            return Err(Error::Unsupported(
                "cancelable execute requires an active transaction when autocommit is off (call begin() first)".into(),
            ));
        }
        if params.iter().enumerate().any(|(i, p)| {
            matches!(p, crate::statement::ParameterValue::Sblob(_, _))
                || p.needs_lob_streaming(stmt.param_server_type(i))
        }) {
            return Err(Error::Unsupported(
                "cancelable execute does not support Smart-LOB or legacy BYTE/TEXT streamed parameters".into(),
            ));
        }
        if !self.stream.is_tcp() {
            return Err(Error::Unsupported(
                "cancellation is only supported on TCP connections, not onipcstr".into(),
            ));
        }

        #[cfg(unix)]
        let raw_handle = self.stream.raw_fd();
        #[cfg(windows)]
        let raw_handle = self.stream.raw_socket();

        if !operation.register(self.lifecycle.clone(), raw_handle)? {
            // A cancellation was already requested before registration: no SQL was sent.
            return operation.snapshot();
        }

        // Until finish() runs, dropping this future (e.g. a timeout around the call) must not
        // leave the connection pinned or the requester holding the raw socket handle.
        let _abandon_guard = AbandonOnDrop(operation);

        // Encode the whole group before writing, so an encoding error leaves nothing on the
        // wire and the connection reusable.
        let group = match self.encode_execute_group(stmt, params) {
            Ok(group) => group,
            Err(e) => {
                operation.abort_unregistered();
                return Err(e);
            }
        };
        let sent = match self.stream.write_all(&group).await {
            Ok(()) => self.stream.flush().await,
            Err(e) => Err(e),
        };
        if let Err(e) = sent {
            // Part of the group may have reached the server: its state is unknown, so the
            // connection is discarded (libsqli reports SQLI_CANCEL_OUTCOME_UNKNOWN here).
            return Ok(operation.finish(CancelOutcome::Unknown, true, Some(e.to_string())));
        }

        // From this point on, a cancel request fires the OOB interrupt immediately. If a
        // request already latched while we were sending, fire it now.
        operation.arm();

        let turn_result = self
            .dispatch_turn(TurnResult {
                completion: TurnCompletion::AwaitDone,
                ..TurnResult::default()
            })
            .await;

        let mut generated_serial = None;
        let mut rows_affected = None;
        let mut isamcode = None;
        let (status_ok, sqlcode, kind, message) = match &turn_result {
            Ok(turn) if turn.saw_done => {
                generated_serial = turn.generated_serial;
                rows_affected = Some(turn.rows_affected);
                (true, None, StatusKind::Ok, None)
            }
            Ok(_) => (
                false,
                None,
                StatusKind::ProtoError,
                Some("EXECUTE ended without a terminal DONE response".to_string()),
            ),
            Err(e @ Error::Server { sqlcode, isamcode: isam, .. }) => {
                isamcode = Some(*isam);
                (false, Some(*sqlcode), StatusKind::Server, Some(e.to_string()))
            }
            Err(Error::Io(io_err)) => {
                let kind = if io_err.kind() == std::io::ErrorKind::TimedOut {
                    StatusKind::Timeout
                } else {
                    StatusKind::IoError
                };
                (false, None, kind, Some(io_err.to_string()))
            }
            Err(Error::Protocol(msg)) => (false, None, StatusKind::ProtoError, Some(msg.clone())),
            Err(e) => (false, None, StatusKind::Other, Some(e.to_string())),
        };

        // Matches sqli_cancel_operation_finish: once armed, a non-OK result with no server
        // SQLCODE means we cannot tell whether the DML actually ran, so the connection must be
        // discarded regardless of whether a cancellation was ever requested.
        let response_unknown = !status_ok && sqlcode.unwrap_or(0) == 0;
        let outcome = if status_ok {
            CancelOutcome::Executed
        } else if sqlcode == Some(-213) {
            CancelOutcome::Interrupted
        } else if response_unknown || matches!(kind, StatusKind::IoError | StatusKind::Timeout) {
            CancelOutcome::Unknown
        } else {
            CancelOutcome::Failed
        };

        if status_ok {
            // BEGIN/COMMIT/ROLLBACK WORK run here too; keep the state in step like execute_stmt.
            self.track_transaction_statement(stmt.statement_type());
        }
        let mut snapshot = operation.finish(outcome, response_unknown, message);
        snapshot.generated_serial = generated_serial;
        snapshot.rows_affected = rows_affected;
        snapshot.sqlcode = sqlcode;
        snapshot.isamcode = isamcode;
        Ok(snapshot)
    }

    /// Creates a new Smart Large Object (BLOB / CLOB) on the server and returns its handle.
    ///
    /// Implements the fastpath path of libsqli's `sqli_sblob_create` (`sblob_create_into`):
    /// the cached `SQ_GETROUTINE` handle for `function informix.ifx_lo_create( ifx_lo_spec,
    /// integer,blob)`, then an `SQ_EXFPROUTINE` request carrying the 596-byte `ifx_lo_spec`
    /// UDT, the open mode and a zero-filled locator, answered by `SQ_FPROUTINE` with the
    /// locator (output param 0) and the `lofd` descriptor (output param 1). The returned
    /// handle must be closed with [`sblob_close`](Self::sblob_close).
    pub async fn sblob_create(
        &mut self,
        sblob_type: SblobType,
        options: &SblobOptions,
    ) -> Result<SblobHandle> {
        self.begin_op().await?;
        if !self.is_alive() {
            return Err(Error::InvalidState(
                "connection is not ready for smartblob create".into(),
            ));
        }
        options.validate()?;

        let (fp_handle, dbname) = self.get_lo_create_fphandle().await?;

        // libsqli drains up to 8 pending tail packets from previous commands before the
        // fastpath request; `drain_pending_turns` is the async equivalent.
        self.drain_pending_turns().await?;

        let mode = options.effective_mode() as i32;
        let spec = build_ifx_lo_spec(options);

        let mut req = BytesMut::with_capacity(64 + IFX_LO_SPEC_SIZE + SBLOB_LOCATOR_MAX);
        req.put_u16(Opcode::Exfproutine as u16);
        // The name goes back exactly as SQ_GETROUTINE sent it: length and bytes must agree.
        req.put_u16(u16::try_from(dbname.len()).map_err(|_| {
            Error::Protocol("SQ_GETROUTINE database name exceeds the u16 length field".into())
        })?);
        req.put_slice(&dbname);
        if !dbname.len().is_multiple_of(2) {
            req.put_u8(0);
        }
        req.put_i32(fp_handle);
        req.put_u16(3); // paramCount
        req.put_u16(0); // req_fparam

        req.put_u16(Opcode::Bind as u16);
        req.put_u16(3); // paramCount

        // Param 1: ifx_lo_spec UDT (type 44), payload = BE length + 596 spec bytes.
        req.put_u16(44);
        req.put_u16(0); // owner length
        req.put_u16(11); // table name length
        req.put_slice(b"ifx_lo_spec");
        if (2 + 11) & 1 != 0 {
            req.put_u8(0);
        }
        req.put_u16(0); // not null
        req.put_u16(0); // encoded length
        req.put_u32(wire_len_u32(IFX_LO_SPEC_SIZE, "ifx_lo_spec")?);
        req.put_slice(&spec);

        // Param 2: open mode (integer).
        req.put_u16(2);
        req.put_u16(0); // not null
        req.put_u16(0); // encoded length
        req.put_i32(mode);

        // Param 3: blob UDT, zero-filled locator placeholder.
        req.put_u16(44);
        req.put_u16(0); // owner length
        req.put_u16(4); // table name length
        req.put_slice(b"blob");
        req.put_u16(0); // not null
        req.put_u16(0); // encoded length
        req.put_u32(wire_len_u32(SBLOB_LOCATOR_MAX, "sblob locator")?);
        req.put_slice(&[0u8; SBLOB_LOCATOR_MAX]);

        req.put_u16(Opcode::Eot as u16);
        self.stream.write_all(&req).await?;
        self.stream.flush().await?;

        let op = loop {
            let op = self.stream.read_u16().await?;
            if op != Opcode::Eot as u16 {
                break op;
            }
        };
        if op == Opcode::Err as u16 {
            return Err(self.read_sq_err().await?);
        }
        if op != Opcode::Fproutine as u16 {
            return Err(Error::Protocol(format!(
                "unexpected opcode {op} in fastpath response (expected SQ_FPROUTINE)"
            )));
        }

        let num_params = self.stream.read_u16().await?;
        let mut created_lofd: i32 = -1;
        let mut created_locator: Vec<u8> = Vec::new();
        let mut locator_truncated = false;

        for i in 0..num_params {
            let raw_type = self.stream.read_u16().await?;
            let sqltype = raw_type & 0xFF;
            let is_distinct = (raw_type & 2048) != 0;

            if (sqltype >= 18 && sqltype != 52 && sqltype != 53) || is_distinct {
                let olen = self.stream.read_u16().await? as usize;
                if olen > 0 {
                    self.stream.drain(olen).await?;
                }
                if (2 + olen) & 1 != 0 {
                    self.stream.drain(1).await?;
                }
                let nlen = self.stream.read_u16().await? as usize;
                if nlen > 0 {
                    self.stream.drain(nlen).await?;
                }
                if (2 + nlen) & 1 != 0 {
                    self.stream.drain(1).await?;
                }
            }

            let mut indicator = [0u8; 4];
            self.stream.read_exact(&mut indicator).await?;
            let ind = i16::from_be_bytes([indicator[0], indicator[1]]);
            if ind == -1 {
                continue;
            }

            if matches!(sqltype, 40 | 41 | 44) {
                let udlen = self.stream.read_u32().await? as usize;
                let payload = self.stream.read_bytes(udlen).await?;
                if i == 0 {
                    if udlen > SBLOB_LOCATOR_MAX {
                        locator_truncated = true;
                    } else {
                        created_locator = payload.to_vec();
                    }
                }
                if udlen & 1 != 0 {
                    self.stream.drain(1).await?;
                }
            } else if matches!(sqltype, 2 | 6) {
                let mut int_buf = [0u8; 4];
                self.stream.read_exact(&mut int_buf).await?;
                let value = i32::from_be_bytes(int_buf);
                if i == 1 {
                    created_lofd = value;
                }
            } else {
                return Err(Error::Protocol(format!(
                    "unexpected output parameter type {sqltype} in SQ_FPROUTINE response"
                )));
            }
        }

        self.drain_sblob_trailing().await?;

        if locator_truncated {
            if created_lofd >= 0 {
                let _ = self.sblob_close(created_lofd).await;
            }
            return Err(Error::Protocol(
                "smart large object locator exceeds maximum buffer length".into(),
            ));
        }
        if created_lofd < 0 || created_locator.is_empty() {
            if created_lofd >= 0 {
                let _ = self.sblob_close(created_lofd).await;
            }
            return Err(Error::Protocol(
                "failed to retrieve smart large object descriptor or locator".into(),
            ));
        }

        Ok(SblobHandle::new(created_lofd, sblob_type, created_locator))
    }

    /// Resolves and caches the fastpath routine handle for `informix.ifx_lo_create` via
    /// `SQ_GETROUTINE`, mirroring libsqli's `sqli_get_lo_create_fphandle`. The handle is
    /// cached for the connection's lifetime, as in `sqli_conn_t`.
    async fn get_lo_create_fphandle(&mut self) -> Result<(i32, Vec<u8>)> {
        if self.lo_create_fphandle > 0 {
            return Ok((self.lo_create_fphandle, self.lo_create_dbname.clone()));
        }

        const SIGNATURE: &[u8] = b"function informix.ifx_lo_create( ifx_lo_spec,integer,blob)";

        let mut req = BytesMut::with_capacity(64 + SIGNATURE.len());
        req.put_u16(Opcode::Getroutine as u16);
        req.put_u8(0); // flag
        req.put_u32(wire_len_u32(SIGNATURE.len(), "routine signature")?);
        req.put_slice(SIGNATURE);
        if (4 + SIGNATURE.len()) & 1 != 0 {
            req.put_u8(0);
        }
        req.put_u16(0); // req_fparam
        req.put_u16(Opcode::Eot as u16);
        self.stream.write_all(&req).await?;
        self.stream.flush().await?;

        let op = loop {
            let op = Opcode::try_from(self.stream.read_u16().await?)?;
            match op {
                Opcode::DbopenFlags => self.stream.drain(2).await?,
                Opcode::Eot => {}
                Opcode::Xactstat => self.read_xactstat().await?,
                Opcode::Err => return Err(self.read_sq_err().await?),
                other => break other,
            }
        };
        if op != Opcode::Getroutine {
            return Err(Error::Protocol(format!(
                "unexpected opcode {op} in SQ_GETROUTINE response"
            )));
        }

        let dblen = usize::from(self.stream.read_u16().await?);
        let dbname = if dblen > 0 {
            self.stream.read_bytes(dblen).await?.to_vec()
        } else {
            Vec::new()
        };
        if !dblen.is_multiple_of(2) {
            self.stream.drain(1).await?;
        }

        let handle = self.stream.read_u32().await?.cast_signed();
        self.drain_sblob_trailing().await?;

        if handle <= 0 {
            return Err(Error::Protocol(
                "server returned an invalid routine handle for ifx_lo_create".into(),
            ));
        }

        self.lo_create_fphandle = handle;
        self.lo_create_dbname = dbname.clone();
        Ok((handle, dbname))
    }

    /// Opens a Smart Large Object (BLOB / CLOB) by hexadecimal locator string, the form a
    /// BLOB/CLOB column's [`Row::get_display_value`](crate::Row::get_display_value) returns.
    ///
    /// # Errors
    /// [`Error::InvalidArgument`] if `locator_hex` is empty or not an even number of hex
    /// digits (it is placed into SQL text, so nothing else may pass); otherwise any server
    /// or I/O error, e.g. -937 for a locator the server cannot convert.
    pub async fn sblob_open(&mut self, locator_hex: &str, mode: SblobOpenMode) -> Result<i32> {
        self.begin_op().await?;
        if locator_hex.is_empty()
            || !locator_hex.len().is_multiple_of(2)
            || !locator_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::InvalidArgument(
                "smart-LOB locator must be a non-empty, even-length hex string".into(),
            ));
        }
        let mode_code = mode as i32;
        let sql = format!("SELECT ifx_lo_open('{locator_hex}'::BLOB, {mode_code}) FROM sysmaster:sysdual");
        self.sblob_open_query(&sql).await
    }

    /// Opens a Smart Large Object with a caller-written query whose first column of the
    /// first row is the descriptor, e.g. `SELECT ifx_lo_open(doc, 4) FROM docs WHERE id = 1`
    /// (`sqli_sblob_open_query`). This opens a LOB straight from its column, without the
    /// locator round trip of [`sblob_open`](Self::sblob_open).
    ///
    /// # Errors
    /// Any error of the query; [`Error::Eof`] if it returns no row; [`Error::NullValue`]
    /// for a NULL descriptor; [`Error::Protocol`] for a negative one; the
    /// [`get_i32`](crate::Row::get_i32) errors for a column that is not an integer.
    pub async fn sblob_open_query(&mut self, sql: &str) -> Result<i32> {
        self.begin_op().await?;
        let res = self.query(sql).await?;
        let row = res.rows.first().ok_or(Error::Eof)?;
        let lofd = row.get_i32(0)?.ok_or(Error::NullValue)?;
        if lofd < 0 {
            return Err(Error::Protocol(format!(
                "invalid smart-LOB descriptor {lofd} returned by the server"
            )));
        }
        Ok(lofd)
    }

    /// Closes an open Smart Large Object descriptor handle.
    pub async fn sblob_close(&mut self, lofd: i32) -> Result<()> {
        self.begin_op().await?;
        let sql = format!("SELECT ifx_lo_close({lofd}) FROM sysmaster:sysdual");
        let _ = self.query(&sql).await?;
        Ok(())
    }

    /// Closes the descriptor of a handle from [`sblob_create`](Self::sblob_create); the
    /// written data then becomes visible through the locator, which stays usable for
    /// binding. Idempotent: a closed handle is left alone (`sqli_sblob_close_created`).
    ///
    /// # Errors
    /// Any server or I/O error of the close. The handle counts as closed either way, as in
    /// libsqli, since the descriptor's state is then unknown.
    pub async fn sblob_close_created(&mut self, handle: &mut SblobHandle) -> Result<()> {
        match handle.take_lofd() {
            Some(lofd) => self.sblob_close(lofd).await,
            None => Ok(()),
        }
    }

    /// Drops the creator's reference to a created Smart Large Object (`ifx_lo_release`),
    /// closing its descriptor first if it is open (`sqli_sblob_release`). An object that no
    /// row stores is then freed and can no longer be opened; without this it stays in the
    /// sbspace until the server cleans it up. An object already stored in a column is kept
    /// by its row and stays readable (verified on Informix 14.10; libsqli documents this
    /// case as an error).
    ///
    /// # Errors
    /// Any server or I/O error of the close or the release. A failed close does not stop
    /// the release.
    pub async fn sblob_release(&mut self, mut handle: SblobHandle) -> Result<()> {
        self.begin_op().await?;
        let closed = self.sblob_close_created(&mut handle).await;
        // The server has ifx_lo_release only for BLOB (a CLOB cast fails with -674); the
        // locator layout is the same for both, so libsqli casts every locator to BLOB. The
        // locator comes from the server and is rendered as hex, so the SQL text cannot be
        // injected into.
        let sql = format!(
            "SELECT ifx_lo_release('{}'::BLOB) FROM sysmaster:sysdual",
            handle.locator_hex()
        );
        let res = self.query(&sql).await?;
        let status = res.rows.first().map(|row| row.get_i32(0)).transpose()?.flatten();
        if status != Some(0) {
            return Err(Error::Protocol(format!(
                "ifx_lo_release returned {status:?} instead of 0"
            )));
        }
        closed
    }

    /// Reads up to `max_bytes` from an open Smart Large Object descriptor using SQ_LODATA (subCom = 0).
    pub async fn sblob_read(&mut self, lofd: i32, max_bytes: usize) -> Result<Vec<u8>> {
        self.begin_op().await?;
        if max_bytes == 0 {
            return Ok(Vec::new());
        }

        let lofd_u16 = lofd_wire(lofd)?;
        let req_len = lodata_request_len(max_bytes);

        let mut req = BytesMut::with_capacity(14);
        req.put_u16(Opcode::Lodata as u16);
        req.put_u16(0); // subCom = 0 (LO_READ)
        req.put_u16(lofd_u16);
        req.put_i32(req_len);
        req.put_u16(32000); // bufferSize = 32000
        req.put_u16(Opcode::Eot as u16);

        self.stream.write_all(&req).await?;
        self.stream.flush().await?;

        // Read response header: skip any EOTs until opcode
        let resp_op = loop {
            let op = self.stream.read_u16().await?;
            if op != Opcode::Eot as u16 {
                break op;
            }
        };


        if resp_op == Opcode::Err as u16 {
            return Err(self.read_sblob_sq_err().await?);
        }

        if resp_op != Opcode::Lodata as u16 {
            return Err(Error::Protocol(format!(
                "Unexpected opcode in SQ_LODATA read response: {resp_op}"
            )));
        }

        // Response body: optype(2), file_size(4). The read path ignores optype, as libsqli does.
        let _optype = self.stream.read_u16().await?;
        let file_size = self.read_sblob_size().await?;

        if file_size == 0 {
            // Drain trailing SQ_DONE / SQ_EOT
            self.drain_sblob_trailing().await?;
            return Ok(Vec::new());
        }

        let stream_expected = file_size.min(max_bytes);
        let mut total_streamed = 0usize;
        let mut result_data = Vec::with_capacity(stream_expected);

        while total_streamed < stream_expected {
            let chlen = self.stream.read_u16().await? as usize;
            if chlen == 0 {
                break;
            }

            let to_read = chlen.min(max_bytes.saturating_sub(result_data.len()));
            if to_read > 0 {
                let chunk = self.stream.read_bytes(to_read).await?;
                result_data.extend_from_slice(&chunk);
            }
            if chlen > to_read {
                let discard = chlen - to_read;
                self.stream.drain(discard).await?;
            }

            if !chlen.is_multiple_of(2) {
                self.stream.drain(1).await?;
            }

            total_streamed += chlen;
        }

        self.drain_sblob_trailing().await?;
        Ok(result_data)
    }

    /// Reads with relative seek displacement (`LO_SEEK_CUR`) from an open Smart Large Object
    /// using `SQ_LODATA` (`subCom = 1`).
    pub async fn sblob_read_seek(
        &mut self,
        lofd: i32,
        offset: i64,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        self.begin_op().await?;
        self.sblob_read_seek_whence(lofd, offset, SblobSeekWhence::Cur, max_bytes)
            .await
    }

    /// Reads with seek displacement relative to `whence` (`Set`, `Cur`, or `End`) from an open
    /// Smart Large Object using `SQ_LODATA` (`subCom = 1`).
    ///
    /// # Errors
    /// Returns any I/O, protocol, or server error from the `SQ_LODATA` round-trip.
    pub async fn sblob_read_seek_whence(
        &mut self,
        lofd: i32,
        offset: i64,
        whence: SblobSeekWhence,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        self.begin_op().await?;
        if max_bytes == 0 {
            return Ok(Vec::new());
        }

        let lofd_u16 = lofd_wire(lofd)?;
        let req_len = lodata_request_len(max_bytes);

        let sign: u16 = if offset < 0 { u16::MAX } else { 1 };
        let mag: u64 = offset.unsigned_abs();
        let low32 = (mag & 0xFFFF_FFFF) as u32;
        let high32 = (mag >> 32) as u32;

        let mut req = BytesMut::with_capacity(26);
        req.put_u16(Opcode::Lodata as u16);
        req.put_u16(1); // subCom = 1 (LO_READWITHSEEK)
        req.put_u16(lofd_u16);
        req.put_i32(req_len);
        req.put_u16(32000); // bufferSize = 32000
        req.put_u16(sign);
        req.put_u32(low32);
        req.put_u32(high32);
        req.put_u16(whence as u16);
        req.put_u16(Opcode::Eot as u16);

        self.stream.write_all(&req).await?;
        self.stream.flush().await?;

        let resp_op = loop {
            let op = self.stream.read_u16().await?;
            if op != Opcode::Eot as u16 {
                break op;
            }
        };

        if resp_op == Opcode::Err as u16 {
            return Err(self.read_sblob_sq_err().await?);
        }

        if resp_op != Opcode::Lodata as u16 {
            return Err(Error::Protocol(format!(
                "Unexpected opcode in SQ_LODATA seek response: {resp_op}"
            )));
        }

        let _optype = self.stream.read_u16().await?;
        let remaining_size = self.read_sblob_size().await?;

        if remaining_size == 0 {
            self.drain_sblob_trailing().await?;
            return Ok(Vec::new());
        }

        let stream_expected = remaining_size.min(max_bytes);
        let mut total_streamed = 0usize;
        let mut result_data = Vec::with_capacity(stream_expected);

        while total_streamed < stream_expected {
            let chlen = self.stream.read_u16().await? as usize;
            if chlen == 0 {
                break;
            }

            let to_read = chlen.min(max_bytes.saturating_sub(result_data.len()));
            if to_read > 0 {
                let chunk = self.stream.read_bytes(to_read).await?;
                result_data.extend_from_slice(&chunk);
            }
            if chlen > to_read {
                let discard = chlen - to_read;
                self.stream.drain(discard).await?;
            }

            if !chlen.is_multiple_of(2) {
                self.stream.drain(1).await?;
            }

            total_streamed += chlen;
        }

        self.drain_sblob_trailing().await?;
        Ok(result_data)
    }

    /// Writes data to an open Smart Large Object using SQ_LODATA (subCom = 2).
    ///
    /// The server buffers the bytes in the descriptor until the descriptor is closed: a read
    /// through the same `lofd` reports a zero file size, and the data only becomes visible
    /// through the locator after [`sblob_close`](Self::sblob_close).
    pub async fn sblob_write(&mut self, lofd: i32, data: &[u8]) -> Result<usize> {
        self.begin_op().await?;
        if data.is_empty() {
            return Ok(0);
        }

        let lofd_u16 = lofd_wire(lofd)?;
        let req_len = lodata_request_len(data.len());

        let mut req = BytesMut::with_capacity(12);
        req.put_u16(Opcode::Lodata as u16);
        req.put_u16(2); // subCom = 2 (LO_WRITE)
        req.put_u16(lofd_u16);
        req.put_i32(req_len);
        req.put_u16(32000); // bufferSize

        self.stream.write_all(&req).await?;

        // Stream chunks of at most 32000 bytes
        for chunk in data.chunks(32000) {
            let chunk_size = chunk.len();
            let ch_hdr = u16::try_from(chunk_size)
                .map_err(|_| Error::OutOfRange("LODATA chunk exceeds 64 KiB".into()))?
                .to_be_bytes();
            self.stream.write_all(&ch_hdr).await?;
            self.stream.write_all(chunk).await?;
            if !chunk_size.is_multiple_of(2) {
                self.stream.write_all(&[0u8]).await?;
            }
        }

        // Send SQ_EOT
        let mut eot = BytesMut::with_capacity(2);
        eot.put_u16(Opcode::Eot as u16);
        self.stream.write_all(&eot).await?;
        self.stream.flush().await?;

        // Receive write ack: opcode(2), optype(2), file_size(4)
        let resp_op = loop {
            let op = self.stream.read_u16().await?;
            if op != Opcode::Eot as u16 {
                break op;
            }
        };


        if resp_op == Opcode::Err as u16 {
            return Err(self.read_sblob_sq_err().await?);
        }

        if resp_op != Opcode::Lodata as u16 {
            return Err(Error::Protocol(format!(
                "Unexpected opcode in smartblob write response: {resp_op}"
            )));
        }

        let optype = self.stream.read_u16().await?;
        let resp_size = i32::from_be_bytes(self.stream.read_u32().await?.to_be_bytes());

        self.drain_sblob_trailing().await?;

        if resp_size < 0 {
            // A failed write reports its SQLCODE in place of the size, e.g. -12014 for an
            // unknown descriptor.
            return Err(sblob_status_error(resp_size));
        }
        if optype != 2 {
            return Err(Error::Protocol(format!(
                "smartblob write failed: optype={optype} resp_size={resp_size}"
            )));
        }

        Ok(data.len())
    }

    /// Streams chunks produced by `reader` into an open Smart Large Object (`lofd`), preserving
    /// confirmed `bytes_written` progress if the reader or wire transfer fails mid-upload
    /// (mirrors `libsqli`'s `sqli_sblob_write_stream`).
    ///
    /// `reader` fills the provided buffer slice and returns the number of bytes produced (`0`
    /// signals EOF).
    ///
    /// # Errors
    /// Returns [`SblobWriteStreamError`] containing both the confirmed `bytes_written` count
    /// and the underlying error.
    pub async fn sblob_write_stream<F>(
        &mut self,
        lofd: i32,
        mut reader: F,
    ) -> std::result::Result<u64, SblobWriteStreamError>
    where
        F: FnMut(&mut [u8]) -> Result<usize>,
    {
        const STREAM_CHUNK_BYTES: usize = 32_000;
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut bytes_written: u64 = 0;

        loop {
            let n = match reader(&mut buf) {
                Ok(0) => return Ok(bytes_written),
                Ok(n) => n,
                Err(source) => {
                    return Err(SblobWriteStreamError {
                        bytes_written,
                        source,
                    });
                }
            };
            let Some(chunk) = buf.get(..n) else {
                return Err(SblobWriteStreamError {
                    bytes_written,
                    source: Error::InvalidArgument(format!(
                        "sblob reader returned {n} bytes, exceeding buffer capacity {STREAM_CHUNK_BYTES}"
                    )),
                });
            };
            match self.sblob_write(lofd, chunk).await {
                Ok(written) => {
                    let written_u64 = u64::try_from(written).unwrap_or(u64::MAX);
                    bytes_written = bytes_written.saturating_add(written_u64);
                    if written != n {
                        return Err(SblobWriteStreamError {
                            bytes_written,
                            source: Error::Protocol(format!(
                                "short smartblob write: expected {n} bytes, wrote {written}"
                            )),
                        });
                    }
                }
                Err(source) => {
                    return Err(SblobWriteStreamError {
                        bytes_written,
                        source,
                    });
                }
            }
        }
    }

    /// Opens an independent read-only [`SblobReadCursor`] for `locator_hex`
    /// (mirrors `libsqli`'s `sqli_sblob_reader_open`).
    ///
    /// # Errors
    /// Returns any error from opening the smart large object descriptor.
    pub async fn sblob_reader_open<'a>(
        &'a mut self,
        locator_hex: &str,
    ) -> Result<SblobReadCursor<'a>> {
        self.begin_op().await?;
        let lofd = self.sblob_open(locator_hex, SblobOpenMode::ReadOnly).await?;
        Ok(SblobReadCursor::new(self, lofd))
    }

    /// Convenience method to read Smart-LOB content directly given a hex locator: opens,
    /// reads, and closes the descriptor in one call. Named to match the rest of the
    /// `sblob_*` family (`sblob_open`/`sblob_close`/`sblob_read`/`sblob_write`/
    /// `sblob_create`) instead of standing out as `read_sblob`.
    pub async fn sblob_read_by_locator(&mut self, locator_hex: &str, max_bytes: usize) -> Result<Vec<u8>> {
        self.begin_op().await?;
        let lofd = self.sblob_open(locator_hex, SblobOpenMode::ReadOnly).await?;
        let res = self.sblob_read(lofd, max_bytes).await;
        let _ = self.sblob_close(lofd).await;
        res
    }

    /// Drains the trailing SQ_DONE/SQ_EOT opcodes the server always sends after an SQ_LODATA
    /// read completes. Matches `libsqli`'s `sqli_sblob_read`/`sqli_sblob_read_seek` trailing
    /// loop (`sqli_sblob.c`): it is a hard protocol guarantee that one of these opcodes follows,
    /// so this blocks on the read exactly like the rest of this file's dispatch loop does,
    /// rather than racing a fixed timeout that could truncate the drain under latency and
    /// desynchronize the next request.
    /// Reads an `SQ_ERR` answering an `SQ_LODATA` request with the shared layout-aware parser
    /// and consumes the closing `SQ_EOT`, so the connection stays in sync.
    async fn read_sblob_sq_err(&mut self) -> Result<Error> {
        let (err, saw_eot) = self.read_sq_err_and_eot().await?;
        if !saw_eot {
            self.drain_sblob_trailing().await?;
        }
        Ok(err)
    }

    /// Reads the size of an `SQ_LODATA` read reply. A failed read (captured from Informix
    /// 14.10: unknown descriptor) sends size -1 followed by the SQLCODE as an `i16`, then
    /// `SQ_EOT`; that is consumed and returned as [`Error::Server`].
    async fn read_sblob_size(&mut self) -> Result<usize> {
        let size = i32::from_be_bytes(self.stream.read_u32().await?.to_be_bytes());
        if size < 0 {
            let sqlcode = i16::from_be_bytes(self.stream.read_u16().await?.to_be_bytes());
            self.drain_sblob_trailing().await?;
            return Err(sblob_status_error(i32::from(sqlcode)));
        }
        usize::try_from(size)
            .map_err(|_| Error::Protocol(format!("SQ_LODATA size {size} exceeds usize")))
    }

    /// Drains the trailer of an SBLOB/fastpath turn until `SQ_EOT`, as every trailing loop in
    /// libsqli's `sqli_sblob.c` does: `SQ_DONE` carries a 10-byte payload, every other opcode
    /// is skipped **without consuming payload** — the server terminates a chunk stream with a
    /// bare opcode-0 marker followed by `SQ_EOT`, so a payload-consuming arm would desync the
    /// stream and block. Status packets with fixed payloads (`SQ_DBOPEN_FLAGS`, `SQ_XACTSTAT`)
    /// are only consumed in the fastpath header loop, not here. The loop is bounded so a
    /// malformed trailer cannot spin forever.
    async fn drain_sblob_trailing(&mut self) -> Result<()> {
        for _ in 0..64 {
            let raw = self.stream.read_u16().await?;
            match Opcode::try_from(raw) {
                Ok(Opcode::Eot) => return Ok(()),
                Ok(Opcode::Done) => self.stream.drain(10).await?,
                Ok(_) => {}
                Err(_) => {}
            }
        }
        Err(Error::Protocol(
            "unbounded SQ_LODATA trailer without SQ_EOT (protocol desync)".into(),
        ))
    }
}

/// The error for an `SQ_LODATA` reply that carries a SQLCODE instead of a size. The reply
/// has no text; `Display` shows the catalog message.
fn sblob_status_error(sqlcode: i32) -> Error {
    Error::Server {
        sqlcode,
        isamcode: 0,
        sqlstate: String::new(),
        message: String::new(),
    }
}

/// Represents the execution result of a single statement in a batch.
#[derive(Debug)]
pub struct BatchItemResult {
    pub status: Result<()>,
    pub rows_affected: i64,
}

/// Collection of batch execution items.
#[derive(Debug)]
pub struct BatchResult {
    pub items: Vec<BatchItemResult>,
}

impl BatchResult {
    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn success_count(&self) -> usize {
        self.items.iter().filter(|i| i.status.is_ok()).count()
    }

    pub fn error_count(&self) -> usize {
        self.items.iter().filter(|i| i.status.is_err()).count()
    }
}

#[cfg(test)]
mod generated_serial_tests {
    use super::*;

    #[test]
    fn decode_ifx_int8_serial_zero_sign_is_null() {
        // sign == 0 means "no value" (is_null in libsqli's
        // sqli_decode_ifx_int8), used by SQ_INSERTDONE to signal that no
        // SERIAL8/BIGSERIAL id was generated for this insert.
        let buf = [0u8; 10];
        assert_eq!(decode_ifx_int8_serial(&buf), None);
    }

    #[test]
    fn decode_ifx_int8_serial_positive_value() {
        // sign=+1, lo32=42, hi32=0 -> 42
        let mut buf = [0u8; 10];
        buf[0..2].copy_from_slice(&1i16.to_be_bytes());
        buf[2..6].copy_from_slice(&42u32.to_be_bytes());
        buf[6..10].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(decode_ifx_int8_serial(&buf), Some(42));
    }

    #[test]
    fn decode_ifx_int8_serial_negative_value() {
        // sign=-1, lo32=100, hi32=0 -> -100
        let mut buf = [0u8; 10];
        buf[0..2].copy_from_slice(&(-1i16).to_be_bytes());
        buf[2..6].copy_from_slice(&100u32.to_be_bytes());
        buf[6..10].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(decode_ifx_int8_serial(&buf), Some(-100));
    }

    #[test]
    fn decode_ifx_int8_serial_large_bigserial_value() {
        // A BIGSERIAL-range value spanning both 32-bit words:
        // hi32=1, lo32=0 -> magnitude 2^32.
        let mut buf = [0u8; 10];
        buf[0..2].copy_from_slice(&1i16.to_be_bytes());
        buf[2..6].copy_from_slice(&0u32.to_be_bytes());
        buf[6..10].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(decode_ifx_int8_serial(&buf), Some(1i64 << 32));
    }

    #[test]
    fn decode_ifx_int8_serial_saturates_at_i64_bounds() {
        // Magnitude exceeding i64::MAX saturates instead of wrapping,
        // matching libsqli's saturating cast.
        let mut buf = [0u8; 10];
        buf[0..2].copy_from_slice(&1i16.to_be_bytes());
        buf[2..6].copy_from_slice(&u32::MAX.to_be_bytes());
        buf[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(decode_ifx_int8_serial(&buf), Some(i64::MAX));

        buf[0..2].copy_from_slice(&(-1i16).to_be_bytes());
        assert_eq!(decode_ifx_int8_serial(&buf), Some(i64::MIN));
    }
}

#[cfg(test)]
#[cfg(unix)]
pub(crate) mod protocol_hardening_tests {
    use super::*;
    use crate::connection::cancel::{CancelDisposition, LC_PINNED};
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixStream;

    pub(crate) fn make_mock_connection(
        client_stream: UnixStream,
        params: ConnectParams,
        remove_64k_limit: bool,
    ) -> Connection {
        let capabilities = ServerCapabilities {
            remove_64k_limit,
            ..ServerCapabilities::default()
        };
        Connection {
            stream: SqliStream::from_unix_stream(client_stream),
            params,
            capabilities,
            state: ConnectionState::Ready,
            in_transaction: false,
            autocommit: true,
            in_batch: false,
            isolation_level: None,
            cursor_holdability: CursorHoldability::CloseAtCommit,
            trim_trailing_spaces: true,
            strict_protocol: false,
            eot_wait_ms: 0,
            lo_create_fphandle: -1,
            lo_create_dbname: Vec::new(),
            lifecycle: Arc::new(AtomicU8::new(0)),
            open_cursors: HashMap::new(),
            abandoned_statements: Vec::new(),
            fetch_in_flight: false,
            scroll_statements: HashSet::new(),
            ansi_mode: false,
        }
    }

    #[tokio::test]
    async fn discarded_connection_reports_not_alive() {
        let (client_io, _server_io) = UnixStream::pair().unwrap();
        let conn = make_mock_connection(client_io, ConnectParams::default(), true);
        assert!(conn.is_alive());

        conn.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
        assert!(conn.is_discarded());
        assert!(!conn.is_alive());
    }

    #[tokio::test]
    async fn connection_with_open_transaction_stays_alive() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        // The server acknowledges SQ_BEGIN with SQ_EOT.
        let eot = (Opcode::Eot as u16).to_be_bytes();
        server_io.write_all(&eot).await.unwrap();
        conn.begin().await.unwrap();

        assert_eq!(conn.state(), ConnectionState::InTransaction);
        assert!(
            conn.is_alive(),
            "an open transaction must not make the connection unusable"
        );
    }

    #[tokio::test]
    async fn effective_fetch_buf_size_honors_params_and_legacy_cap() {
        let (client_io, _server_io) = UnixStream::pair().unwrap();
        let mut params = ConnectParams::default();
        params.fetch_buf_size = 65_536;
        let conn = make_mock_connection(client_io, params.clone(), true);
        assert_eq!(conn.effective_fetch_buf_size(), 65_536);

        let (client_io2, _server_io2) = UnixStream::pair().unwrap();
        let legacy_conn = make_mock_connection(client_io2, params, false);
        assert_eq!(legacy_conn.effective_fetch_buf_size(), LEGACY_MAX_FETCH_BUF_SIZE);

        let (client_io3, _server_io3) = UnixStream::pair().unwrap();
        let mut tiny_params = ConnectParams::default();
        tiny_params.fetch_buf_size = 64;
        let tiny_conn = make_mock_connection(client_io3, tiny_params, true);
        assert_eq!(tiny_conn.effective_fetch_buf_size(), MIN_FETCH_BUF_SIZE);
    }

    #[tokio::test]
    async fn sq_cost_parses_opcode_shaped_values_without_heuristics() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        // Send SQ_COST (55) whose two 32-bit payload fields start with SQ_EOT (12) and SQ_DONE (15),
        // followed by SQ_EOT (12). With the old opcode heuristic this would misparse the payload!
        let mut wire = BytesMut::new();
        wire.put_u16(Opcode::Cost as u16);
        wire.put_u32(0x000C_000F); // estimated_rows starting with 0x000C (SQ_EOT)
        wire.put_u32(0x000D_000E); // cost starting with 0x000D (SQ_ERR)
        wire.put_u16(Opcode::Eot as u16);

        server_io.write_all(&wire).await.unwrap();
        server_io.flush().await.unwrap();

        let turn = TurnResult {
            require_eot: true,
            ..TurnResult::default()
        };
        let turn = conn.dispatch_turn(turn).await.unwrap();
        assert!(turn.saw_eot);
        assert_eq!(
            turn.cost,
            Some(QueryCost {
                estimated_rows: 0x000C_000F,
                cost: 0x000D_000E,
            })
        );
    }

    /// Writes an `SQ_DONE` (narrow row-id layout) for `rows` affected rows, followed by `SQ_EOT`.
    fn put_done_and_eot(wire: &mut BytesMut, rows: i32) {
        wire.put_u16(Opcode::Done as u16);
        wire.put_u16(0); // warnings
        wire.put_i32(rows);
        wire.put_i32(0); // row id
        wire.put_u32(0); // errd1
        wire.put_u16(Opcode::Eot as u16);
    }

    /// Runs `execute_stmt` for a statement of `statement_type` against a scripted server and
    /// returns the raw client requests in order. The server answers `SQ_BEGIN` with `SQ_EOT`
    /// and `SQ_EXECUTE` with `SQ_DONE` + `SQ_EOT`.
    async fn run_execute_stmt(
        conn: &mut Connection,
        server_io: UnixStream,
        statement_type: u16,
    ) -> Vec<[u8; 4]> {
        use tokio::io::AsyncReadExt;
        let mut server_io = server_io;
        let stmt = PreparedStatement::new(7, statement_type, 0, Vec::new());
        let server = tokio::spawn(async move {
            let mut seen = Vec::new();
            loop {
                let mut head = [0u8; 4];
                server_io.read_exact(&mut head).await.unwrap();
                seen.push(head);
                if head == [0, Opcode::Eot as u8, 0, Opcode::Begin as u8] {
                    let eot = (Opcode::Eot as u16).to_be_bytes();
                    server_io.write_all(&eot).await.unwrap();
                    continue;
                }
                // SQ_ID <id> SQ_EXECUTE SQ_EOT
                let mut tail = [0u8; 4];
                server_io.read_exact(&mut tail).await.unwrap();
                seen.push(tail);
                let mut reply = BytesMut::new();
                put_done_and_eot(&mut reply, 1);
                server_io.write_all(&reply).await.unwrap();
                return seen;
            }
        });
        conn.execute_stmt(&stmt, &[]).await.unwrap();
        server.await.unwrap()
    }

    const BEGIN_REQUEST: [u8; 4] = [0, Opcode::Eot as u8, 0, Opcode::Begin as u8];

    #[tokio::test]
    async fn manual_mode_opens_transaction_before_data_access() {
        let (client_io, server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        conn.set_autocommit(false).unwrap();

        let seen = run_execute_stmt(&mut conn, server_io, STMT_INSERT).await;
        assert_eq!(seen.first(), Some(&BEGIN_REQUEST), "{seen:?}");
        assert!(conn.in_transaction());
    }

    #[tokio::test]
    async fn manual_mode_does_not_open_transaction_for_ddl_or_set() {
        for statement_type in [1u16, 9, 31, 34, 50] {
            let (client_io, server_io) = UnixStream::pair().unwrap();
            let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
            conn.set_autocommit(false).unwrap();

            let seen = run_execute_stmt(&mut conn, server_io, statement_type).await;
            assert!(
                !seen.contains(&BEGIN_REQUEST),
                "type {statement_type}: {seen:?}"
            );
        }
    }

    #[tokio::test]
    async fn sql_text_transaction_statements_update_transaction_state() {
        let (client_io, server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        run_execute_stmt(&mut conn, server_io, STMT_BEGIN_WORK).await;
        assert!(conn.in_transaction(), "BEGIN WORK");

        let (client_io, server_io) = UnixStream::pair().unwrap();
        conn.stream = SqliStream::from_unix_stream(client_io);
        run_execute_stmt(&mut conn, server_io, STMT_COMMIT_WORK).await;
        assert!(!conn.in_transaction(), "COMMIT WORK");

        conn.in_transaction = true;
        let (client_io, server_io) = UnixStream::pair().unwrap();
        conn.stream = SqliStream::from_unix_stream(client_io);
        run_execute_stmt(&mut conn, server_io, STMT_ROLLBACK_WORK).await;
        assert!(!conn.in_transaction(), "ROLLBACK WORK");
    }

    #[tokio::test]
    async fn savepoint_rejects_empty_name_before_any_request() {
        let (client_io, _server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        conn.in_transaction = true;
        // No server reply is scripted: sending anything would end in an I/O error instead.
        let err = conn.savepoint_set("", false).await.unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn savepoint_name_is_sent_in_the_database_code_set() {
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut params = ConnectParams::default();
        params.db_locale = "de_DE.8859-1".into();
        let mut conn = make_mock_connection(client_io, params, true);
        conn.in_transaction = true;

        let eot = (Opcode::Eot as u16).to_be_bytes();
        server_io.write_all(&eot).await.unwrap();
        conn.savepoint_set("spä", true).await.unwrap();

        // opcode, len=3, "sp" + 0xE4 (ISO-8859-1), pad, unique=1, EOT
        let mut req = [0u8; 12];
        server_io.read_exact(&mut req).await.unwrap();
        let op = (Opcode::Sqlisetsvpt as u16).to_be_bytes();
        let eot = Opcode::Eot as u8;
        let expected = [op[0], op[1], 0, 3, b's', b'p', 0xE4, 0, 0, 1, 0, eot];
        assert_eq!(req, expected);
    }

    #[tokio::test]
    async fn savepoint_rejects_name_longer_than_the_wire_field() {
        let (client_io, _server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        conn.in_transaction = true;
        let name = "s".repeat(70_000);
        let err = conn.savepoint_release(&name).await.unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn batches_do_not_nest_and_end_requires_an_active_batch() {
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        let err = conn.batch_end().await.unwrap_err();
        assert!(
            matches!(err, Error::InvalidState(_)),
            "end without begin: {err:?}"
        );

        conn.batch_begin().await.unwrap();
        let err = conn.batch_begin().await.unwrap_err();
        assert!(
            matches!(err, Error::InvalidState(_)),
            "nested begin: {err:?}"
        );
        conn.batch_end().await.unwrap();

        // Exactly one SQ_BATCHSTART and one SQ_BATCHEND reached the server.
        let mut sent = [0u8; 4];
        server_io.read_exact(&mut sent).await.unwrap();
        let start = (Opcode::Batchstart as u16).to_be_bytes();
        let end = (Opcode::Batchend as u16).to_be_bytes();
        assert_eq!(sent, [start[0], start[1], end[0], end[1]]);
        drop(conn);
        let mut rest = Vec::new();
        server_io.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "unexpected extra requests: {rest:?}");
    }

    #[test]
    fn negotiated_protocol_bits_are_all_kept() {
        // SQ_PROTOCOLS reply of the Informix 14.10 test servers.
        let reply = b"\xbd\xbe\x9f\xfe\x7f\xbf\xff\xef\xf9";
        let conacc = ServerCapabilities {
            cap_1: 316,
            ..ServerCapabilities::default()
        };
        let caps = merge_protocol_capabilities(conacc, ServerCapabilities::parse_protocols(reply));
        assert_eq!(caps.cap_1, 316, "CONACC word must survive");
        assert!(caps.named_parameters, "named parameters negotiated");
        assert!(!caps.narrow_tuple, "wide tuples negotiated");
        assert!(caps.has_pam && caps.remove_64k_limit && caps.extended_describe);
    }

    #[tokio::test]
    async fn execute_stmt_sends_bind_and_execute_as_one_group() {
        use crate::statement::ParameterValue;
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        let stmt = PreparedStatement::new(9, STMT_INSERT, 1, Vec::new());
        let params = [ParameterValue::Int(42)];

        let mut expected = conn.encode_bind(&stmt, &params).unwrap();
        expected.put_u16(Opcode::Execute as u16);
        expected.put_u16(Opcode::Eot as u16);
        let expected_len = expected.len();

        let server = tokio::spawn(async move {
            let mut got = vec![0u8; expected_len];
            server_io.read_exact(&mut got).await.unwrap();
            let mut reply = BytesMut::new();
            put_done_and_eot(&mut reply, 1);
            server_io.write_all(&reply).await.unwrap();
            (got, server_io)
        });
        let res = conn.execute_stmt(&stmt, &params).await.unwrap();
        let (got, _server_io) = server.await.unwrap();
        assert_eq!(got, expected.to_vec(), "BIND must not be a group of its own");
        assert_eq!(res.rows_affected, 1);
    }

    #[tokio::test]
    async fn execute_result_waits_for_done_after_an_early_eot() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        conn.eot_wait_ms = 1;
        let stmt = PreparedStatement::new(9, STMT_INSERT, 0, Vec::new());

        let server = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut req = [0u8; 8];
            server_io.read_exact(&mut req).await.unwrap();
            // An EOT first, then DONE much later than the EOT wait (slow network).
            let eot = (Opcode::Eot as u16).to_be_bytes();
            server_io.write_all(&eot).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let mut reply = BytesMut::new();
            put_done_and_eot(&mut reply, 1);
            server_io.write_all(&reply).await.unwrap();
            server_io
        });
        let res = conn.execute_stmt(&stmt, &[]).await.unwrap();
        let _server_io = server.await.unwrap();
        assert_eq!(res.rows_affected, 1, "result taken from the early EOT");
    }

    #[tokio::test]
    async fn cursor_open_waits_for_the_bind_reply() {
        use crate::statement::ParameterValue;
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        let stmt = PreparedStatement::new(9, STMT_SELECT, 1, Vec::new());
        let params = [ParameterValue::Int(42)];
        let mut bind_group = conn.encode_bind(&stmt, &params).unwrap();
        bind_group.put_u16(Opcode::Eot as u16);
        let bind_len = bind_group.len();

        let server = tokio::spawn(async move {
            let mut got = vec![0u8; bind_len];
            server_io.read_exact(&mut got).await.unwrap();
            assert_eq!(got, bind_group.to_vec());
            // Nothing else may arrive before the bind is acknowledged.
            let mut probe = [0u8; 2];
            let early =
                tokio::time::timeout(std::time::Duration::from_millis(50), server_io.read(&mut probe)).await;
            assert!(early.is_err(), "client sent OPEN before the bind reply");
            let eot = (Opcode::Eot as u16).to_be_bytes();
            server_io.write_all(&eot).await.unwrap();
            // The OPEN group follows now: SQ_ID <id> SQ_CURNAME ...
            let mut open_head = [0u8; 6];
            server_io.read_exact(&mut open_head).await.unwrap();
            assert_eq!(open_head, [0, 4, 0, 9, 0, Opcode::Curname as u8]);
            // Ending the conversation makes query_stmt fail; only the order matters here.
        });
        let _ = conn.query_stmt(&stmt, &params).await;
        server.await.unwrap();
    }

    /// Appends an `SQ_ERR` (-201, ISAM 0, message "ab") as sent with `remove_64k_limit`.
    fn put_sq_err(wire: &mut BytesMut) {
        wire.put_u16(Opcode::Err as u16);
        wire.put_i16(-201);
        wire.put_i16(0);
        wire.put_u32(0); // statement offset (4 bytes with remove_64k_limit)
        wire.put_u16(2);
        wire.put_slice(b"ab");
    }

    #[tokio::test]
    async fn error_turn_reads_on_to_a_late_eot() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        let server = tokio::spawn(async move {
            let mut wire = BytesMut::new();
            put_sq_err(&mut wire);
            server_io.write_all(&wire).await.unwrap();
            // The closing EOT arrives after the error EOT wait.
            tokio::time::sleep(std::time::Duration::from_millis(SQ_ERR_EOT_WAIT_MS + 40)).await;
            let mut tail = BytesMut::new();
            tail.put_u16(Opcode::Eot as u16);
            tail.put_u16(0x7777); // marker: first bytes of the next exchange
            server_io.write_all(&tail).await.unwrap();
            server_io
        });
        let res = conn
            .dispatch_turn(TurnResult {
                require_eot: true,
                ..TurnResult::default()
            })
            .await;
        let _server_io = server.await.unwrap();
        assert!(
            matches!(res, Err(Error::Server { sqlcode: -201, .. })),
            "got {res:?}"
        );
        // The error turn's EOT was consumed; the next read sees the next exchange.
        assert_eq!(conn.stream.read_u16().await.unwrap(), 0x7777);
    }

    #[tokio::test]
    async fn put_error_does_not_claim_an_unread_eot() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        let server = tokio::spawn(async move {
            let mut wire = BytesMut::new();
            wire.put_u16(18); // SQ_PUTERROR
            wire.put_u32(3); // rows inserted before the failure
            let mut err = BytesMut::new();
            put_sq_err(&mut err);
            wire.put_slice(&err[2..]); // SQ_PUTERROR carries the SQ_ERR payload without opcode
            server_io.write_all(&wire).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(SQ_ERR_EOT_WAIT_MS + 40)).await;
            let mut tail = BytesMut::new();
            tail.put_u16(Opcode::Eot as u16);
            tail.put_u16(0x7777);
            server_io.write_all(&tail).await.unwrap();
            server_io
        });
        let turn = conn
            .dispatch_turn(TurnResult {
                require_eot: true,
                capture_put_error: true,
                ..TurnResult::default()
            })
            .await
            .unwrap();
        let _server_io = server.await.unwrap();
        assert!(turn.put_error.is_some());
        assert!(turn.saw_eot);
        assert_eq!(conn.stream.read_u16().await.unwrap(), 0x7777);
    }

    /// Feeds `opcode` followed by `SQ_DONE` + `SQ_EOT` to one turn.
    async fn turn_with_leading_opcode(strict: bool, opcode: u16) -> Result<TurnResult> {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        conn.set_strict_protocol(strict);
        let mut wire = BytesMut::new();
        wire.put_u16(opcode);
        put_done_and_eot(&mut wire, 1);
        server_io.write_all(&wire).await.unwrap();
        conn.dispatch_turn(TurnResult::default()).await
    }

    /// An extended SQ_DESCRIBE with one INT column `id` whose owner and type name are 257
    /// bytes each (odd, so each is padded), and the names table `names` (`names_len` long).
    fn extended_describe(names: &[u8]) -> BytesMut {
        let mut wire = BytesMut::new();
        wire.put_u16(Opcode::Describe as u16);
        wire.put_u16(2); // SELECT
        wire.put_u16(7); // statement id
        wire.put_u32(0); // cost
        wire.put_u16(4); // tuple size
        wire.put_u16(1); // fields
        wire.put_u32(u32::try_from(names.len()).unwrap());
        wire.put_u32(0); // field index
        wire.put_u32(0); // tuple offset
        wire.put_u16(2); // INT
        wire.put_u32(0); // extended info
        for _ in 0..2 {
            wire.put_u16(257);
            wire.put_slice(&[b'x'; 257]);
            wire.put_u8(0); // pad
        }
        wire.put_u16(0); // reference
        wire.put_u16(4); // alignment
        wire.put_u32(0); // source type
        wire.put_u32(4); // length
        wire.put_slice(names);
        if !names.len().is_multiple_of(2) {
            wire.put_u8(0);
        }
        wire
    }

    async fn dispatch_extended_describe(wire: BytesMut) -> Result<TurnResult> {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        conn.capabilities.extended_describe = true;
        server_io.write_all(&wire).await.unwrap();
        server_io.shutdown().await.unwrap();
        let result = conn.dispatch_turn(TurnResult::default()).await;
        drop(server_io);
        result
    }

    /// libsqli's `test_dispatch_extended_names_and_padding`.
    #[tokio::test]
    async fn extended_describe_names_and_padding_like_libsqli() {
        let mut wire = extended_describe(b"id\0");
        put_done_and_eot(&mut wire, 0);
        let turn = dispatch_extended_describe(wire.clone()).await.unwrap();
        let col = &turn.columns[0];
        assert_eq!(col.name, "id");
        assert_eq!(col.col_type, ColumnType::Int);
        assert_eq!(col.encoded_length, 4);
        assert_eq!(col.type_name.as_deref().map(str::len), Some(257));

        // Cut before each padding byte: the reader must fail, not misalign.
        // Header 18 bytes, field 14, owner length 2: the owner pad is at 34 + 257; then
        // 1 + 2 + 257 to the type-name pad; then 1 + 12 + 4 + 3 to the names pad.
        for cut in [291, 551, 567] {
            assert_eq!(wire[cut], 0, "cut {cut} must be a padding byte");
            let err = dispatch_extended_describe(BytesMut::from(&wire[..cut]))
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Io(_)), "cut at {cut}: {err:?}");
        }

        // A names table without its NUL is malformed (libsqli: SQLI_PROTO_ERROR).
        let mut wire = extended_describe(b"idx");
        put_done_and_eot(&mut wire, 0);
        let err = dispatch_extended_describe(wire).await.unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{err:?}");
    }

    /// Writes `wire`, closes the server's write side and dispatches one default turn.
    async fn dispatch_wire(wire: &[u8]) -> (Connection, Result<TurnResult>) {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), false);
        server_io.write_all(wire).await.unwrap();
        server_io.shutdown().await.unwrap();
        let result = conn.dispatch_turn(TurnResult::default()).await;
        (conn, result)
    }

    /// SQ_XACTSTAT moves the transaction state the way the server reports it (captured from
    /// 14.10: event, new level, old level); an ANSI database keeps its open transaction.
    #[tokio::test]
    async fn xactstat_follows_the_servers_transaction_state() {
        let notice = |event: u16, new_level: u16, old_level: u16| {
            let mut wire = BytesMut::new();
            wire.put_u16(Opcode::Xactstat as u16);
            wire.put_u16(event);
            wire.put_u16(new_level);
            wire.put_u16(old_level);
            put_done_and_eot(&mut wire, 0);
            wire
        };
        for ansi in [false, true] {
            let (client_io, mut server_io) = UnixStream::pair().unwrap();
            let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
            conn.ansi_mode = ansi;
            conn.in_transaction = true;
            conn.open_cursors
                .insert(3, CursorHoldability::HoldOverCommit);
            server_io.write_all(&notice(2, 0, 1)).await.unwrap(); // rollback
            conn.dispatch_turn(TurnResult::default()).await.unwrap();
            assert_eq!(conn.in_transaction(), ansi, "ansi={ansi}");
            assert_eq!(conn.open_cursors.is_empty(), !ansi, "ansi={ansi}");

            conn.in_transaction = false;
            server_io.write_all(&notice(0, 1, 0)).await.unwrap(); // begin
            conn.dispatch_turn(TurnResult::default()).await.unwrap();
            assert_eq!(conn.in_transaction(), !ansi, "ansi={ansi}");
        }
    }

    /// libsqli's `test_dispatch_insertdone_exposes_generated_serial8`.
    #[tokio::test]
    async fn insertdone_exposes_a_generated_serial8() {
        let serial: u64 = 1_234_567_890_123;
        let mut wire = BytesMut::new();
        wire.put_u16(Opcode::Insertdone as u16);
        wire.put_i16(1); // sign
        wire.put_u32((serial & 0xFFFF_FFFF) as u32);
        wire.put_u32((serial >> 32) as u32);
        wire.put_i64(0); // BIGSERIAL field
        put_done_and_eot(&mut wire, 1);
        let (_conn, turn) = dispatch_wire(&wire).await;
        let turn = turn.unwrap();
        assert_eq!(turn.generated_serial, Some(1_234_567_890_123));
        assert_eq!(turn.rows_affected, 1);
    }

    /// SQ_INSERTDONE as 14.10 sends it for a BIGSERIAL table (captured): an empty SERIAL8
    /// field, then the BIGSERIAL value. 70000 used to leave `0001 1170` to be read as
    /// opcodes, which hid the DONE and hung the turn.
    #[tokio::test]
    async fn insertdone_exposes_a_generated_bigserial() {
        let mut wire = BytesMut::new();
        wire.put_u16(Opcode::Insertdone as u16);
        wire.put_slice(&[0, 1, 0, 0, 0, 0, 0, 0, 0, 0]); // SERIAL8: sign 1, value 0
        wire.put_i64(70_000);
        put_done_and_eot(&mut wire, 1);
        let (_conn, turn) = dispatch_wire(&wire).await;
        let turn = turn.unwrap();
        assert_eq!(turn.generated_serial, Some(70_000));
        assert_eq!(turn.rows_affected, 1);
    }

    /// libsqli's `test_dispatch_error_response_drains_truncated_string`: a 699-byte message
    /// (odd, so padded) after a short statement offset, then SQ_EOT; all of it is consumed.
    #[tokio::test]
    async fn long_error_message_and_its_eot_are_consumed() {
        let message = "x".repeat(699);
        let mut wire = BytesMut::new();
        wire.put_u16(Opcode::Err as u16);
        wire.put_i16(-100);
        wire.put_i16(0);
        wire.put_u16(0); // statement offset (short form)
        wire.put_u16(699);
        wire.put_slice(message.as_bytes());
        wire.put_u8(0); // pad
        wire.put_u16(Opcode::Eot as u16);
        let (mut conn, turn) = dispatch_wire(&wire).await;
        match turn {
            Err(Error::Server {
                sqlcode: -100,
                message: m,
                ..
            }) => assert_eq!(m, message),
            other => panic!("{other:?}"),
        }
        assert_eq!(conn.stream.peek_u16(100).await.unwrap(), None);
    }

    /// libsqli's `test_receive_done_drains_dbopen_flags`.
    #[tokio::test]
    async fn done_followed_by_dbopen_flags_is_drained() {
        let mut wire = BytesMut::new();
        put_done_and_eot(&mut wire, 1);
        wire.truncate(wire.len() - 2); // no SQ_EOT, as in the C fixture
        wire.put_u16(0); // SQ_DBOPEN_FLAGS
        wire.put_u16(1);
        wire.put_u16(Opcode::Eot as u16);
        let (mut conn, turn) = dispatch_wire(&wire).await;
        let turn = turn.unwrap();
        assert_eq!(turn.rows_affected, 1);
        assert_eq!(conn.stream.peek_u16(100).await.unwrap(), None);
    }

    /// The column descriptors of libsqli's dispatch fixtures: two INT columns typed 0x0102
    /// (INT with the NOT NULL bit), then two rows.
    #[tokio::test]
    async fn not_null_columns_keep_their_type_and_rows() {
        let mut wire = BytesMut::new();
        wire.put_u16(Opcode::Describe as u16);
        wire.put_u16(STMT_SELECT);
        wire.put_u16(1); // statement id
        wire.put_u32(0); // cost
        wire.put_u16(8); // tuple size
        wire.put_u16(2); // fields
        wire.put_u16(4); // names length
        for i in 0..2u32 {
            wire.put_u32(i); // field index
            wire.put_u32(i * 4); // tuple offset
            wire.put_u16(0x0102);
            wire.put_u16(4);
        }
        wire.put_slice(b"a\0b\0");
        for (a, b) in [(1, 2), (3, 4)] {
            wire.put_u16(Opcode::Tuple as u16);
            wire.put_u16(0);
            wire.put_u32(8);
            wire.put_i32(a);
            wire.put_i32(b);
        }
        put_done_and_eot(&mut wire, 2);
        let (_conn, turn) = dispatch_wire(&wire).await;
        let turn = turn.unwrap();
        assert_eq!(turn.columns.len(), 2);
        for col in &turn.columns {
            assert_eq!(col.col_type, ColumnType::Int);
            assert_eq!(col.flags & 0x0100, 0x0100, "NOT NULL bit kept");
        }
        assert_eq!(turn.columns[1].name, "b");
        let values: Vec<_> = turn
            .rows
            .iter()
            .map(|r| (r.get_i32(0).unwrap(), r.get_i32(1).unwrap()))
            .collect();
        assert_eq!(values, [(Some(1), Some(2)), (Some(3), Some(4))]);
    }

    #[tokio::test]
    async fn sq_reassoc_is_ignored_like_libsqli() {
        for strict in [false, true] {
            let turn = turn_with_leading_opcode(strict, SQ_REASSOC).await.unwrap();
            assert!(turn.saw_done, "strict={strict}");
        }
    }

    #[tokio::test]
    async fn unknown_opcode_is_fatal_only_in_strict_mode() {
        let turn = turn_with_leading_opcode(false, 500).await.unwrap();
        assert!(turn.saw_done);
        assert_eq!(turn.rows_affected, 1);

        let err = turn_with_leading_opcode(true, 500).await.unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "got {err:?}");
    }

    /// In strict mode an unknown opcode also discards the connection: its payload cannot be
    /// framed, so nothing after it on the wire can be trusted.
    #[tokio::test]
    async fn an_unknown_opcode_in_strict_mode_discards_the_connection() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        conn.set_strict_protocol(true);
        let mut wire = BytesMut::new();
        wire.put_u16(98); // SQ_FILE, not handled
        put_done_and_eot(&mut wire, 1);
        server_io.write_all(&wire).await.unwrap();
        let err = conn.dispatch_turn(TurnResult::default()).await.unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "got {err:?}");
        assert!(conn.is_discarded());
    }

    #[test]
    fn strict_protocol_is_the_default() {
        assert!(strict_protocol_from(None));
        for on in ["1", "true", "yes", "on", ""] {
            assert!(strict_protocol_from(Some(on)), "{on:?}");
        }
        for off in ["0", "false", "No", " off "] {
            assert!(!strict_protocol_from(Some(off)), "{off:?}");
        }
    }

    #[tokio::test]
    async fn prepared_cursor_open_carries_hold_flag() {
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        conn.set_cursor_holdability(CursorHoldability::HoldOverCommit);
        let stmt = PreparedStatement::new(9, STMT_SELECT, 0, Vec::new());

        let server = tokio::spawn(async move {
            // SQ_ID id SQ_CURNAME len "_ifxc000000000000" pad SQ_HOLD SQ_OPEN SQ_EOT
            let mut open = [0u8; 32];
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                server_io.read_exact(&mut open),
            )
            .await
            .expect("OPEN without SQ_HOLD is shorter")
            .unwrap();
            let eot = (Opcode::Eot as u16).to_be_bytes();
            server_io.write_all(&eot).await.unwrap();
            (open, server_io)
        });
        let stream = conn.query_stmt_stream(&stmt, &[]).await;
        let (open, _server_io) = server.await.unwrap();
        assert!(stream.is_ok());
        assert_eq!(
            open[26..],
            [0, Opcode::Hold as u8, 0, Opcode::Open as u8, 0, 12]
        );
    }

    /// libsqli's `test_send_open_scroll_hold_cursor`: the OPEN group ends with SQ_SCROLL,
    /// SQ_HOLD, SQ_OPEN, SQ_EOT.
    #[tokio::test]
    async fn scrollable_hold_cursor_open_ends_with_scroll_hold_open() {
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        conn.set_cursor_holdability(CursorHoldability::HoldOverCommit);
        let server = tokio::spawn(async move {
            let mut open = [0u8; 34];
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                server_io.read_exact(&mut open),
            )
            .await
            .expect("OPEN group")
            .unwrap();
            let eot = (Opcode::Eot as u16).to_be_bytes();
            server_io.write_all(&eot).await.unwrap();
            (open, server_io)
        });
        conn.open_cursor(0x1234, true).await.unwrap();
        let (open, _server_io) = server.await.unwrap();
        assert_eq!(open[..4], [0, Opcode::Id as u8, 0x12, 0x34]);
        assert_eq!(
            open[26..],
            [
                0,
                Opcode::Scroll as u8,
                0,
                Opcode::Hold as u8,
                0,
                Opcode::Open as u8,
                0,
                12
            ]
        );
    }

    #[tokio::test]
    async fn reexecuting_a_statement_closes_its_open_cursor_first() {
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        let stmt = PreparedStatement::new(9, STMT_SELECT, 0, Vec::new());
        let eot = (Opcode::Eot as u16).to_be_bytes();

        let server = tokio::spawn(async move {
            let limit = std::time::Duration::from_secs(2);
            let mut open = [0u8; 30];
            server_io.read_exact(&mut open).await.unwrap();
            server_io.write_all(&eot).await.unwrap();
            // Second execution: SQ_ID 9 SQ_CLOSE SQ_EOT must come before the new OPEN.
            let mut close = [0u8; 8];
            server_io.read_exact(&mut close).await.unwrap();
            server_io.write_all(&eot).await.unwrap();
            tokio::time::timeout(limit, server_io.read_exact(&mut open))
                .await
                .expect("no OPEN after the CLOSE")
                .unwrap();
            server_io.write_all(&eot).await.unwrap();
            (close, open, server_io)
        });
        drop(conn.query_stmt_stream(&stmt, &[]).await.unwrap());
        drop(conn.query_stmt_stream(&stmt, &[]).await.unwrap());
        let (close, open, _server_io) = server.await.unwrap();
        assert_eq!(close, [0, 4, 0, 9, 0, Opcode::Close as u8, 0, 12]);
        assert_eq!(open[..6], [0, 4, 0, 9, 0, Opcode::Curname as u8]);
    }

    #[tokio::test]
    async fn commit_forgets_only_cursors_without_hold() {
        let (client_io, _server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        conn.open_cursors
            .insert(1, CursorHoldability::CloseAtCommit);
        conn.open_cursors
            .insert(2, CursorHoldability::HoldOverCommit);
        conn.track_transaction_statement(STMT_COMMIT_WORK);
        assert_eq!(
            conn.open_cursors.keys().copied().collect::<Vec<_>>(),
            vec![2]
        );
        conn.track_transaction_statement(STMT_ROLLBACK_WORK);
        assert!(conn.open_cursors.is_empty());
    }

    /// A mock connection over loopback TCP (cancellation requires TCP) and its server end.
    async fn make_tcp_mock_connection() -> (Connection, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let (unused, _) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(unused, ConnectParams::default(), true);
        conn.stream = SqliStream::from_tcp_stream(client);
        (conn, server)
    }

    /// Every statement type `execute_stmt` runs as `SQ_EXECUTE` is accepted (a request made
    /// before the start ends it unsent); statements that return rows are refused.
    #[tokio::test]
    async fn cancelable_execute_accepts_every_statement_executed_without_cursor() {
        // 3 SELECT INTO TEMP, 4-6 DML, 7/8 WHERE CURRENT OF, 16 CREATE INDEX, 29 ALTER TABLE,
        // 30 UPDATE STATISTICS, 32/33 DELETE/UPDATE without WHERE, 34-36 transaction
        // statements, 56 EXECUTE PROCEDURE without results, 138 TRUNCATE.
        let accepted = [3, 4, 5, 6, 7, 8, 16, 29, 30, 32, 33, 34, 35, 36, 56, 138];
        let (mut conn, _server) = make_tcp_mock_connection().await;
        for statement_type in accepted {
            let stmt = PreparedStatement::new(9, statement_type, 0, Vec::new());
            let operation = CancelOperation::new();
            operation.requester().request();
            let snapshot = conn
                .execute_stmt_cancelable(&stmt, &[], &operation)
                .await
                .unwrap_or_else(|e| panic!("type {statement_type} refused: {e:?}"));
            assert_eq!(snapshot.outcome, CancelOutcome::NotExecuted);
        }
        let column = ColumnInfo::new("x", ColumnType::Int, 2, 4, 0, 0);
        for stmt in [
            PreparedStatement::new(9, STMT_SELECT, 0, vec![column.clone()]),
            PreparedStatement::new(9, STMT_SELECT_RETURNING, 0, vec![column]),
        ] {
            let err = conn
                .execute_stmt_cancelable(&stmt, &[], &CancelOperation::new())
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Unsupported(_)), "{err:?}");
        }
        assert!(conn.ensure_not_discarded().is_ok());
    }

    /// A cancelable COMMIT WORK ends the transaction, as execute_stmt does.
    #[tokio::test]
    async fn cancelable_commit_work_ends_the_transaction() {
        use tokio::io::AsyncReadExt;
        let (mut conn, mut server) = make_tcp_mock_connection().await;
        conn.in_transaction = true;
        conn.state = ConnectionState::InTransaction;
        let stmt = PreparedStatement::new(9, STMT_COMMIT_WORK, 0, Vec::new());
        let reply = tokio::spawn(async move {
            let mut request = [0u8; 64];
            let _ = server.read(&mut request).await.unwrap();
            let mut wire = BytesMut::new();
            put_done_and_eot(&mut wire, 0);
            server.write_all(&wire).await.unwrap();
            server
        });
        let snapshot = conn
            .execute_stmt_cancelable(&stmt, &[], &CancelOperation::new())
            .await
            .unwrap();
        let _server = reply.await.unwrap();
        assert_eq!(snapshot.outcome, CancelOutcome::Executed);
        assert!(!conn.in_transaction());
    }

    /// The database name from SQ_GETROUTINE goes back byte for byte in SQ_EXFPROUTINE, with a
    /// matching length: no 127-character cut, no UTF-8 conversion of database-codeset bytes.
    #[tokio::test]
    async fn sblob_create_echoes_the_getroutine_database_name_unchanged() {
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        // 201 bytes (odd, so padded), with ISO-8859-1 bytes that are not valid UTF-8.
        let mut dbname = b"db_".to_vec();
        dbname.extend_from_slice(&[0xE4; 198]);
        let expected_name = dbname.clone();
        let server = tokio::spawn(async move {
            // SQ_GETROUTINE request: read until its closing SQ_EOT.
            let mut request = Vec::new();
            while !(request.len() > 8 && request.ends_with(&[0, 12])) {
                request.push(server_io.read_u8().await.unwrap());
            }
            let mut reply = BytesMut::new();
            reply.put_u16(Opcode::Getroutine as u16);
            reply.put_u16(u16::try_from(dbname.len()).unwrap());
            reply.put_slice(&dbname);
            reply.put_u8(0); // pad
            reply.put_i32(5); // routine handle
            reply.put_u16(Opcode::Eot as u16);
            server_io.write_all(&reply).await.unwrap();
            // SQ_EXFPROUTINE header: opcode, name length, name, pad, handle.
            let mut exfp = vec![0u8; 2 + 2 + dbname.len() + 1 + 4];
            server_io.read_exact(&mut exfp).await.unwrap();
            exfp
        });
        // The server closes after the header, so the call itself fails; only the bytes count.
        let _ = conn
            .sblob_create(SblobType::Blob, &SblobOptions::default())
            .await;
        let exfp = server.await.unwrap();
        assert_eq!(exfp[..2], (Opcode::Exfproutine as u16).to_be_bytes());
        assert_eq!(exfp[2..4], 201u16.to_be_bytes());
        assert_eq!(exfp[4..205], expected_name[..]);
        assert_eq!(exfp[205], 0, "pad byte");
        assert_eq!(exfp[206..210], 5i32.to_be_bytes());
    }

    #[tokio::test]
    async fn dropping_a_cancelable_execute_unpins_and_discards() {
        let (mut conn, _server) = make_tcp_mock_connection().await;
        let stmt = PreparedStatement::new(9, STMT_INSERT, 0, Vec::new());
        let operation = CancelOperation::new();
        let requester = operation.requester();

        // The server never answers; the timeout drops the in-flight call.
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            conn.execute_stmt_cancelable(&stmt, &[], &operation),
        )
        .await;
        assert!(res.is_err(), "the call should still have been waiting");

        assert_eq!(conn.lifecycle.load(Ordering::SeqCst) & LC_PINNED, 0);
        assert!(conn.ensure_not_discarded().is_err());
        // Terminal: the requester must not send an urgent byte to the (stale) socket.
        assert_eq!(requester.request(), CancelDisposition::Completed);
        let snapshot = operation.snapshot().unwrap();
        assert_eq!(snapshot.outcome, CancelOutcome::Unknown);
        assert!(snapshot.connection_discarded);
    }

    #[tokio::test]
    async fn failed_cancelable_send_discards_the_connection() {
        let (mut conn, server) = make_tcp_mock_connection().await;
        // Reset the connection so the client's next write fails. A zero linger sends RST at
        // once and never blocks on drop, which is what the deprecation warns about.
        #[allow(deprecated)]
        server.set_linger(Some(std::time::Duration::ZERO)).unwrap();
        drop(server);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let stmt = PreparedStatement::new(9, STMT_INSERT, 0, Vec::new());
        let operation = CancelOperation::new();
        let snapshot = conn
            .execute_stmt_cancelable(&stmt, &[], &operation)
            .await
            .expect("a send failure is reported in the snapshot");
        assert_eq!(snapshot.outcome, CancelOutcome::Unknown);
        assert!(snapshot.connection_discarded);
        assert!(conn.ensure_not_discarded().is_err());
        assert_eq!(conn.lifecycle.load(Ordering::SeqCst) & LC_PINNED, 0);
    }

    #[tokio::test]
    async fn discarded_connection_refuses_every_request_without_sending() {
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        conn.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
        let limit = std::time::Duration::from_millis(200);

        macro_rules! refused {
            ($call:expr) => {{
                let res = tokio::time::timeout(limit, $call)
                    .await
                    .expect(concat!(stringify!($call), " waited for a reply"));
                assert!(
                    matches!(res, Err(Error::InvalidState(_))),
                    "{}: {:?}",
                    stringify!($call),
                    res.map(|_| ())
                );
            }};
        }
        refused!(conn.ping());
        refused!(conn.query("SELECT 1 FROM systables"));
        refused!(conn.execute("DELETE FROM t"));
        refused!(conn.prepare("SELECT 1 FROM systables"));
        refused!(conn.close_statement(9));
        refused!(conn.close_cursor(9));
        refused!(conn.savepoint_set("sp", false));
        refused!(conn.sblob_read(1, 16));
        refused!(conn.set_lock_wait(5));

        let mut probe = [0u8; 2];
        let sent = tokio::time::timeout(limit, server_io.read(&mut probe)).await;
        assert!(sent.is_err(), "a discarded connection wrote to the server");
    }

    #[tokio::test]
    async fn sblob_open_refuses_non_hex_locators_before_sending() {
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        for locator in ["", "abc", "0g", "00'::BLOB, 4) FROM t WHERE (SELECT 1) = 1 --"] {
            assert!(
                matches!(
                    conn.sblob_open(locator, SblobOpenMode::ReadOnly).await,
                    Err(Error::InvalidArgument(_))
                ),
                "{locator:?}"
            );
        }
        drop(conn);
        let mut sent = Vec::new();
        server_io.read_to_end(&mut sent).await.unwrap();
        assert!(sent.is_empty(), "sent {sent:?}");
    }

    /// A descriptor outside the 16-bit `SQ_LODATA` field used to be truncated onto another
    /// descriptor; it is now refused before anything is sent.
    #[tokio::test]
    async fn sblob_io_refuses_descriptors_outside_the_wire_field() {
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        for lofd in [-1, 65536] {
            let read = conn.sblob_read(lofd, 10).await;
            assert!(matches!(read, Err(Error::InvalidArgument(_))), "{read:?}");
            let write = conn.sblob_write(lofd, b"x").await;
            assert!(matches!(write, Err(Error::InvalidArgument(_))), "{write:?}");
            let seek = conn
                .sblob_read_seek_whence(lofd, 0, SblobSeekWhence::Set, 10)
                .await;
            assert!(matches!(seek, Err(Error::InvalidArgument(_))), "{seek:?}");
        }
        drop(conn);
        let mut sent = Vec::new();
        server_io.read_to_end(&mut sent).await.unwrap();
        assert!(sent.is_empty(), "sent {sent:?}");
        assert_eq!(lofd_wire(65535).unwrap(), 65535);
        assert_eq!(lodata_request_len(usize::MAX), i32::MAX);
    }

    #[test]
    fn boolean_env_values_parse_like_libsqli() {
        for v in ["1", "true", "YES", "On"] {
            assert_eq!(parse_bool_value(v), Some(true), "{v}");
        }
        for v in ["0", "False", "no", "OFF"] {
            assert_eq!(parse_bool_value(v), Some(false), "{v}");
        }
        for v in ["", "2", "maybe"] {
            assert_eq!(parse_bool_value(v), None, "{v}");
        }
    }

    #[tokio::test]
    async fn close_sends_exit_and_shuts_the_socket_down() {
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let conn = make_mock_connection(client_io, ConnectParams::default(), true);
        let server = tokio::spawn(async move {
            let mut exit = [0u8; 2];
            server_io.read_exact(&mut exit).await.unwrap();
            server_io.write_all(&exit).await.unwrap(); // SQ_EXIT back
            let mut rest = Vec::new();
            server_io.read_to_end(&mut rest).await.unwrap(); // EOF after shutdown
            (exit, rest)
        });
        conn.close().await.unwrap();
        let (exit, rest) = server.await.unwrap();
        assert_eq!(exit, [0, Opcode::Exit as u8]);
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn close_of_a_discarded_connection_sends_nothing() {
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let conn = make_mock_connection(client_io, ConnectParams::default(), true);
        conn.lifecycle.fetch_or(LC_DISCARDED, Ordering::SeqCst);
        conn.close().await.unwrap();
        let mut rest = Vec::new();
        server_io.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "sent {rest:?} on a discarded connection");
    }

    #[tokio::test]
    async fn pam_handshake_consumes_the_eot_after_accept() {
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut stream = SqliStream::from_unix_stream(client_io);
        let server = tokio::spawn(async move {
            let mut ack = [0u8; 4];
            server_io.read_exact(&mut ack).await.unwrap();
            assert_eq!(ack, [0, Opcode::Ack as u8, 0, Opcode::Eot as u8]);
            let mut reply = BytesMut::new();
            reply.put_u16(Opcode::Accept as u16);
            reply.put_u16(Opcode::Eot as u16);
            reply.put_u16(0x7777); // marker: first bytes of the next exchange
            server_io.write_all(&reply).await.unwrap();
            server_io
        });
        pam_handshake(&mut stream, "pw").await.unwrap();
        let _server_io = server.await.unwrap();
        assert_eq!(stream.read_u16().await.unwrap(), 0x7777);
    }

    #[test]
    fn server_lengths_above_the_libsqli_limits_are_rejected() {
        assert_eq!(server_length(16, MAX_TUPLE_BYTES, "SQ_TUPLE").unwrap(), 16);
        let limit = u32::try_from(MAX_TUPLE_BYTES).unwrap();
        assert!(server_length(limit, MAX_TUPLE_BYTES, "SQ_TUPLE").is_ok());
        assert!(matches!(
            server_length(limit + 1, MAX_TUPLE_BYTES, "SQ_TUPLE"),
            Err(Error::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn oversized_tuple_fails_without_waiting_for_its_payload() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        let mut wire = BytesMut::new();
        wire.put_u16(14); // SQ_TUPLE
        wire.put_u16(0); // warnings
        wire.put_u32(u32::MAX); // announced size; no payload follows
        server_io.write_all(&wire).await.unwrap();
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            conn.dispatch_turn(TurnResult::default()),
        )
        .await
        .expect("client waited for a 4 GiB payload");
        assert!(matches!(res, Err(Error::Protocol(_))), "got {res:?}");
    }

    #[test]
    fn eot_wait_ms_parsing_matches_libsqli_rules() {
        assert_eq!(parse_eot_wait_ms(None), DEFAULT_EOT_WAIT_MS);
        assert_eq!(parse_eot_wait_ms(Some("")), DEFAULT_EOT_WAIT_MS);
        assert_eq!(parse_eot_wait_ms(Some("abc")), DEFAULT_EOT_WAIT_MS);
        assert_eq!(parse_eot_wait_ms(Some("-1")), DEFAULT_EOT_WAIT_MS);
        assert_eq!(parse_eot_wait_ms(Some("1001")), DEFAULT_EOT_WAIT_MS);
        assert_eq!(parse_eot_wait_ms(Some("0")), 0);
        assert_eq!(parse_eot_wait_ms(Some("1000")), 1000);
    }

    #[test]
    fn idle_eot_end_rule_per_turn_completion() {
        let mut turn = TurnResult::default();
        assert!(turn.may_end_at_idle_eot(0));

        turn.completion = TurnCompletion::AwaitDone;
        assert!(!turn.may_end_at_idle_eot(0));
        turn.saw_done = true;
        assert!(turn.may_end_at_idle_eot(0));

        let mut fetch = TurnResult {
            completion: TurnCompletion::AwaitDoneOrRows,
            ..TurnResult::default()
        };
        fetch.rows.push(Row::new(Vec::new(), Vec::new()));
        // Rows carried in from an earlier turn do not count as new tuples.
        assert!(!fetch.may_end_at_idle_eot(1));
        assert!(fetch.may_end_at_idle_eot(0));
    }

    #[tokio::test]
    async fn await_done_turn_does_not_end_at_lone_leading_eot() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        // Observed DBOPEN reply shape: a lone SQ_EOT, then SQ_DONE + SQ_EOT.
        let mut wire = BytesMut::new();
        wire.put_u16(Opcode::Eot as u16);
        put_done_and_eot(&mut wire, 0);
        server_io.write_all(&wire).await.unwrap();

        let turn = TurnResult {
            completion: TurnCompletion::AwaitDone,
            ..TurnResult::default()
        };
        let turn = conn.dispatch_turn(turn).await.unwrap();
        assert!(turn.saw_done);
        // Nothing of the reply may be left over for the next request.
        assert_eq!(conn.stream.peek_u16(0).await.unwrap(), None);
    }

    #[tokio::test]
    async fn await_done_turn_keeps_reading_after_idle_eot() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        // Only the lone SQ_EOT arrives before the peer closes: the turn must not report
        // success, because the DONE it requires never came.
        let lone_eot = (Opcode::Eot as u16).to_be_bytes();
        server_io.write_all(&lone_eot).await.unwrap();
        server_io.shutdown().await.unwrap();

        let turn = TurnResult {
            completion: TurnCompletion::AwaitDone,
            ..TurnResult::default()
        };
        let res = conn.dispatch_turn(turn).await;
        assert!(matches!(res, Err(Error::Io(_))), "got {res:?}");
    }

    #[tokio::test]
    async fn default_turn_still_ends_at_idle_eot() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        let lone_eot = (Opcode::Eot as u16).to_be_bytes();
        server_io.write_all(&lone_eot).await.unwrap();

        let turn = conn.dispatch_turn(TurnResult::default()).await.unwrap();
        assert!(turn.saw_eot);
        assert!(!turn.saw_done);
    }

    #[tokio::test]
    async fn sq_exit_is_a_retryable_network_error_like_libsqli() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        let exit = (Opcode::Exit as u16).to_be_bytes();
        server_io.write_all(&exit).await.unwrap();

        let err = conn.dispatch_turn(TurnResult::default()).await.unwrap_err();
        assert!(
            matches!(&err, Error::Io(io) if io.kind() == std::io::ErrorKind::ConnectionAborted),
            "got {err:?}"
        );
        assert_eq!(err.classify(), crate::error::ErrorClass::Network);
        assert!(err.is_retryable());
    }

    /// Reads one 8-byte statement control request from the client and asserts its content.
    async fn expect_stmt_control(server_io: &mut UnixStream, stmt_id: u16, opcode: Opcode) {
        use tokio::io::AsyncReadExt;
        let mut req = [0u8; 8];
        server_io.read_exact(&mut req).await.unwrap();
        let mut expected = BytesMut::new();
        expected.put_u16(Opcode::Id as u16);
        expected.put_u16(stmt_id);
        expected.put_u16(opcode as u16);
        expected.put_u16(Opcode::Eot as u16);
        assert_eq!(&req[..], &expected[..], "unexpected request for {opcode:?}");
    }

    #[tokio::test]
    async fn close_statement_sends_close_and_release_and_reads_each_reply() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        let server_task = tokio::spawn(async move {
            let eot = (Opcode::Eot as u16).to_be_bytes();
            expect_stmt_control(&mut server_io, 7, Opcode::Close).await;
            server_io.write_all(&eot).await.unwrap();
            expect_stmt_control(&mut server_io, 7, Opcode::Release).await;
            server_io.write_all(&eot).await.unwrap();
            server_io
        });

        conn.close_statement(7).await.unwrap();
        let _server_io = server_task.await.unwrap();
        // Both replies were consumed: nothing is left for the next request.
        assert_eq!(conn.stream.peek_u16(0).await.unwrap(), None);
    }

    #[tokio::test]
    async fn close_statement_releases_even_if_server_rejects_close() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        let server_task = tokio::spawn(async move {
            expect_stmt_control(&mut server_io, 3, Opcode::Close).await;
            let mut err = BytesMut::new();
            err.put_u16(Opcode::Err as u16);
            err.put_i16(-400); // sqlcode
            err.put_i16(0); // isamcode
            err.put_u32(0); // offset (remove_64k_limit layout)
            err.put_u16(0); // empty message
            err.put_u16(Opcode::Eot as u16);
            server_io.write_all(&err).await.unwrap();
            expect_stmt_control(&mut server_io, 3, Opcode::Release).await;
            let eot = (Opcode::Eot as u16).to_be_bytes();
            server_io.write_all(&eot).await.unwrap();
            server_io
        });

        conn.close_statement(3).await.unwrap();
        let _server_io = server_task.await.unwrap();
        assert_eq!(conn.stream.peek_u16(0).await.unwrap(), None);
    }

    /// Answers every client request (a byte run ending in `SQ_EOT`) with a retryable
    /// `SQ_ERR` (-908) until the client closes, and returns the raw bytes received.
    async fn reject_every_request_with_retryable_error(mut server_io: UnixStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut received = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = server_io.read(&mut chunk).await.unwrap();
            if n == 0 {
                return received;
            }
            received.extend_from_slice(&chunk[..n]);
            if !received.ends_with(&(Opcode::Eot as u16).to_be_bytes()) {
                continue;
            }
            let mut err = BytesMut::new();
            err.put_u16(Opcode::Err as u16);
            err.put_i16(-908); // retryable: cannot connect to server
            err.put_i16(0);
            err.put_u32(0);
            err.put_u16(0);
            err.put_u16(Opcode::Eot as u16);
            server_io.write_all(&err).await.unwrap();
        }
    }

    fn count_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
        haystack
            .windows(needle.len())
            .filter(|w| *w == needle)
            .count()
    }

    #[tokio::test]
    async fn query_with_retry_does_not_replay_non_read_only_sql() {
        let (client_io, server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        let server_task = tokio::spawn(reject_every_request_with_retryable_error(server_io));

        let sql = "INSERT INTO retry_probe VALUES (1)";
        let res = conn.query_with_retry(sql, 3).await;
        assert!(
            matches!(res, Err(Error::Server { sqlcode: -908, .. })),
            "got {res:?}"
        );

        drop(conn);
        let received = server_task.await.unwrap();
        assert_eq!(count_occurrences(&received, sql.as_bytes()), 1);
    }

    #[tokio::test]
    async fn execute_stmt_with_retry_does_not_replay_non_read_only_statement() {
        let (client_io, server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        let server_task = tokio::spawn(reject_every_request_with_retryable_error(server_io));

        // Statements are not read-only unless prepare classified their SQL text as such.
        let stmt = PreparedStatement::new(7, STMT_INSERT, 0, Vec::new());
        assert!(!stmt.is_read_only());
        let res = conn.execute_stmt_with_retry(&stmt, &[], 3).await;
        assert!(
            matches!(res, Err(Error::Server { sqlcode: -908, .. })),
            "got {res:?}"
        );

        drop(conn);
        let received = server_task.await.unwrap();
        let mut execute = BytesMut::new();
        execute.put_u16(Opcode::Id as u16);
        execute.put_u16(7);
        execute.put_u16(Opcode::Execute as u16);
        assert_eq!(count_occurrences(&received, &execute), 1);
    }

    #[tokio::test]
    async fn query_with_retry_still_replays_read_only_sql() {
        let (client_io, server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        let server_task = tokio::spawn(reject_every_request_with_retryable_error(server_io));

        let sql = "SELECT 1 FROM retry_probe";
        let res = conn.query_with_retry(sql, 1).await;
        assert!(
            matches!(res, Err(Error::Server { sqlcode: -908, .. })),
            "got {res:?}"
        );

        drop(conn);
        let received = server_task.await.unwrap();
        assert_eq!(count_occurrences(&received, sql.as_bytes()), 2);
    }

    #[tokio::test]
    async fn incomplete_prepare_without_describe_discards_connection() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        // Server replies with only SQ_EOT (no SQ_DESCRIBE).
        let server_task = tokio::spawn(async move {
            let mut reply = BytesMut::new();
            reply.put_u16(Opcode::Eot as u16);
            server_io.write_all(&reply).await.unwrap();
            server_io.flush().await.unwrap();
        });

        let res = conn.prepare("SELECT 1").await;
        server_task.await.unwrap();
        assert!(matches!(res, Err(Error::Protocol(_))));
        assert!(conn.is_discarded());
        assert!(!conn.is_alive());
    }

    #[tokio::test]
    async fn describe_parameters_parses_sq_idescribe_snapshot() {
        use tokio::io::AsyncReadExt;

        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        let stmt = PreparedStatement::new(7, STMT_SELECT, 1, Vec::new());

        let server_task = tokio::spawn(async move {
            let mut req = [0u8; 10];
            server_io.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [0, 4, 0, 7, 0, 124, 0, 49, 0, 12]);

            // Reply: SQ_IDESCRIBE(125) with 1 DECIMAL(10,2) field + SQ_EOT(12).
            let mut reply = BytesMut::new();
            reply.put_u16(Opcode::IDescribe as u16);
            reply.put_u16(1); // count = 1
            reply.put_u16(5); // type_raw = SQLI_TYPE_DECIMAL
            reply.put_u32(0); // extended_info
            reply.put_u16(8); // owner len = 8 ("informix")
            reply.put_slice(b"informix");
            reply.put_u16(7); // type name len = 7 ("decimal" + 1 pad byte)
            reply.put_slice(b"decimal");
            reply.put_u8(0);
            reply.put_u16(0); // reference
            reply.put_u16(0); // alignment
            reply.put_u32(0); // source_type
            reply.put_u32(u32::from((10u16 << 8) | 2u16)); // DECIMAL(10, 2)
            reply.put_u16(Opcode::Eot as u16);

            server_io.write_all(&reply).await.unwrap();
            server_io.flush().await.unwrap();
        });

        let desc = conn.describe_parameters(&stmt).await.unwrap();
        server_task.await.unwrap();

        assert!(desc.is_input_parameters());
        assert_eq!(desc.len(), 1);
        let f = desc.field(0).unwrap();
        assert_eq!(f.col_type(), ColumnType::Decimal);
        assert_eq!(f.type_owner(), Some("informix"));
        assert_eq!(f.type_name(), Some("decimal"));
        assert_eq!(f.precision().unwrap(), 10);
        assert_eq!(f.scale().unwrap(), Some(2));
    }

    #[tokio::test]
    async fn generated_keys_describe_and_tuple_populate_execute_result() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        let stmt = PreparedStatement::new(3, 6, 0, Vec::new());

        let server_task = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut req = [0u8; 8];
            server_io.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [0, 4, 0, 3, 0, 7, 0, 12]);

            // Reply: SQ_SGKDESCRIBE(135) with 1 INT column "id" + SQ_SGKTUPLE(136) value 99 + SQ_DONE + SQ_EOT
            let mut reply = BytesMut::new();
            reply.put_u16(Opcode::SgkDescribe as u16);
            reply.put_u16(2); // stmt_type
            reply.put_u16(0); // stmt_id
            reply.put_u32(0); // cost
            reply.put_u16(4); // tuple_size
            reply.put_u16(1); // field_count
            reply.put_u16(3); // names_length ("id\0", non-extended describe)
            reply.put_u32(1); // field_idx
            reply.put_u32(0); // tuple_offset
            reply.put_u16(2); // SQLI_TYPE_INT
            reply.put_u16(4); // encoded_len
            reply.put_slice(b"id\0");
            reply.put_u8(0); // pad odd names_length

            reply.put_u16(Opcode::SgkTuple as u16);
            reply.put_u16(0); // warn
            reply.put_u32(4); // tuple_size
            reply.put_i32(99); // generated key value = 99

            reply.put_u16(Opcode::Done as u16);
            reply.put_u16(0); // warnings
            reply.put_i32(1); // rows_affected
            reply.put_i32(0); // row_id
            reply.put_u32(99); // errd1
            reply.put_u16(Opcode::Eot as u16);

            server_io.write_all(&reply).await.unwrap();
            server_io.flush().await.unwrap();
        });

        let exec_res = conn.execute_stmt(&stmt, &[]).await.unwrap();
        server_task.await.unwrap();

        assert_eq!(exec_res.rows_affected, 1);
        assert_eq!(exec_res.generated_serial, Some(99));
        let gk = exec_res.generated_keys.expect("expected generated_keys result");
        assert_eq!(gk.columns.len(), 1);
        assert_eq!(gk.columns[0].name, "id");
        assert_eq!(gk.rows.len(), 1);
        assert_eq!(gk.rows[0].get_i32(0).unwrap(), Some(99));
    }

    #[tokio::test]
    async fn insert_cursor_encodes_and_flushes_fixed_rows() {
        use crate::statement::ParameterValue;
        use tokio::io::AsyncReadExt;

        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        conn.capabilities.narrow_tuple = false;

        let cols = vec![
            ColumnInfo::new("id", ColumnType::Int, 0, 4, 0, 1),
            ColumnInfo::new("code", ColumnType::SmallInt, 0, 2, 4, 2),
            ColumnInfo::new("tag", ColumnType::Char, 0, 4, 6, 3),
        ];
        let stmt = PreparedStatement::new(5, 6, 3, cols).with_tuple_size(10);
        let mut cursor = InsertCursor::new(&mut conn, stmt, 64, 10);

        cursor
            .put(&[
                ParameterValue::Int(42),
                ParameterValue::Int(7),
                ParameterValue::String("ab".into()),
            ])
            .unwrap();
        cursor
            .put(&[
                ParameterValue::Null,
                ParameterValue::Null,
                ParameterValue::Null,
            ])
            .unwrap();
        assert_eq!(cursor.buffered_rows(), 2);

        let server_task = tokio::spawn(async move {
            // Header: SQ_ID(5) + SQ_PUT(17) + 0x0000 (!narrow_tuple) + row_size(10) + count(2) = 12 bytes
            // Payload: 2 * 10 = 20 bytes + SQ_EOT(2) = 34 bytes total
            let mut req = [0u8; 34];
            server_io.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[0..12], &[0, 4, 0, 5, 0, 17, 0, 0, 0, 10, 0, 2]);
            // Row 1: 42 (BE i32), 7 (BE i16), "ab  "
            assert_eq!(&req[12..16], &42i32.to_be_bytes());
            assert_eq!(&req[16..18], &7i16.to_be_bytes());
            assert_eq!(&req[18..22], b"ab  ");
            // Row 2: NULL int (0x80000000), NULL smallint (0x8000), NULL char (\0 + 3 spaces)
            assert_eq!(&req[22..26], &0x8000_0000u32.to_be_bytes());
            assert_eq!(&req[26..28], &0x8000u16.to_be_bytes());
            assert_eq!(&req[28..32], b"\0   ");
            assert_eq!(&req[32..34], &[0, 12]); // SQ_EOT

            let mut reply = BytesMut::new();
            reply.put_u16(Opcode::Done as u16);
            reply.put_u16(0); // warnings
            reply.put_i32(2); // rows_affected = 2
            reply.put_i32(0); // row_id
            reply.put_u32(0); // errd1
            reply.put_u16(Opcode::Eot as u16);
            server_io.write_all(&reply).await.unwrap();
            server_io.flush().await.unwrap();
        });

        let summary = cursor.flush().await.unwrap();
        server_task.await.unwrap();

        assert_eq!(summary.submitted, 2);
        assert_eq!(summary.rows_inserted, 2);
        assert!(summary.rows_known);
        assert_eq!(cursor.buffered_rows(), 0);
    }

    #[tokio::test]
    async fn sblob_write_stream_preserves_confirmed_bytes_on_reader_failure() {
        use tokio::io::AsyncReadExt;

        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        let server_task = tokio::spawn(async move {
            // Expect one SQ_LODATA write of 4 bytes: header(12) + chunk_hdr(2) + "abcd"(4) + SQ_EOT(2) = 20 bytes
            let mut req = [0u8; 20];
            server_io.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[14..18], b"abcd");

            // Reply: SQ_LODATA(97), optype=2, resp_size=4, SQ_EOT(12)
            let mut reply = BytesMut::new();
            reply.put_u16(Opcode::Lodata as u16);
            reply.put_u16(2);
            reply.put_u32(4);
            reply.put_u16(Opcode::Eot as u16);
            server_io.write_all(&reply).await.unwrap();
            server_io.flush().await.unwrap();
        });

        let mut call_idx = 0usize;
        let err = conn
            .sblob_write_stream(1, |buf| {
                call_idx += 1;
                if call_idx == 1 {
                    buf[..4].copy_from_slice(b"abcd");
                    Ok(4)
                } else {
                    Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "source stream failed",
                    )))
                }
            })
            .await
            .unwrap_err();
        server_task.await.unwrap();

        assert_eq!(err.bytes_written, 4);
        assert!(matches!(err.source, Error::Io(_)));
    }
}
