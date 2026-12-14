//! Buffered fixed-row `INSERT` cursor (`SQ_PUT`, opcode 17) mirroring `libsqli`'s `sqli_insert.c`.
//!
//! Buffers fixed-width `INTEGER`, `SMALLINT`, and `CHAR` parameter rows client-side up to
//! [`MAX_INSERT_BUFFER_BYTES`] (16 MiB) and submits them in a single `SQ_PUT` round-trip.

use crate::connection::client::Connection;
use crate::error::{Error, Result};
use crate::statement::param::ParameterValue;
use crate::statement::prepared::PreparedStatement;
use crate::types::charset::encode_string_to_db;
use crate::types::column_type::ColumnType;

/// Maximum allowed client-side buffer size for an [`InsertCursor`] (16 MiB, matching `libsqli`).
pub const MAX_INSERT_BUFFER_BYTES: usize = 16 * 1024 * 1024;

/// Informix `SQ_DESCRIBE` statement type for `INSERT`.
pub(crate) const STMT_INSERT: u16 = 6;

/// Summary of a [`InsertCursor::flush`] submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InsertFlushResult {
    /// Number of buffered rows submitted in this flush.
    pub submitted: usize,
    /// Number of rows confirmed inserted by the server (valid when `rows_known` is `true`).
    pub rows_inserted: i64,
    /// Whether the server reported an authoritative inserted row count.
    pub rows_known: bool,
}

/// Buffered fixed-row `INSERT` cursor opened via
/// [`Connection::open_insert_cursor`](crate::Connection::open_insert_cursor).
///
/// Mirrors `libsqli`'s `sqli_insert_cursor_t`: encodes positional `INTEGER`, `SMALLINT`,
/// `CHAR`, and `NULL` values into a fixed-width row buffer and flushes them in bulk via
/// `SQ_PUT` (opcode 17).
pub struct InsertCursor<'a> {
    conn: &'a mut Connection,
    stmt: PreparedStatement,
    buffer: Vec<u8>,
    capacity: usize,
    row_size: usize,
    rows: usize,
    failed: bool,
}

impl<'a> InsertCursor<'a> {
    pub(crate) fn new(
        conn: &'a mut Connection,
        stmt: PreparedStatement,
        capacity: usize,
        row_size: usize,
    ) -> Self {
        Self {
            conn,
            stmt,
            buffer: vec![0u8; capacity],
            capacity,
            row_size,
            rows: 0,
            failed: false,
        }
    }

    /// Returns the underlying [`PreparedStatement`] metadata.
    pub fn statement(&self) -> &PreparedStatement {
        &self.stmt
    }

    /// Returns the number of rows currently buffered and awaiting [`flush`](Self::flush).
    pub fn buffered_rows(&self) -> usize {
        self.rows
    }

    /// Returns the server-declared fixed byte width of each buffered row.
    pub fn row_size(&self) -> usize {
        self.row_size
    }

    fn ensure_ready(&self) -> Result<()> {
        if self.failed || !self.conn.is_alive() {
            return Err(Error::InvalidState(
                "insert cursor is no longer usable".into(),
            ));
        }
        Ok(())
    }

    /// Encodes one row of positional parameters into the client buffer.
    ///
    /// # Errors
    /// - [`Error::InvalidState`] if the cursor or connection has failed/discarded.
    /// - [`Error::InvalidArgument`] if `params.len()` does not match the prepared parameter count.
    /// - [`Error::OutOfRange`] if the buffer is full (call [`flush`](Self::flush) first) or a
    ///   parameter value exceeds its column width/range.
    /// - [`Error::TypeMismatch`] if a parameter value does not match the server column type.
    pub fn put(&mut self, params: &[ParameterValue]) -> Result<()> {
        self.ensure_ready()?;

        let expected = self.stmt.parameter_count();
        if params.len() != expected {
            return Err(Error::InvalidArgument(format!(
                "insert cursor expected {expected} parameters, got {}",
                params.len()
            )));
        }

        let max_rows = (self.capacity / self.row_size)
            .min(usize::from(u16::try_from(i16::MAX).unwrap_or(32_767)));
        if self.rows >= max_rows {
            return Err(Error::OutOfRange(
                "insert cursor buffer is full; call flush() before adding more rows".into(),
            ));
        }

        let row_start = self
            .rows
            .checked_mul(self.row_size)
            .ok_or_else(|| Error::OutOfRange("insert buffer offset overflow".into()))?;
        let row_end = row_start
            .checked_add(self.row_size)
            .ok_or_else(|| Error::OutOfRange("insert buffer offset overflow".into()))?;
        let row_slice = self
            .buffer
            .get_mut(row_start..row_end)
            .ok_or_else(|| Error::OutOfRange("insert buffer slice out of bounds".into()))?;
        row_slice.fill(0);

        let db_locale = self.conn.params().db_locale.clone();
        let cols = self.stmt.columns_unchecked();
        for (idx, param) in params.iter().enumerate() {
            let col = cols.get(idx).ok_or_else(|| {
                Error::Protocol(format!("missing column descriptor for parameter {idx}"))
            })?;
            let col_start = usize::try_from(col.col_start_pos)
                .map_err(|_| Error::Protocol("column start offset exceeds usize".into()))?;
            let col_len = usize::try_from(col.encoded_length)
                .map_err(|_| Error::Protocol("column encoded length exceeds usize".into()))?;
            let col_end = col_start
                .checked_add(col_len)
                .ok_or_else(|| Error::Protocol("column end offset overflow".into()))?;
            let out_slice = row_slice
                .get_mut(col_start..col_end)
                .ok_or_else(|| Error::Protocol("column slice exceeds row size".into()))?;

            encode_fixed_insert_column(col.col_type, Some(db_locale.as_str()), param, out_slice)?;
        }

        self.rows += 1;
        Ok(())
    }

    /// Flushes all buffered rows to the server via `SQ_PUT` (opcode 17).
    ///
    /// A submitted batch is always cleared from the local buffer (never implicitly retried).
    /// On a partial-insert `SQ_PUTERROR` (opcode 18), the cursor is marked failed and the
    /// server error is returned; on an unsynchronized protocol/I/O error, the underlying
    /// connection is discarded.
    ///
    /// # Errors
    /// Returns [`Error::InvalidState`] if the cursor has already failed, or any I/O, protocol,
    /// or server error reported during flush.
    pub async fn flush(&mut self) -> Result<InsertFlushResult> {
        self.ensure_ready()?;
        if self.rows == 0 {
            return Ok(InsertFlushResult {
                submitted: 0,
                rows_inserted: 0,
                rows_known: true,
            });
        }

        let submitted = self.rows;
        self.rows = 0; // A submitted batch is never implicitly retried.
        let payload_len = submitted
            .checked_mul(self.row_size)
            .ok_or_else(|| Error::OutOfRange("insert flush payload size overflow".into()))?;
        let payload = self
            .buffer
            .get(..payload_len)
            .ok_or_else(|| Error::OutOfRange("insert flush payload exceeds buffer".into()))?;

        match self
            .conn
            .flush_insert_cursor(self.stmt.id(), self.row_size, submitted, payload)
            .await
        {
            Ok(summary) => Ok(summary),
            Err(err) => {
                self.failed = true;
                Err(err)
            }
        }
    }

    /// Closes and releases the underlying server statement handle.
    ///
    /// # Errors
    /// Returns any I/O error from sending `SQ_CLOSE` + `SQ_RELEASE`.
    pub async fn close(self) -> Result<()> {
        if self.conn.is_alive() {
            self.conn.close_statement(self.stmt.id()).await?;
        }
        Ok(())
    }
}

/// Validates that `stmt` is eligible for a fixed-row [`InsertCursor`] and returns its row size.
pub(crate) fn validate_insert_cursor_statement(
    stmt: &PreparedStatement,
    buffer_bytes: usize,
) -> Result<usize> {
    if buffer_bytes == 0 {
        return Err(Error::InvalidArgument(
            "insert cursor buffer_bytes must be greater than zero".into(),
        ));
    }
    if buffer_bytes > MAX_INSERT_BUFFER_BYTES {
        return Err(Error::OutOfRange(format!(
            "insert cursor buffer_bytes {buffer_bytes} exceeds maximum of {MAX_INSERT_BUFFER_BYTES}"
        )));
    }

    let cols = stmt.columns_unchecked();
    if stmt.statement_type() != STMT_INSERT
        || stmt.parameter_count() == 0
        || stmt.parameter_count() != cols.len()
    {
        return Err(Error::Unsupported(
            "insert cursor requires an INSERT statement with positional ? parameters".into(),
        ));
    }

    let row_size = usize::from(stmt.tuple_size());
    let max_row_size = usize::from(u16::try_from(i16::MAX).unwrap_or(32_767));
    if row_size == 0 || row_size > max_row_size || row_size > buffer_bytes {
        return Err(Error::OutOfRange(format!(
            "insert cursor row_size {row_size} is incompatible with buffer_bytes {buffer_bytes}"
        )));
    }

    for col in cols {
        if !matches!(
            col.col_type,
            ColumnType::Int | ColumnType::SmallInt | ColumnType::Char
        ) {
            return Err(Error::Unsupported(format!(
                "insert cursor does not support column type {}",
                col.col_type.name()
            )));
        }
        let start = usize::try_from(col.col_start_pos)
            .map_err(|_| Error::Protocol("column offset exceeds usize".into()))?;
        let width = usize::try_from(col.encoded_length)
            .map_err(|_| Error::Protocol("column width exceeds usize".into()))?;
        if width == 0
            || start > row_size
            || width > row_size - start
            || (col.col_type == ColumnType::Int && width != 4)
            || (col.col_type == ColumnType::SmallInt && width != 2)
        {
            return Err(Error::Protocol(format!(
                "invalid fixed-row insert layout for column '{}'",
                col.name
            )));
        }
    }

    Ok(row_size)
}

fn encode_fixed_insert_column(
    col_type: ColumnType,
    db_locale: Option<&str>,
    param: &ParameterValue,
    out: &mut [u8],
) -> Result<()> {
    let is_null = matches!(param, ParameterValue::Null | ParameterValue::NullTyped(_));
    match col_type {
        ColumnType::Char => {
            out.fill(b' ');
            if is_null {
                if let Some(first) = out.first_mut() {
                    *first = 0;
                }
                return Ok(());
            }
            let ParameterValue::String(s) = param else {
                return Err(Error::TypeMismatch {
                    expected: "String",
                    found: "non-string parameter for CHAR insert column",
                });
            };
            let encoded = encode_string_to_db(s, db_locale)?;
            if encoded.len() > out.len() {
                return Err(Error::OutOfRange(format!(
                    "encoded CHAR value ({} bytes) exceeds column width ({})",
                    encoded.len(),
                    out.len()
                )));
            }
            if let Some(dst) = out.get_mut(..encoded.len()) {
                dst.copy_from_slice(&encoded);
            }
            Ok(())
        }
        ColumnType::SmallInt => {
            let bits: u16 = if is_null {
                0x8000
            } else {
                let ParameterValue::Int(v) = param else {
                    return Err(Error::TypeMismatch {
                        expected: "Int",
                        found: "non-integer parameter for SMALLINT insert column",
                    });
                };
                if *v <= i32::from(i16::MIN) || *v > i32::from(i16::MAX) {
                    return Err(Error::OutOfRange(format!(
                        "SMALLINT insert value {v} outside valid non-null range"
                    )));
                }
                let narrow = i16::try_from(*v)
                    .map_err(|_| Error::OutOfRange("SMALLINT conversion failed".into()))?;
                u16::from_be_bytes(narrow.to_be_bytes())
            };
            let dst: &mut [u8; 2] = out
                .try_into()
                .map_err(|_| Error::Protocol("SMALLINT insert slice must be 2 bytes".into()))?;
            *dst = bits.to_be_bytes();
            Ok(())
        }
        ColumnType::Int => {
            let bits: u32 = if is_null {
                0x8000_0000
            } else {
                let ParameterValue::Int(v) = param else {
                    return Err(Error::TypeMismatch {
                        expected: "Int",
                        found: "non-integer parameter for INTEGER insert column",
                    });
                };
                if *v == i32::MIN {
                    return Err(Error::OutOfRange(
                        "INTEGER insert value i32::MIN collides with Informix NULL sentinel".into(),
                    ));
                }
                u32::from_be_bytes(v.to_be_bytes())
            };
            let dst: &mut [u8; 4] = out
                .try_into()
                .map_err(|_| Error::Protocol("INTEGER insert slice must be 4 bytes".into()))?;
            *dst = bits.to_be_bytes();
            Ok(())
        }
        _ => Err(Error::Unsupported(format!(
            "insert cursor does not support column type {}",
            col_type.name()
        ))),
    }
}
