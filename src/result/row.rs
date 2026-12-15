//! Informix Result Row extraction and typed column accessors.

use crate::error::{Error, Result};
use crate::result::column::ColumnInfo;
use crate::types::column_type::ColumnType;
use crate::types::date::{date_decode_wire, Date};
use crate::types::datetime::{datetime_decode_wire, DateTime, TemporalField, TemporalRange};
use crate::types::decimal::{decimal_decode_wire, decimal_wire_size, Decimal};
use crate::types::temporal_wire_size;

/// A single row in a query result set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub(crate) tuple_data: Vec<u8>,
    pub(crate) columns: Vec<ColumnInfo>,
    pub(crate) col_offsets: Vec<usize>,
    /// First column whose wire width could not be determined, with the reason. That column
    /// and every later one cannot be located in `tuple_data`.
    pub(crate) layout_error: Option<(usize, String)>,
    pub(crate) db_locale: Option<String>,
    /// Remove trailing spaces from character values in the text getters (libsqli default).
    pub(crate) trim_trailing_spaces: bool,
    /// Materialized legacy BYTE/TEXT column values, indexed by column position. `tuple_data`
    /// only ever carries the opaque 56-byte LOB locator descriptor for these columns (that's
    /// what the server puts on the wire in the row's TUPLE data); the actual bytes require a
    /// separate `SQ_FETCHBLOB` round-trip (`Connection::materialize_lob_columns`), matching
    /// `libsqli`'s `sqli_fetchblob_materialize`. `None` at an index means materialization
    /// wasn't performed (e.g. a `Row` built directly in a test, or the column is NULL) --
    /// `get_raw_column` falls back to the raw locator bytes in that case.
    pub(crate) materialized_lobs: Vec<Option<Vec<u8>>>,
}

impl Row {
    pub fn new(tuple_data: Vec<u8>, columns: Vec<ColumnInfo>) -> Self {
        Self::with_locale(tuple_data, columns, None)
    }

    pub fn with_locale(
        tuple_data: Vec<u8>,
        columns: Vec<ColumnInfo>,
        db_locale: Option<String>,
    ) -> Self {
        let (col_offsets, layout_error) = Self::calculate_col_offsets(&tuple_data, &columns);
        let materialized_lobs = vec![None; columns.len()];
        Self {
            tuple_data,
            columns,
            col_offsets,
            layout_error,
            db_locale,
            trim_trailing_spaces: true,
            materialized_lobs,
        }
    }

    /// Sets whether the text getters remove trailing spaces from character values.
    pub(crate) fn set_trim_trailing_spaces(&mut self, enabled: bool) {
        self.trim_trailing_spaces = enabled;
    }

    /// Applies the trailing-space rule: only spaces, only for CHAR, NCHAR, VARCHAR,
    /// NVARCHAR and LVARCHAR (libsqli `sqli_is_stringy_type`), and only when enabled.
    fn trim_text<'t>(&self, col_type: ColumnType, text: &'t str) -> &'t str {
        let stringy = matches!(
            col_type,
            ColumnType::Char
                | ColumnType::NChar
                | ColumnType::VarChar
                | ColumnType::NVarChar
                | ColumnType::LVarChar
        );
        if self.trim_trailing_spaces && stringy {
            text.trim_end_matches(' ')
        } else {
            text
        }
    }

    /// Records the materialized bytes for a legacy BYTE/TEXT column, so subsequent reads
    /// (`get_raw_column`, `get_string`, `get_display_value`, ...) return the actual data
    /// instead of the raw LOB locator descriptor. Used by
    /// [`Connection::materialize_lob_columns`](crate::Connection::materialize_lob_columns).
    pub(crate) fn set_materialized_lob(&mut self, index: usize, data: Vec<u8>) {
        if let Some(slot) = self.materialized_lobs.get_mut(index) {
            *slot = Some(data);
        }
    }

    pub fn set_db_locale(&mut self, locale: Option<String>) {
        self.db_locale = locale;
    }

    /// Computes each column's start offset in `tuple_data`. Stops at the first column whose
    /// width cannot be determined and reports it, since every later offset would be a guess.
    fn calculate_col_offsets(
        tuple_data: &[u8],
        columns: &[ColumnInfo],
    ) -> (Vec<usize>, Option<(usize, String)>) {
        let mut offsets = Vec::with_capacity(columns.len());
        let mut offset: usize = 0;
        for (index, col) in columns.iter().enumerate() {
            offsets.push(offset);
            if offset >= tuple_data.len() {
                continue; // reported when the column is read
            }
            match Self::column_span(tuple_data, offset, col) {
                Ok(span) => offset = offset.saturating_add(span),
                Err(reason) => return (offsets, Some((index, reason))),
            }
        }
        (offsets, None)
    }

    /// Wire width of `col` starting at `offset` (which is inside `tuple_data`).
    fn column_span(
        tuple_data: &[u8],
        offset: usize,
        col: &ColumnInfo,
    ) -> std::result::Result<usize, String> {
        let at = |pos: usize| tuple_data.get(pos).copied().unwrap_or(0);
        let qualifier = || {
            u16::try_from(col.encoded_length)
                .map_err(|_| format!("qualifier {} exceeds 16 bits", col.encoded_length))
        };
        let span = match col.col_type {
            ColumnType::VarChar | ColumnType::NVarChar => 1 + usize::from(at(offset)),
            ColumnType::Bool
            | ColumnType::DBoolean
            | ColumnType::LVarChar
            | ColumnType::Blob
            | ColumnType::Clob
            | ColumnType::Set
            | ColumnType::MultiSet
            | ColumnType::List
            | ColumnType::Row
            | ColumnType::Collection => {
                if offset.saturating_add(5) <= tuple_data.len() {
                    let len = u32::from_be_bytes([
                        at(offset + 1),
                        at(offset + 2),
                        at(offset + 3),
                        at(offset + 4),
                    ]);
                    usize::try_from(len)
                        .map_err(|_| format!("length {len} exceeds the address space"))?
                        .saturating_add(5)
                } else if offset.saturating_add(2) <= tuple_data.len() {
                    2 + usize::from(u16::from_be_bytes([at(offset), at(offset + 1)]))
                } else {
                    1
                }
            }
            ColumnType::Char | ColumnType::NChar => {
                let width = usize::try_from(col.encoded_length.max(1)).map_err(|_| {
                    format!("width {} exceeds the address space", col.encoded_length)
                })?;
                if offset.saturating_add(width) > tuple_data.len() {
                    return Err(format!(
                        "CHAR width {width} at offset {offset} exceeds the {}-byte tuple",
                        tuple_data.len()
                    ));
                }
                width
            }
            ColumnType::SmallInt => 2,
            ColumnType::Int | ColumnType::Serial | ColumnType::Date | ColumnType::SmallFloat => 4,
            ColumnType::Float | ColumnType::BigInt | ColumnType::BigSerial => 8,
            ColumnType::Int8 | ColumnType::Serial8 => 10,
            ColumnType::Decimal | ColumnType::Money => {
                decimal_wire_size(qualifier()?).map_err(|e| e.to_string())?
            }
            ColumnType::DateTime => {
                temporal_wire_size(qualifier()?, false).map_err(|e| e.to_string())?
            }
            ColumnType::Interval => {
                temporal_wire_size(qualifier()?, true).map_err(|e| e.to_string())?
            }
            ColumnType::Byte | ColumnType::Text => {
                if col.encoded_length > 0 {
                    usize::try_from(col.encoded_length).map_err(|_| {
                        format!("width {} exceeds the address space", col.encoded_length)
                    })?
                } else {
                    56 // legacy LOB locator descriptor
                }
            }
            // Informix never sends an untyped NULL column (`SELECT NULL` is -201).
            ColumnType::Null => return Err("untyped NULL column has no wire width".into()),
            ColumnType::Unknown => {
                return Err(format!("unsupported type id {}", col.flags));
            }
        };
        Ok(span)
    }

    pub fn column_count(&self) -> usize {
        self.columns.len()
    }

    pub fn column(&self, index: usize) -> Option<&ColumnInfo> {
        self.columns.get(index)
    }

    /// Returns the 0-based index of the first column whose name matches `name`
    /// (ASCII case-insensitive, matching Informix identifier semantics).
    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(name))
    }

    /// Locates the raw slice of a column in the row's tuple buffer.
    pub fn get_raw_column(&self, index: usize) -> Result<Option<&[u8]>> {
        let col = self.columns.get(index).ok_or_else(|| {
            Error::OutOfRange(format!("Column index {index} out of range (count: {})", self.columns.len()))
        })?;

        if let Some((first_bad, reason)) = &self.layout_error
            && index >= *first_bad
        {
            let bad_name = self
                .columns
                .get(*first_bad)
                .map_or("?", |c| c.name.as_str());
            return Err(Error::Protocol(format!(
                "Column '{}' cannot be located: the width of column '{bad_name}' is unknown ({reason})",
                col.name
            )));
        }

        let base = self.col_offsets.get(index).copied().unwrap_or(col.col_start_pos as usize);
        let buf = &self.tuple_data;
        if base >= buf.len() {
            return Err(Error::Protocol(format!(
                "Column '{}' start pos {} exceeds tuple length {}",
                col.name, base, buf.len()
            )));
        }

        match col.col_type {
            ColumnType::Bool | ColumnType::DBoolean | ColumnType::Blob | ColumnType::Clob => {
                // 5-byte prefix [null_marker: u8][len: u32 BE]. Unlike
                // LVARCHAR below, libsqli's sqli_result.c treats BOOL/
                // DBOOLEAN and BLOB/CLOB as NULL whenever the resolved
                // payload length is zero, regardless of the marker byte
                // (sqli_type_all_zero_is_null_sentinel / the unconditional
                // BOOL is_null=1 rule in sqli_result_prepare_row_cache).
                if base + 5 <= buf.len() {
                    let null_marker = buf[base];
                    let len = u32::from_be_bytes([buf[base + 1], buf[base + 2], buf[base + 3], buf[base + 4]]) as usize;
                    if len == 0 {
                        return Ok(None);
                    }
                    if null_marker == 0 && base + 5 + len <= buf.len() {
                        return Ok(Some(&buf[base + 5..base + 5 + len]));
                    }
                }
                // Fallback to 2-byte prefix [len: u16 BE]
                if base + 2 <= buf.len() {
                    let len = u16::from_be_bytes([buf[base], buf[base + 1]]) as usize;
                    if len == 0 {
                        return Ok(None);
                    }
                    if base + 2 + len <= buf.len() {
                        return Ok(Some(&buf[base + 2..base + 2 + len]));
                    }
                }
                Err(Error::Protocol("Invalid variable column framing".into()))
            }
            ColumnType::LVarChar
            | ColumnType::Set
            | ColumnType::MultiSet
            | ColumnType::List
            | ColumnType::Row
            | ColumnType::Collection => {
                // 5-byte prefix [null_marker: u8][len: u32 BE]. NULL only
                // when the marker byte is set; a zero-length value with a
                // zero marker is a present-but-empty string, not NULL
                // (sqli_is_stringy_type(LVARCHAR) excludes it from the
                // unconditional all-zero-is-null rule applied to BLOB/CLOB).
                if base + 5 <= buf.len() {
                    let null_marker = buf[base];
                    let len = u32::from_be_bytes([buf[base + 1], buf[base + 2], buf[base + 3], buf[base + 4]]) as usize;
                    if null_marker != 0 && len == 0 {
                        return Ok(None);
                    }
                    if null_marker == 0 && base + 5 + len <= buf.len() {
                        return Ok(Some(&buf[base + 5..base + 5 + len]));
                    }
                }
                // Fallback to 2-byte prefix [len: u16 BE]
                if base + 2 <= buf.len() {
                    let len = u16::from_be_bytes([buf[base], buf[base + 1]]) as usize;
                    if base + 2 + len <= buf.len() {
                        return Ok(Some(&buf[base + 2..base + 2 + len]));
                    }
                }
                Err(Error::Protocol("Invalid variable column framing".into()))
            }
            ColumnType::VarChar | ColumnType::NVarChar => {
                // 1-byte length prefix
                let len = buf[base] as usize;
                if base + 1 + len <= buf.len() {
                    let payload = &buf[base + 1..base + 1 + len];
                    // Informix VARCHAR NULL sentinel: [len=1][payload=0x00]
                    if len == 1 && payload[0] == 0x00 {
                        Ok(None)
                    } else {
                        Ok(Some(payload))
                    }
                } else {
                    Err(Error::Protocol("VarChar length exceeds tuple bounds".into()))
                }
            }
            ColumnType::Decimal | ColumnType::Money => {
                let width = decimal_wire_size(Self::decimal_qualifier(col)?)?;
                if base + width <= buf.len() {
                    let slice = &buf[base..base + width];
                    if slice.iter().all(|&b| b == 0) {
                        Ok(None)
                    } else {
                        Ok(Some(slice))
                    }
                } else {
                    Err(Error::Protocol("Decimal column exceeds tuple bounds".into()))
                }
            }
            ColumnType::DateTime => {
                let width = temporal_wire_size(Self::decimal_qualifier(col)?, false)?;
                if base + width <= buf.len() {
                    let slice = &buf[base..base + width];
                    if slice.iter().all(|&b| b == 0) {
                        Ok(None)
                    } else {
                        Ok(Some(slice))
                    }
                } else {
                    Err(Error::Protocol("DateTime column exceeds tuple bounds".into()))
                }
            }
            ColumnType::Interval => {
                let width = temporal_wire_size(Self::decimal_qualifier(col)?, true)?;
                if base + width <= buf.len() {
                    let slice = &buf[base..base + width];
                    if slice.iter().all(|&b| b == 0) {
                        Ok(None)
                    } else {
                        Ok(Some(slice))
                    }
                } else {
                    Err(Error::Protocol("Interval column exceeds tuple bounds".into()))
                }
            }
            ColumnType::Char | ColumnType::NChar => {
                let width = col.encoded_length as usize;
                if base + width <= buf.len() {
                    let slice = &buf[base..base + width];
                    // Informix CHAR NULL sentinel: first byte 0x00 and remaining bytes space padding
                    if width > 0 && slice[0] == 0x00 && slice[1..].iter().all(|&b| b == b' ') {
                        Ok(None)
                    } else {
                        Ok(Some(slice))
                    }
                } else {
                    Err(Error::Protocol("Char column exceeds tuple bounds".into()))
                }
            }
            ColumnType::SmallInt => {
                if base + 2 <= buf.len() {
                    let val = i16::from_be_bytes([buf[base], buf[base + 1]]);
                    if val == i16::MIN {
                        Ok(None)
                    } else {
                        Ok(Some(&buf[base..base + 2]))
                    }
                } else {
                    Err(Error::Protocol("SmallInt column exceeds tuple bounds".into()))
                }
            }
            ColumnType::Int | ColumnType::Serial => {
                if base + 4 <= buf.len() {
                    let val = i32::from_be_bytes([buf[base], buf[base + 1], buf[base + 2], buf[base + 3]]);
                    if val == i32::MIN {
                        Ok(None)
                    } else {
                        Ok(Some(&buf[base..base + 4]))
                    }
                } else {
                    Err(Error::Protocol("Int column exceeds tuple bounds".into()))
                }
            }
            ColumnType::Date => {
                if base + 4 <= buf.len() {
                    let val = u32::from_be_bytes([buf[base], buf[base + 1], buf[base + 2], buf[base + 3]]);
                    if val == crate::types::date::DATE_NULL_ENCODED {
                        Ok(None)
                    } else {
                        Ok(Some(&buf[base..base + 4]))
                    }
                } else {
                    Err(Error::Protocol("Date column exceeds tuple bounds".into()))
                }
            }
            ColumnType::BigInt | ColumnType::BigSerial => {
                if base + 8 <= buf.len() {
                    let val = i64::from_be_bytes([
                        buf[base], buf[base + 1], buf[base + 2], buf[base + 3],
                        buf[base + 4], buf[base + 5], buf[base + 6], buf[base + 7],
                    ]);
                    if val == i64::MIN {
                        Ok(None)
                    } else {
                        Ok(Some(&buf[base..base + 8]))
                    }
                } else {
                    Err(Error::Protocol("BigInt column exceeds tuple bounds".into()))
                }
            }
            ColumnType::Int8 | ColumnType::Serial8 => {
                if base + 10 <= buf.len() {
                    // INT8 NULL sentinel: first 2 bytes are 0
                    if buf[base] == 0 && buf[base + 1] == 0 {
                        Ok(None)
                    } else {
                        Ok(Some(&buf[base..base + 10]))
                    }
                } else {
                    Err(Error::Protocol("Int8 column exceeds tuple bounds".into()))
                }
            }
            ColumnType::Float => {
                if base + 8 <= buf.len() {
                    // IEEE 754 null sentinel: all 8 bytes 0xFF
                    if buf[base..base + 8].iter().all(|&b| b == 0xFF) {
                        Ok(None)
                    } else {
                        Ok(Some(&buf[base..base + 8]))
                    }
                } else {
                    Err(Error::Protocol("Float column exceeds tuple bounds".into()))
                }
            }
            ColumnType::SmallFloat => {
                if base + 4 <= buf.len() {
                    // IEEE 754 null sentinel: all 4 bytes 0xFF
                    if buf[base..base + 4].iter().all(|&b| b == 0xFF) {
                        Ok(None)
                    } else {
                        Ok(Some(&buf[base..base + 4]))
                    }
                } else {
                    Err(Error::Protocol("SmallFloat column exceeds tuple bounds".into()))
                }
            }
            ColumnType::Byte | ColumnType::Text => {
                // Byte / Text locator descriptor: 56 bytes. Null if bit 0 of byte 39 is set.
                let len = if col.encoded_length > 0 { col.encoded_length as usize } else { 56 };
                if base + len <= buf.len() {
                    if len >= 40 && (buf[base + 39] & 0x01) != 0 {
                        Ok(None)
                    } else if let Some(Some(materialized)) = self.materialized_lobs.get(index) {
                        // Materialized via a separate SQ_FETCHBLOB round-trip -- the real
                        // bytes, not the opaque locator (see `materialized_lobs`' doc comment).
                        Ok(Some(materialized.as_slice()))
                    } else {
                        Ok(Some(&buf[base..base + len]))
                    }
                } else {
                    Err(Error::Protocol("Byte/Text column exceeds tuple bounds".into()))
                }
            }
            _ => {
                // Generic fallback: check width
                let width = col.encoded_length as usize;
                if width > 0 && base + width <= buf.len() {
                    Ok(Some(&buf[base..base + width]))
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// Returns a character column (CHAR, NCHAR, VARCHAR, NVARCHAR, LVARCHAR, a collection or
    /// ROW value, or a materialized TEXT/BYTE) as a borrowed `&str`, or `None` if NULL.
    /// Trailing spaces of CHAR..LVARCHAR values are removed unless the connection turned
    /// that off ([`Connection::set_trim_trailing_spaces`](crate::Connection::set_trim_trailing_spaces)).
    ///
    /// For non-UTF-8 database charsets (e.g. CP1252), and for DECIMAL, DATE, DATETIME or
    /// INTERVAL as text, use [`get_string`](Self::get_string).
    ///
    /// # Errors
    /// [`Error::TypeMismatch`] for other column types (their wire bytes are not text),
    /// [`Error::Protocol`] if the value is not valid UTF-8, [`Error::OutOfRange`] for a bad
    /// index.
    pub fn get_str(&self, index: usize) -> Result<Option<&str>> {
        self.require_text_column(index)?;
        let col_type = self.column_checked(index)?.col_type;
        let raw = match self.get_raw_column(index)? {
            Some(r) => r,
            None => return Ok(None),
        };
        let s = std::str::from_utf8(raw)
            .map_err(|e| Error::Protocol(format!("Invalid UTF-8 in column {index}: {e}")))?;
        Ok(Some(self.trim_text(col_type, s)))
    }

    /// Returns the column value as text, or `None` if NULL, like libsqli's
    /// `sqli_result_get_string_len`: character columns and materialized TEXT/BYTE are decoded
    /// from the server's character set (`DB_LOCALE`), with trailing spaces of CHAR..LVARCHAR
    /// values removed as in [`get_str`](Self::get_str); DECIMAL,
    /// MONEY, DATE, DATETIME and INTERVAL are formatted.
    ///
    /// # Errors
    /// [`Error::TypeMismatch`] for other column types (numbers, booleans, smart-LOB
    /// locators: use the typed getters), decoding errors, [`Error::OutOfRange`] for a bad
    /// index.
    pub fn get_string(&self, index: usize) -> Result<Option<String>> {
        let col = self.column_checked(index)?;
        match col.col_type {
            ColumnType::Decimal | ColumnType::Money => {
                return Ok(self.get_decimal(index)?.map(|v| v.to_string()));
            }
            ColumnType::Date => return Ok(self.get_date(index)?.map(|v| v.to_string())),
            ColumnType::DateTime => {
                // Informix literal form, as libsqli: a space between date and time.
                let text = self
                    .get_datetime(index)?
                    .map(|v| v.to_string().replacen('T', " ", 1));
                return Ok(text);
            }
            ColumnType::Interval => {
                return Ok(self.get_interval(index)?.map(|v| v.to_string()));
            }
            _ => self.require_text_column(index)?,
        }
        let raw = match self.get_raw_column(index)? {
            Some(r) => r,
            None => return Ok(None),
        };

        let decoded = crate::types::charset::decode_wire_string(raw, self.db_locale.as_deref())?;
        Ok(Some(self.trim_text(col.col_type, &decoded).to_string()))
    }

    /// Fails with [`Error::TypeMismatch`] unless the column holds character data.
    fn require_text_column(&self, index: usize) -> Result<()> {
        let col = self.column_checked(index)?;
        match col.col_type {
            ColumnType::Char
            | ColumnType::NChar
            | ColumnType::VarChar
            | ColumnType::NVarChar
            | ColumnType::LVarChar
            | ColumnType::Text
            | ColumnType::Byte
            | ColumnType::Set
            | ColumnType::MultiSet
            | ColumnType::List
            | ColumnType::Row
            | ColumnType::Collection => Ok(()),
            other => Err(Error::TypeMismatch {
                expected: "character",
                found: other.name(),
            }),
        }
    }

    fn column_checked(&self, index: usize) -> Result<&ColumnInfo> {
        self.columns.get(index).ok_or_else(|| {
            Error::OutOfRange(format!(
                "Column index {index} out of range (count: {})",
                self.columns.len()
            ))
        })
    }

    /// Checks the column type first (so a NULL of the wrong type is still a mismatch, as in
    /// libsqli), then returns the column and its bytes, or `None` if the value is NULL.
    fn typed_raw(
        &self,
        index: usize,
        accepts: fn(ColumnType) -> bool,
        expected: &'static str,
    ) -> Result<Option<(&ColumnInfo, &[u8])>> {
        let col = self.column_checked(index)?;
        if !accepts(col.col_type) {
            return Err(Error::TypeMismatch {
                expected,
                found: col.col_type.name(),
            });
        }
        Ok(self.get_raw_column(index)?.map(|raw| (col, raw)))
    }

    /// Decodes the one-byte BOOLEAN wire value as libsqli's `decode_boolean`.
    fn decode_bool_slice(raw: &[u8]) -> Result<bool> {
        match raw {
            [0 | b'0' | b'f' | b'F' | b'n' | b'N'] => Ok(false),
            [1 | 0xFF | b'1' | b't' | b'T' | b'y' | b'Y'] => Ok(true),
            _ => Err(Error::Protocol(format!(
                "Invalid BOOLEAN wire value {raw:02x?}"
            ))),
        }
    }

    /// The DECIMAL/DATETIME/INTERVAL qualifier carried in `encoded_length`.
    fn decimal_qualifier(col: &ColumnInfo) -> Result<u16> {
        u16::try_from(col.encoded_length).map_err(|_| {
            Error::Protocol(format!(
                "Invalid qualifier {} (exceeds 16 bits)",
                col.encoded_length
            ))
        })
    }

    fn decode_int8_slice(raw: &[u8]) -> Result<i64> {
        let bytes: [u8; 10] = raw.try_into().map_err(|_| {
            Error::Protocol(format!(
                "Invalid INT8 wire length: expected 10, got {}",
                raw.len()
            ))
        })?;
        let sign = i16::from_be_bytes([bytes[0], bytes[1]]);
        if sign != 1 && sign != -1 {
            return Err(Error::Protocol(format!("Invalid INT8 sign word {sign}")));
        }
        let lo = u64::from(u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]));
        let hi = u64::from(u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]));
        let mag = (hi << 32) | lo;
        if sign < 0 {
            let min_mag = i64::MAX.unsigned_abs() + 1;
            if mag > min_mag {
                return Err(Error::OutOfRange("INT8 value below i64::MIN".into()));
            }
            if mag == min_mag {
                return Ok(i64::MIN);
            }
            let pos = i64::try_from(mag)
                .map_err(|_| Error::OutOfRange("INT8 value below i64::MIN".into()))?;
            Ok(-pos)
        } else {
            i64::try_from(mag).map_err(|_| Error::OutOfRange("INT8 value exceeds i64::MAX".into()))
        }
    }

    /// Reads an integer-compatible column (`SMALLINT`, `INTEGER`, `SERIAL`, `BIGINT`,
    /// `BIGSERIAL`, `INT8`, `SERIAL8`, or integral `DECIMAL`/`MONEY`) as `i16`.
    ///
    /// # Errors
    /// - [`Error::TypeMismatch`] if the column is not an integer or decimal type.
    /// - [`Error::Inexact`] if a `DECIMAL`/`MONEY` column has a non-zero fractional part.
    /// - [`Error::OutOfRange`] if the value does not fit in `i16`.
    pub fn get_i16(&self, index: usize) -> Result<Option<i16>> {
        let Some(v) = self.get_i64(index)? else {
            return Ok(None);
        };
        i16::try_from(v)
            .map(Some)
            .map_err(|_| Error::OutOfRange(format!("Column {index} value {v} outside i16 range")))
    }

    /// Reads an integer-compatible column (`SMALLINT`, `INTEGER`, `SERIAL`, `BIGINT`,
    /// `BIGSERIAL`, `INT8`, `SERIAL8`, or integral `DECIMAL`/`MONEY`) as `i32`.
    ///
    /// # Errors
    /// - [`Error::TypeMismatch`] if the column is not an integer or decimal type.
    /// - [`Error::Inexact`] if a `DECIMAL`/`MONEY` column has a non-zero fractional part.
    /// - [`Error::OutOfRange`] if the value does not fit in `i32`.
    pub fn get_i32(&self, index: usize) -> Result<Option<i32>> {
        let Some(v) = self.get_i64(index)? else {
            return Ok(None);
        };
        i32::try_from(v)
            .map(Some)
            .map_err(|_| Error::OutOfRange(format!("Column {index} value {v} outside i32 range")))
    }

    /// Reads an integer-compatible column (`SMALLINT`, `INTEGER`, `SERIAL`, `BIGINT`,
    /// `BIGSERIAL`, `INT8`, `SERIAL8`, `BOOLEAN` as 0/1, or integral `DECIMAL`/`MONEY`) as
    /// `i64`.
    ///
    /// # Errors
    /// - [`Error::TypeMismatch`] if the column is of another type, even when NULL.
    /// - [`Error::Inexact`] if a `DECIMAL`/`MONEY` column has a non-zero fractional part.
    /// - [`Error::OutOfRange`] if the value does not fit in `i64`.
    /// - [`Error::Protocol`] for a malformed wire value.
    pub fn get_i64(&self, index: usize) -> Result<Option<i64>> {
        let Some((col, raw)) = self.typed_raw(
            index,
            |t| is_integer_type(t) || is_decimal_type(t),
            "integer or decimal",
        )?
        else {
            return Ok(None);
        };
        if is_decimal_type(col.col_type) {
            let dec = decimal_decode_wire(raw, Self::decimal_qualifier(col)?)?;
            return if dec.is_null {
                Ok(None)
            } else {
                dec.to_i64().map(Some)
            };
        }
        Self::decode_integer(col.col_type, raw).map(Some)
    }

    /// Decodes a non-NULL value of an [`is_integer_type`] column.
    fn decode_integer(col_type: ColumnType, raw: &[u8]) -> Result<i64> {
        let wire_len = |what: &str| Error::Protocol(format!("Invalid {what} wire length"));
        match col_type {
            ColumnType::SmallInt => {
                let bytes: [u8; 2] = raw.try_into().map_err(|_| wire_len("SmallInt"))?;
                Ok(i64::from(i16::from_be_bytes(bytes)))
            }
            ColumnType::BigInt | ColumnType::BigSerial => {
                let bytes: [u8; 8] = raw.try_into().map_err(|_| wire_len("BigInt"))?;
                Ok(i64::from_be_bytes(bytes))
            }
            ColumnType::Int8 | ColumnType::Serial8 => Self::decode_int8_slice(raw),
            ColumnType::Bool | ColumnType::DBoolean => Ok(i64::from(Self::decode_bool_slice(raw)?)),
            _ => {
                let bytes: [u8; 4] = raw.try_into().map_err(|_| wire_len("Int"))?;
                Ok(i64::from(i32::from_be_bytes(bytes)))
            }
        }
    }

    /// Reads a numeric column (`FLOAT`, `SMALLFLOAT`, `DECIMAL`, `MONEY`, integer types, or
    /// `BOOLEAN` as 0/1) as `f64`.
    ///
    /// # Errors
    /// [`Error::TypeMismatch`] if the column is not numeric, even when NULL;
    /// [`Error::OutOfRange`] for NaN, an infinity, or a decimal beyond `f64`;
    /// [`Error::Protocol`] for a malformed wire value.
    pub fn get_f64(&self, index: usize) -> Result<Option<f64>> {
        let accepts = |t| {
            is_integer_type(t)
                || is_decimal_type(t)
                || matches!(t, ColumnType::Float | ColumnType::SmallFloat)
        };
        let Some((col, raw)) = self.typed_raw(index, accepts, "floating-point or numeric")? else {
            return Ok(None);
        };
        let value = match col.col_type {
            ColumnType::Float => {
                let bytes: [u8; 8] = raw
                    .try_into()
                    .map_err(|_| Error::Protocol("Invalid Float wire length".into()))?;
                f64::from_be_bytes(bytes)
            }
            ColumnType::SmallFloat => {
                let bytes: [u8; 4] = raw
                    .try_into()
                    .map_err(|_| Error::Protocol("Invalid SmallFloat wire length".into()))?;
                f64::from(f32::from_be_bytes(bytes))
            }
            ColumnType::Decimal | ColumnType::Money => {
                let dec = decimal_decode_wire(raw, Self::decimal_qualifier(col)?)?;
                if dec.is_null {
                    return Ok(None);
                }
                dec.to_string().parse::<f64>().map_err(|_| {
                    Error::OutOfRange(format!(
                        "Decimal value '{dec}' cannot be represented as f64"
                    ))
                })?
            }
            // Lossy for integers beyond 2^53, inherent to IEEE-754 and matching libsqli's
            // sqli_result_get_double.
            #[expect(
                clippy::cast_precision_loss,
                reason = "documented lossy i64 -> f64 conversion, as libsqli"
            )]
            other => Self::decode_integer(other, raw)? as f64,
        };
        if !value.is_finite() {
            return Err(Error::OutOfRange(format!(
                "Column {index} value {value} is not a finite number"
            )));
        }
        Ok(Some(value))
    }

    /// Reads a floating-point column (`SMALLFLOAT` or `FLOAT`) as `f32`.
    ///
    /// # Errors
    /// [`Error::TypeMismatch`] if the column is not `SMALLFLOAT` or `FLOAT`, even when NULL;
    /// [`Error::OutOfRange`] for NaN, an infinity, or a `FLOAT` beyond `f32`;
    /// [`Error::Protocol`] for a malformed wire value.
    pub fn get_f32(&self, index: usize) -> Result<Option<f32>> {
        let accepts = |t| matches!(t, ColumnType::Float | ColumnType::SmallFloat);
        let Some((col, raw)) = self.typed_raw(index, accepts, "SMALLFLOAT or FLOAT")? else {
            return Ok(None);
        };
        let value = if col.col_type == ColumnType::SmallFloat {
            let bytes: [u8; 4] = raw
                .try_into()
                .map_err(|_| Error::Protocol("Invalid SmallFloat wire length".into()))?;
            f32::from_be_bytes(bytes)
        } else {
            let bytes: [u8; 8] = raw
                .try_into()
                .map_err(|_| Error::Protocol("Invalid Float wire length".into()))?;
            #[expect(
                clippy::cast_possible_truncation,
                reason = "explicit f64 -> f32 narrowing, checked for overflow below"
            )]
            let narrowed = f64::from_be_bytes(bytes) as f32;
            narrowed
        };
        if !value.is_finite() {
            return Err(Error::OutOfRange(format!(
                "Column {index} value {value} is not a finite f32"
            )));
        }
        Ok(Some(value))
    }

    /// Reads a `BOOLEAN` column as `bool`.
    ///
    /// # Errors
    /// [`Error::TypeMismatch`] for any other column type, even when NULL (as libsqli; read
    /// `'t'`/`'f'` text with [`get_str`](Self::get_str)); [`Error::Protocol`] for a malformed
    /// wire value.
    pub fn get_bool(&self, index: usize) -> Result<Option<bool>> {
        let accepts = |t| matches!(t, ColumnType::Bool | ColumnType::DBoolean);
        let Some((_, raw)) = self.typed_raw(index, accepts, "BOOLEAN")? else {
            return Ok(None);
        };
        Self::decode_bool_slice(raw).map(Some)
    }

    pub fn get_interval(&self, index: usize) -> Result<Option<crate::types::datetime::Interval>> {
        let col = self.column_checked(index)?;
        if col.col_type != ColumnType::Interval {
            return Err(Error::TypeMismatch {
                expected: "INTERVAL",
                found: col.col_type.name(),
            });
        }
        let Some(raw) = self.get_raw_column(index)? else {
            return Ok(None);
        };
        let qual = u16::try_from(col.encoded_length).map_err(|_| {
            Error::Protocol(format!(
                "Invalid interval qualifier length {}",
                col.encoded_length
            ))
        })?;
        let iv = crate::types::datetime::interval_decode_wire(raw, qual)?;
        if iv.is_null {
            Ok(None)
        } else {
            Ok(Some(iv))
        }
    }

    pub fn get_decimal(&self, index: usize) -> Result<Option<Decimal>> {
        let col = self.column_checked(index)?;
        if !matches!(col.col_type, ColumnType::Decimal | ColumnType::Money) {
            return Err(Error::TypeMismatch {
                expected: "DECIMAL or MONEY",
                found: col.col_type.name(),
            });
        }
        let Some(raw) = self.get_raw_column(index)? else {
            return Ok(None);
        };
        let qual = u16::try_from(col.encoded_length).map_err(|_| {
            Error::Protocol(format!(
                "Invalid decimal qualifier length {}",
                col.encoded_length
            ))
        })?;
        let dec = decimal_decode_wire(raw, qual)?;
        if dec.is_null {
            Ok(None)
        } else {
            Ok(Some(dec))
        }
    }

    pub fn get_date(&self, index: usize) -> Result<Option<Date>> {
        let col = self.column_checked(index)?;
        if col.col_type != ColumnType::Date {
            return Err(Error::TypeMismatch {
                expected: "DATE",
                found: col.col_type.name(),
            });
        }
        let Some(raw) = self.get_raw_column(index)? else {
            return Ok(None);
        };
        let date = date_decode_wire(raw)?;
        if date.is_null {
            Ok(None)
        } else {
            Ok(Some(date))
        }
    }

    pub fn get_datetime(&self, index: usize) -> Result<Option<DateTime>> {
        let col = self.column_checked(index)?;
        if col.col_type != ColumnType::DateTime {
            return Err(Error::TypeMismatch {
                expected: "DATETIME",
                found: col.col_type.name(),
            });
        }
        let Some(raw) = self.get_raw_column(index)? else {
            return Ok(None);
        };
        let qual = u16::try_from(col.encoded_length).map_err(|_| {
            Error::Protocol(format!(
                "Invalid datetime qualifier length {}",
                col.encoded_length
            ))
        })?;
        let dt = datetime_decode_wire(raw, qual)?;
        if dt.is_null {
            Ok(None)
        } else {
            Ok(Some(dt))
        }
    }

    /// Returns a DATE or DATETIME column as whole days since the Unix epoch, like libsqli's
    /// `sqli_result_get_epoch_days`: DATETIME fields the column lacks are taken from
    /// 1970-01-01 00:00:00, and there is no time zone conversion.
    ///
    /// # Errors
    /// [`Error::TypeMismatch`] for other column types; [`Error::OutOfRange`] if `index` is
    /// out of bounds; any error of [`get_date`](Self::get_date) or
    /// [`get_datetime`](Self::get_datetime), or of completing the value (e.g. a `MONTH TO
    /// DAY` value of February 29, which 1970 lacks).
    pub fn get_epoch_days(&self, index: usize) -> Result<Option<i64>> {
        self.epoch_timestamp(index)?
            .map(|ts| ts.to_epoch_days())
            .transpose()
    }

    /// Returns a DATE or DATETIME column as whole seconds since the Unix epoch; see
    /// [`get_epoch_days`](Self::get_epoch_days) (`sqli_result_get_epoch_sec`).
    ///
    /// # Errors
    /// As [`get_epoch_days`](Self::get_epoch_days).
    pub fn get_epoch_sec(&self, index: usize) -> Result<Option<i64>> {
        self.epoch_timestamp(index)?
            .map(|ts| ts.to_epoch_sec())
            .transpose()
    }

    /// Returns a DATE or DATETIME column as milliseconds since the Unix epoch, with the
    /// fraction truncated; see [`get_epoch_days`](Self::get_epoch_days)
    /// (`sqli_result_get_epoch_ms`).
    ///
    /// # Errors
    /// As [`get_epoch_days`](Self::get_epoch_days).
    pub fn get_epoch_ms(&self, index: usize) -> Result<Option<i64>> {
        self.epoch_timestamp(index)?
            .map(|ts| ts.to_epoch_ms())
            .transpose()
    }

    /// Reads a DATE or DATETIME column as a `YEAR TO FRACTION` value, with the fields the
    /// column lacks taken from 1970-01-01 00:00:00.
    fn epoch_timestamp(&self, index: usize) -> Result<Option<DateTime>> {
        let col = self.column_checked(index)?;
        let full_range = TemporalRange {
            first: TemporalField::Year,
            last: TemporalField::Fraction,
            fractional_digits: 9,
        };
        match col.col_type {
            ColumnType::Date => Ok(self.get_date(index)?.map(|date| DateTime {
                range: full_range,
                year: date.year,
                month: date.month,
                day: date.day,
                hour: 0,
                minute: 0,
                second: 0,
                nanosecond: 0,
                is_null: false,
            })),
            ColumnType::DateTime => Ok(self.get_datetime(index)?.map(|dt| {
                let has = |field: TemporalField| (dt.range.first..=dt.range.last).contains(&field);
                let pick = |field, value: u8, default: u8| if has(field) { value } else { default };
                DateTime {
                    range: full_range,
                    year: if has(TemporalField::Year) {
                        dt.year
                    } else {
                        1970
                    },
                    month: pick(TemporalField::Month, dt.month, 1),
                    day: pick(TemporalField::Day, dt.day, 1),
                    hour: pick(TemporalField::Hour, dt.hour, 0),
                    minute: pick(TemporalField::Minute, dt.minute, 0),
                    second: pick(TemporalField::Second, dt.second, 0),
                    nanosecond: if has(TemporalField::Fraction) {
                        dt.nanosecond
                    } else {
                        0
                    },
                    is_null: false,
                }
            })),
            other => Err(Error::TypeMismatch {
                expected: "DATE or DATETIME",
                found: other.name(),
            }),
        }
    }

    /// Streams the raw bytes of column `index` to `cb` in chunks of at most `chunk_size` bytes,
    /// mirroring `libsqli`'s `sqli_result_stream_bytes`.
    ///
    /// Returns `Ok(None)` if the column is SQL `NULL`, or `Ok(Some(bytes_delivered))` otherwise.
    /// Returning `Ok(false)` from `cb` stops streaming early without error.
    ///
    /// # Errors
    /// - [`Error::InvalidArgument`] if `chunk_size == 0`.
    /// - [`Error::OutOfRange`] if `index` is out of bounds.
    /// - Any error returned by `cb`.
    pub fn stream_bytes<F>(&self, index: usize, chunk_size: usize, mut cb: F) -> Result<Option<usize>>
    where
        F: FnMut(&[u8]) -> Result<bool>,
    {
        if chunk_size == 0 {
            return Err(Error::InvalidArgument(
                "chunk_size must be greater than zero".into(),
            ));
        }
        let Some(raw) = self.get_raw_column(index)? else {
            return Ok(None);
        };
        let mut delivered: usize = 0;
        for chunk in raw.chunks(chunk_size) {
            let keep_going = cb(chunk)?;
            delivered = delivered
                .checked_add(chunk.len())
                .ok_or_else(|| Error::OutOfRange("streamed byte count overflow".into()))?;
            if !keep_going {
                break;
            }
        }
        Ok(Some(delivered))
    }

    /// Returns the value as display text, or `"NULL"` for SQL NULL. Built on the checked
    /// getters, so a malformed value is an error rather than a fake `"NULL"`:
    /// text, DECIMAL/MONEY and temporal values as [`get_string`](Self::get_string);
    /// integers in decimal; FLOAT/SMALLFLOAT in Rust's shortest round-trip form (NaN and
    /// infinities included); BOOLEAN as `t`/`f`; BYTE data as hex; BLOB/CLOB as the locator
    /// text the server sends (the form [`Connection::sblob_open`](crate::Connection::sblob_open)
    /// takes).
    ///
    /// # Errors
    /// Any error of the underlying getter, e.g. [`Error::Protocol`] for a malformed value
    /// or a column that cannot be located.
    pub fn get_display_value(&self, index: usize) -> Result<String> {
        let col = self.column_checked(index)?;
        let text = match col.col_type {
            ColumnType::SmallInt
            | ColumnType::Int
            | ColumnType::Serial
            | ColumnType::BigInt
            | ColumnType::BigSerial
            | ColumnType::Int8
            | ColumnType::Serial8 => self.get_i64(index)?.map(|v| v.to_string()),
            ColumnType::Float => self
                .get_raw_column(index)?
                .map(|raw| {
                    let bytes: [u8; 8] = raw
                        .try_into()
                        .map_err(|_| Error::Protocol("Invalid Float wire length".into()))?;
                    Ok::<_, Error>(f64::from_be_bytes(bytes).to_string())
                })
                .transpose()?,
            ColumnType::SmallFloat => self
                .get_raw_column(index)?
                .map(|raw| {
                    let bytes: [u8; 4] = raw
                        .try_into()
                        .map_err(|_| Error::Protocol("Invalid SmallFloat wire length".into()))?;
                    Ok::<_, Error>(f32::from_be_bytes(bytes).to_string())
                })
                .transpose()?,
            ColumnType::Bool | ColumnType::DBoolean => self
                .get_bool(index)?
                .map(|v| if v { "t" } else { "f" }.to_string()),
            ColumnType::Byte => self.get_raw_column(index)?.map(hex_string),
            // The server sends smart-LOB locators as ASCII hex text, the form sblob_open takes.
            ColumnType::Blob | ColumnType::Clob => {
                self.get_raw_column(index)?
                    .map(|raw| match std::str::from_utf8(raw) {
                        Ok(text) => text.trim_end().to_string(),
                        Err(_) => hex_string(raw),
                    })
            }
            ColumnType::Char
            | ColumnType::NChar
            | ColumnType::VarChar
            | ColumnType::NVarChar
            | ColumnType::LVarChar
            | ColumnType::Text
            | ColumnType::Set
            | ColumnType::MultiSet
            | ColumnType::List
            | ColumnType::Row
            | ColumnType::Collection
            | ColumnType::Decimal
            | ColumnType::Money
            | ColumnType::Date
            | ColumnType::DateTime
            | ColumnType::Interval => self.get_string(index)?,
            // Never laid out: reading them reports why.
            ColumnType::Null | ColumnType::Unknown => {
                self.get_raw_column(index)?;
                None
            }
        };
        Ok(text.unwrap_or_else(|| "NULL".to_string()))
    }

    /// Returns true if the column value is SQL NULL.
    pub fn is_null(&self, index: usize) -> bool {
        match self.get_raw_column(index) {
            Ok(Some(_)) => false,
            _ => true,
        }
    }
}

/// Lower-case hex of `bytes`, as the display form of binary values.
fn hex_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            use std::fmt::Write;
            // Writing to a String cannot fail.
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// Integer types readable by [`Row::get_i64`], with `BOOLEAN` as 0/1 (libsqli `integer_type`).
fn is_integer_type(t: ColumnType) -> bool {
    matches!(
        t,
        ColumnType::SmallInt
            | ColumnType::Int
            | ColumnType::Serial
            | ColumnType::BigInt
            | ColumnType::BigSerial
            | ColumnType::Int8
            | ColumnType::Serial8
            | ColumnType::Bool
            | ColumnType::DBoolean
    )
}

fn is_decimal_type(t: ColumnType) -> bool {
    matches!(t, ColumnType::Decimal | ColumnType::Money)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_row_get_typed_values() {
        let cols = vec![
            ColumnInfo::new("id", ColumnType::Int, 0, 4, 0, 1),
            ColumnInfo::new("name", ColumnType::VarChar, 0, 32, 4, 2),
            ColumnInfo::new("active", ColumnType::Bool, 0, 1, 10, 3),
        ];

        // Tuple layout:
        // offset 0..4: id = 42 (0x0000002A)
        // offset 4..10: varchar with len=5: [5, 'a', 'l', 'i', 'c', 'e']
        // offset 10..16: boolean with 5-byte header: [0, 0, 0, 0, 1, 1] (present, len=1, true)
        let mut tuple = Vec::new();
        tuple.extend_from_slice(&42i32.to_be_bytes()); // offset 0..4
        tuple.push(5); // len of varchar
        tuple.extend_from_slice(b"alice"); // offset 5..10
        tuple.extend_from_slice(&[0, 0, 0, 0, 1, 1]); // offset 10..16

        let row = Row::new(tuple, cols);
        assert_eq!(row.get_i32(0).unwrap(), Some(42));
        assert_eq!(row.get_str(1).unwrap(), Some("alice"));
        assert_eq!(row.get_bool(2).unwrap(), Some(true));
    }

    #[test]
    fn test_row_null_values() {
        let cols = vec![
            ColumnInfo::new("id", ColumnType::Int, 0, 4, 0, 1),
            ColumnInfo::new("status", ColumnType::SmallInt, 0, 2, 4, 2),
        ];

        let mut tuple = Vec::new();
        tuple.extend_from_slice(&i32::MIN.to_be_bytes()); // NULL int
        tuple.extend_from_slice(&i16::MIN.to_be_bytes()); // NULL smallint

        let row = Row::new(tuple, cols);
        assert_eq!(row.get_i32(0).unwrap(), None);
        assert_eq!(row.get_i16(1).unwrap(), None);
    }

    #[test]
    fn test_zero_length_null_sentinel_differs_by_type() {
        // BLOB/CLOB: zero-length payload is always NULL, regardless of the
        // marker byte (matches libsqli's unconditional all-zero-is-null
        // rule for these types in sqli_result_prepare_row_cache).
        let blob_cols = vec![ColumnInfo::new("b", ColumnType::Blob, 0, 0, 0, 1)];
        let zero_marker_zero_len = vec![0u8, 0, 0, 0, 0];
        let row = Row::new(zero_marker_zero_len.clone(), blob_cols);
        assert_eq!(row.get_raw_column(0).unwrap(), None);

        let nonzero_marker_zero_len = vec![1u8, 0, 0, 0, 0];
        let clob_cols = vec![ColumnInfo::new("c", ColumnType::Clob, 0, 0, 0, 1)];
        let row = Row::new(nonzero_marker_zero_len, clob_cols);
        assert_eq!(row.get_raw_column(0).unwrap(), None);

        // LVARCHAR: zero-length with a zero marker is a present-but-empty
        // string, NOT null (sqli_is_stringy_type(LVARCHAR) excludes it from
        // the BLOB/CLOB all-zero-is-null rule).
        let lvarchar_cols = vec![ColumnInfo::new("s", ColumnType::LVarChar, 0, 0, 0, 1)];
        let row = Row::new(zero_marker_zero_len, lvarchar_cols);
        assert_eq!(row.get_raw_column(0).unwrap(), Some(&[][..]));

        // LVARCHAR with a nonzero marker and zero length IS null.
        let lvarchar_cols2 = vec![ColumnInfo::new("s", ColumnType::LVarChar, 0, 0, 0, 1)];
        let row = Row::new(vec![1u8, 0, 0, 0, 0], lvarchar_cols2);
        assert_eq!(row.get_raw_column(0).unwrap(), None);

        // BOOL: zero-length payload is always NULL regardless of marker.
        let bool_cols = vec![ColumnInfo::new("flag", ColumnType::Bool, 0, 0, 0, 1)];
        let row = Row::new(vec![0u8, 0, 0, 0, 0], bool_cols);
        assert_eq!(row.get_raw_column(0).unwrap(), None);
    }

    /// A row with one column of `col_type` holding `wire`.
    fn single(col_type: ColumnType, encoded_length: u32, wire: &[u8]) -> Row {
        Row::new(
            wire.to_vec(),
            vec![ColumnInfo::new("c", col_type, 0, encoded_length, 0, 0)],
        )
    }

    #[test]
    fn a_qualifier_beyond_16_bits_is_not_truncated() {
        // 0x1_0A02 truncates to DECIMAL(10,2); the next column must not be read after it.
        let cols = vec![
            ColumnInfo::new("d", ColumnType::Decimal, 0, 0x1_0A02, 0, 0),
            ColumnInfo::new("i", ColumnType::Int, 0, 4, 0, 1),
        ];
        let row = Row::new(vec![0xC1, 0, 0, 0, 0, 0, 0, 42], cols);
        assert!(matches!(row.get_raw_column(0), Err(Error::Protocol(_))));
        assert!(matches!(row.get_i64(1), Err(Error::Protocol(_))));
    }

    #[test]
    fn a_char_wider_than_the_tuple_is_a_layout_error() {
        let cols = vec![
            ColumnInfo::new("c", ColumnType::Char, 0, 20, 0, 0),
            ColumnInfo::new("i", ColumnType::Int, 0, 4, 0, 1),
        ];
        let row = Row::new(vec![3, b'a', b'b', b'c', 0, 0, 0, 42], cols);
        assert!(matches!(row.get_raw_column(0), Err(Error::Protocol(_))));
        assert!(matches!(row.get_i64(1), Err(Error::Protocol(_))));
    }

    #[test]
    fn columns_from_an_unknown_type_on_are_unreadable() {
        let mut unknown = ColumnInfo::new("u", ColumnType::Unknown, 0, 0, 0, 0);
        unknown.flags = 77;
        let cols = vec![
            ColumnInfo::new("a", ColumnType::Int, 0, 4, 0, 0),
            unknown,
            ColumnInfo::new("b", ColumnType::Int, 0, 4, 0, 1),
        ];
        let mut tuple = 7i32.to_be_bytes().to_vec();
        tuple.extend_from_slice(&[1, 2, 3, 0, 0, 0, 42]);
        let row = Row::new(tuple, cols);
        assert_eq!(row.get_i64(0).unwrap(), Some(7));
        for index in [1, 2] {
            assert!(
                matches!(row.get_raw_column(index), Err(Error::Protocol(m)) if m.contains("77")),
                "column {index}"
            );
        }
    }

    #[test]
    fn typed_getters_check_the_type_before_null() {
        let null_date = single(ColumnType::Date, 4, &i32::MIN.to_be_bytes());
        assert!(null_date.is_null(0));
        assert!(matches!(
            null_date.get_i64(0),
            Err(Error::TypeMismatch { .. })
        ));
        assert!(matches!(
            null_date.get_f64(0),
            Err(Error::TypeMismatch { .. })
        ));
        assert!(matches!(
            null_date.get_f32(0),
            Err(Error::TypeMismatch { .. })
        ));
        assert!(matches!(
            null_date.get_bool(0),
            Err(Error::TypeMismatch { .. })
        ));
    }

    #[test]
    fn boolean_reads_as_number_and_only_booleans_read_as_bool() {
        let t = single(ColumnType::Bool, 1, &[0, 0, 0, 0, 1, b't']);
        assert_eq!(t.get_bool(0).unwrap(), Some(true));
        assert_eq!(t.get_i64(0).unwrap(), Some(1));
        assert_eq!(t.get_f64(0).unwrap(), Some(1.0));
        let bad = single(ColumnType::Bool, 1, &[0, 0, 0, 0, 1, b'x']);
        assert!(matches!(bad.get_bool(0), Err(Error::Protocol(_))));
        let text = single(ColumnType::Char, 1, b"t");
        assert!(matches!(text.get_bool(0), Err(Error::TypeMismatch { .. })));
    }

    #[test]
    fn non_finite_floats_are_out_of_range() {
        let nan = single(ColumnType::Float, 8, &f64::NAN.to_be_bytes());
        assert!(matches!(nan.get_f64(0), Err(Error::OutOfRange(_))));
        assert!(matches!(nan.get_f32(0), Err(Error::OutOfRange(_))));
        let inf = single(ColumnType::SmallFloat, 4, &f32::INFINITY.to_be_bytes());
        assert!(matches!(inf.get_f64(0), Err(Error::OutOfRange(_))));
        assert!(matches!(inf.get_f32(0), Err(Error::OutOfRange(_))));
        let big = single(ColumnType::Float, 8, &1e300f64.to_be_bytes());
        assert!(matches!(big.get_f32(0), Err(Error::OutOfRange(_))));
    }

    #[test]
    fn int8_sign_word_must_be_plus_or_minus_one() {
        let mut wire = [0u8; 10];
        wire[1] = 2; // sign word 2 (0 is the NULL marker)
        wire[5] = 7; // low word 7
        let bad = single(ColumnType::Int8, 10, &wire);
        assert!(matches!(bad.get_i64(0), Err(Error::Protocol(_))));
        wire[1] = 1;
        assert_eq!(
            single(ColumnType::Int8, 10, &wire).get_i64(0).unwrap(),
            Some(7)
        );
        wire[0] = 0xFF;
        wire[1] = 0xFF;
        assert_eq!(
            single(ColumnType::Int8, 10, &wire).get_i64(0).unwrap(),
            Some(-7)
        );
    }

    #[test]
    fn test_checked_getters_reject_type_mismatch_and_check_decimal_exactness() {
        use crate::types::decimal::decimal_encode_wire;

        // Column 0: DATE (4 bytes), Column 1: DECIMAL(10, 2) = 42.00, Column 2: DECIMAL(10, 2) = 42.25
        let dec_qual: u16 = (10 << 8) | 2;
        let dec_width = decimal_wire_size(dec_qual).unwrap();
        let cols = vec![
            ColumnInfo::new("created_on", ColumnType::Date, 0, 4, 0, 1),
            ColumnInfo::new("exact_amt", ColumnType::Decimal, 0, u32::try_from(dec_width).unwrap(), 4, 2),
            ColumnInfo::new("frac_amt", ColumnType::Decimal, 0, u32::try_from(dec_width).unwrap(), 4 + u32::try_from(dec_width).unwrap(), 3),
        ];
        // Note: encoded_length stores the decimal qualifier for Decimal columns on the wire.
        let cols = vec![
            cols[0].clone(),
            ColumnInfo::new("exact_amt", ColumnType::Decimal, 0, u32::from(dec_qual), 4, 2),
            ColumnInfo::new("frac_amt", ColumnType::Decimal, 0, u32::from(dec_qual), 4 + u32::try_from(dec_width).unwrap(), 3),
        ];

        let mut tuple = Vec::new();
        tuple.extend_from_slice(&0i32.to_be_bytes()); // 1899-12-31
        let mut d1 = [0u8; 18];
        let l1 = decimal_encode_wire(&"42.00".parse().unwrap(), dec_qual, &mut d1).unwrap();
        tuple.extend_from_slice(&d1[..l1]);
        let mut d2 = [0u8; 18];
        let l2 = decimal_encode_wire(&"42.25".parse().unwrap(), dec_qual, &mut d2).unwrap();
        tuple.extend_from_slice(&d2[..l2]);

        let row = Row::new(tuple, cols);
        assert_eq!(row.column_index("CREATED_ON"), Some(0));
        assert_eq!(row.column_index("exact_amt"), Some(1));
        assert_eq!(row.column_index("missing"), None);

        // DATE is 4 bytes, but get_i32/get_f32/get_bool MUST reject it with TypeMismatch!
        assert!(matches!(row.get_i32(0), Err(Error::TypeMismatch { .. })));
        assert!(matches!(row.get_f32(0), Err(Error::TypeMismatch { .. })));
        assert!(matches!(row.get_bool(0), Err(Error::TypeMismatch { .. })));
        assert!(row.get_date(0).unwrap().is_some());

        // Integral DECIMAL converts cleanly to i64/i32/i16; fractional DECIMAL returns Inexact.
        assert_eq!(row.get_i64(1).unwrap(), Some(42));
        assert_eq!(row.get_i32(1).unwrap(), Some(42));
        assert_eq!(row.get_i16(1).unwrap(), Some(42));
        assert!(matches!(row.get_i64(2), Err(Error::Inexact(_))));
        assert!((row.get_f64(2).unwrap().unwrap() - 42.25).abs() < 1e-9);
    }

    #[test]
    fn test_stream_bytes_chunks_and_early_stop() {
        let cols = vec![ColumnInfo::new("payload", ColumnType::VarChar, 0, 16, 0, 1)];
        let mut tuple = Vec::new();
        tuple.push(7);
        tuple.extend_from_slice(b"abcdefg");
        let row = Row::new(tuple, cols);

        let mut collected = Vec::new();
        let total = row
            .stream_bytes(0, 3, |chunk| {
                collected.push(chunk.to_vec());
                Ok(true)
            })
            .unwrap();
        assert_eq!(total, Some(7));
        assert_eq!(collected, vec![b"abc".to_vec(), b"def".to_vec(), b"g".to_vec()]);

        let mut stopped = Vec::new();
        let partial = row
            .stream_bytes(0, 3, |chunk| {
                stopped.push(chunk.to_vec());
                Ok(false)
            })
            .unwrap();
        assert_eq!(partial, Some(3));
        assert_eq!(stopped, vec![b"abc".to_vec()]);

        assert!(matches!(
            row.stream_bytes(0, 0, |_| Ok(true)),
            Err(Error::InvalidArgument(_))
        ));
    }
}
