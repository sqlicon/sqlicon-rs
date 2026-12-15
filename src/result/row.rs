//! Informix Result Row extraction and typed column accessors.

use crate::error::{Error, Result};
use crate::result::column::ColumnInfo;
use crate::types::column_type::ColumnType;
use crate::types::date::{date_decode_wire, Date};
use crate::types::datetime::{datetime_decode_wire, DateTime};
use crate::types::decimal::{decimal_decode_wire, decimal_wire_size, Decimal};
use crate::types::temporal_wire_size;

/// A single row in a query result set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub(crate) tuple_data: Vec<u8>,
    pub(crate) columns: Vec<ColumnInfo>,
    pub(crate) col_offsets: Vec<usize>,
    pub(crate) db_locale: Option<String>,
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
        let col_offsets = Self::calculate_col_offsets(&tuple_data, &columns);
        let materialized_lobs = vec![None; columns.len()];
        Self {
            tuple_data,
            columns,
            col_offsets,
            db_locale,
            materialized_lobs,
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

    fn calculate_col_offsets(tuple_data: &[u8], columns: &[ColumnInfo]) -> Vec<usize> {
        let mut offsets = Vec::with_capacity(columns.len());
        let mut offset = 0;

        for col in columns {
            offsets.push(offset);
            if offset >= tuple_data.len() {
                continue;
            }

            let span = match col.col_type {
                ColumnType::VarChar | ColumnType::NVarChar => {
                    let len = tuple_data[offset] as usize;
                    1 + len
                }
                ColumnType::Bool | ColumnType::DBoolean | ColumnType::LVarChar | ColumnType::Blob | ColumnType::Clob => {
                    if offset + 5 <= tuple_data.len() {
                        let len = u32::from_be_bytes([
                            tuple_data[offset + 1],
                            tuple_data[offset + 2],
                            tuple_data[offset + 3],
                            tuple_data[offset + 4],
                        ]) as usize;
                        5 + len
                    } else if offset + 2 <= tuple_data.len() {
                        let len = u16::from_be_bytes([tuple_data[offset], tuple_data[offset + 1]]) as usize;
                        2 + len
                    } else {
                        1
                    }
                }
                ColumnType::Char | ColumnType::NChar => {
                    let width = if col.encoded_length > 0 { col.encoded_length as usize } else { 1 };
                    if offset + width <= tuple_data.len() {
                        width
                    } else {
                        let len = tuple_data[offset] as usize;
                        1 + len
                    }
                }
                ColumnType::SmallInt => 2,
                ColumnType::Int | ColumnType::Serial | ColumnType::Date => 4,
                ColumnType::Float | ColumnType::BigInt | ColumnType::BigSerial => 8,
                ColumnType::Int8 | ColumnType::Serial8 => 10,
                ColumnType::Decimal | ColumnType::Money => {
                    decimal_wire_size(col.encoded_length as u16).unwrap_or(16)
                }
                ColumnType::DateTime => {
                    temporal_wire_size(col.encoded_length as u16, false).unwrap_or(8)
                }
                ColumnType::Interval => {
                    temporal_wire_size(col.encoded_length as u16, true).unwrap_or(8)
                }
                ColumnType::Byte | ColumnType::Text => {
                    if col.encoded_length > 0 { col.encoded_length as usize } else { 56 }
                }
                _ => {
                    let width = col.encoded_length as usize;
                    if width > 0 { width } else { 4 }
                }
            };

            offset += span;
        }

        offsets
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
            ColumnType::LVarChar => {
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
                let width = decimal_wire_size(col.encoded_length as u16)?;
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
                let width = temporal_wire_size(col.encoded_length as u16, false)?;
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
                let width = temporal_wire_size(col.encoded_length as u16, true)?;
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

    /// Returns a character column (CHAR, NCHAR, VARCHAR, NVARCHAR, LVARCHAR, or a
    /// materialized TEXT/BYTE) as a borrowed `&str` with trailing spaces removed, or `None`
    /// if NULL.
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
        let raw = match self.get_raw_column(index)? {
            Some(r) => r,
            None => return Ok(None),
        };
        let s = std::str::from_utf8(raw)
            .map_err(|e| Error::Protocol(format!("Invalid UTF-8 in column {index}: {e}")))?;
        Ok(Some(s.trim_end()))
    }

    /// Returns the column value as text, or `None` if NULL, like libsqli's
    /// `sqli_result_get_string_len`: character columns and materialized TEXT/BYTE are decoded
    /// from the server's character set (`DB_LOCALE`) with trailing spaces removed; DECIMAL,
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
        Ok(Some(decoded.trim_end().to_string()))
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
            | ColumnType::Byte => Ok(()),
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

    fn decode_int8_slice(raw: &[u8]) -> Result<i64> {
        let bytes: [u8; 10] = raw.try_into().map_err(|_| {
            Error::Protocol(format!(
                "Invalid INT8 wire length: expected 10, got {}",
                raw.len()
            ))
        })?;
        let sign = i16::from_be_bytes([bytes[0], bytes[1]]);
        if sign == 0 {
            return Ok(0);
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
    /// `BIGSERIAL`, `INT8`, `SERIAL8`, or integral `DECIMAL`/`MONEY`) as `i64`.
    ///
    /// # Errors
    /// - [`Error::TypeMismatch`] if the column is not an integer or decimal type.
    /// - [`Error::Inexact`] if a `DECIMAL`/`MONEY` column has a non-zero fractional part.
    /// - [`Error::OutOfRange`] if the value does not fit in `i64`.
    pub fn get_i64(&self, index: usize) -> Result<Option<i64>> {
        let col = self.column_checked(index)?;
        let Some(raw) = self.get_raw_column(index)? else {
            return Ok(None);
        };
        match col.col_type {
            ColumnType::SmallInt => {
                let bytes: [u8; 2] = raw
                    .try_into()
                    .map_err(|_| Error::Protocol("Invalid SmallInt wire length".into()))?;
                Ok(Some(i64::from(i16::from_be_bytes(bytes))))
            }
            ColumnType::Int | ColumnType::Serial => {
                let bytes: [u8; 4] = raw
                    .try_into()
                    .map_err(|_| Error::Protocol("Invalid Int wire length".into()))?;
                Ok(Some(i64::from(i32::from_be_bytes(bytes))))
            }
            ColumnType::BigInt | ColumnType::BigSerial => {
                let bytes: [u8; 8] = raw
                    .try_into()
                    .map_err(|_| Error::Protocol("Invalid BigInt wire length".into()))?;
                Ok(Some(i64::from_be_bytes(bytes)))
            }
            ColumnType::Int8 | ColumnType::Serial8 => Ok(Some(Self::decode_int8_slice(raw)?)),
            ColumnType::Decimal | ColumnType::Money => {
                let qual = u16::try_from(col.encoded_length).map_err(|_| {
                    Error::Protocol(format!(
                        "Invalid decimal qualifier length {}",
                        col.encoded_length
                    ))
                })?;
                let dec = decimal_decode_wire(raw, qual)?;
                if dec.is_null {
                    return Ok(None);
                }
                Ok(Some(dec.to_i64()?))
            }
            _ => Err(Error::TypeMismatch {
                expected: "integer or decimal",
                found: col.col_type.name(),
            }),
        }
    }

    /// Reads a numeric column (`FLOAT`, `SMALLFLOAT`, `DECIMAL`, `MONEY`, or integer types)
    /// as `f64`.
    ///
    /// # Errors
    /// Returns [`Error::TypeMismatch`] if the column is not a numeric type.
    pub fn get_f64(&self, index: usize) -> Result<Option<f64>> {
        let col = self.column_checked(index)?;
        let Some(raw) = self.get_raw_column(index)? else {
            return Ok(None);
        };
        match col.col_type {
            ColumnType::Float => {
                let bytes: [u8; 8] = raw
                    .try_into()
                    .map_err(|_| Error::Protocol("Invalid Float wire length".into()))?;
                Ok(Some(f64::from_be_bytes(bytes)))
            }
            ColumnType::SmallFloat => {
                let bytes: [u8; 4] = raw
                    .try_into()
                    .map_err(|_| Error::Protocol("Invalid SmallFloat wire length".into()))?;
                Ok(Some(f64::from(f32::from_be_bytes(bytes))))
            }
            ColumnType::Decimal | ColumnType::Money => {
                let qual = u16::try_from(col.encoded_length).map_err(|_| {
                    Error::Protocol(format!(
                        "Invalid decimal qualifier length {}",
                        col.encoded_length
                    ))
                })?;
                let dec = decimal_decode_wire(raw, qual)?;
                if dec.is_null {
                    return Ok(None);
                }
                let parsed = dec.to_string().parse::<f64>().map_err(|_| {
                    Error::OutOfRange(format!("Decimal value '{dec}' cannot be represented as f64"))
                })?;
                if !parsed.is_finite() {
                    return Err(Error::OutOfRange(format!(
                        "Decimal value '{dec}' overflows f64"
                    )));
                }
                Ok(Some(parsed))
            }
            ColumnType::SmallInt
            | ColumnType::Int
            | ColumnType::Serial
            | ColumnType::BigInt
            | ColumnType::BigSerial
            | ColumnType::Int8
            | ColumnType::Serial8 => {
                let Some(v) = self.get_i64(index)? else {
                    return Ok(None);
                };
                // Lossy conversion for integers > 2^53 is inherent to IEEE-754 double and
                // matches libsqli's sqli_result_get_double.
                Ok(Some(v as f64))
            }
            _ => Err(Error::TypeMismatch {
                expected: "floating-point or numeric",
                found: col.col_type.name(),
            }),
        }
    }

    /// Reads a floating-point column (`SMALLFLOAT` or `FLOAT`) as `f32`.
    ///
    /// # Errors
    /// Returns [`Error::TypeMismatch`] if the column is not `SMALLFLOAT` or `FLOAT`.
    pub fn get_f32(&self, index: usize) -> Result<Option<f32>> {
        let col = self.column_checked(index)?;
        let Some(raw) = self.get_raw_column(index)? else {
            return Ok(None);
        };
        match col.col_type {
            ColumnType::SmallFloat => {
                let bytes: [u8; 4] = raw
                    .try_into()
                    .map_err(|_| Error::Protocol("Invalid SmallFloat wire length".into()))?;
                Ok(Some(f32::from_be_bytes(bytes)))
            }
            ColumnType::Float => {
                let bytes: [u8; 8] = raw
                    .try_into()
                    .map_err(|_| Error::Protocol("Invalid Float wire length".into()))?;
                let d = f64::from_be_bytes(bytes);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "explicit f64 -> f32 narrowing checked for infinity overflow below"
                )]
                let f = d as f32;
                if d.is_finite() && !f.is_finite() {
                    return Err(Error::OutOfRange("Float value overflows f32".into()));
                }
                Ok(Some(f))
            }
            _ => Err(Error::TypeMismatch {
                expected: "SMALLFLOAT or FLOAT",
                found: col.col_type.name(),
            }),
        }
    }

    /// Reads a boolean column (`BOOL`, `DBOOLEAN`, or single-char text `'t'`/`'f'`/`'1'`/`'0'`)
    /// as `bool`.
    ///
    /// # Errors
    /// Returns [`Error::TypeMismatch`] if the column is not boolean or character-typed.
    pub fn get_bool(&self, index: usize) -> Result<Option<bool>> {
        let col = self.column_checked(index)?;
        if !matches!(
            col.col_type,
            ColumnType::Bool
                | ColumnType::DBoolean
                | ColumnType::Char
                | ColumnType::NChar
                | ColumnType::VarChar
                | ColumnType::NVarChar
                | ColumnType::LVarChar
        ) {
            return Err(Error::TypeMismatch {
                expected: "BOOLEAN",
                found: col.col_type.name(),
            });
        }
        let Some(raw) = self.get_raw_column(index)? else {
            return Ok(None);
        };
        let Some(&first) = raw.first() else {
            return Ok(None);
        };
        match first {
            0 | b'0' | b'f' | b'F' | b'n' | b'N' => Ok(Some(false)),
            1 | 0xFF | b'1' | b't' | b'T' | b'y' | b'Y' => Ok(Some(true)),
            _ => Err(Error::InvalidArgument(format!(
                "Invalid boolean byte 0x{first:02x} in column {index}"
            ))),
        }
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

    /// Returns a string representation suitable for table display (or "NULL" if null).
    pub fn get_display_value(&self, index: usize) -> Result<String> {
        let col = self.columns.get(index).ok_or_else(|| {
            Error::OutOfRange(format!("Column {index} out of range"))
        })?;

        let raw = match self.get_raw_column(index)? {
            Some(r) => r,
            None => return Ok("NULL".to_string()),
        };

        match col.col_type {
            ColumnType::Char | ColumnType::NChar | ColumnType::VarChar | ColumnType::NVarChar | ColumnType::LVarChar => {
                let decoded = crate::types::charset::decode_wire_string(raw, self.db_locale.as_deref())?;
                Ok(decoded.trim_end().to_string())
            }
            ColumnType::SmallInt => {
                if raw.len() == 2 {
                    Ok(i16::from_be_bytes([raw[0], raw[1]]).to_string())
                } else {
                    Ok("NULL".to_string())
                }
            }
            ColumnType::Int | ColumnType::Serial => {
                if raw.len() == 4 {
                    Ok(i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]).to_string())
                } else {
                    Ok("NULL".to_string())
                }
            }
            ColumnType::BigInt | ColumnType::BigSerial => {
                if raw.len() == 8 {
                    Ok(i64::from_be_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]).to_string())
                } else if raw.len() == 4 {
                    Ok((i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as i64).to_string())
                } else {
                    Ok("NULL".to_string())
                }
            }
            ColumnType::Int8 | ColumnType::Serial8 => {
                match self.get_i64(index)? {
                    Some(v) => Ok(v.to_string()),
                    None => Ok("NULL".to_string()),
                }
            }
            ColumnType::Interval => {
                match crate::types::datetime::interval_decode_wire(raw, col.encoded_length as u16) {
                    Ok(iv) if !iv.is_null => Ok(iv.to_string()),
                    _ => Ok("NULL".to_string()),
                }
            }
            ColumnType::Float => {
                if raw.len() == 8 {
                    Ok(f64::from_be_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]).to_string())
                } else {
                    Ok("NULL".to_string())
                }
            }
            ColumnType::SmallFloat => {
                if raw.len() == 4 {
                    Ok(f32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]).to_string())
                } else {
                    Ok("NULL".to_string())
                }
            }
            ColumnType::Bool | ColumnType::DBoolean => {
                if raw.is_empty() {
                    Ok("NULL".to_string())
                } else {
                    Ok(if raw[0] != 0 { "t".to_string() } else { "f".to_string() })
                }
            }
            ColumnType::Date => {
                match date_decode_wire(raw) {
                    Ok(d) if !d.is_null => Ok(d.to_string()),
                    _ => Ok("NULL".to_string()),
                }
            }
            ColumnType::DateTime => {
                match datetime_decode_wire(raw, col.encoded_length as u16) {
                    Ok(dt) if !dt.is_null => Ok(dt.to_string()),
                    _ => Ok("NULL".to_string()),
                }
            }
            ColumnType::Decimal | ColumnType::Money => {
                match decimal_decode_wire(raw, col.encoded_length as u16) {
                    Ok(dec) if !dec.is_null => Ok(dec.to_string()),
                    _ => Ok("NULL".to_string()),
                }
            }
            ColumnType::Blob | ColumnType::Clob => {
                // Smart LOB locator: already ASCII text string in wire representation
                if let Ok(s) = std::str::from_utf8(raw) {
                    Ok(s.trim_end().to_string())
                } else {
                    let mut hex = String::with_capacity(raw.len() * 2);
                    for &b in raw {
                        use std::fmt::Write;
                        let _ = write!(hex, "{:02x}", b);
                    }
                    Ok(hex)
                }
            }
            ColumnType::Byte => {
                // Materialized binary data (see `Row::materialized_lobs`): display as hex,
                // same convention as the BLOB/CLOB locator fallback above.
                let mut hex = String::with_capacity(raw.len() * 2);
                for &b in raw {
                    use std::fmt::Write;
                    let _ = write!(hex, "{:02x}", b);
                }
                Ok(hex)
            }
            ColumnType::Text => {
                // Materialized text data: decode via the same DB_LOCALE charset path as
                // other text columns, not a raw UTF-8/hex dump.
                let decoded = crate::types::charset::decode_wire_string(raw, self.db_locale.as_deref())?;
                Ok(decoded.trim_end().to_string())
            }
            _ => {
                Ok(String::from_utf8_lossy(raw).trim_end().to_string())
            }
        }
    }

    /// Returns true if the column value is SQL NULL.
    pub fn is_null(&self, index: usize) -> bool {
        match self.get_raw_column(index) {
            Ok(Some(_)) => false,
            _ => true,
        }
    }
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
