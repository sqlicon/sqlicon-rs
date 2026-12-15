//! Parameter binding types for Informix Prepared Statements.

use crate::connection::sblob::{SblobHandle, SblobType};
use crate::error::{Error, Result};
use crate::types::column_type::ColumnType;
use crate::types::date::{date_encode_wire, Date};
use crate::types::datetime::{
    datetime_encode_wire, interval_encode_wire, DateTime, Interval, TEMPORAL_WIRE_CAPACITY,
};
use crate::types::decimal::{decimal_encode_wire, Decimal, DECIMAL_WIRE_CAPACITY};
use bytes::{BufMut, BytesMut};

/// Parameter values that can be bound to a PreparedStatement.
///
/// `Decimal`/`DateTime`/`Interval` have no `From` impl: binding one requires a declared
/// type, built by [`ParameterValue::decimal`], [`ParameterValue::datetime`] and
/// [`ParameterValue::interval`] (or given as a raw wire qualifier in the variant). Every other variant has one, so most call sites
/// can bind with `.into()` instead of naming the variant.
#[derive(Debug, Clone, PartialEq)]
pub enum ParameterValue {
    Null,
    /// Typed SQL `NULL` carrying an explicit wire [`ColumnType`] (mirrors `libsqli`'s
    /// `sqli_bind_null_int`, `sqli_bind_null_int64`, `sqli_bind_null_double`).
    NullTyped(ColumnType),
    Bool(bool),
    Int(i32),
    BigInt(i64),
    Float(f64),
    String(String),
    Bytes(Vec<u8>),
    Date(Date),
    Decimal(Decimal, u16),   // value, qualifier
    DateTime(DateTime, u16), // value, qualifier
    Interval(Interval, u16), // value, qualifier
    /// Smart Large Object (BLOB / CLOB) locator parameter.
    Sblob(SblobType, Vec<u8>),
}

impl ParameterValue {
    /// Returns a typed SQL `NULL` for an `INTEGER` parameter (`sqli_bind_null_int`).
    pub const fn null_int() -> Self {
        Self::NullTyped(ColumnType::Int)
    }

    /// Returns a typed SQL `NULL` for a `BIGINT` parameter (`sqli_bind_null_int64`).
    pub const fn null_bigint() -> Self {
        Self::NullTyped(ColumnType::BigInt)
    }

    /// Returns a typed SQL `NULL` for a `FLOAT` parameter (`sqli_bind_null_double`).
    pub const fn null_float() -> Self {
        Self::NullTyped(ColumnType::Float)
    }

    /// Returns a `DECIMAL(precision, scale)` parameter, or a floating-point
    /// `DECIMAL(precision)` for `scale` `None` (`sqli_bind_decimal`). The server converts it
    /// to the target column's type.
    ///
    /// # Errors
    /// [`Error::OutOfRange`] for precision outside 1..=32, a scale above it, or a value
    /// with more digits than declared; [`Error::Inexact`] if the scale drops nonzero digits.
    pub fn decimal(value: Decimal, precision: u8, scale: Option<u8>) -> Result<Self> {
        let qualifier = crate::types::decimal::qualifier(precision, scale)?;
        decimal_encode_wire(&value, qualifier, &mut [0u8; DECIMAL_WIRE_CAPACITY])?;
        Ok(Self::Decimal(value, qualifier))
    }

    /// Returns a `DATETIME` parameter declared with the value's own range
    /// (`sqli_bind_datetime`).
    ///
    /// # Errors
    /// See [`TemporalRange::datetime_qualifier`](crate::types::datetime::TemporalRange::datetime_qualifier);
    /// [`Error::OutOfRange`] if a field does not fit its range.
    pub fn datetime(value: DateTime) -> Result<Self> {
        let qualifier = value.range.datetime_qualifier()?;
        datetime_encode_wire(&value, qualifier, &mut [0u8; TEMPORAL_WIRE_CAPACITY])?;
        Ok(Self::DateTime(value, qualifier))
    }

    /// Returns an `INTERVAL` parameter declared with the value's own range and
    /// `leading_digits` digits in its first field (`sqli_bind_interval`).
    ///
    /// # Errors
    /// See [`TemporalRange::interval_qualifier`](crate::types::datetime::TemporalRange::interval_qualifier);
    /// [`Error::OutOfRange`] if the first field has more digits than `leading_digits`.
    pub fn interval(value: Interval, leading_digits: u8) -> Result<Self> {
        let qualifier = value.range.interval_qualifier(leading_digits)?;
        interval_encode_wire(&value, qualifier, &mut [0u8; TEMPORAL_WIRE_CAPACITY])?;
        Ok(Self::Interval(value, qualifier))
    }

    /// Returns a `DATETIME YEAR TO SECOND` parameter for Unix epoch seconds, without time
    /// zone conversion (`sqli_bind_epoch_sec`).
    ///
    /// # Errors
    /// [`Error::OutOfRange`] outside the years 1..=9999.
    pub fn epoch_sec(sec: i64) -> Result<Self> {
        Self::datetime(DateTime::from_epoch_sec(sec)?)
    }

    /// Returns a `DATETIME YEAR TO FRACTION(3)` parameter for Unix epoch milliseconds,
    /// without time zone conversion (`sqli_bind_epoch_ms`).
    ///
    /// # Errors
    /// [`Error::OutOfRange`] outside the years 1..=9999.
    pub fn epoch_ms(ms: i64) -> Result<Self> {
        Self::datetime(DateTime::from_epoch_ms(ms)?)
    }

    /// Returns a `DATE` parameter for days since the Unix epoch (`sqli_bind_epoch_days`).
    ///
    /// # Errors
    /// [`Error::OutOfRange`] outside the years 1..=9999.
    pub fn epoch_days(days: i64) -> Result<Self> {
        Ok(Self::Date(Date::from_epoch_days(days)?))
    }
}

impl From<bool> for ParameterValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<i16> for ParameterValue {
    fn from(v: i16) -> Self {
        Self::Int(i32::from(v))
    }
}

impl From<i32> for ParameterValue {
    fn from(v: i32) -> Self {
        Self::Int(v)
    }
}

impl From<i64> for ParameterValue {
    fn from(v: i64) -> Self {
        Self::BigInt(v)
    }
}

impl From<f32> for ParameterValue {
    fn from(v: f32) -> Self {
        Self::Float(f64::from(v))
    }
}

impl From<f64> for ParameterValue {
    fn from(v: f64) -> Self {
        Self::Float(v)
    }
}

impl From<String> for ParameterValue {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

impl From<&str> for ParameterValue {
    fn from(v: &str) -> Self {
        Self::String(v.to_owned())
    }
}

impl From<Vec<u8>> for ParameterValue {
    fn from(v: Vec<u8>) -> Self {
        Self::Bytes(v)
    }
}

impl From<&[u8]> for ParameterValue {
    fn from(v: &[u8]) -> Self {
        Self::Bytes(v.to_vec())
    }
}

impl From<Date> for ParameterValue {
    fn from(v: Date) -> Self {
        Self::Date(v)
    }
}

/// `None` binds SQL `NULL`; `Some(v)` binds `v` via its own `Into<ParameterValue>`.
impl<T: Into<ParameterValue>> From<Option<T>> for ParameterValue {
    fn from(v: Option<T>) -> Self {
        v.map_or(Self::Null, Into::into)
    }
}

/// Binds the locator a prior [`Connection::sblob_create`](crate::Connection::sblob_create)
/// returned, so the caller doesn't have to destructure `SblobHandle` by hand.
impl From<&SblobHandle> for ParameterValue {
    fn from(handle: &SblobHandle) -> Self {
        Self::Sblob(handle.sblob_type(), handle.locator().to_vec())
    }
}

impl ParameterValue {
    pub fn encode_into(&self, buf: &mut BytesMut) -> Result<()> {
        self.encode_into_with_locale(buf, None)
    }

    /// Returns `true` when binding this value against `server_type` requires `libsqli`'s
    /// legacy BYTE/TEXT wire override: the server-declared placeholder type is overridden
    /// onto the wire regardless of this value's own type, matching `sqli_prepare.c`'s
    /// `build_bind_msg` (`is_legacy_lob`). Native DATE/DECIMAL/DATETIME/INTERVAL values keep
    /// their own encoding even against a legacy-typed placeholder — this mirrors `libsqli`
    /// exactly, including the resulting quirk that binding e.g. an `Int` against a BYTE
    /// placeholder still overrides the wire type but sends an empty (zero-length) 56-byte
    /// descriptor, since only `Bytes`/`String` values carry data for that path.
    fn is_legacy_lob_override(&self, server_type: Option<ColumnType>) -> bool {
        matches!(server_type, Some(ColumnType::Byte) | Some(ColumnType::Text))
            && !matches!(
                self,
                Self::DateTime(_, _) | Self::Interval(_, _) | Self::Date(_) | Self::Decimal(_, _)
            )
    }

    /// Returns `true` if, after the main `SQ_BIND` message, this parameter's actual bytes
    /// must be streamed via a follow-up `SQ_BBIND`/chunk sequence (`libsqli`'s
    /// `sqli_stmt_param_needs_lob_streaming`): a `Bytes` or `String` value bound against a
    /// server-declared legacy BYTE/TEXT placeholder.
    pub fn needs_lob_streaming(&self, server_type: Option<ColumnType>) -> bool {
        self.is_legacy_lob_override(server_type) && matches!(self, Self::Bytes(_) | Self::String(_))
    }

    /// Returns the raw bytes to stream via `SQ_BBIND` chunks for a parameter for which
    /// [`needs_lob_streaming`](Self::needs_lob_streaming) returned `true`. A `String` bound
    /// against `SQLI_TYPE_TEXT` is locale-converted first (matching `sqli_conn_encode_client_to_db`
    /// in `sqli_prepare.c`); against `SQLI_TYPE_BYTE` it is sent as its raw UTF-8 bytes
    /// (matching the C library's plain `strlen`/pointer send with no locale conversion).
    pub fn lob_stream_bytes(&self, db_locale: Option<&str>, server_type: ColumnType) -> Result<Vec<u8>> {
        match self {
            Self::Bytes(b) => Ok(b.clone()),
            Self::String(s) => {
                if server_type == ColumnType::Text {
                    crate::types::charset::encode_string_to_db(s, db_locale)
                } else {
                    Ok(s.as_bytes().to_vec())
                }
            }
            _ => Ok(Vec::new()),
        }
    }

    /// Encodes this parameter's `SQ_BIND` entry (type + null indicator + encoded length +
    /// data), applying `libsqli`'s legacy BYTE/TEXT 56-byte descriptor override when
    /// `server_type` calls for it. Falls back to [`encode_into_with_locale`](Self::encode_into_with_locale)
    /// otherwise.
    pub fn encode_bind_entry(
        &self,
        buf: &mut BytesMut,
        db_locale: Option<&str>,
        server_type: Option<ColumnType>,
    ) -> Result<()> {
        if !self.is_legacy_lob_override(server_type) {
            if matches!(self, Self::Bytes(_)) {
                // Sent inline as type 11 (BYTE), the server waits for blob data that never
                // comes and the request hangs until the I/O timeout.
                return Err(Error::InvalidArgument(
                    "Bytes parameters can only be bound to BYTE or TEXT placeholders".into(),
                ));
            }
            return self.encode_into_with_locale(buf, db_locale);
        }

        // Wire type is always the server-declared type here, matching `wire_type =
        // is_legacy_lob ? server_type : par->type` in build_bind_msg -- even for a value
        // that ultimately encodes an empty/zero-length descriptor below.
        // `is_legacy_lob_override` only returns `true` for `Some(Byte | Text)`, so the
        // `None` arm below is never taken.
        let Some(wire_type) = server_type else {
            return self.encode_into_with_locale(buf, db_locale);
        };
        buf.put_u16(wire_type as u16);

        match self {
            Self::Null | Self::NullTyped(_) => {
                buf.put_u16(0xFFFF); // null_indicator = -1
                buf.put_u16(0); // encoded_length = 0
            }
            Self::Bytes(b) => {
                let total_len = u32::try_from(b.len()).map_err(|_| {
                    Error::OutOfRange("legacy BYTE parameter exceeds 4 GiB wire limit".into())
                })?;
                buf.put_u16(0); // null_indicator = 0
                buf.put_u16(56); // encoded_length = 56
                let mut desc = [0u8; 56];
                desc[16..20].copy_from_slice(&total_len.to_be_bytes());
                buf.put_slice(&desc);
            }
            Self::String(s) => {
                let raw_len = if server_type == Some(ColumnType::Text) {
                    crate::types::charset::encode_string_to_db(s, db_locale)?.len()
                } else {
                    s.len()
                };
                let total_len = u32::try_from(raw_len).map_err(|_| {
                    Error::OutOfRange("legacy TEXT parameter exceeds 4 GiB wire limit".into())
                })?;
                buf.put_u16(0);
                buf.put_u16(56);
                let mut desc = [0u8; 56];
                desc[16..20].copy_from_slice(&total_len.to_be_bytes());
                buf.put_slice(&desc);
            }
            // Any other bound type against a legacy BYTE/TEXT placeholder: matches
            // `libsqli`'s fall-through (total_len stays 0, no streaming data follows).
            _ => {
                buf.put_u16(0);
                buf.put_u16(56);
                buf.put_slice(&[0u8; 56]);
            }
        }
        Ok(())
    }

    /// Encodes this parameter as an `SQ_BIND` entry without the legacy BYTE/TEXT override.
    ///
    /// # Errors
    /// Returns [`Error::OutOfRange`] for values beyond the wire length limits and any error
    /// from encoding the value for the database locale.
    pub fn encode_into_with_locale(&self, buf: &mut BytesMut, db_locale: Option<&str>) -> Result<()> {
        match self {
            Self::Null => {
                buf.put_u16(0); // type 0
                buf.put_u16(0xFFFF); // null indicator = -1
                buf.put_u16(0); // encoded_length = 0
            }
            Self::NullTyped(ColumnType::Blob) => put_null_sblob(buf, SblobType::Blob),
            Self::NullTyped(ColumnType::Clob) => put_null_sblob(buf, SblobType::Clob),
            Self::NullTyped(ColumnType::Unknown) => {
                return Err(Error::InvalidArgument(
                    "cannot bind a NULL of ColumnType::Unknown".into(),
                ));
            }
            Self::NullTyped(col_type) => put_null(buf, *col_type as u16),
            // NULL natives carry the null indicator and no data (libsqli); the qualifier is
            // still validated so a bad one fails whether or not the value is NULL.
            Self::Decimal(dec, qualifier) if dec.is_null => {
                decimal_encode_wire(dec, *qualifier, &mut [0u8; 18])?;
                put_null(buf, ColumnType::Decimal as u16);
            }
            Self::DateTime(dt, qualifier) if dt.is_null => {
                datetime_encode_wire(dt, *qualifier, &mut [0u8; 12])?;
                put_null(buf, ColumnType::DateTime as u16);
            }
            Self::Interval(iv, qualifier) if iv.is_null => {
                interval_encode_wire(iv, *qualifier, &mut [0u8; 12])?;
                put_null(buf, ColumnType::Interval as u16);
            }
            Self::Bool(v) => {
                // Informix accepts "t"/"f" bound as VARCHAR for BOOLEAN columns (matches libsqli).
                buf.put_u16(13); // type VARCHAR
                buf.put_u16(0); // null indicator = 0
                buf.put_u16(1); // encoded_length = 1
                buf.put_u16(1); // length prefix = 1
                buf.put_u8(if *v { b't' } else { b'f' });
                buf.put_u8(0); // even-byte padding (2 + 1 = 3 -> pad 1)
            }
            Self::Int(v) => {
                buf.put_u16(2); // type INT
                buf.put_u16(0); // null indicator = 0
                buf.put_u16(0); // encoded_length = 0
                buf.put_i32(*v);
            }
            Self::BigInt(v) => {
                buf.put_u16(52); // type BIGINT
                buf.put_u16(0);
                buf.put_u16(0);
                buf.put_i64(*v);
            }
            Self::Float(v) => {
                buf.put_u16(3); // type FLOAT
                buf.put_u16(0);
                buf.put_u16(0);
                buf.put_f64(*v);
            }
            Self::String(s) => {
                let encoded_bytes = crate::types::charset::encode_string_to_db(s, db_locale)?;
                let slen = u16::try_from(encoded_bytes.len()).map_err(|_| {
                    Error::OutOfRange(
                        "VARCHAR parameter exceeds 65535-byte wire length limit".into(),
                    )
                })?;
                buf.put_u16(13); // type VARCHAR
                buf.put_u16(0);
                buf.put_u16(slen);
                buf.put_u16(slen);
                buf.put_slice(&encoded_bytes);
                if (2usize.saturating_add(usize::from(slen))) % 2 != 0 {
                    buf.put_u8(0);
                }
            }
            Self::Bytes(b) => {
                let blen = u16::try_from(b.len()).map_err(|_| {
                    Error::OutOfRange("BYTE parameter exceeds 65535-byte wire length limit".into())
                })?;
                buf.put_u16(11); // type BYTE
                buf.put_u16(0);
                buf.put_u16(blen);
                buf.put_slice(b);
                if blen % 2 != 0 {
                    buf.put_u8(0);
                }
            }
            Self::Date(d) => {
                let mut dbuf = [0u8; 4];
                date_encode_wire(d, &mut dbuf)?;
                buf.put_u16(7); // type DATE
                buf.put_u16(0);
                buf.put_u16(0);
                buf.put_slice(&dbuf);
            }
            Self::Decimal(dec, qualifier) => {
                let mut out = [0u8; 18];
                let mut len = decimal_encode_wire(dec, *qualifier, &mut out)?;
                while len > 1 && out.get(len - 1) == Some(&0) {
                    len -= 1;
                }
                let wire_len = u16::try_from(len).map_err(|_| {
                    Error::OutOfRange("encoded DECIMAL exceeds u16 wire length".into())
                })?;
                buf.put_u16(5); // type DECIMAL
                buf.put_u16(0);
                buf.put_u16(*qualifier);
                buf.put_u16(wire_len);
                put_encoded(buf, &out, len)?;
            }
            Self::DateTime(dt, qualifier) => {
                let mut out = [0u8; 12];
                let mut len = datetime_encode_wire(dt, *qualifier, &mut out)?;
                while len > 1 && out.get(len - 1) == Some(&0) {
                    len -= 1;
                }
                let wire_len = u16::try_from(len).map_err(|_| {
                    Error::OutOfRange("encoded DATETIME exceeds u16 wire length".into())
                })?;
                buf.put_u16(10); // type DATETIME
                buf.put_u16(0);
                buf.put_u16(*qualifier);
                buf.put_u16(wire_len);
                put_encoded(buf, &out, len)?;
            }
            Self::Interval(it, qualifier) => {
                let mut out = [0u8; 12];
                let mut len = interval_encode_wire(it, *qualifier, &mut out)?;
                while len > 1 && out.get(len - 1) == Some(&0) {
                    len -= 1;
                }
                let wire_len = u16::try_from(len).map_err(|_| {
                    Error::OutOfRange("encoded INTERVAL exceeds u16 wire length".into())
                })?;
                buf.put_u16(14); // type INTERVAL
                buf.put_u16(0);
                buf.put_u16(*qualifier);
                buf.put_u16(wire_len);
                put_encoded(buf, &out, len)?;
            }
            Self::Sblob(sblob_type, locator_bytes) => {
                put_sblob_type(buf, *sblob_type);
                buf.put_u16(0); // null indicator = 0
                buf.put_u16(0); // encoded_length = 0
                let blen = u32::try_from(locator_bytes.len()).map_err(|_| {
                    Error::OutOfRange("SBLOB locator exceeds u32 wire length".into())
                })?;
                buf.put_u32(blen);
                buf.put_slice(locator_bytes);
                if !locator_bytes.len().is_multiple_of(2) {
                    buf.put_u8(0);
                }
            }
        }
        Ok(())
    }
}

/// Writes a NULL bind entry: type, null indicator -1, encoded length 0 (libsqli
/// `build_bind_msg` for `is_null`).
fn put_null(buf: &mut BytesMut, wire_type: u16) {
    buf.put_u16(wire_type);
    buf.put_u16(0xFFFF); // null indicator = -1
    buf.put_u16(0); // encoded_length = 0
}

/// Writes the smart-LOB type header: type 44, empty owner, type name `blob`/`clob`.
/// Writes the first `len` bytes of an encoder's output buffer, padded to an even size.
///
/// # Errors
/// Returns [`Error::Protocol`] if the encoder reported more bytes than its buffer holds.
fn put_encoded(buf: &mut BytesMut, out: &[u8], len: usize) -> Result<()> {
    let data = out
        .get(..len)
        .ok_or_else(|| Error::Protocol("encoder length exceeds its output buffer".into()))?;
    buf.put_slice(data);
    if !len.is_multiple_of(2) {
        buf.put_u8(0);
    }
    Ok(())
}

fn put_sblob_type(buf: &mut BytesMut, sblob_type: SblobType) {
    let tname: &[u8] = match sblob_type {
        SblobType::Blob => b"blob",
        SblobType::Clob => b"clob",
    };
    buf.put_u16(SBLOB_WIRE_TYPE);
    buf.put_u16(0); // owner length = 0
    // Both names are 4 bytes: no padding needed after the 2-byte length prefix.
    buf.put_u16(4);
    buf.put_slice(tname);
}

/// A NULL smart LOB is bound as type 44 with its type name, as libsqli does; a bare BLOB
/// or CLOB type code (102/101) is rejected by the server with -22555.
fn put_null_sblob(buf: &mut BytesMut, sblob_type: SblobType) {
    put_sblob_type(buf, sblob_type);
    buf.put_u16(0xFFFF); // null indicator = -1
    buf.put_u16(0); // encoded_length = 0
}

/// Extended-type wire code used for smart-LOB parameters.
const SBLOB_WIRE_TYPE: u16 = 44;

#[cfg(test)]
mod from_impl_tests {
    use super::*;

    #[test]
    fn primitive_from_impls_wrap_the_expected_variant() {
        assert_eq!(ParameterValue::from(42i32), ParameterValue::Int(42));
        assert_eq!(ParameterValue::from(42i16), ParameterValue::Int(42));
        assert_eq!(ParameterValue::from(42i64), ParameterValue::BigInt(42));
        assert_eq!(ParameterValue::from(1.5f64), ParameterValue::Float(1.5));
        assert_eq!(ParameterValue::from(1.5f32), ParameterValue::Float(1.5));
        assert_eq!(ParameterValue::from("x"), ParameterValue::String("x".into()));
        assert_eq!(ParameterValue::from(String::from("x")), ParameterValue::String("x".into()));
        assert_eq!(ParameterValue::from(vec![1u8, 2]), ParameterValue::Bytes(vec![1, 2]));
        assert_eq!(ParameterValue::from(&[1u8, 2][..]), ParameterValue::Bytes(vec![1, 2]));
    }

    #[test]
    fn option_from_impl_distinguishes_null_from_a_value() {
        let some: ParameterValue = Some(7i32).into();
        assert_eq!(some, ParameterValue::Int(7));
        let none: ParameterValue = Option::<i32>::None.into();
        assert_eq!(none, ParameterValue::Null);
    }

    #[test]
    fn sblob_handle_from_impl_reuses_its_type_and_locator() {
        let handle = SblobHandle::new(1, SblobType::Clob, vec![0xAB, 0xCD]);
        assert_eq!(
            ParameterValue::from(&handle),
            ParameterValue::Sblob(SblobType::Clob, vec![0xAB, 0xCD])
        );
    }
}

#[cfg(test)]
mod legacy_lob_bind_tests {
    use super::*;

    fn encode(p: &ParameterValue, server_type: Option<ColumnType>) -> Vec<u8> {
        let mut buf = BytesMut::new();
        p.encode_bind_entry(&mut buf, None, server_type).unwrap();
        buf.to_vec()
    }

    // Layout derived from sqli_prepare.c's build_bind_msg: type(2) + null_indicator(2) +
    // encoded_length(2) + [56-byte descriptor with total_len BE-u32 at offset 16 of the
    // descriptor, i.e. byte 6+16=22 of the whole entry].
    fn descriptor_total_len(entry: &[u8]) -> u32 {
        u32::from_be_bytes(entry[22..26].try_into().unwrap())
    }

    #[test]
    fn bytes_against_byte_placeholder_sends_56_byte_descriptor_with_total_len() {
        let p = ParameterValue::Bytes(vec![1, 2, 3, 4, 5]);
        let entry = encode(&p, Some(ColumnType::Byte));
        assert_eq!(entry.len(), 6 + 56);
        assert_eq!(u16::from_be_bytes([entry[0], entry[1]]), ColumnType::Byte as u16);
        assert_eq!(u16::from_be_bytes([entry[2], entry[3]]), 0); // null_indicator = 0
        assert_eq!(u16::from_be_bytes([entry[4], entry[5]]), 56); // encoded_length = 56
        assert_eq!(descriptor_total_len(&entry), 5);
        assert!(entry[6..6 + 56].iter().enumerate().all(|(i, &b)| i == 16 || i == 17 || i == 18 || i == 19 || b == 0));
    }

    #[test]
    fn string_against_text_placeholder_uses_locale_encoded_length() {
        let p = ParameterValue::String("hello".to_string());
        let entry = encode(&p, Some(ColumnType::Text));
        assert_eq!(u16::from_be_bytes([entry[0], entry[1]]), ColumnType::Text as u16);
        assert_eq!(descriptor_total_len(&entry), 5);
        assert!(p.needs_lob_streaming(Some(ColumnType::Text)));
        assert_eq!(p.lob_stream_bytes(None, ColumnType::Text).unwrap(), b"hello");
    }

    #[test]
    fn null_of_unknown_type_is_refused() {
        let mut buf = BytesMut::new();
        assert!(matches!(
            ParameterValue::NullTyped(ColumnType::Unknown).encode_into(&mut buf),
            Err(Error::InvalidArgument(_))
        ));
        assert!(buf.is_empty());
    }

    #[test]
    fn null_against_legacy_placeholder_overrides_wire_type_but_stays_null() {
        let entry = encode(&ParameterValue::Null, Some(ColumnType::Byte));
        assert_eq!(u16::from_be_bytes([entry[0], entry[1]]), ColumnType::Byte as u16);
        assert_eq!(u16::from_be_bytes([entry[2], entry[3]]), 0xFFFF); // null_indicator = -1
        assert_eq!(u16::from_be_bytes([entry[4], entry[5]]), 0); // encoded_length = 0
        assert_eq!(entry.len(), 6);
    }

    #[test]
    fn date_is_not_overridden_by_legacy_placeholder() {
        // DATE/DECIMAL/DATETIME/INTERVAL keep their own encoding even against a
        // server-declared BYTE/TEXT placeholder, matching build_bind_msg's exclusion list.
        let p = ParameterValue::Date(Date::new(2000, 1, 1).unwrap());
        assert!(!p.needs_lob_streaming(Some(ColumnType::Byte)));
        let entry = encode(&p, Some(ColumnType::Byte));
        // Falls through to the normal DATE encoding (type=7), not a 56-byte descriptor.
        assert_eq!(u16::from_be_bytes([entry[0], entry[1]]), 7);
        assert_eq!(entry.len(), 6 + 4);
    }

    #[test]
    fn non_stream_value_against_legacy_placeholder_sends_empty_descriptor() {
        // Matches libsqli's own quirk: is_legacy_lob_override doesn't exclude Int/BigInt/
        // Float, so binding e.g. an Int against a BYTE placeholder still overrides the wire
        // type but sends a zero-length descriptor (no data to stream).
        let p = ParameterValue::Float(1.5);
        assert!(!p.needs_lob_streaming(Some(ColumnType::Byte)));
        let entry = encode(&p, Some(ColumnType::Byte));
        assert_eq!(u16::from_be_bytes([entry[0], entry[1]]), ColumnType::Byte as u16);
        assert_eq!(descriptor_total_len(&entry), 0);
    }

    #[test]
    fn no_server_type_falls_back_to_default_encoding() {
        // Bytes without a BYTE/TEXT placeholder are rejected instead (see
        // bytes_bind_only_against_legacy_lob_placeholders).
        let p = ParameterValue::String("ab".into());
        let entry = encode(&p, None);
        assert_eq!(u16::from_be_bytes([entry[0], entry[1]]), 13); // VARCHAR default
        assert_ne!(entry.len(), 6 + 56); // not the 56-byte descriptor path
    }

    #[test]
    fn invalid_decimal_and_temporal_qualifiers_return_err_without_mutating_buf() {
        use crate::types::datetime::{TemporalField, TemporalRange};

        let mut buf = BytesMut::new();
        let bad_dec = ParameterValue::Decimal(Decimal::from_i64(42, 0), 0);
        assert!(bad_dec.encode_into(&mut buf).is_err());
        assert!(buf.is_empty());

        let range = TemporalRange {
            first: TemporalField::Year,
            last: TemporalField::Second,
            fractional_digits: 0,
        };
        let bad_dt = ParameterValue::DateTime(DateTime::null(range), 0);
        assert!(bad_dt.encode_into(&mut buf).is_err());
        assert!(buf.is_empty());

        let bad_iv = ParameterValue::Interval(
            Interval {
                range,
                years: 0,
                months: 0,
                days: 0,
                hours: 0,
                minutes: 0,
                seconds: 0,
                nanosecond: 0,
                negative: false,
                is_null: true,
            },
            0,
        );
        assert!(bad_iv.encode_into(&mut buf).is_err());
        assert!(buf.is_empty());
    }

    #[test]
    fn oversized_string_and_bytes_return_out_of_range() {
        let mut buf = BytesMut::new();
        let big_bytes = ParameterValue::Bytes(vec![0u8; usize::from(u16::MAX) + 1]);
        assert!(matches!(
            big_bytes.encode_into(&mut buf),
            Err(Error::OutOfRange(_))
        ));
        assert!(buf.is_empty());

        let big_str = ParameterValue::String("a".repeat(usize::from(u16::MAX) + 1));
        assert!(matches!(
            big_str.encode_into(&mut buf),
            Err(Error::OutOfRange(_))
        ));
        assert!(buf.is_empty());
    }

    #[test]
    fn bool_and_typed_null_encode_matching_libsqli() {
        let mut buf = BytesMut::new();
        ParameterValue::from(true).encode_into(&mut buf).unwrap();
        assert_eq!(&buf[..], &[0, 13, 0, 0, 0, 1, 0, 1, b't', 0]);

        buf.clear();
        ParameterValue::from(false).encode_into(&mut buf).unwrap();
        assert_eq!(&buf[..], &[0, 13, 0, 0, 0, 1, 0, 1, b'f', 0]);

        buf.clear();
        ParameterValue::null_int().encode_into(&mut buf).unwrap();
        assert_eq!(&buf[..], &[0, 2, 0xFF, 0xFF, 0, 0]);

        buf.clear();
        ParameterValue::null_bigint().encode_into(&mut buf).unwrap();
        assert_eq!(&buf[..], &[0, 52, 0xFF, 0xFF, 0, 0]);

        buf.clear();
        ParameterValue::null_float().encode_into(&mut buf).unwrap();
        assert_eq!(&buf[..], &[0, 3, 0xFF, 0xFF, 0, 0]);
    }

    #[test]
    fn null_native_values_carry_the_null_indicator() {
        use crate::types::datetime::{TemporalField, TemporalRange};
        let range = TemporalRange {
            first: TemporalField::Year,
            last: TemporalField::Second,
            fractional_digits: 0,
        };
        let day_to_second = TemporalRange {
            first: TemporalField::Day,
            last: TemporalField::Second,
            fractional_digits: 0,
        };
        let cases = [
            (ParameterValue::Decimal(Decimal::null(), 0x0804), 5u8),
            (ParameterValue::DateTime(DateTime::null(range), 0x0E0A), 10),
            (ParameterValue::Interval(Interval::null(day_to_second), 0x094A), 14),
        ];
        for (value, wire_type) in cases {
            let mut buf = BytesMut::new();
            value.encode_into(&mut buf).unwrap();
            assert_eq!(&buf[..], &[0, wire_type, 0xFF, 0xFF, 0, 0], "{value:?}");
        }
    }

    #[test]
    fn null_smart_lobs_are_bound_as_extended_type_44() {
        let mut buf = BytesMut::new();
        ParameterValue::NullTyped(ColumnType::Blob)
            .encode_into(&mut buf)
            .unwrap();
        assert_eq!(
            &buf[..],
            &[0, 44, 0, 0, 0, 4, b'b', b'l', b'o', b'b', 0xFF, 0xFF, 0, 0]
        );
        buf.clear();
        ParameterValue::NullTyped(ColumnType::Clob)
            .encode_into(&mut buf)
            .unwrap();
        assert_eq!(
            &buf[..],
            &[0, 44, 0, 0, 0, 4, b'c', b'l', b'o', b'b', 0xFF, 0xFF, 0, 0]
        );
    }

    #[test]
    fn bytes_bind_only_against_legacy_lob_placeholders() {
        let value = ParameterValue::Bytes(b"abc".to_vec());
        for server_type in [None, Some(ColumnType::VarChar), Some(ColumnType::Blob)] {
            let mut buf = BytesMut::new();
            let err = value
                .encode_bind_entry(&mut buf, None, server_type)
                .unwrap_err();
            assert!(matches!(err, Error::InvalidArgument(_)), "{server_type:?}");
        }
        let mut buf = BytesMut::new();
        value
            .encode_bind_entry(&mut buf, None, Some(ColumnType::Byte))
            .unwrap();
        assert_eq!(&buf[..6], &[0, 11, 0, 0, 0, 56]);
    }
}
