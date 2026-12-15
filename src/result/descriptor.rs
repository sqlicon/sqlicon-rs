//! Immutable, thread-safe server descriptor snapshots (`sqli_descriptor_t` parity).
//!
//! A [`DescriptorSnapshot`] is backed by an [`Arc`], survives the destruction of the
//! [`QueryResult`](crate::QueryResult) or [`PreparedStatement`](crate::PreparedStatement)
//! that produced it, and exposes raw wire metadata plus decoded `DECIMAL`/`MONEY` precision
//! and scale and `DATETIME`/`INTERVAL` temporal ranges.

use std::sync::Arc;

use crate::error::{Error, Result};
use crate::result::column::ColumnInfo;
use crate::types::column_type::ColumnType;
use crate::types::datetime::{TemporalRange, decode_range};
use crate::types::decimal;

/// Immutable metadata for a single output column or input parameter in a [`DescriptorSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptorField {
    name: String,
    type_owner: Option<String>,
    type_name: Option<String>,
    col_type: ColumnType,
    type_raw: u16,
    encoded_length: u32,
}

impl DescriptorField {
    /// Builds a [`DescriptorField`] from a [`ColumnInfo`].
    pub(crate) fn from_column(col: &ColumnInfo) -> Self {
        Self {
            name: col.name.clone(),
            type_owner: col.type_owner.clone(),
            type_name: col.type_name.clone(),
            col_type: col.col_type,
            type_raw: col.flags,
            encoded_length: col.encoded_length,
        }
    }

    /// Returns the column or parameter name (may be empty for unnamed input parameters).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the extended type owner (e.g. `"informix"`), if reported by the server.
    pub fn type_owner(&self) -> Option<&str> {
        self.type_owner.as_deref()
    }

    /// Returns the extended type name (e.g. `"blob"`, `"lvarchar"`), if reported by the server.
    pub fn type_name(&self) -> Option<&str> {
        self.type_name.as_deref()
    }

    /// Returns the semantic Informix [`ColumnType`].
    pub fn col_type(&self) -> ColumnType {
        self.col_type
    }

    /// Returns the raw Informix wire type word (base type + nullability/distinct flags).
    pub fn type_raw(&self) -> u16 {
        self.type_raw
    }

    /// Returns the raw server-encoded length/qualifier word.
    pub fn encoded_length(&self) -> u32 {
        self.encoded_length
    }

    /// Returns `true` if the field allows SQL `NULL` values.
    pub fn is_nullable(&self) -> bool {
        (self.type_raw & crate::types::column_type::flags::NOT_NULLABLE) == 0
    }

    /// Returns the declared precision (`1..=32`) for `DECIMAL` and `MONEY` fields.
    ///
    /// # Errors
    /// - [`Error::TypeMismatch`] if the field is not `DECIMAL` or `MONEY`.
    /// - [`Error::Protocol`] if the wire qualifier is invalid.
    pub fn precision(&self) -> Result<u8> {
        if !matches!(self.col_type, ColumnType::Decimal | ColumnType::Money) {
            return Err(Error::TypeMismatch {
                expected: "DECIMAL or MONEY",
                found: self.col_type.name(),
            });
        }
        let qual = u16::try_from(self.encoded_length).map_err(|_| {
            Error::Protocol(format!(
                "Invalid decimal qualifier 0x{:x}",
                self.encoded_length
            ))
        })?;
        Ok(decimal::decode_type(qual)?.precision)
    }

    /// Returns the declared scale (`0..=32`) of a `DECIMAL` or `MONEY` field, or `None` for
    /// a floating-point `DECIMAL(p)` (libsqli reports `METADATA_UNAVAILABLE` there).
    ///
    /// # Errors
    /// - [`Error::TypeMismatch`] if the field is not `DECIMAL` or `MONEY`.
    /// - [`Error::Protocol`] if the wire qualifier is invalid.
    pub fn scale(&self) -> Result<Option<u8>> {
        if !matches!(self.col_type, ColumnType::Decimal | ColumnType::Money) {
            return Err(Error::TypeMismatch {
                expected: "DECIMAL or MONEY",
                found: self.col_type.name(),
            });
        }
        let qual = u16::try_from(self.encoded_length).map_err(|_| {
            Error::Protocol(format!(
                "Invalid decimal qualifier 0x{:x}",
                self.encoded_length
            ))
        })?;
        let scale = decimal::decode_type(qual)?.scale;
        Ok((scale != decimal::FLOATING_SCALE).then_some(scale))
    }

    /// Returns the declared [`TemporalRange`] for `DATETIME` and `INTERVAL` fields.
    ///
    /// # Errors
    /// - [`Error::TypeMismatch`] if the field is not `DATETIME` or `INTERVAL`.
    /// - [`Error::Protocol`] if the wire qualifier is invalid.
    pub fn temporal_range(&self) -> Result<TemporalRange> {
        let is_interval = match self.col_type {
            ColumnType::DateTime => false,
            ColumnType::Interval => true,
            _ => {
                return Err(Error::TypeMismatch {
                    expected: "DATETIME or INTERVAL",
                    found: self.col_type.name(),
                });
            }
        };
        let qual = u16::try_from(self.encoded_length).map_err(|_| {
            Error::Protocol(format!(
                "Invalid temporal qualifier 0x{:x}",
                self.encoded_length
            ))
        })?;
        Ok(decode_range(qual, is_interval)?.range)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct DescriptorInner {
    fields: Vec<DescriptorField>,
    tuple_size: u16,
    input_parameters: bool,
}

/// Immutable, cheaply cloneable (`Arc`-backed), thread-safe snapshot of a server descriptor.
///
/// Mirrors `libsqli`'s ref-counted `sqli_descriptor_t`: survives the result set or prepared
/// statement that produced it and can be shared across tasks without locks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptorSnapshot {
    inner: Arc<DescriptorInner>,
}

impl DescriptorSnapshot {
    /// Builds a snapshot from a slice of [`ColumnInfo`] descriptors.
    pub(crate) fn from_columns(
        columns: &[ColumnInfo],
        tuple_size: u16,
        input_parameters: bool,
    ) -> Self {
        let fields = columns.iter().map(DescriptorField::from_column).collect();
        Self {
            inner: Arc::new(DescriptorInner {
                fields,
                tuple_size,
                input_parameters,
            }),
        }
    }

    /// Returns all fields in declaration order.
    pub fn fields(&self) -> &[DescriptorField] {
        &self.inner.fields
    }

    /// Returns the number of fields in this descriptor.
    pub fn len(&self) -> usize {
        self.inner.fields.len()
    }

    /// Returns `true` if the descriptor has zero fields.
    pub fn is_empty(&self) -> bool {
        self.inner.fields.is_empty()
    }

    /// Returns the field at 0-based `index`, or `None` if out of bounds.
    pub fn field(&self, index: usize) -> Option<&DescriptorField> {
        self.inner.fields.get(index)
    }

    /// Returns the server-reported fixed tuple size in bytes (`0` for input parameter descriptors).
    pub fn tuple_size(&self) -> u16 {
        self.inner.tuple_size
    }

    /// Returns `true` if this snapshot came from `DESCRIBE INPUT` (`SQ_IDESCRIBE`).
    pub fn is_input_parameters(&self) -> bool {
        self.inner.input_parameters
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::datetime::TemporalField;

    #[test]
    fn floating_decimal_has_no_scale() {
        let cols = vec![ColumnInfo::new("f", ColumnType::Decimal, 0, 0x10FF, 0, 1)];
        let snap = DescriptorSnapshot::from_columns(&cols, 9, false);
        let field = snap.field(0).unwrap();
        assert_eq!(field.precision().unwrap(), 16);
        assert_eq!(field.scale().unwrap(), None);
    }

    #[test]
    fn descriptor_snapshot_exposes_precision_scale_and_temporal_range() {
        let dec_qual: u16 = (12 << 8) | 3;
        // DATETIME YEAR TO SECOND qualifier: len = (14 << 8) | (0 << 4) | 10 = 0x0E0A
        let dt_qual: u16 = 0x0E0A;
        let cols = vec![
            ColumnInfo::new("amount", ColumnType::Decimal, 0, u32::from(dec_qual), 0, 1),
            ColumnInfo::new("ts", ColumnType::DateTime, 0, u32::from(dt_qual), 8, 2),
            ColumnInfo::new("payload", ColumnType::Blob, 0, 0, 16, 3)
                .with_type_owner("informix")
                .with_type_name("blob"),
        ];

        let snap = DescriptorSnapshot::from_columns(&cols, 72, false);
        assert_eq!(snap.len(), 3);
        assert_eq!(snap.tuple_size(), 72);
        assert!(!snap.is_input_parameters());

        let f0 = snap.field(0).unwrap();
        assert_eq!(f0.precision().unwrap(), 12);
        assert_eq!(f0.scale().unwrap(), Some(3));
        assert!(matches!(
            f0.temporal_range(),
            Err(Error::TypeMismatch { .. })
        ));

        let f1 = snap.field(1).unwrap();
        let range = f1.temporal_range().unwrap();
        assert_eq!(range.first, TemporalField::Year);
        assert_eq!(range.last, TemporalField::Second);
        assert!(matches!(f1.precision(), Err(Error::TypeMismatch { .. })));

        let f2 = snap.field(2).unwrap();
        assert_eq!(f2.type_owner(), Some("informix"));
        assert_eq!(f2.type_name(), Some("blob"));
    }
}
