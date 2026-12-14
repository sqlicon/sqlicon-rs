//! Informix Query Result Set container.

use crate::result::column::ColumnInfo;
use crate::result::descriptor::DescriptorSnapshot;
use crate::result::row::Row;

/// Optimizer cost estimate reported by the server via `SQ_COST` (opcode 55).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryCost {
    /// Estimated number of rows the server expects the query to return.
    pub estimated_rows: u32,
    /// Server-estimated relative query execution cost.
    pub cost: u32,
}

/// Complete result set of an Informix query execution, containing schema metadata,
/// row tuples, and server status indicators.
///
/// Implements [`IntoIterator`] for convenient traversal over rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryResult {
    /// Column descriptors defining names, types, flags, and field offsets.
    pub columns: Vec<ColumnInfo>,
    /// Decoded row tuples returned by the server.
    pub rows: Vec<Row>,
    /// Number of rows affected (for DML) or retrieved (for queries).
    pub rows_affected: i64,
    /// Auto-generated `SERIAL`, `SERIAL8`, or `BIGSERIAL` key value if applicable.
    pub generated_serial: Option<i64>,
    /// Informix SQL warning bitmask (e.g. truncated character data).
    pub warnings: u16,
}

impl QueryResult {
    /// Creates a new `QueryResult` with the provided metadata and rows.
    pub fn new(
        columns: Vec<ColumnInfo>,
        rows: Vec<Row>,
        rows_affected: i64,
        generated_serial: Option<i64>,
        warnings: u16,
    ) -> Self {
        Self {
            columns,
            rows,
            rows_affected,
            generated_serial,
            warnings,
        }
    }

    /// Creates an empty `QueryResult` representing a statement execution with no output tuples.
    pub fn empty(rows_affected: i64) -> Self {
        Self {
            columns: Vec::new(),
            rows: Vec::new(),
            rows_affected,
            generated_serial: None,
            warnings: 0,
        }
    }

    /// Returns the number of rows contained in this result set.
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Returns `true` if the result set contains zero rows.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Returns an iterator over references to the rows.
    pub fn iter(&self) -> std::slice::Iter<'_, Row> {
        self.rows.iter()
    }

    /// Returns an immutable, thread-safe [`DescriptorSnapshot`] of this result set's columns.
    pub fn descriptor(&self) -> DescriptorSnapshot {
        DescriptorSnapshot::from_columns(&self.columns, 0, false)
    }
}

/// Outcome of a non-row-returning statement execution
/// ([`Connection::execute`](crate::connection::client::Connection::execute)/
/// [`execute_stmt`](crate::connection::client::Connection::execute_stmt)).
///
/// Replaces returning a bare `i64` plus a separate, stateful
/// `Connection::last_generated_serial()` accessor the caller had to remember to read
/// immediately (it gets overwritten by the next operation) -- the generated serial now
/// travels with the result it belongs to, the same way [`QueryResult::generated_serial`]
/// already does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecuteResult {
    /// Number of rows affected.
    pub rows_affected: i64,
    /// Auto-generated `SERIAL`, `SERIAL8`, or `BIGSERIAL` key value, if applicable.
    pub generated_serial: Option<i64>,
    /// Multi-column server-generated keys result set, populated when the statement was
    /// prepared via [`Connection::prepare_generated_keys`](crate::Connection::prepare_generated_keys).
    pub generated_keys: Option<QueryResult>,
}

impl IntoIterator for QueryResult {
    type Item = Row;
    type IntoIter = std::vec::IntoIter<Row>;

    fn into_iter(self) -> Self::IntoIter {
        self.rows.into_iter()
    }
}

impl<'a> IntoIterator for &'a QueryResult {
    type Item = &'a Row;
    type IntoIter = std::slice::Iter<'a, Row>;

    fn into_iter(self) -> Self::IntoIter {
        self.rows.iter()
    }
}
