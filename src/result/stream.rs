//! Streaming query cursor implementation for Informix.
//!
//! Provides [`RowStream`] which fetches rows asynchronously in chunks from the Informix
//! server as requested, enabling processing of large result sets with minimal memory usage.

use std::collections::VecDeque;

use crate::connection::client::Connection;
use crate::error::Result;
use crate::result::column::ColumnInfo;
use crate::result::row::Row;

/// An asynchronous stream of [`Row`] items yielded from a live cursor.
pub struct RowStream<'a> {
    conn: Option<&'a mut Connection>,
    stmt_id: u16,
    columns: Vec<ColumnInfo>,
    buffered_rows: VecDeque<Row>,
    done: bool,
    /// Rows received from the server so far (start row of the next scroll-cursor fetch).
    fetched: usize,
    /// When `true` (`query_stream`), closing releases the statement handle too; when `false`
    /// (`query_stmt_stream`), closing only closes the cursor so the caller can reuse the
    /// prepared statement.
    owns_statement: bool,
}

impl<'a> RowStream<'a> {
    pub(crate) fn new(
        conn: &'a mut Connection,
        stmt_id: u16,
        columns: Vec<ColumnInfo>,
    ) -> Self {
        Self::with_ownership(conn, stmt_id, columns, true)
    }

    pub(crate) fn with_ownership(
        conn: &'a mut Connection,
        stmt_id: u16,
        columns: Vec<ColumnInfo>,
        owns_statement: bool,
    ) -> Self {
        Self {
            conn: Some(conn),
            stmt_id,
            columns,
            buffered_rows: VecDeque::new(),
            done: false,
            fetched: 0,
            owns_statement,
        }
    }

    /// Returns the column descriptors for rows yielded by this stream.
    pub fn columns(&self) -> &[ColumnInfo] {
        &self.columns
    }

    /// Fetches the next [`Row`] from the stream.
    ///
    /// Returns:
    /// - `Ok(Some(row))` if a row is available.
    /// - `Ok(None)` when the cursor has reached the end of the result set.
    /// - `Err(e)` if a network or SQL error occurred.
    pub async fn next(&mut self) -> Result<Option<Row>> {
        if let Some(row) = self.buffered_rows.pop_front() {
            return Ok(Some(row));
        }

        if self.done {
            return Ok(None);
        }

        let conn = match self.conn.as_deref_mut() {
            Some(c) => c,
            None => return Ok(None),
        };

        let turn = conn
            .fetch_turn(self.stmt_id, &self.columns, self.fetched)
            .await?;
        self.fetched = self.fetched.saturating_add(turn.rows.len());

        if turn.saw_done || turn.rows.is_empty() {
            self.done = true;
            // Best-effort cursor/statement cleanup at natural end of stream.
            if self.owns_statement {
                let _ = conn.close_statement(self.stmt_id).await;
            } else {
                let _ = conn.close_cursor(self.stmt_id).await;
            }
        }

        for row in turn.rows {
            self.buffered_rows.push_back(row);
        }

        Ok(self.buffered_rows.pop_front())
    }

    /// Closes the underlying cursor and, if owned by this stream, releases the statement
    /// handle on the server.
    ///
    /// # Errors
    /// Returns any I/O or protocol error encountered while closing the cursor/statement.
    pub async fn close(mut self) -> Result<()> {
        if !self.done {
            self.done = true;
            if let Some(conn) = self.conn.take() {
                if self.owns_statement {
                    conn.close_statement(self.stmt_id).await?;
                } else {
                    conn.close_cursor(self.stmt_id).await?;
                }
            }
        }
        Ok(())
    }
}

/// A stream dropped before its end leaves its cursor open; the connection closes it (and
/// releases an owned statement) at its next operation, since Drop cannot await.
impl Drop for RowStream<'_> {
    fn drop(&mut self) {
        if !self.done
            && let Some(conn) = self.conn.take()
        {
            conn.abandon_statement(self.stmt_id, self.owns_statement);
        }
    }
}
