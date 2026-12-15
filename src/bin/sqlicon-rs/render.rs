//! Result rendering in the table, CSV, JSON, Markdown and line output modes.

use crate::runtime::ShellRuntime;
use sqlicon_rs::{ColumnInfo, ColumnType, QueryResult, Row};
use std::io::{self, Write};

pub(crate) fn parse_output_mode(s: &str) -> Result<OutputMode, String> {
    match s.to_ascii_lowercase().as_str() {
        "aligned" => Ok(OutputMode::Aligned),
        "csv" => Ok(OutputMode::Csv),
        "line" => Ok(OutputMode::Line),
        "json" => Ok(OutputMode::Json),
        "markdown" | "md" => Ok(OutputMode::Markdown),
        other => Err(format!(
            "Invalid output mode '{other}': expected aligned|csv|line|json|markdown"
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputMode {
    Aligned,
    Csv,
    Line,
    Json,
    Markdown,
}

impl OutputMode {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Aligned => "aligned",
            Self::Csv => "csv",
            Self::Line => "line",
            Self::Json => "json",
            Self::Markdown => "markdown",
        }
    }
}

/// Formats a single cell for CLI output, rendering `<BLOB>` / `<CLOB>` / `<BYTE>` placeholders
/// for binary/smart-LOB columns and rejecting embedded NUL bytes (mirroring `libsqli/tools/sqlicon_output.c`).
pub(crate) fn format_cli_cell(
    row: &Row,
    col_idx: usize,
    null_value: &str,
) -> Result<String, io::Error> {
    let Some(col) = row.column(col_idx) else {
        return Ok(null_value.to_string());
    };
    if row.is_null(col_idx) {
        return Ok(null_value.to_string());
    }
    match col.col_type {
        ColumnType::Blob => Ok("<BLOB>".to_string()),
        ColumnType::Clob => Ok("<CLOB>".to_string()),
        ColumnType::Byte => Ok("<BYTE>".to_string()),
        _ => {
            let val = row.get_display_value(col_idx).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("value decode failed: {e}"),
                )
            })?;
            if val.as_bytes().contains(&0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("column '{}' contains an embedded NUL byte", col.name),
                ));
            }
            Ok(val)
        }
    }
}

pub(crate) fn escape_csv_value(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        let escaped = s.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        s.to_string()
    }
}

pub(crate) fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(crate) fn escape_markdown_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], "<br>")
}

/// Renders rows in the current output mode, the same for statements and dot commands.
/// Every cell goes through [`format_cli_cell`], so LOB placeholders and the embedded-NUL
/// check apply everywhere and a value that cannot be decoded is an error, not `NULL`.
/// Aligned mode keeps the formatted rows to size its columns; the other modes stream.
pub(crate) struct RowRenderer<'a> {
    rt: &'a ShellRuntime,
    columns: Vec<ColumnInfo>,
    /// Aligned mode: the formatted cells of every row.
    aligned: Vec<Vec<String>>,
    rows: u64,
}

impl<'a> RowRenderer<'a> {
    fn new(rt: &'a ShellRuntime, columns: &[ColumnInfo]) -> Self {
        Self {
            rt,
            columns: columns.to_vec(),
            aligned: Vec::new(),
            rows: 0,
        }
    }

    pub(crate) fn begin(&mut self, out: &mut dyn Write) -> io::Result<()> {
        match self.rt.mode {
            OutputMode::Csv if self.rt.headers => {
                let hdr: Vec<String> = self
                    .columns
                    .iter()
                    .map(|c| escape_csv_value(&c.name))
                    .collect();
                writeln!(out, "{}", hdr.join(","))
            }
            OutputMode::Markdown if self.rt.headers => {
                let hdr: Vec<String> = self
                    .columns
                    .iter()
                    .map(|c| escape_markdown_cell(&c.name))
                    .collect();
                writeln!(out, "| {} |", hdr.join(" | "))?;
                let sep = vec!["---"; self.columns.len()];
                writeln!(out, "| {} |", sep.join(" | "))
            }
            OutputMode::Json => writeln!(out, "["),
            _ => Ok(()),
        }
    }

    fn row(&mut self, out: &mut dyn Write, row: &Row) -> io::Result<()> {
        let null_value = &self.rt.null_value;
        let cells = (0..self.columns.len())
            .map(|i| format_cli_cell(row, i, null_value))
            .collect::<io::Result<Vec<String>>>()?;
        let first = self.rows == 0;
        self.rows = self.rows.saturating_add(1);
        match self.rt.mode {
            OutputMode::Aligned => {
                self.aligned.push(cells);
                Ok(())
            }
            OutputMode::Csv => {
                let line: Vec<String> = cells.iter().map(|c| escape_csv_value(c)).collect();
                writeln!(out, "{}", line.join(","))
            }
            OutputMode::Line => {
                let width = self.columns.iter().map(|c| c.name.len()).max().unwrap_or(0);
                if !first {
                    writeln!(out)?;
                }
                for (col, cell) in self.columns.iter().zip(&cells) {
                    writeln!(out, "{:>width$} = {cell}", col.name)?;
                }
                Ok(())
            }
            OutputMode::Json => {
                if !first {
                    writeln!(out, ",")?;
                }
                let fields: Vec<String> = self
                    .columns
                    .iter()
                    .zip(&cells)
                    .enumerate()
                    .map(|(i, (col, cell))| {
                        let value = if row.is_null(i) {
                            "null".to_string()
                        } else {
                            escape_json_string(cell)
                        };
                        format!("{}: {value}", escape_json_string(&col.name))
                    })
                    .collect();
                write!(out, "  {{{}}}", fields.join(", "))
            }
            OutputMode::Markdown => {
                let line: Vec<String> = cells.iter().map(|c| escape_markdown_cell(c)).collect();
                writeln!(out, "| {} |", line.join(" | "))
            }
        }
    }

    /// Writes what the mode keeps for the end and returns the number of rows.
    fn finish(self, out: &mut dyn Write) -> io::Result<u64> {
        match self.rt.mode {
            OutputMode::Aligned => {
                let mut widths: Vec<usize> = self.columns.iter().map(|c| c.name.len()).collect();
                for (width, &forced) in widths.iter_mut().zip(&self.rt.width_overrides) {
                    *width = (*width).max(forced);
                }
                for cells in &self.aligned {
                    for (width, cell) in widths.iter_mut().zip(cells) {
                        *width = (*width).max(cell.len());
                    }
                }
                let line = |cells: &mut dyn Iterator<Item = &str>| {
                    cells
                        .zip(&widths)
                        .map(|(cell, &width)| format!("{cell:<width$}"))
                        .collect::<Vec<_>>()
                        .join(" | ")
                };
                if self.rt.headers {
                    writeln!(
                        out,
                        "{}",
                        line(&mut self.columns.iter().map(|c| c.name.as_str()))
                    )?;
                    let sep: Vec<String> = widths.iter().map(|&w| "-".repeat(w)).collect();
                    writeln!(out, "{}", sep.join("-+-"))?;
                }
                for cells in &self.aligned {
                    writeln!(out, "{}", line(&mut cells.iter().map(String::as_str)))?;
                }
            }
            OutputMode::Json => {
                if self.rows > 0 {
                    writeln!(out)?;
                }
                writeln!(out, "]")?;
            }
            _ => {}
        }
        Ok(self.rows)
    }
}

/// Renders a fetched result (dot commands) and returns its row count.
pub(crate) fn render_result(
    out: &mut dyn Write,
    rt: &ShellRuntime,
    result: &QueryResult,
) -> io::Result<u64> {
    let mut renderer = RowRenderer::new(rt, &result.columns);
    renderer.begin(out)?;
    for row in &result.rows {
        renderer.row(out, row)?;
    }
    let rows = renderer.finish(out)?;
    out.flush()?;
    Ok(rows)
}

/// Renders a result as it is fetched and returns its row count.
pub(crate) async fn render_stream(
    out: &mut dyn Write,
    rt: &ShellRuntime,
    mut stream: sqlicon_rs::RowStream<'_>,
) -> Result<u64, sqlicon_rs::Error> {
    let mut renderer = RowRenderer::new(rt, stream.columns());
    renderer.begin(out)?;
    let mut interrupted = false;
    while let Some(row) = stream.next().await? {
        renderer.row(out, &row)?;
        // Checked between rows only: dropping a fetch in flight would desynchronize the
        // connection (and discard it). Closing the cursor afterwards keeps it usable.
        if rt.interrupts.pending() {
            interrupted = true;
            break;
        }
    }
    let rows = renderer.finish(out)?;
    out.flush()?;
    if interrupted {
        stream.close().await?;
        return Err(sqlicon_rs::Error::Canceled);
    }
    Ok(rows)
}
