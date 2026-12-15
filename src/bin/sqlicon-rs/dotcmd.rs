//! Dot commands (`.tables`, `.dump`, `.output`, ...).

use crate::exec::run_script;
use crate::render::{OutputMode, render_result};
use crate::runtime::ShellRuntime;
use sqlicon_rs::{Connection, query};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

/// Validates an Informix identifier (table/database name) before using it in DDL/SELECT
/// statements where SQL parameters cannot be bound.
/// Prints a dot-command error to stderr and marks the running command as failed.
macro_rules! dot_error {
    ($rt:expr, $($arg:tt)*) => {{
        eprintln!($($arg)*);
        $rt.dot_failed = true;
    }};
}

pub(crate) fn validate_sql_identifier(ident: &str) -> Result<&str, String> {
    if ident.is_empty() || ident.len() > 128 {
        return Err(format!("invalid SQL identifier '{ident}'"));
    }
    let mut chars = ident.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
    if !first_ok || !rest_ok {
        return Err(format!("invalid SQL identifier '{ident}'"));
    }
    Ok(ident)
}

/// The name of qualifier unit `code` in `units`, or "UNKNOWN" for a code outside the table
/// or an unused slot.
fn qualifier_unit(units: &[&'static str], code: i32) -> &'static str {
    usize::try_from(code)
        .ok()
        .and_then(|i| units.get(i).copied())
        .filter(|unit| !unit.is_empty())
        .unwrap_or("UNKNOWN")
}

pub(crate) fn format_sql_type(coltype: i32, collength: i32) -> String {
    let base = coltype & 0xFF;
    match base {
        0 => format!("CHAR({collength})"),
        1 => "SMALLINT".into(),
        2 => "INTEGER".into(),
        3 => "FLOAT".into(),
        4 => "SMALLFLOAT".into(),
        5 => {
            let m = collength / 256;
            let n = collength % 256;
            if n == 255 || n == 0 {
                format!("DECIMAL({m})")
            } else {
                format!("DECIMAL({m},{n})")
            }
        }
        6 => "SERIAL".into(),
        7 => "DATE".into(),
        8 => {
            let m = collength / 256;
            let n = collength % 256;
            if n == 255 || n == 0 {
                format!("MONEY({m})")
            } else {
                format!("MONEY({m},{n})")
            }
        }
        9 => "NULL".into(),
        10 => {
            let hi = (collength >> 8) & 0xFF;
            let lo = collength & 0xFF;
            let dt_units = [
                "YEAR",
                "",
                "MONTH",
                "",
                "DAY",
                "",
                "HOUR",
                "",
                "MINUTE",
                "",
                "SECOND",
                "FRACTION(1)",
                "FRACTION",
                "FRACTION",
                "FRACTION(4)",
                "FRACTION(5)",
            ];
            let hi_unit = qualifier_unit(&dt_units, hi);
            let lo_unit = qualifier_unit(&dt_units, lo);
            format!("DATETIME {hi_unit} TO {lo_unit}")
        }
        11 => "BYTE".into(),
        12 => "TEXT".into(),
        13 => {
            let c = if collength < 0 {
                collength + 65536
            } else {
                collength
            };
            let m = c % 256;
            let n = c / 256;
            if n == 255 || n == 0 {
                format!("VARCHAR({m})")
            } else {
                format!("VARCHAR({m},{n})")
            }
        }
        14 => {
            let hi = (collength >> 8) & 0xFF;
            let lo = collength & 0xFF;
            let iv_units = [
                "YEAR",
                "",
                "MONTH",
                "",
                "DAY",
                "",
                "HOUR",
                "",
                "MINUTE",
                "",
                "SECOND",
                "FRACTION(1)",
                "FRACTION",
                "FRACTION",
                "FRACTION(4)",
                "FRACTION(5)",
            ];
            let hi_unit = qualifier_unit(&iv_units, hi);
            let lo_unit = qualifier_unit(&iv_units, lo);
            format!("INTERVAL {hi_unit} TO {lo_unit}")
        }
        15 => format!("NCHAR({collength})"),
        16 => {
            let c = if collength < 0 {
                collength + 65536
            } else {
                collength
            };
            let m = c % 256;
            let n = c / 256;
            if n == 255 || n == 0 {
                format!("NVARCHAR({m})")
            } else {
                format!("NVARCHAR({m},{n})")
            }
        }
        17 => "INT8".into(),
        18 => "SERIAL8".into(),
        40 => format!("LVARCHAR({collength})"),
        41 | 45 => "BOOLEAN".into(),
        52 => "BIGINT".into(),
        53 => "BIGSERIAL".into(),
        101 => format!("CLOB({collength})"),
        102 => format!("BLOB({collength})"),
        other => format!("TYPE({other})"),
    }
}

pub(crate) fn parse_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut chars = line.chars().peekable();
    while chars.peek().is_some() {
        let mut field = String::new();
        if chars.next_if_eq(&'"').is_some() {
            // Quoted field: "" is a literal quote, a lone " ends the quoting.
            while let Some(c) = chars.next() {
                if c != '"' {
                    field.push(c);
                } else if chars.next_if_eq(&'"').is_some() {
                    field.push('"');
                } else {
                    break;
                }
            }
        } else {
            while let Some(c) = chars.next_if(|&c| c != ',') {
                field.push(c);
            }
        }
        fields.push(field);
        chars.next_if_eq(&',');
    }
    fields
}

/// Returns `true` for a simple SQL identifier `[A-Za-z_][A-Za-z0-9_]*`, the only form the
/// dot commands splice into SQL text (libsqli `is_simple_sql_identifier`). Everything else
/// is rejected, so a table or column name can never inject SQL.
pub(crate) fn is_simple_sql_identifier(ident: &str) -> bool {
    let mut chars = ident.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Prints the libsqli diagnostic for a non-simple identifier argument of `.{cmd}`.
pub(crate) fn report_invalid_identifier(rt: &mut ShellRuntime, cmd: &str) {
    dot_error!(
        rt,
        "error: .{cmd} expects simple identifier [A-Za-z_][A-Za-z0-9_]*"
    );
}

/// Returns whether database `db` uses transaction logging. Lookup failures count as
/// "not logged", as before.
pub(crate) async fn database_has_logging(conn: &mut Connection, db: &str) -> bool {
    const LOGGING_SQL: &str = r"
SELECT
  is_logging
FROM
  sysmaster:sysdatabases
WHERE
  name = ?
";
    if db.is_empty() {
        return false;
    }
    query(LOGGING_SQL)
        .bind(db)
        .fetch_all(conn)
        .await
        .ok()
        .and_then(|r| r.rows.first().and_then(|row| row.get_display_value(0).ok()))
        .is_some_and(|v| v != "0")
}

pub(crate) async fn dump_table_inserts(
    conn: &mut Connection,
    out: &mut dyn Write,
    table: &str,
) -> Result<(), sqlicon_rs::Error> {
    if !is_simple_sql_identifier(table) {
        return Err(sqlicon_rs::Error::InvalidArgument(format!(
            "unsupported table identifier '{table}' (expected [A-Za-z_][A-Za-z0-9_]*)"
        )));
    }
    let sql = format!("SELECT * FROM {table}");
    let res = conn.query(&sql).await?;

    writeln!(out, "-- table: {table}")?;
    for row in &res.rows {
        write!(out, "INSERT INTO {table} VALUES (")?;
        for (i, col) in res.columns.iter().enumerate() {
            if i > 0 {
                write!(out, ", ")?;
            }
            if row.is_null(i) {
                write!(out, "NULL")?;
            } else {
                let val = row.get_display_value(i).unwrap_or_default();
                match col.col_type {
                    sqlicon_rs::ColumnType::SmallInt
                    | sqlicon_rs::ColumnType::Int
                    | sqlicon_rs::ColumnType::BigInt
                    | sqlicon_rs::ColumnType::Serial
                    | sqlicon_rs::ColumnType::Serial8
                    | sqlicon_rs::ColumnType::BigSerial
                    | sqlicon_rs::ColumnType::Float
                    | sqlicon_rs::ColumnType::SmallFloat => {
                        write!(out, "{val}")?;
                    }
                    _ => {
                        let escaped = val.replace('\'', "''");
                        write!(out, "'{escaped}'")?;
                    }
                }
            }
        }
        writeln!(out, ");")?;
    }
    Ok(())
}

/// The boxed future of [`handle_dot_command`] (boxed because `.read` recurses into it).
type DotCommandFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<bool, Box<dyn std::error::Error + Send + Sync>>>
            + 'a,
    >,
>;

pub(crate) fn handle_dot_command<'a>(
    conn: &'a mut Connection,
    rt: &'a mut ShellRuntime,
    line: &'a str,
) -> DotCommandFuture<'a> {
    Box::pin(async move {
        let mut parts = line.split_whitespace();
        let cmd = parts.next().unwrap_or("");
        let arg = line.strip_prefix(cmd).unwrap_or("").trim();

        match cmd {
            ".quit" | ".exit" => return Ok(true),
            ".help" => {
                println!("Dot commands:");
                println!("  .help                 Show this help");
                println!("  .quit | .exit         Exit shell");
                println!("  .mode MODE            Set output mode: aligned|csv|line|json|markdown");
                println!("  .width IDX WIDTH      Set minimum column width for IDX (1-based)");
                println!("  .width off            Reset width overrides");
                println!("  .headers on|off       Toggle table headers");
                println!("  .bail on|off          Stop or continue on SQL errors");
                println!("  .timer on|off         Show statement execution time");
                println!("  .nullvalue TEXT       Set NULL display text");
                println!("  .output [FILE|stdout] Redirect output persistently to FILE");
                println!("  .once FILE            Redirect next query output once to FILE");
                println!("  .read FILE            Execute SQL commands from script file");
                println!("  .explain on|off       Toggle SET EXPLAIN ON/OFF");
                println!("  .use DATABASE         Switch active database");
                println!("  .databases            List available databases");
                println!("  .status               Show session and connection status");
                println!("  .schema TABLE         Show table column types and nullability");
                println!("  .indexes TABLE        Show indexes and index columns");
                println!("  .views [TABLE]        Show view DDL definition");
                println!("  .constraints TABLE    Show constraints (PK, FK, UNIQUE, CHECK)");
                println!("  .dump [TABLE]         Export table rows as INSERT statements");
                println!("  .import FILE TABLE    Import CSV file into table");
                println!("  .tables               List user tables");
                println!("  .finderr CODE         Show Informix error message description");
            }
            ".mode" => match arg.to_lowercase().as_str() {
                "aligned" => rt.mode = OutputMode::Aligned,
                "csv" => rt.mode = OutputMode::Csv,
                "line" => rt.mode = OutputMode::Line,
                "json" => rt.mode = OutputMode::Json,
                "markdown" | "md" => rt.mode = OutputMode::Markdown,
                _ => dot_error!(rt, "error: .mode expects aligned|csv|line|json|markdown"),
            },
            ".width" => {
                if arg.eq_ignore_ascii_case("off") || arg.eq_ignore_ascii_case("reset") {
                    rt.width_overrides.clear();
                } else {
                    let mut tokens = arg.split_whitespace();
                    let idx_s = tokens.next().unwrap_or("");
                    let w_s = tokens.next().unwrap_or("");
                    if let (Ok(idx), Ok(w)) = (idx_s.parse::<usize>(), w_s.parse::<usize>()) {
                        if idx >= 1 {
                            if rt.width_overrides.len() < idx {
                                rt.width_overrides.resize(idx, 0);
                            }
                            if let Some(slot) = rt.width_overrides.get_mut(idx - 1) {
                                *slot = w;
                            }
                        } else {
                            dot_error!(rt, "error: .width index must be >= 1");
                        }
                    } else {
                        dot_error!(rt, "error: .width expects 'IDX WIDTH' or 'off'");
                    }
                }
            }
            ".headers" => match arg.to_lowercase().as_str() {
                "on" => rt.headers = true,
                "off" => rt.headers = false,
                _ => dot_error!(rt, "error: .headers expects on|off"),
            },
            ".bail" => match arg.to_lowercase().as_str() {
                "on" => rt.bail_on_error = true,
                "off" => rt.bail_on_error = false,
                _ => dot_error!(rt, "error: .bail expects on|off"),
            },
            ".timer" => match arg.to_lowercase().as_str() {
                "on" => rt.timer_on = true,
                "off" => rt.timer_on = false,
                _ => dot_error!(rt, "error: .timer expects on|off"),
            },
            ".nullvalue" => {
                rt.null_value = arg.to_string();
            }
            ".output" => {
                if arg.is_empty() || arg.eq_ignore_ascii_case("stdout") {
                    rt.output = None;
                } else {
                    match OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(arg)
                    {
                        Ok(file) => rt.output = Some((arg.to_string(), file)),
                        Err(e) => dot_error!(rt, "error: cannot open output file '{arg}': {e}"),
                    }
                }
            }
            ".once" => {
                if arg.is_empty() {
                    dot_error!(rt, "error: .once requires a file path");
                } else {
                    rt.once_path = Some(arg.to_string());
                }
            }
            ".read" => {
                if arg.is_empty() {
                    dot_error!(rt, "error: .read requires a file path");
                } else if rt.read_depth >= 8 {
                    dot_error!(rt, "error: .read nesting limit reached");
                } else {
                    match fs::read_to_string(arg) {
                        Ok(content) => {
                            rt.read_depth += 1;
                            let outcome = run_script(conn, rt, &content).await;
                            rt.read_depth -= 1;
                            // A `.quit` in the file ends only that file, as in libsqli.
                            rt.dot_failed = outcome.failed;
                            if outcome.interrupted {
                                eprintln!("interrupt: stopped reading '{arg}'");
                            }
                        }
                        Err(e) => dot_error!(rt, "error: cannot open script file '{arg}': {e}"),
                    }
                }
            }
            ".explain" => match arg.to_lowercase().as_str() {
                "on" => {
                    let _ = conn.execute("SET EXPLAIN ON").await;
                }
                "off" => {
                    let _ = conn.execute("SET EXPLAIN OFF").await;
                }
                _ => dot_error!(rt, "error: .explain expects on|off"),
            },
            ".use" => match validate_sql_identifier(arg) {
                Ok(db_ident) => {
                    let sql = format!("DATABASE {db_ident}");
                    match conn.execute(&sql).await {
                        Ok(_) => {
                            conn.set_current_database(db_ident.to_string());
                            println!("Active database switched to: {db_ident}");
                        }
                        Err(e) => dot_error!(rt, "error: {e}"),
                    }
                }
                Err(e) => dot_error!(rt, "error: .use: {e}"),
            },
            ".status" => {
                let mut writer = match rt.get_writer() {
                    Ok(w) => w,
                    Err(e) => {
                        dot_error!(rt, "error: output writer: {e}");
                        return Ok(false);
                    }
                };
                let cp = conn.params();
                writeln!(writer, "mode={}", rt.mode.name())?;
                writeln!(writer, "headers={}", if rt.headers { "on" } else { "off" })?;
                writeln!(
                    writer,
                    "bail={}",
                    if rt.bail_on_error { "on" } else { "off" }
                )?;
                writeln!(writer, "timer={}", if rt.timer_on { "on" } else { "off" })?;
                writeln!(writer, "nullvalue={}", rt.null_value)?;
                writeln!(
                    writer,
                    "output={}",
                    rt.output
                        .as_ref()
                        .map_or("stdout", |(path, _)| path.as_str())
                )?;
                writeln!(
                    writer,
                    "once={}",
                    rt.once_path.as_deref().unwrap_or("(none)")
                )?;
                writeln!(writer, "host={}", cp.hostname)?;
                writeln!(writer, "port={}", cp.service)?;
                writeln!(writer, "server={}", cp.server)?;
                writeln!(
                    writer,
                    "database={}",
                    cp.database.as_deref().unwrap_or("(none)")
                )?;
                writeln!(writer, "user={}", cp.username)?;
                writeln!(writer, "client_locale={}", cp.client_locale)?;
                writeln!(writer, "db_locale={}", cp.db_locale)?;
                writeln!(
                    writer,
                    "profile={}",
                    rt.conn_profile.as_deref().unwrap_or("(none)")
                )?;
            }
            ".schema" => {
                if arg.is_empty() {
                    dot_error!(rt, "error: .schema requires table name");
                } else {
                    const SCHEMA_SQL: &str = r"
SELECT
  c.colno,
  c.colname,
  c.coltype,
  c.collength
FROM
  syscolumns c,
  systables t
WHERE
  t.tabid = c.tabid
  AND t.tabname = ?
ORDER BY
  c.colno
";
                    match query(SCHEMA_SQL).bind(arg).fetch_all(conn).await {
                        Ok(res) if !res.rows.is_empty() => {
                            let mut writer = match rt.get_writer() {
                                Ok(w) => w,
                                Err(e) => {
                                    dot_error!(rt, "error: output writer: {e}");
                                    return Ok(false);
                                }
                            };
                            writeln!(writer, "{:<20} {:<30} Nullable", "Column", "Type")?;
                            writeln!(
                                writer,
                                "{:<20} {:<30} --------",
                                "--------------------", "------------------------------"
                            )?;
                            for row in &res.rows {
                                let colname = row.get_display_value(1).unwrap_or_default();
                                let coltype: i32 = row
                                    .get_i32(2)
                                    .ok()
                                    .flatten()
                                    .or_else(|| row.get_i16(2).ok().flatten().map(i32::from))
                                    .or_else(|| {
                                        row.get_display_value(2).ok().and_then(|s| s.parse().ok())
                                    })
                                    .unwrap_or(0);
                                let collength: i32 = row
                                    .get_i32(3)
                                    .ok()
                                    .flatten()
                                    .or_else(|| row.get_i16(3).ok().flatten().map(i32::from))
                                    .or_else(|| {
                                        row.get_display_value(3).ok().and_then(|s| s.parse().ok())
                                    })
                                    .unwrap_or(0);
                                let type_str = format_sql_type(coltype, collength);
                                let is_nullable = (coltype & 0x100) == 0;
                                writeln!(
                                    writer,
                                    "{:<20} {:<30} {}",
                                    colname,
                                    type_str,
                                    if is_nullable { "YES" } else { "NO" }
                                )?;
                            }
                        }
                        Ok(_) => dot_error!(rt, "error: table '{arg}' not found"),
                        Err(e) => dot_error!(rt, "error: {e}"),
                    }
                }
            }
            ".indexes" => {
                if arg.is_empty() {
                    dot_error!(rt, "error: .indexes requires table name");
                } else {
                    const TABID_SQL: &str = "SELECT tabid FROM systables WHERE tabname = ?";
                    let tab_res = match query(TABID_SQL).bind(arg).fetch_all(conn).await {
                        Ok(r) => r,
                        Err(e) => {
                            dot_error!(rt, "error: {e}");
                            return Ok(false);
                        }
                    };
                    let Some(tab_row) = tab_res.rows.first() else {
                        dot_error!(rt, "error: table '{arg}' not found");
                        return Ok(false);
                    };
                    let tabid: i32 = tab_row
                        .get_i32(0)
                        .ok()
                        .flatten()
                        .or_else(|| {
                            tab_row
                                .get_display_value(0)
                                .ok()
                                .and_then(|s| s.parse().ok())
                        })
                        .unwrap_or(0);

                    const IDX_SQL: &str = r"
SELECT
  i.idxname, i.idxtype, i.part1, i.part2, i.part3, i.part4,
  i.part5, i.part6, i.part7, i.part8, i.part9, i.part10,
  i.part11, i.part12, i.part13, i.part14, i.part15, i.part16
FROM
  sysindexes i,
  systables t
WHERE
  t.tabid = i.tabid
  AND t.tabname = ?
  AND i.idxname IS NOT NULL
ORDER BY
  i.idxname
";
                    match query(IDX_SQL).bind(arg).fetch_all(conn).await {
                        Ok(res) => {
                            let mut writer = match rt.get_writer() {
                                Ok(w) => w,
                                Err(e) => {
                                    dot_error!(rt, "error: output writer: {e}");
                                    return Ok(false);
                                }
                            };
                            for row in &res.rows {
                                let idxname = row.get_display_value(0).unwrap_or_default();
                                let idxtype = row.get_display_value(1).unwrap_or_default();
                                writeln!(writer, "{idxname} ({idxtype}):")?;

                                for p in 2..18 {
                                    let part_opt: Option<i32> = row
                                        .get_i32(p)
                                        .ok()
                                        .flatten()
                                        .or_else(|| row.get_i16(p).ok().flatten().map(i32::from))
                                        .or_else(|| {
                                            row.get_display_value(p)
                                                .ok()
                                                .and_then(|s| s.parse().ok())
                                        });
                                    if let Some(part) = part_opt
                                        && part != 0
                                    {
                                        let abs_part = part.abs();
                                        let col_sql = format!(
                                            "SELECT colname FROM syscolumns WHERE tabid = {tabid} AND colno = {abs_part}"
                                        );
                                        if let Ok(cres) = conn.query(&col_sql).await
                                            && let Some(crow) = cres.rows.first()
                                        {
                                            let cname =
                                                crow.get_display_value(0).unwrap_or_default();
                                            let desc = if part < 0 { " DESC" } else { "" };
                                            writeln!(writer, "  {cname}{desc}")?;
                                        }
                                    }
                                }
                                writeln!(writer)?;
                            }
                        }
                        Err(e) => dot_error!(rt, "error: {e}"),
                    }
                }
            }
            ".views" => {
                const ONE_VIEW_SQL: &str = r"
SELECT
  t.tabname,
  v.seqno,
  v.viewtext
FROM
  sysviews v,
  systables t
WHERE
  t.tabid = v.tabid
  AND t.tabname = ?
ORDER BY
  v.seqno
";
                const ALL_VIEWS_SQL: &str = r"
SELECT
  t.tabname,
  v.seqno,
  v.viewtext
FROM
  sysviews v,
  systables t
WHERE
  t.tabid = v.tabid
  AND t.tabid >= 100
ORDER BY
  t.tabname,
  v.seqno
";
                let view = arg.split_whitespace().next().unwrap_or("");
                let res = if view.is_empty() {
                    conn.query(ALL_VIEWS_SQL).await
                } else if is_simple_sql_identifier(view) {
                    query(ONE_VIEW_SQL).bind(view).fetch_all(conn).await
                } else {
                    report_invalid_identifier(rt, "views");
                    return Ok(false);
                };

                match res {
                    Ok(res) => {
                        let mut writer = match rt.get_writer() {
                            Ok(w) => w,
                            Err(e) => {
                                dot_error!(rt, "error: output writer: {e}");
                                return Ok(false);
                            }
                        };
                        let mut cur_view = String::new();
                        let mut view_body = String::new();

                        for row in &res.rows {
                            let tabname = row.get_display_value(0).unwrap_or_default();
                            let seqno = row.get_i32(1).unwrap_or(Some(1)).unwrap_or(1);
                            let text = row.get_display_value(2).unwrap_or_default();

                            if tabname != cur_view {
                                if !cur_view.is_empty() {
                                    writeln!(writer, "\n{view_body}\n")?;
                                }
                                cur_view = tabname.clone();
                                view_body.clear();
                                writeln!(writer, "CREATE VIEW {tabname} AS")?;
                            }

                            if seqno != 1 {
                                view_body.push(' ');
                            }
                            view_body.push_str(&text);
                        }
                        if !cur_view.is_empty() {
                            writeln!(writer, "\n{view_body}")?;
                        }
                    }
                    Err(e) => dot_error!(rt, "error: {e}"),
                }
            }
            ".constraints" => {
                let table = arg.split_whitespace().next().unwrap_or("");
                if table.is_empty() {
                    dot_error!(rt, "error: .constraints requires table name");
                } else if !is_simple_sql_identifier(table) {
                    report_invalid_identifier(rt, "constraints");
                } else {
                    const CONSTRAINTS_SQL: &str = r"
SELECT
  sc.constrname,
  CASE sc.constrtype
    WHEN 'P' THEN 'PRIMARY KEY'
    WHEN 'R' THEN 'FOREIGN KEY'
    WHEN 'U' THEN 'UNIQUE'
    WHEN 'C' THEN 'CHECK'
    WHEN 'N' THEN 'NOT NULL'
    ELSE 'OTHER'
  END AS kind,
  sc.idxname,
  rt.tabname AS ref_table,
  sr.updrule,
  sr.delrule
FROM
  sysconstraints sc,
  systables t,
  OUTER (sysreferences sr, OUTER systables rt)
WHERE
  t.tabid = sc.tabid
  AND sr.constrid = sc.constrid
  AND rt.tabid = sr.ptabid
  AND t.tabname = ?
ORDER BY
  sc.constrname
";
                    match query(CONSTRAINTS_SQL).bind(table).fetch_all(conn).await {
                        Ok(res) => {
                            let mut writer = match rt.get_writer() {
                                Ok(w) => w,
                                Err(e) => {
                                    dot_error!(rt, "error: output writer: {e}");
                                    return Ok(false);
                                }
                            };
                            if let Err(e) = render_result(&mut *writer, rt, &res) {
                                dot_error!(rt, "error: output failed: {e}");
                            }
                        }
                        Err(e) => dot_error!(rt, "error: {e}"),
                    }
                }
            }
            ".dump" => {
                let dump_table = arg.split_whitespace().next().unwrap_or("");
                if !dump_table.is_empty() && !is_simple_sql_identifier(dump_table) {
                    report_invalid_identifier(rt, "dump");
                    return Ok(false);
                }
                let mut writer = match rt.get_writer() {
                    Ok(w) => w,
                    Err(e) => {
                        dot_error!(rt, "error: output writer: {e}");
                        return Ok(false);
                    }
                };

                let cur_db = conn.params().database.clone().unwrap_or_default();
                let has_logging = database_has_logging(conn, &cur_db).await;

                if !dump_table.is_empty() {
                    if has_logging {
                        writeln!(writer, "BEGIN WORK;")?;
                    }
                    if let Err(e) = dump_table_inserts(conn, &mut *writer, dump_table).await {
                        dot_error!(rt, "error: .dump failed: {e}");
                        if has_logging {
                            writeln!(writer, "ROLLBACK WORK;")?;
                        }
                    } else if has_logging {
                        writeln!(writer, "COMMIT WORK;")?;
                    }
                } else {
                    let sql = "SELECT tabname FROM systables WHERE tabid >= 100 AND tabtype = 'T' AND owner = USER ORDER BY tabname";
                    match conn.query(sql).await {
                        Ok(t_res) => {
                            writeln!(writer, "-- sqlicon dump (all user tables)")?;
                            if has_logging {
                                writeln!(writer, "BEGIN WORK;")?;
                            }
                            let mut success = true;
                            for r in &t_res.rows {
                                let tname = r.get_display_value(0).unwrap_or_default();
                                if let Err(e) = dump_table_inserts(conn, &mut *writer, &tname).await
                                {
                                    dot_error!(rt, "error: .dump table '{tname}' failed: {e}");
                                    success = false;
                                    break;
                                }
                            }
                            if has_logging {
                                if success {
                                    writeln!(writer, "COMMIT WORK;")?;
                                } else {
                                    writeln!(writer, "ROLLBACK WORK;")?;
                                }
                            }
                        }
                        Err(e) => dot_error!(rt, "error: {e}"),
                    }
                }
            }
            ".import" => {
                let mut tokens = arg.split_whitespace();
                let file_path = tokens.next().unwrap_or("");
                let table_name = tokens.next().unwrap_or("");

                if file_path.is_empty() || table_name.is_empty() {
                    dot_error!(rt, "usage: .import <file.csv> <table>");
                } else if !is_simple_sql_identifier(table_name) {
                    report_invalid_identifier(rt, "import");
                } else if !Path::new(file_path).exists() {
                    dot_error!(rt, "error: .import cannot open file '{file_path}'");
                } else {
                    match fs::read_to_string(file_path) {
                        Ok(content) => {
                            let mut lines = content.lines();
                            if let Some(header_line) = lines.next() {
                                let headers = parse_csv_line(header_line);
                                if headers.is_empty() {
                                    dot_error!(rt, "error: .import CSV header is empty");
                                } else if let Some(bad) =
                                    headers.iter().find(|h| !is_simple_sql_identifier(h))
                                {
                                    dot_error!(
                                        rt,
                                        "error: .import CSV header column '{bad}' is not a simple identifier [A-Za-z_][A-Za-z0-9_]*"
                                    );
                                } else {
                                    let col_list = headers.join(", ");
                                    let cur_db = conn.params().database.clone().unwrap_or_default();
                                    let has_logging = database_has_logging(conn, &cur_db).await;

                                    let in_txn = if has_logging {
                                        conn.begin().await.is_ok()
                                    } else {
                                        false
                                    };
                                    let mut row_count = 0;
                                    let mut has_err = false;

                                    for (line_num, line) in lines.enumerate() {
                                        if line.trim().is_empty() {
                                            continue;
                                        }
                                        let fields = parse_csv_line(line);
                                        let mut vals = Vec::with_capacity(headers.len());
                                        for i in 0..headers.len() {
                                            match fields.get(i) {
                                                Some(f) if !f.eq_ignore_ascii_case("null") => {
                                                    let escaped = f.replace('\'', "''");
                                                    vals.push(format!("'{escaped}'"));
                                                }
                                                _ => vals.push("NULL".to_string()),
                                            }
                                        }
                                        let val_list = vals.join(", ");
                                        let insert_sql = format!(
                                            "INSERT INTO {table_name} ({col_list}) VALUES ({val_list})"
                                        );
                                        if let Err(e) = conn.execute(&insert_sql).await {
                                            dot_error!(
                                                rt,
                                                "error: .import failed at line {}: {e}",
                                                line_num + 2
                                            );
                                            has_err = true;
                                            break;
                                        }
                                        row_count += 1;
                                    }

                                    if has_err {
                                        if in_txn {
                                            let _ = conn.rollback().await;
                                            dot_error!(
                                                rt,
                                                "Import failed: transaction rolled back."
                                            );
                                        } else {
                                            dot_error!(rt, "Import failed.");
                                        }
                                    } else {
                                        if in_txn {
                                            let _ = conn.commit().await;
                                        }
                                        println!("Imported {row_count} row(s) into {table_name}");
                                    }
                                }
                            }
                        }
                        Err(e) => dot_error!(rt, "error: cannot read file '{file_path}': {e}"),
                    }
                }
            }
            ".tables" => {
                let sql = "SELECT tabname FROM systables WHERE tabid >= 100 AND tabtype = 'T' ORDER BY tabname";
                match conn.query(sql).await {
                    Ok(res) => {
                        let mut writer = match rt.get_writer() {
                            Ok(w) => w,
                            Err(e) => {
                                dot_error!(rt, "error: output writer: {e}");
                                return Ok(false);
                            }
                        };
                        if let Err(e) = render_result(&mut *writer, rt, &res) {
                            dot_error!(rt, "error: output failed: {e}");
                        }
                    }
                    Err(e) => dot_error!(rt, "error: {e}"),
                }
            }
            ".databases" => {
                let sql = "SELECT name FROM sysmaster:sysdatabases ORDER BY name";
                match conn.query(sql).await {
                    Ok(res) => {
                        let mut writer = match rt.get_writer() {
                            Ok(w) => w,
                            Err(e) => {
                                dot_error!(rt, "error: output writer: {e}");
                                return Ok(false);
                            }
                        };
                        if let Err(e) = render_result(&mut *writer, rt, &res) {
                            dot_error!(rt, "error: output failed: {e}");
                        }
                    }
                    Err(e) => dot_error!(rt, "error: {e}"),
                }
            }
            ".finderr" => {
                if arg.is_empty() {
                    dot_error!(rt, "usage: .finderr <error_code>");
                } else if let Ok(code) = arg.parse::<i32>() {
                    if let Some(msg) = sqlicon_rs::lookup_error_message(code) {
                        println!("[{code}] {msg}");
                    } else {
                        println!("[{code}] Unknown error code.");
                    }
                } else {
                    dot_error!(rt, "error: error code must be an integer");
                }
            }
            other => {
                dot_error!(
                    rt,
                    "error: unknown dot-command '{other}'. Type '.help' for available commands."
                );
            }
        }
        Ok(false)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_identifier_matches_libsqli_rule() {
        for ok in ["customer", "_tmp", "T1", "a_b_9"] {
            assert!(is_simple_sql_identifier(ok), "{ok} should be accepted");
        }
        for bad in [
            "",
            "1abc",
            "x' OR '1'='1",
            "t; DROP TABLE customer",
            "owner.tab",
            "\"quoted\"",
            "tab--",
            "täb",
        ] {
            assert!(!is_simple_sql_identifier(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn csv_lines_split_like_libsqli() {
        let cases: [(&str, &[&str]); 9] = [
            ("", &[]),
            ("a,b,c", &["a", "b", "c"]),
            ("a,,c", &["a", "", "c"]),
            ("a,", &["a"]),
            (",a", &["", "a"]),
            ("\"x,y\",z", &["x,y", "z"]),
            ("\"say \"\"hi\"\"\",2", &["say \"hi\"", "2"]),
            ("\"open", &["open"]),
            ("\"a\"b,c", &["a", "b", "c"]),
        ];
        for (line, expected) in cases {
            assert_eq!(parse_csv_line(line), expected, "{line:?}");
        }
    }

    #[test]
    fn qualifier_units_outside_the_table_are_unknown() {
        // Qualifier code: start unit in the high byte, end unit in the low byte.
        assert_eq!(format_sql_type(10, 4), "DATETIME YEAR TO DAY");
        assert_eq!(
            format_sql_type(14, (6 << 8) | 10),
            "INTERVAL HOUR TO SECOND"
        );
        assert_eq!(
            format_sql_type(10, (1 << 8) | 99),
            "DATETIME UNKNOWN TO UNKNOWN"
        );
        assert_eq!(format_sql_type(10, -1), "DATETIME UNKNOWN TO UNKNOWN");
    }
}
