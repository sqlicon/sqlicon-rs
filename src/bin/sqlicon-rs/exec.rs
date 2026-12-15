//! Statement execution and the script runner shared by the REPL, `-c`, `-f` and stdin.

use crate::dotcmd::handle_dot_command;
use crate::render::render_stream;
use crate::runtime::ShellRuntime;
use sqlicon_rs::statement::{is_blank_sql, split_complete_statements};
use sqlicon_rs::{CancelOperation, CancelOutcome, Connection};
use std::io;
use std::time::Instant;

/// Runs one SQL statement. It is prepared first and routed by what the server reports,
/// like libsqli's `sqli_execute`: a statement with result rows (SELECT, or EXECUTE
/// FUNCTION/PROCEDURE returning values) is fetched and rendered, anything else is executed.
/// The output destination is opened only once the statement has succeeded this far, so a
/// failing statement leaves `.once` pending. Result data goes to the output; row counts
/// and timings go to stderr, so CSV and JSON output stays clean.
pub(crate) async fn execute_statement(
    conn: &mut Connection,
    rt: &mut ShellRuntime,
    sql: &str,
) -> Result<(), StatementError> {
    let trimmed = sql.trim();
    if is_blank_sql(trimmed) {
        return Ok(());
    }

    let start = Instant::now();
    let stmt = conn.prepare(trimmed).await?;
    let outcome = if stmt.is_query() {
        run_query(conn, rt, &stmt)
            .await
            .map(|rows| format!("{rows} row(s)"))
            .map_err(StatementError::from)
    } else {
        execute_cancelable(conn, rt, &stmt)
            .await
            .map(|rows| format!("{rows} row(s) affected"))
    };
    if conn.is_discarded() {
        return outcome.map(|_| ());
    }
    let closed = conn.close_statement(stmt.id()).await;
    let summary = outcome?;
    closed?;
    eprintln!("{summary}");
    if rt.timer_on {
        eprintln!("Run Time: {:0.3}s", start.elapsed().as_secs_f64());
    }
    Ok(())
}

/// Why a SQL statement failed.
#[derive(Debug)]
pub(crate) enum StatementError {
    /// A library error.
    Sql(sqlicon_rs::Error),
    /// A failure reported by the cancelable execute, already formatted.
    Failed(String),
}

impl From<sqlicon_rs::Error> for StatementError {
    fn from(e: sqlicon_rs::Error) -> Self {
        Self::Sql(e)
    }
}

impl From<io::Error> for StatementError {
    fn from(e: io::Error) -> Self {
        Self::Sql(e.into())
    }
}

impl std::fmt::Display for StatementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sql(sqlicon_rs::Error::Canceled) => f.write_str("statement interrupted"),
            Self::Sql(e) => e.fmt(f),
            Self::Failed(text) => f.write_str(text),
        }
    }
}

/// Executes a statement that returns no rows. INSERT/UPDATE/DELETE run cancelable, so
/// Ctrl+C interrupts them on the server (SQLCODE -213); a canceled statement leaves the
/// connection discarded. Statements the cancel API does not cover (other statement types,
/// no transaction while autocommit is off, a Unix-socket connection) run normally and
/// cannot be interrupted.
pub(crate) async fn execute_cancelable(
    conn: &mut Connection,
    rt: &ShellRuntime,
    stmt: &sqlicon_rs::PreparedStatement,
) -> Result<i64, StatementError> {
    let operation = CancelOperation::new();
    let requester = operation.requester();
    let result = {
        let execute = conn.execute_stmt_cancelable(stmt, &[], &operation);
        tokio::pin!(execute);
        tokio::select! {
            result = &mut execute => result,
            () = rt.interrupts.wait() => {
                requester.request();
                execute.await
            }
        }
    };
    let snapshot = match result {
        Err(sqlicon_rs::Error::Unsupported(_)) => {
            return Ok(conn.execute_stmt(stmt, &[]).await?.rows_affected);
        }
        other => other?,
    };
    let detail = || {
        snapshot
            .operation_error
            .clone()
            .unwrap_or_else(|| "unknown error".into())
    };
    match snapshot.outcome {
        CancelOutcome::Executed => Ok(snapshot.rows_affected.unwrap_or(0)),
        CancelOutcome::NotExecuted | CancelOutcome::Interrupted => {
            Err(sqlicon_rs::Error::Canceled.into())
        }
        CancelOutcome::Failed => Err(StatementError::Failed(detail())),
        CancelOutcome::Unknown => Err(StatementError::Failed(format!(
            "outcome unknown, the statement may or may not have run: {}",
            detail()
        ))),
    }
}

/// Opens a cursor on the prepared query, then the output, and renders the rows.
pub(crate) async fn run_query(
    conn: &mut Connection,
    rt: &mut ShellRuntime,
    stmt: &sqlicon_rs::PreparedStatement,
) -> Result<u64, sqlicon_rs::Error> {
    let mut stream = conn.query_stmt_stream(stmt, &[]).await?;
    let mut writer = rt.get_writer()?;
    render_stream(&mut *writer, rt, &mut stream).await
}

/// One unit of shell input: a dot command or a complete SQL statement.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ScriptItem {
    Dot(String),
    Sql(String),
}

/// Collects input lines into statements as libsqli's `execute_stream` does: a line starting
/// with `.` is a dot command only while no SQL is pending; SQL runs as soon as the lexer
/// sees its terminating `;` (not one inside a quote, comment or routine body).
#[derive(Debug, Default)]
pub(crate) struct StatementBuffer {
    pending: String,
}

impl StatementBuffer {
    /// Whether no SQL is pending (comments alone do not count).
    pub(crate) fn is_empty(&self) -> bool {
        is_blank_sql(&self.pending)
    }

    pub(crate) fn clear(&mut self) {
        self.pending.clear();
    }

    /// Adds one input line (without its newline) and returns the items it completes.
    pub(crate) fn push_line(&mut self, line: &str) -> Vec<ScriptItem> {
        let trimmed = line.trim();
        if self.is_empty() && trimmed.starts_with('.') {
            self.pending.clear();
            return vec![ScriptItem::Dot(trimmed.to_string())];
        }
        self.pending.push_str(line);
        self.pending.push('\n');
        let (statements, rest) = split_complete_statements(&self.pending);
        self.pending = self.pending.get(rest..).unwrap_or_default().to_string();
        statements.into_iter().map(ScriptItem::Sql).collect()
    }

    /// Returns the unterminated SQL left at the end of the input, if any.
    fn finish(&mut self) -> Option<String> {
        let rest = std::mem::take(&mut self.pending);
        let trimmed = rest.trim();
        (!is_blank_sql(trimmed)).then(|| trimmed.to_string())
    }
}

/// Result of running one input item.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScriptOutcome {
    /// An item failed (its error was printed).
    pub(crate) failed: bool,
    /// `.quit`/`.exit` was given.
    pub(crate) quit: bool,
    /// Ctrl+C stopped the item or the script (also counts as failed).
    pub(crate) interrupted: bool,
}

/// Runs one dot command or SQL statement and prints its error, if any.
pub(crate) async fn run_item(
    conn: &mut Connection,
    rt: &mut ShellRuntime,
    item: ScriptItem,
) -> ScriptOutcome {
    rt.interrupts.begin();
    let mut outcome = run_item_inner(conn, rt, item).await;
    rt.interrupts.end();
    if rt.interrupts.pending() {
        if !outcome.failed {
            eprintln!("interrupt: the command could not be canceled and completed");
        }
        outcome.failed = true;
        outcome.interrupted = true;
    }
    outcome
}

pub(crate) async fn run_item_inner(
    conn: &mut Connection,
    rt: &mut ShellRuntime,
    item: ScriptItem,
) -> ScriptOutcome {
    match item {
        ScriptItem::Dot(line) => {
            rt.dot_failed = false;
            let result = handle_dot_command(conn, rt, &line).await;
            let failed = std::mem::take(&mut rt.dot_failed);
            match result {
                Ok(quit) => ScriptOutcome {
                    failed,
                    quit,
                    ..ScriptOutcome::default()
                },
                Err(e) => {
                    eprintln!("error: {e}");
                    ScriptOutcome {
                        failed: true,
                        ..ScriptOutcome::default()
                    }
                }
            }
        }
        ScriptItem::Sql(sql) => match execute_statement(conn, rt, &sql).await {
            Ok(()) => ScriptOutcome::default(),
            Err(e) => {
                eprintln!("error: {e}");
                ScriptOutcome {
                    failed: true,
                    ..ScriptOutcome::default()
                }
            }
        },
    }
}

/// Runs a script line by line (dot commands and SQL in their order, like libsqli's
/// `execute_stream`), including unterminated SQL at the end. Stops at `.quit`, and at the
/// first failure while bail is on (a `.bail` in the script takes effect from there), and
/// at Ctrl+C whatever bail says.
pub(crate) async fn run_script(
    conn: &mut Connection,
    rt: &mut ShellRuntime,
    script: &str,
) -> ScriptOutcome {
    let mut buffer = StatementBuffer::default();
    let mut total = ScriptOutcome::default();
    let lines = script.lines().map(Some).chain(std::iter::once(None));
    for line in lines {
        let items = match line {
            Some(line) => buffer.push_line(line),
            None => buffer.finish().map(ScriptItem::Sql).into_iter().collect(),
        };
        for item in items {
            // A Ctrl+C between items (when none is running) is only seen here.
            let outcome = if rt.interrupts.pending() {
                ScriptOutcome {
                    failed: true,
                    interrupted: true,
                    ..ScriptOutcome::default()
                }
            } else {
                run_item(conn, rt, item).await
            };
            total.failed |= outcome.failed;
            total.interrupted |= outcome.interrupted;
            if outcome.quit || outcome.interrupted || (outcome.failed && rt.bail_on_error) {
                total.quit = outcome.quit;
                return total;
            }
        }
    }
    total
}

/// Opens a new connection after an interrupt discarded the old one. Session state (open
/// transaction, temp tables, `DATABASE`, `SET` options) is lost, which is reported.
pub(crate) async fn reconnect(rt: &ShellRuntime) -> Result<Connection, String> {
    let params = rt
        .reconnect
        .clone()
        .ok_or_else(|| "no connection parameters".to_string())?;
    eprintln!("the interrupt discarded the connection; reconnecting (session state is lost)");
    Connection::connect(params).await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(lines: &[&str]) -> (Vec<ScriptItem>, Option<String>) {
        let mut buffer = StatementBuffer::default();
        let mut items: Vec<ScriptItem> = lines.iter().flat_map(|l| buffer.push_line(l)).collect();
        let rest = buffer.finish();
        items.extend(rest.clone().map(ScriptItem::Sql));
        (items, rest)
    }

    fn sql(s: &str) -> ScriptItem {
        ScriptItem::Sql(s.to_string())
    }

    fn dot(s: &str) -> ScriptItem {
        ScriptItem::Dot(s.to_string())
    }

    #[test]
    fn dot_commands_run_in_order_between_statements() {
        let (items, _) = feed(&["SELECT 1;", ".mode csv", "SELECT 2;", ".headers off"]);
        assert_eq!(
            items,
            [
                sql("SELECT 1"),
                dot(".mode csv"),
                sql("SELECT 2"),
                dot(".headers off")
            ]
        );
    }

    #[test]
    fn a_dot_line_inside_pending_sql_is_sql() {
        let (items, _) = feed(&["SELECT 'a", ".x';"]);
        assert_eq!(items, [sql("SELECT 'a\n.x'")]);
    }

    #[test]
    fn statements_end_at_the_lexer_terminator() {
        let (items, rest) = feed(&[
            "SELECT 1; -- note",
            ".mode csv",
            "SELECT 'x;",
            "y' FROM t;",
            "CREATE PROCEDURE p() DEFINE x INT;",
            "LET x = 1; END PROCEDURE;",
            "SELECT 3",
        ]);
        assert_eq!(
            items,
            [
                sql("SELECT 1"),
                dot(".mode csv"),
                sql("SELECT 'x;\ny' FROM t"),
                sql("CREATE PROCEDURE p() DEFINE x INT;\nLET x = 1; END PROCEDURE"),
                sql("SELECT 3"),
            ]
        );
        assert_eq!(rest.as_deref(), Some("SELECT 3"));
    }

    #[test]
    fn comments_alone_are_not_pending_sql() {
        let mut buffer = StatementBuffer::default();
        assert!(buffer.push_line("-- header").is_empty());
        assert!(buffer.is_empty());
        assert_eq!(buffer.push_line(".quit"), [dot(".quit")]);
        assert_eq!(buffer.finish(), None);
    }

    /// A file under the system temp directory, unique per test and process.
    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("sqlicon-rs-{}-{name}", std::process::id()))
    }

    fn two_int_select() -> Vec<u8> {
        use crate::support::{Col, INT, describe, done, eot};
        [
            describe(2, 1, &[Col("a", INT, 4), Col("b", INT, 4)]),
            done(0),
            eot(),
        ]
        .concat()
    }

    /// Runs `script` against a scripted server answering with `respond`; returns the
    /// outcome and the client's request groups.
    async fn run_scripted(
        rt: &mut ShellRuntime,
        script: &str,
        respond: impl FnMut(&[u8]) -> Vec<u8>,
    ) -> (ScriptOutcome, Vec<Vec<u8>>) {
        use crate::support::{Protocols, connected};
        let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
        let client = async {
            let outcome = run_script(&mut conn, rt, script).await;
            drop(conn);
            outcome
        };
        tokio::join!(client, peer.serve(respond))
    }

    #[tokio::test]
    async fn script_runs_dot_commands_and_sql_in_order_into_the_output_file() {
        use crate::support::{cursor_server, int_tuple};
        let path = temp_path("output.csv");
        let script = format!(
            ".mode csv\n.output {}\nSELECT a, b\n  FROM tab1;\n.output stdout\n",
            path.display()
        );
        let mut rt = ShellRuntime::default();
        let tuples = vec![int_tuple(&[1, 2]), int_tuple(&[3, 4])];
        let (outcome, _) =
            run_scripted(&mut rt, &script, cursor_server(two_int_select(), tuples)).await;
        let written = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(!outcome.failed && !outcome.quit && !outcome.interrupted);
        assert_eq!(written, "a,b\n1,2\n3,4\n");
        assert!(rt.output.is_none(), ".output stdout closed the file");
    }

    #[tokio::test]
    async fn bail_stops_the_script_at_the_first_failing_statement() {
        use crate::support::{command, count, cursor_server, eot, err, op};
        for bail in [true, false] {
            let mut rt = ShellRuntime {
                bail_on_error: bail,
                ..ShellRuntime::default()
            };
            let mut prepares = 0;
            let mut select = cursor_server(two_int_select(), Vec::new());
            let respond = move |request: &[u8]| {
                if command(request) == op::PREPARE {
                    prepares += 1;
                    if prepares == 1 {
                        return [err(-206, -111, "nosuch"), eot()].concat();
                    }
                }
                select(request)
            };
            let script = "SELECT a FROM nosuch;\nSELECT a, b FROM tab1;\n";
            let (outcome, requests) = run_scripted(&mut rt, script, respond).await;
            assert!(outcome.failed, "bail={bail}");
            let expected = if bail { 1 } else { 2 };
            assert_eq!(count(&requests, op::PREPARE), expected, "bail={bail}");
        }
    }

    #[tokio::test]
    async fn a_failing_dot_command_counts_as_failed_and_honours_bail() {
        use crate::support::{command, op};
        for bail in [true, false] {
            let mut rt = ShellRuntime {
                bail_on_error: bail,
                ..ShellRuntime::default()
            };
            let script = ".width 0\nSELECT a, b FROM tab1;\n";
            let respond = crate::support::cursor_server(two_int_select(), Vec::new());
            let (outcome, requests) = run_scripted(&mut rt, script, respond).await;
            assert!(outcome.failed, "bail={bail}");
            let selects = requests
                .iter()
                .filter(|r| command(r) == op::PREPARE)
                .count();
            assert_eq!(selects, usize::from(!bail), "bail={bail}");
        }
    }
}
