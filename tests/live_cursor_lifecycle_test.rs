//! Live cursor-lifecycle checks against the PAM test server (skipped when unreachable).

#![expect(
    clippy::expect_used,
    reason = "test helpers; doc/coding_rust.md allows unwrap/expect in tests"
)]

use sqlicon_rs::{ConnectParams, Connection, Error, ParameterValue};

fn params(database: &str) -> ConnectParams {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    ConnectParams::new(&host, "9089", "ol_iep")
        .database(database)
        .credentials("admin", "admin")
}

async fn connect(database: &str, locale: Option<&str>) -> Option<Connection> {
    let mut p = params(database);
    if let Some(l) = locale {
        p = p.locales(l, l);
    }
    match Connection::connect(p).await {
        Ok(c) => Some(c),
        Err(e) => {
            eprintln!("Skipping live cursor lifecycle test: cannot connect ({e})");
            None
        }
    }
}

/// Opens the ANSI-mode test database, creating it on first use.
async fn connect_ansi() -> Option<Connection> {
    let mut admin = connect("sysmaster", None).await?;
    let found = admin
        .query("SELECT name FROM sysdatabases WHERE name = 'sqli_ansi_test'")
        .await
        .expect("sysdatabases lookup failed");
    if found.rows.is_empty() {
        admin
            .execute("CREATE DATABASE sqli_ansi_test WITH LOG MODE ANSI")
            .await
            .expect("create ANSI database failed");
    }
    drop(admin);
    connect("sqli_ansi_test", None).await
}

#[tokio::test]
async fn reexecuting_a_query_closes_the_previous_cursor_in_an_ansi_database() {
    let Some(mut conn) = connect_ansi().await else {
        return;
    };
    let stmt = conn
        .prepare("SELECT tabid FROM informix.systables WHERE tabid < ?")
        .await
        .expect("prepare failed");
    // Without SQ_CLOSE before the second OPEN the server answers -586 (cursor already open).
    for round in 0..3 {
        let res = conn
            .query_stmt(&stmt, &[ParameterValue::Int(5)])
            .await
            .unwrap_or_else(|e| panic!("query_stmt round {round} failed: {e}"));
        assert_eq!(res.rows.len(), 4);
    }
    conn.close_statement(stmt.id())
        .await
        .expect("release failed");
}

#[tokio::test]
async fn closing_a_scroll_cursor_keeps_the_callers_statement() {
    let Some(mut conn) = connect("sqli_log_test", Some("de_DE.1252")).await else {
        return;
    };
    // Large enough to need several fetch buffers.
    let stmt = conn
        .prepare("SELECT a.tabid FROM systables a, systables b WHERE a.tabid < ?")
        .await
        .expect("prepare failed");
    let expected = conn
        .query("SELECT COUNT(*) FROM systables a, systables b WHERE a.tabid < 50")
        .await
        .expect("count failed")
        .rows[0]
        .get_i64(0)
        .expect("count column")
        .expect("count value");
    let expected = usize::try_from(expected).expect("count fits usize");
    assert!(expected > 1000);
    {
        let mut cur = conn
            .query_stmt_scrollable(&stmt, &[ParameterValue::Int(50)])
            .await
            .expect("scroll open failed");
        assert!(cur.last().await.expect("last failed").is_some());
        cur.close().await.expect("close failed");
    }
    // The statement is still prepared; it now carries a scroll cursor, which only accepts
    // positioned fetches, so forward reads must still return every row exactly once.
    let res = conn
        .query_stmt(&stmt, &[ParameterValue::Int(50)])
        .await
        .expect("statement was released by ScrollCursor::close");
    assert_eq!(res.rows.len(), expected);
    let mut streamed = 0usize;
    {
        let mut rows = conn
            .query_stmt_stream(&stmt, &[ParameterValue::Int(50)])
            .await
            .expect("stream open failed");
        while rows.next().await.expect("stream fetch failed").is_some() {
            streamed += 1;
        }
    }
    assert_eq!(streamed, expected);
    conn.close_statement(stmt.id())
        .await
        .expect("release failed");
}

#[tokio::test]
async fn execute_stmt_rejects_a_query_and_leaves_the_connection_usable() {
    let Some(mut conn) = connect("sqli_log_test", Some("de_DE.1252")).await else {
        return;
    };
    let stmt = conn
        .prepare("SELECT tabid FROM systables WHERE tabid = ?")
        .await
        .expect("prepare failed");
    let err = conn
        .execute_stmt(&stmt, &[ParameterValue::Int(1)])
        .await
        .expect_err("execute_stmt on a SELECT must fail");
    assert!(matches!(err, Error::InvalidState(_)), "got {err:?}");
    let res = conn
        .query_stmt(&stmt, &[ParameterValue::Int(1)])
        .await
        .expect("query_stmt after rejected execute failed");
    assert_eq!(res.rows.len(), 1);
    conn.close_statement(stmt.id())
        .await
        .expect("release failed");
}
