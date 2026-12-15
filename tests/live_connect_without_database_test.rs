//! Live check of a PAM connection opened without a database (skipped when unreachable).

use sqlicon_rs::{ConnectParams, Connection, Error};

#[tokio::test]
async fn connection_without_database_reports_server_errors_and_stays_usable() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep").credentials("admin", "admin");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live no-database test: cannot connect ({e})");
            return;
        }
    };
    // Before the fix the unread SQ_EOT after SQ_ACCEPT ended this PREPARE turn early: the
    // call failed with a protocol error and the connection was discarded.
    let err = conn
        .query("SELECT 1 FROM sysmaster:sysdual")
        .await
        .expect_err("no database is selected yet");
    assert!(
        matches!(err, Error::Server { sqlcode: -349, .. }),
        "got {err:?}"
    );
    conn.execute("DATABASE stores_demo")
        .await
        .expect("DATABASE failed");
    let res = conn
        .query("SELECT COUNT(*) FROM systables")
        .await
        .expect("query after DATABASE failed");
    assert_eq!(res.rows.len(), 1);
}
