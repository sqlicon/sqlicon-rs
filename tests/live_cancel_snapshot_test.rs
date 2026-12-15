//! Live checks of the cancelable execute's terminal snapshot: row count, server diagnostic
//! and a real server-side interrupt (skipped when the server is unreachable).

use sqlicon_rs::{CancelOperation, CancelOutcome, ConnectParams, Connection};
use std::time::Duration;

async fn connect() -> Option<Connection> {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("stores_demo")
        .credentials("admin", "admin");
    match Connection::connect(params).await {
        Ok(c) => Some(c),
        Err(e) => {
            eprintln!("Skipping cancel snapshot test: cannot connect ({e})");
            None
        }
    }
}

#[tokio::test]
async fn snapshot_reports_rows_and_server_diagnostic() {
    let Some(mut conn) = connect().await else {
        return;
    };
    conn.execute("CREATE TEMP TABLE t_cancel_snap (id INT) WITH NO LOG")
        .await
        .unwrap();
    conn.execute("CREATE UNIQUE INDEX i_cancel_snap ON t_cancel_snap (id)")
        .await
        .unwrap();
    conn.execute("INSERT INTO t_cancel_snap VALUES (1)")
        .await
        .unwrap();
    conn.execute("INSERT INTO t_cancel_snap VALUES (2)")
        .await
        .unwrap();

    let update = conn
        .prepare("UPDATE t_cancel_snap SET id = id + 10")
        .await
        .unwrap();
    let snapshot = conn
        .execute_stmt_cancelable(&update, &[], &CancelOperation::new())
        .await
        .unwrap();
    assert_eq!(snapshot.outcome, CancelOutcome::Executed);
    assert_eq!(snapshot.rows_affected, Some(2));
    assert_eq!(snapshot.sqlcode, None);

    let insert = conn
        .prepare("INSERT INTO t_cancel_snap VALUES (11)")
        .await
        .unwrap();
    let snapshot = conn
        .execute_stmt_cancelable(&insert, &[], &CancelOperation::new())
        .await
        .unwrap();
    assert_eq!(snapshot.outcome, CancelOutcome::Failed);
    assert_eq!(snapshot.rows_affected, None);
    assert_eq!(snapshot.sqlcode, Some(-239), "{snapshot:?}");
    assert_eq!(snapshot.isamcode, Some(-100), "{snapshot:?}");
    let text = snapshot.operation_error.unwrap_or_default();
    assert!(
        text.contains("-239") && text.contains("i_cancel_snap"),
        "{text}"
    );
    assert!(!snapshot.connection_discarded);
    assert!(!conn.is_discarded());

    // DELETE without WHERE has its own statement type (SQ_DELALL); UPDATE without WHERE
    // (SQ_UPDALL) is covered above.
    let delete = conn.prepare("DELETE FROM t_cancel_snap").await.unwrap();
    let snapshot = conn
        .execute_stmt_cancelable(&delete, &[], &CancelOperation::new())
        .await
        .unwrap();
    assert_eq!(snapshot.outcome, CancelOutcome::Executed);
    assert_eq!(snapshot.rows_affected, Some(2));
}

#[tokio::test]
async fn request_interrupts_a_running_insert() {
    let Some(mut conn) = connect().await else {
        return;
    };
    conn.execute("CREATE TEMP TABLE t_cancel_slow (a INT) WITH NO LOG")
        .await
        .unwrap();
    // About 39 million rows: runs for many seconds.
    let insert = conn
        .prepare(
            "INSERT INTO t_cancel_slow SELECT a.tabid \
             FROM systables a, systables b, systables c, systables d",
        )
        .await
        .unwrap();
    let operation = CancelOperation::new();
    let requester = operation.requester();
    let cancel = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        requester.request()
    });
    let snapshot = conn
        .execute_stmt_cancelable(&insert, &[], &operation)
        .await
        .unwrap();
    cancel.await.unwrap();
    assert_eq!(snapshot.outcome, CancelOutcome::Interrupted, "{snapshot:?}");
    assert_eq!(snapshot.sqlcode, Some(-213));
    assert!(snapshot.connection_discarded);
    assert!(conn.is_discarded());
}
