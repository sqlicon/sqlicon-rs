//! Live check of Connection::close (skipped when unreachable).

use std::time::{Duration, Instant};

use sqlicon_rs::{ConnectParams, Connection};

fn params() -> ConnectParams {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    ConnectParams::new(&host, "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252")
}

#[tokio::test]
async fn close_with_an_open_transaction_returns_at_once_and_rolls_back() {
    let mut conn = match Connection::connect(params()).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live close test: cannot connect ({e})");
            return;
        }
    };
    let tbl = format!("test_close_{}", std::process::id());
    let _ = conn.execute(&format!("DROP TABLE {tbl}")).await;
    conn.execute(&format!("CREATE TABLE {tbl} (id INT)"))
        .await
        .expect("create table failed");
    conn.begin().await.expect("begin failed");
    conn.execute(&format!("INSERT INTO {tbl} VALUES (1)"))
        .await
        .expect("insert failed");

    // SQ_DBCLOSE SQ_EXIT (libsqli) gets no answer while a transaction is open; the farewell
    // would wait out its full timeout.
    let started = Instant::now();
    conn.close().await.expect("close failed");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "close took {:?}",
        started.elapsed()
    );

    let mut check = Connection::connect(params())
        .await
        .expect("reconnect failed");
    let res = check
        .query(&format!("SELECT COUNT(*) FROM {tbl}"))
        .await
        .expect("count failed");
    assert_eq!(
        res.rows[0].get_i64(0).expect("count"),
        Some(0),
        "uncommitted insert survived close"
    );
    check
        .execute(&format!("DROP TABLE {tbl}"))
        .await
        .expect("drop table failed");
    check
        .close()
        .await
        .expect("close of the checking connection failed");
}
