//! Live transaction tracking against an ANSI-mode database (skipped when unreachable).

#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test helpers; doc/coding_rust.md allows unwrap/expect in tests"
)]

use sqlicon_rs::{ConnectParams, Connection};

fn params(database: &str) -> ConnectParams {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    ConnectParams::new(&host, "9089", "ol_iep")
        .database(database)
        .credentials("admin", "admin")
}

/// Opens the ANSI-mode test database, creating it on first use.
async fn connect_ansi() -> Option<Connection> {
    let mut admin = match Connection::connect(params("sysmaster")).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live ANSI transaction test: cannot connect ({e})");
            return None;
        }
    };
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
    Some(
        Connection::connect(params("sqli_ansi_test"))
            .await
            .expect("connect to ANSI database failed"),
    )
}

async fn count(conn: &mut Connection, table: &str) -> i64 {
    conn.query(&format!("SELECT COUNT(*) FROM {table}"))
        .await
        .expect("count failed")
        .rows[0]
        .get_i64(0)
        .expect("count column")
        .expect("count value")
}

#[tokio::test]
async fn ansi_database_is_always_in_a_transaction() {
    let Some(mut conn) = connect_ansi().await else {
        return;
    };
    // Before the fix: in_transaction() was false and commit()/rollback() were refused.
    assert!(conn.is_ansi_database());
    assert!(conn.in_transaction());

    let tbl = format!("test_ansi_tx_{}", std::process::id());
    let _ = conn.execute(&format!("DROP TABLE {tbl}")).await;
    conn.execute(&format!("CREATE TABLE {tbl} (id INT)"))
        .await
        .expect("create table failed");
    conn.commit().await.expect("commit of DDL failed");
    assert!(conn.in_transaction(), "a new transaction starts implicitly");

    conn.execute(&format!("INSERT INTO {tbl} VALUES (1)"))
        .await
        .expect("insert failed");
    conn.rollback().await.expect("rollback failed");
    assert_eq!(count(&mut conn, &tbl).await, 0, "rollback kept the row");

    {
        let mut tx = conn.transaction().await.expect("transaction scope failed");
        tx.connection()
            .execute(&format!("INSERT INTO {tbl} VALUES (2)"))
            .await
            .expect("insert in scope failed");
        tx.commit().await.expect("scope commit failed");
    }
    assert_eq!(count(&mut conn, &tbl).await, 1);

    conn.execute(&format!("DROP TABLE {tbl}"))
        .await
        .expect("drop table failed");
    conn.commit().await.expect("commit of drop failed");
}

#[tokio::test]
async fn logged_database_is_not_ansi() {
    let conn = match Connection::connect(params("stores_demo")).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping: cannot connect ({e})");
            return;
        }
    };
    assert!(!conn.is_ansi_database());
    assert!(!conn.in_transaction());
}
