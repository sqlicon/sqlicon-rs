//! Live checks that ping() only tests liveness (skipped when unreachable).

use sqlicon_rs::{ConnectParams, Connection};

fn params() -> ConnectParams {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    ConnectParams::new(&host, "9089", "ol_iep").credentials("admin", "admin")
}

async fn connect(database: Option<&str>) -> Option<Connection> {
    let mut p = params();
    if let Some(db) = database {
        p = p.database(db);
    }
    match Connection::connect(p).await {
        Ok(c) => Some(c),
        Err(e) => {
            eprintln!("Skipping live ping test: cannot connect ({e})");
            None
        }
    }
}

#[tokio::test]
async fn ping_succeeds_without_a_database() {
    let Some(mut conn) = connect(None).await else {
        return;
    };
    // Before the fix the probe query failed with -349 (no database selected).
    conn.ping().await.expect("ping without a database failed");
    conn.ping().await.expect("second ping failed");
    conn.execute("DATABASE stores_demo")
        .await
        .expect("connection out of step after ping");
}

#[tokio::test]
async fn ping_succeeds_in_an_ansi_database() {
    let Some(mut admin) = connect(Some("sysmaster")).await else {
        return;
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
    let Some(mut conn) = connect(Some("sqli_ansi_test")).await else {
        return;
    };
    // Before the fix: -206, systables needs the informix owner for other users.
    conn.ping().await.expect("ping in an ANSI database failed");
}

#[tokio::test]
async fn ping_does_not_open_a_transaction() {
    let Some(mut conn) = connect(Some("stores_demo")).await else {
        return;
    };
    conn.set_autocommit(false).expect("autocommit off failed");
    conn.ping().await.expect("ping failed");
    // Before the fix the probe SELECT went through autobegin.
    assert!(!conn.in_transaction());
}
