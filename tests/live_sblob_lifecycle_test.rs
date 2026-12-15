//! Live checks for opening a smart LOB by query, releasing a stored one, and the isolation
//! level getter (skipped when unreachable).

use sqlicon_rs::connection::sblob::{SblobOptions, SblobType};
use sqlicon_rs::{ConnectParams, Connection, Error, IsolationLevel, ParameterValue};

#[tokio::test]
async fn open_query_release_and_isolation_level() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live sblob lifecycle test: cannot connect ({e})");
            return;
        }
    };

    assert_eq!(conn.isolation_level(), None);
    conn.set_isolation_level(IsolationLevel::CursorStability)
        .await
        .expect("set isolation");
    assert_eq!(
        conn.isolation_level(),
        Some(IsolationLevel::CursorStability)
    );

    let tbl = format!("test_sblob_life_{}", std::process::id());
    let _ = conn.execute(&format!("DROP TABLE {tbl}")).await;
    conn.execute(&format!("CREATE TABLE {tbl} (id INT, b BLOB)"))
        .await
        .expect("create table failed");

    let mut handle = conn
        .sblob_create(SblobType::Blob, &SblobOptions::default())
        .await
        .expect("create blob");
    let lofd = handle.lofd().expect("open");
    conn.sblob_write(lofd, b"stored payload")
        .await
        .expect("write");
    conn.sblob_close_created(&mut handle).await.expect("close");
    let stmt = conn
        .prepare(&format!("INSERT INTO {tbl} VALUES (1, ?)"))
        .await
        .expect("prepare");
    conn.execute_stmt(&stmt, &[ParameterValue::from(&handle)])
        .await
        .expect("insert");
    conn.close_statement(stmt.id()).await.expect("release stmt");

    // Open straight from the column, without a locator round trip.
    let lofd = conn
        .sblob_open_query(&format!("SELECT ifx_lo_open(b, 4) FROM {tbl} WHERE id = 1"))
        .await
        .expect("open by query");
    assert_eq!(
        conn.sblob_read(lofd, 64).await.expect("read"),
        b"stored payload"
    );
    conn.sblob_close(lofd).await.expect("close");
    assert!(matches!(
        conn.sblob_open_query(&format!("SELECT ifx_lo_open(b, 4) FROM {tbl} WHERE id = 2"))
            .await,
        Err(Error::Eof)
    ));

    // Releasing a stored object only drops the creator's reference: the row keeps it.
    conn.sblob_release(handle)
        .await
        .expect("release stored object");
    let lofd = conn
        .sblob_open_query(&format!("SELECT ifx_lo_open(b, 4) FROM {tbl} WHERE id = 1"))
        .await
        .expect("open after release");
    assert_eq!(
        conn.sblob_read(lofd, 64).await.expect("read after release"),
        b"stored payload"
    );
    conn.sblob_close(lofd).await.expect("close");

    conn.execute(&format!("DROP TABLE {tbl}"))
        .await
        .expect("drop table failed");
}
