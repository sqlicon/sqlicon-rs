//! Live check that a reply with an opcode the client does not handle fails at once instead of
//! being misread (skipped when the server is unreachable).

use sqlicon_rs::{ConnectParams, Connection, Error};
use std::time::Duration;

async fn connect() -> Option<Connection> {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252");
    match Connection::connect(params).await {
        Ok(c) => Some(c),
        Err(e) => {
            eprintln!("Skipping unknown opcode test: cannot connect ({e})");
            None
        }
    }
}

/// `LOTOFILE(..., 'client')` makes the server send `SQ_FILE`, a client file transfer this
/// crate does not implement. Strict mode (the default) reports it and discards the
/// connection; skipping only the opcode used to read the file name as messages and hang.
#[tokio::test]
async fn a_client_file_transfer_fails_fast_and_discards_the_connection() {
    let Some(mut conn) = connect().await else {
        return;
    };
    let table = "t_unknown_opcode";
    let _ = conn.execute(&format!("DROP TABLE {table}")).await;
    conn.execute(&format!("CREATE TABLE {table} (c CLOB)"))
        .await
        .unwrap();
    conn.execute(&format!(
        "INSERT INTO {table} VALUES (FILETOCLOB('/etc/hosts', 'server'))"
    ))
    .await
    .unwrap();

    let sql = format!("SELECT LOTOFILE(c, '/tmp/sqlicon_rs_lotofile', 'client') FROM {table}");
    let result = tokio::time::timeout(Duration::from_secs(10), conn.query(&sql))
        .await
        .expect("the query must fail, not hang");
    let err = result.unwrap_err();
    assert!(matches!(err, Error::Protocol(_)), "{err:?}");
    assert!(conn.is_discarded());
    drop(conn);

    let mut cleanup = connect().await.unwrap();
    cleanup
        .execute(&format!("DROP TABLE {table}"))
        .await
        .unwrap();
}
