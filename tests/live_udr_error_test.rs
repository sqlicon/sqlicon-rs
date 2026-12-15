//! Live check that a user-defined routine error (-937) is read completely (skipped when
//! unreachable).

use std::time::Duration;

use sqlicon_rs::{ConnectParams, Connection, Error};

#[tokio::test]
async fn udr_error_is_parsed_and_the_connection_stays_usable() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("stores_demo")
        .credentials("admin", "admin")
        .io_timeout(Duration::from_secs(5));
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live UDR error test: cannot connect ({e})");
            return;
        }
    };
    for sql in [
        "SELECT 'abcd'::BLOB FROM sysmaster:sysdual",
        "SELECT ifx_lo_open('0123456789abcdef'::BLOB, 4) FROM sysmaster:sysdual",
    ] {
        match conn.query(sql).await {
            Err(Error::Server {
                sqlcode,
                sqlstate,
                message,
                ..
            }) => {
                assert_eq!(sqlcode, -937, "{sql}");
                assert_eq!(sqlstate, "U0001", "{sql}");
                assert!(message.contains("cannot convert LO"), "{sql}: {message}");
            }
            other => panic!("{sql}: expected -937, got {other:?}"),
        }
        conn.ping().await.expect("connection usable after -937");
    }
}
