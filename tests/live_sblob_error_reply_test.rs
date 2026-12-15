//! Live check that smart-LOB calls on an unknown descriptor fail fast with the server's
//! SQLCODE and leave the connection usable (skipped when unreachable).

#![expect(
    clippy::panic,
    reason = "test helpers; doc/coding_rust.md allows unwrap/expect in tests"
)]

use std::time::Duration;

use sqlicon_rs::{ConnectParams, Connection, Error};

const UNKNOWN_LOFD: i32 = 9999;

fn assert_unknown_lofd<T: std::fmt::Debug>(what: &str, result: Result<T, Error>) {
    match result {
        Err(err @ Error::Server { .. }) => {
            assert!(
                matches!(err, Error::Server { sqlcode: -12014, .. }),
                "{what}: {err:?}"
            );
            assert!(err.to_string().contains("lofd"), "{what}: {err}");
        }
        other => panic!("{what}: expected -12014, got {other:?}"),
    }
}

#[tokio::test]
async fn unknown_descriptor_errors_are_reported_and_the_connection_stays_usable() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("stores_demo")
        .credentials("admin", "admin")
        .io_timeout(Duration::from_secs(5));
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live sblob error test: cannot connect ({e})");
            return;
        }
    };
    assert_unknown_lofd("read", conn.sblob_read(UNKNOWN_LOFD, 10).await);
    conn.ping().await.expect("usable after read");
    assert_unknown_lofd("read_seek", conn.sblob_read_seek(UNKNOWN_LOFD, 1, 10).await);
    conn.ping().await.expect("usable after read_seek");
    assert_unknown_lofd("write", conn.sblob_write(UNKNOWN_LOFD, b"abc").await);
    conn.ping().await.expect("usable after write");
}
