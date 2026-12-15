//! Live check that a rejected connect reports the server's reason (skipped when unreachable).

use sqlicon_rs::{ConnectParams, Connection, Error};

fn params(server: &str, user: &str, password: &str) -> ConnectParams {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    ConnectParams::new(&host, "9089", server).credentials(user, password)
}

#[tokio::test]
async fn a_rejected_connect_reports_the_servers_reason() {
    if let Err(e) = Connection::connect(params("ol_iep", "admin", "admin")).await {
        eprintln!("Skipping live CONREJ test: cannot connect ({e})");
        return;
    }
    // Before the fix the CONREJ went on to SQ_PROTOCOLS and the hangup that followed
    // surfaced as an I/O error.
    let wrong_server = Connection::connect(params("ol_no_such_server", "admin", "admin"))
        .await
        .err()
        .expect("a wrong server name must be rejected");
    assert!(
        matches!(&wrong_server, Error::Server { sqlcode: -761, message, .. } if message == "ol_iep"),
        "got {wrong_server:?}"
    );
    let unknown_user = Connection::connect(params("ol_iep", "no_such_user_xyz", "x"))
        .await
        .err()
        .expect("an unknown user must be rejected");
    assert!(
        matches!(&unknown_user, Error::Server { sqlcode: -951, message, .. }
            if message.starts_with("no_such_user_xyz@")),
        "got {unknown_user:?}"
    );
}
