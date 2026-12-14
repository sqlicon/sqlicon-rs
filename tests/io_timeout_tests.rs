//! A server that accepts the TCP connection but never answers must not hang the client:
//! every network operation is bounded by `ConnectParams::io_timeout`.

use std::time::Duration;

use sqlicon_rs::{ConnectParams, Connection, Error};
use tokio::net::TcpListener;

#[tokio::test]
async fn connect_to_silent_server_fails_with_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Accept the connection and keep it open without ever sending a byte.
    let silent_server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        socket
    });

    let params = ConnectParams::new("127.0.0.1", &port.to_string(), "ol_test")
        .credentials("user", "secret")
        .io_timeout(Duration::from_millis(50));
    let res = Connection::connect(params).await;

    let _socket = silent_server.await.unwrap();
    match res {
        Err(Error::Io(err)) => assert_eq!(err.kind(), std::io::ErrorKind::TimedOut),
        Err(other) => panic!("expected an I/O timeout, got {other:?}"),
        Ok(_) => panic!("connect to a silent server must not succeed"),
    }
}

#[tokio::test]
async fn zero_io_timeout_is_rejected_before_connecting() {
    let params = ConnectParams::new("127.0.0.1", "9", "ol_test").io_timeout(Duration::ZERO);
    let res = Connection::connect(params).await;
    assert!(
        matches!(res, Err(Error::InvalidArgument(_))),
        "got {:?}",
        res.err()
    );
}
