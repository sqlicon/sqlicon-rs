//! Pool scenarios from libsqli's `test/test_integration.c`, run against
//! [`support::ScriptedServer`].

#[cfg(test)]
mod support;

use sqlicon_rs::{ConnectionPool, Error, PoolOptions};
use std::time::Duration;
use support::{Protocols, ScriptedServer};

fn options(test_on_borrow: bool) -> PoolOptions {
    PoolOptions {
        min_idle: 0,
        ..PoolOptions::default()
    }
    .max_connections(1)
    .acquire_timeout(Duration::from_millis(300))
    .test_on_borrow(test_on_borrow)
}

fn is_timeout(err: &Error) -> bool {
    matches!(err, Error::Io(e) if e.kind() == std::io::ErrorKind::TimedOut)
}

#[tokio::test]
async fn a_released_connection_is_reused_and_a_busy_pool_times_out() {
    let server = ScriptedServer::bind().await;
    let pool = ConnectionPool::with_options(server.params(), options(false))
        .await
        .unwrap();
    let script = async {
        let mut peer = server.accept().await;
        peer.handshake(Protocols::default(), true).await;
        peer
    };
    let (first, _peer) = tokio::join!(pool.acquire(), script);
    let first = first.expect("first acquire");

    let busy = pool.acquire().await.err().expect("the only slot is taken");
    assert!(is_timeout(&busy), "{busy:?}");

    drop(first);
    assert_eq!(pool.idle_count().await, 1);
    let again = pool.acquire().await.expect("reuse after release");
    assert!(again.is_alive());
    assert!(
        !server.connects_within(Duration::from_millis(100)).await,
        "the released connection must be reused, not replaced"
    );
}

#[tokio::test]
async fn a_dead_borrowed_connection_is_replaced_by_a_new_one() {
    let server = ScriptedServer::bind().await;
    let pool = ConnectionPool::with_options(server.params(), options(true))
        .await
        .unwrap();
    let script = async {
        let mut peer = server.accept().await;
        peer.handshake(Protocols::default(), true).await;
        peer
    };
    let (first, peer) = tokio::join!(pool.acquire(), script);
    let mut first = first.expect("first acquire");
    // The server goes away; the borrower's next request fails.
    drop(peer);
    assert!(first.ping().await.is_err());
    drop(first);

    let script = async {
        let mut peer = server.accept().await;
        peer.handshake(Protocols::default(), true).await;
        peer
    };
    let (second, _peer) = tokio::join!(pool.acquire(), script);
    let second = second.expect("a fresh connection replaces the dead one");
    assert!(second.is_alive());
}

#[tokio::test]
async fn a_failed_reconnect_is_returned_not_a_timeout() {
    let server = ScriptedServer::bind().await;
    let params = server.params();
    drop(server); // nothing listens on the port any more
    let pool = ConnectionPool::with_options(
        params,
        options(false).acquire_timeout(Duration::from_secs(5)),
    )
    .await
    .unwrap();
    let err = pool.acquire().await.err().expect("connect must fail");
    assert!(matches!(err, Error::Io(_)), "{err:?}");
    assert!(
        !is_timeout(&err),
        "the connect error, not a timeout: {err:?}"
    );
}
