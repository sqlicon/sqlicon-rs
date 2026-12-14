use std::time::Duration;
use sqlicon_rs::{ConnectParams, ConnectionPool, PoolOptions};

#[tokio::test]
async fn test_live_connection_pool_concurrent() {
    let params = ConnectParams::new("127.0.0.1", "9089", "ol_ien")
        .database("vdademo")
        .credentials("admin", "admin")
        .locales("en_US.utf8", "de_DE.1252");

    // Quick connectivity check
    if sqlicon_rs::Connection::connect(params.clone()).await.is_err() {
        return; // Skip if engine is not reachable
    }

    let options = PoolOptions::default()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(10))
        .test_on_borrow(true);

    let pool = ConnectionPool::with_options(params, options)
        .await
        .expect("pool initialization failed");

    assert_eq!(pool.max_connections(), 5);

    // Run 10 concurrent queries across the pool of 5 connections
    let mut handles = Vec::new();
    for i in 0..10 {
        let pool = pool.clone();
        handles.push(tokio::spawn(async move {
            let mut conn = pool.acquire().await.expect("acquire connection failed");
            let res = conn
                .query(&format!("SELECT FIRST 1 tabid FROM systables WHERE tabid >= {i}"))
                .await
                .expect("pool query failed");
            assert_eq!(res.rows.len(), 1);
        }));
    }

    for h in handles {
        h.await.expect("task join failed");
    }

    // PooledConnection::drop() now returns the connection to idle_queue synchronously
    // (before releasing its semaphore permit), so no settling delay is needed here.
    assert!(pool.idle_count().await > 0);
}

/// Regression test for a race where `PooledConnection::drop()` released its semaphore
/// permit before the connection was actually pushed back onto `idle_queue` (the push used
/// to happen in a separately spawned task). A concurrent `acquire_internal` could acquire
/// the freed permit, see an empty idle_queue, and open a brand-new connection -- exceeding
/// `max_connections`, which libsqli's fixed-size slot array cannot do. Hammer acquire/release
/// far more times than `max_connections` and assert the idle queue never ends up holding more
/// connections than the pool's configured maximum.
#[tokio::test]
async fn test_live_connection_pool_never_exceeds_max_connections() {
    let params = ConnectParams::new("127.0.0.1", "9089", "ol_ien")
        .database("vdademo")
        .credentials("admin", "admin")
        .locales("en_US.utf8", "de_DE.1252");

    if sqlicon_rs::Connection::connect(params.clone()).await.is_err() {
        return; // Skip if engine is not reachable
    }

    const MAX_CONNECTIONS: usize = 3;
    let options = PoolOptions::default()
        .max_connections(MAX_CONNECTIONS)
        .acquire_timeout(Duration::from_secs(10))
        .test_on_borrow(false);

    let pool = ConnectionPool::with_options(params, options)
        .await
        .expect("pool initialization failed");

    let mut handles = Vec::new();
    for _ in 0..(MAX_CONNECTIONS * 3) {
        let pool = pool.clone();
        handles.push(tokio::spawn(async move {
            for _ in 0..5 {
                let conn = pool.acquire().await.expect("acquire connection failed");
                // Drop immediately to race the permit release against the idle-queue push.
                drop(conn);
                assert!(
                    pool.idle_count().await <= MAX_CONNECTIONS,
                    "idle queue exceeded max_connections"
                );
            }
        }));
    }

    for h in handles {
        h.await.expect("task join failed");
    }

    assert!(pool.idle_count().await <= MAX_CONNECTIONS);
}
/// A transaction left open by one borrower is rolled back before the connection is handed
/// out again: the next borrower sees no transaction and none of the uncommitted work.
#[tokio::test]
async fn test_live_pool_rolls_back_transaction_left_open() {
    let params = ConnectParams::new("127.0.0.1", "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252");
    let Ok(mut setup) = sqlicon_rs::Connection::connect(params.clone()).await else {
        return; // Skip if engine is not reachable
    };
    let tbl = format!("test_pool_txn_{}", std::process::id());
    let _ = setup.execute(&format!("DROP TABLE {tbl}")).await;
    setup
        .execute(&format!("CREATE TABLE {tbl} (id INT)"))
        .await
        .expect("create table");

    let options = PoolOptions::default().max_connections(1);
    let pool = ConnectionPool::with_options(params, options)
        .await
        .expect("pool initialization failed");
    {
        let mut conn = pool.acquire().await.expect("first acquire");
        conn.begin().await.expect("begin");
        conn.execute(&format!("INSERT INTO {tbl} VALUES (1)"))
            .await
            .expect("insert");
        // Dropped here with the transaction still open.
    }
    {
        let mut conn = pool.acquire().await.expect("second acquire");
        assert!(
            !conn.in_transaction(),
            "transaction leaked to the next borrower"
        );
        let rows = conn
            .query(&format!("SELECT COUNT(*) FROM {tbl}"))
            .await
            .expect("count");
        let count = rows.rows[0].get_display_value(0).unwrap();
        assert_eq!(count, "0", "uncommitted insert must have been rolled back");
    }
    setup
        .execute(&format!("DROP TABLE {tbl}"))
        .await
        .expect("drop");
}
