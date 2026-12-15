//! Asynchronous connection pool for Informix connections.
//!
//! Provides [`ConnectionPool`] and [`PoolOptions`] for acquiring and recycling connections
//! safely across concurrent tasks with timeouts, health validation, and automatic reconnection.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

use crate::connection::client::Connection;
use crate::connection::params::ConnectParams;
use crate::error::{Error, Result};
use tracing::{debug, warn};

/// Configuration options for [`ConnectionPool`].
#[derive(Debug, Clone)]
pub struct PoolOptions {
    /// Maximum number of active connections allowed concurrently. Default: `10`.
    pub max_connections: usize,
    /// Minimum number of idle connections to maintain. Default: `1`.
    pub min_idle: usize,
    /// Maximum duration a connection may remain idle before being recycled. Default: `300s`.
    pub idle_timeout: Duration,
    /// Maximum wait time when acquiring a connection from the pool. Default: `30s`.
    pub acquire_timeout: Duration,
    /// Whether to perform a health probe (`SELECT FIRST 1 1 FROM systables`) on checkout. Default: `true`.
    pub test_on_borrow: bool,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            max_connections: 10,
            min_idle: 1,
            idle_timeout: Duration::from_secs(300),
            acquire_timeout: Duration::from_secs(30),
            test_on_borrow: true,
        }
    }
}

impl PoolOptions {
    /// Sets the maximum connection limit.
    pub fn max_connections(mut self, limit: usize) -> Self {
        self.max_connections = limit.max(1);
        self
    }

    /// Sets the acquire timeout duration.
    pub fn acquire_timeout(mut self, timeout: Duration) -> Self {
        self.acquire_timeout = timeout;
        self
    }

    /// Sets the idle timeout duration.
    pub fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Configures whether connections are verified with a ping query on borrow.
    pub fn test_on_borrow(mut self, enabled: bool) -> Self {
        self.test_on_borrow = enabled;
        self
    }
}

struct IdleConnection {
    conn: Connection,
    last_used: Instant,
}

struct PoolInner {
    params: ConnectParams,
    options: PoolOptions,
    idle_queue: Mutex<VecDeque<IdleConnection>>,
    semaphore: Arc<Semaphore>,
}

impl PoolInner {
    /// Locks `idle_queue`, recovering from poisoning rather than propagating the panic.
    ///
    /// A poisoned lock here only means some other task panicked while holding it; every
    /// critical section under this lock is a few panic-free `VecDeque` operations, so
    /// poisoning should not happen in practice. If it ever does, recovering the queue is
    /// still safe to keep using: it is just a cache of idle connections, so a stale or lost
    /// entry costs at most one extra `Connection::connect` round trip, not a correctness
    /// issue.
    fn lock_idle_queue(&self) -> std::sync::MutexGuard<'_, VecDeque<IdleConnection>> {
        self.idle_queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// An asynchronous, thread-safe connection pool for Informix.
#[derive(Clone)]
pub struct ConnectionPool {
    inner: Arc<PoolInner>,
}

impl ConnectionPool {
    /// Creates a new connection pool with default options for the given connection parameters.
    pub async fn new(params: ConnectParams) -> Result<Self> {
        Self::with_options(params, PoolOptions::default()).await
    }

    /// Creates a new connection pool with custom options.
    pub async fn with_options(params: ConnectParams, options: PoolOptions) -> Result<Self> {
        let max_connections = options.max_connections.max(1);
        let inner = Arc::new(PoolInner {
            params,
            options,
            idle_queue: Mutex::new(VecDeque::new()),
            semaphore: Arc::new(Semaphore::new(max_connections)),
        });

        let pool = Self { inner };

        // Warm up minimum idle connections if requested. Matches libsqli's sqli_pool_create:
        // if any eager warm-up connection fails, pool creation fails outright rather than
        // silently returning an apparently-healthy pool with fewer (possibly zero) working
        // connections.
        if pool.inner.options.min_idle > 0 {
            let warmup_count = pool.inner.options.min_idle.min(max_connections);
            for _ in 0..warmup_count {
                let conn = Connection::connect(pool.inner.params.clone()).await?;
                let mut q = pool.inner.lock_idle_queue();
                q.push_back(IdleConnection {
                    conn,
                    last_used: Instant::now(),
                });
            }
        }

        Ok(pool)
    }

    /// Acquires a connection from the pool, waiting up to [`PoolOptions::acquire_timeout`].
    pub async fn acquire(&self) -> Result<PooledConnection> {
        tokio::time::timeout(self.inner.options.acquire_timeout, self.acquire_internal())
            .await
            .map_err(|_| Error::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "connection pool acquire timeout")))?
    }

    async fn acquire_internal(&self) -> Result<PooledConnection> {
        // Acquire permit from the semaphore
        let permit = self
            .inner
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::Protocol("connection pool closed".into()))?;

        // Try to pop an existing idle connection
        loop {
            let item_opt = {
                let mut q = self.inner.lock_idle_queue();
                q.pop_front()
            };

            match item_opt {
                Some(mut idle) => {
                    // Check idle timeout
                    if idle.last_used.elapsed() > self.inner.options.idle_timeout {
                        retire(idle.conn);
                        continue;
                    }

                    let test_on_borrow = self.inner.options.test_on_borrow;
                    if !prepare_for_reuse(&mut idle.conn, test_on_borrow).await {
                        retire(idle.conn);
                        continue;
                    }

                    return Ok(PooledConnection {
                        conn: Some(idle.conn),
                        pool: self.inner.clone(),
                        _permit: permit,
                    });
                }
                None => {
                    // No idle connection available: create a new one
                    let conn = Connection::connect(self.inner.params.clone()).await?;
                    return Ok(PooledConnection {
                        conn: Some(conn),
                        pool: self.inner.clone(),
                        _permit: permit,
                    });
                }
            }
        }
    }

    /// Returns the number of currently idle connections in the pool.
    pub async fn idle_count(&self) -> usize {
        let q = self.inner.lock_idle_queue();
        q.len()
    }

    /// Returns the maximum allowed connections.
    pub fn max_connections(&self) -> usize {
        self.inner.options.max_connections
    }
}

/// A RAII guard for a pooled connection. Returns the connection back to the pool on drop.
pub struct PooledConnection {
    conn: Option<Connection>,
    pool: Arc<PoolInner>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl std::ops::Deref for PooledConnection {
    type Target = Connection;

    #[expect(
        clippy::expect_used,
        reason = "`conn` is Some from construction until Drop takes it; Deref cannot run after"
    )]
    fn deref(&self) -> &Self::Target {
        self.conn
            .as_ref()
            .expect("pooled connection is only taken in Drop")
    }
}

impl std::ops::DerefMut for PooledConnection {
    #[expect(
        clippy::expect_used,
        reason = "`conn` is Some from construction until Drop takes it; DerefMut cannot run after"
    )]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.conn
            .as_mut()
            .expect("pooled connection is only taken in Drop")
    }
}

/// Ends a connection the pool no longer uses with [`Connection::close`] in a background task,
/// so the acquiring caller does not wait for the farewell. A broken connection is only shut
/// down there.
fn retire(conn: Connection) {
    tokio::spawn(async move {
        if let Err(err) = conn.close().await {
            debug!("closing a retired pooled connection failed: {err}");
        }
    });
}

/// Makes an idle connection safe to hand to the next borrower; returns `false` if it must be
/// discarded instead.
///
/// With `test_on_borrow` the connection is pinged first. A transaction still open from the
/// previous borrower (or opened by the ping in manual-commit mode) is rolled back, so the
/// next borrower never inherits uncommitted work or its locks. `Drop` cannot do this itself
/// because it cannot perform network I/O.
async fn prepare_for_reuse(conn: &mut Connection, test_on_borrow: bool) -> bool {
    if test_on_borrow && conn.ping().await.is_err() {
        return false;
    }
    if conn.in_transaction()
        && let Err(err) = conn.rollback().await
    {
        warn!("discarding pooled connection: rollback of open transaction failed: {err}");
        return false;
    }
    true
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        // The connection must be back in `idle_queue` *before* `_permit` is released
        // (fields drop in declaration order after this body runs, so `_permit` drops last).
        // Previously this push was done via a spawned task, which could run after a
        // concurrent `acquire_internal` had already observed a free permit and an empty
        // idle_queue, opening a brand-new connection and exceeding `max_connections`. Pushing
        // back synchronously here (a plain std::sync::Mutex push, no network I/O) closes that
        // window, matching libsqli's fixed-size slot array, which cannot be over-provisioned.
        if let Some(conn) = self.conn.take()
            && conn.is_alive()
        {
            let mut q = self.pool.lock_idle_queue();
            q.push_back(IdleConnection {
                conn,
                last_used: Instant::now(),
            });
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::connection::client::protocol_hardening_tests::make_mock_connection;
    use crate::protocol::opcodes::Opcode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    #[tokio::test]
    async fn expired_idle_connections_are_closed_not_dropped() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let conn = make_mock_connection(client_io, ConnectParams::default(), true);
        let options = PoolOptions::default().idle_timeout(Duration::ZERO);
        let pool = ConnectionPool {
            inner: Arc::new(PoolInner {
                // Port 0: replacing the expired connection fails at once.
                params: ConnectParams::new("127.0.0.1", "0", "srv"),
                options,
                idle_queue: Mutex::new(VecDeque::from([IdleConnection {
                    conn,
                    last_used: Instant::now(),
                }])),
                semaphore: Arc::new(Semaphore::new(1)),
            }),
        };
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(pool.acquire().await.is_err(), "no server to replace it");

        let mut exit = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(2), server_io.read_exact(&mut exit))
            .await
            .expect("the expired connection was dropped without SQ_EXIT")
            .unwrap();
        assert_eq!(exit, [0, Opcode::Exit as u8]);
    }

    #[tokio::test]
    async fn reuse_rolls_back_a_transaction_left_open() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        let eot = (Opcode::Eot as u16).to_be_bytes();
        server_io.write_all(&eot).await.unwrap(); // reply to SQ_BEGIN
        conn.begin().await.unwrap();
        let mut begin_req = [0u8; 4];
        server_io.read_exact(&mut begin_req).await.unwrap();

        server_io.write_all(&eot).await.unwrap(); // reply to SQ_RBWORK
        assert!(prepare_for_reuse(&mut conn, false).await);

        let mut rollback_req = [0u8; 6];
        let read = server_io.read_exact(&mut rollback_req);
        tokio::time::timeout(std::time::Duration::from_secs(5), read)
            .await
            .expect("no SQ_RBWORK request was sent")
            .unwrap();
        assert_eq!(
            rollback_req,
            [0, Opcode::Eot as u8, 0, Opcode::Rbwork as u8, 0, 0]
        );
        assert!(!conn.in_transaction());
    }

    #[tokio::test]
    async fn reuse_discards_a_connection_whose_rollback_fails() {
        let (client_io, mut server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);

        let eot = (Opcode::Eot as u16).to_be_bytes();
        server_io.write_all(&eot).await.unwrap(); // reply to SQ_BEGIN
        conn.begin().await.unwrap();

        drop(server_io); // The server goes away before the rollback.
        assert!(!prepare_for_reuse(&mut conn, false).await);
    }

    #[tokio::test]
    async fn reuse_leaves_a_connection_without_transaction_untouched() {
        let (client_io, _server_io) = UnixStream::pair().unwrap();
        let mut conn = make_mock_connection(client_io, ConnectParams::default(), true);
        // No server reply is scripted: any request would fail the test with an I/O error.
        assert!(prepare_for_reuse(&mut conn, false).await);
    }
}
