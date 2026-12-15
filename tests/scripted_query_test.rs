//! Query, prepare, transaction and batch scenarios from libsqli's `test/test_integration.c`
//! and `test/test_sqli_dispatch.c`, run against [`support::ScriptedServer`].

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers; doc/coding_rust.md allows unwrap/expect in tests"
)]

#[cfg(test)]
mod support;

use sqlicon_rs::{Error, ParameterValue};
use std::time::Duration;
use support::{
    BYTE, Col, INT, Protocols, TEXT, command, connected, count, cursor_server, describe, done, eot,
    err, int_tuple, op, tuple, words,
};

fn two_int_describe() -> Vec<u8> {
    [
        describe(2, 1, &[Col("a", INT, 4), Col("b", INT, 4)]),
        done(0),
        eot(),
    ]
    .concat()
}

const SELECT: &str = "SELECT a, b FROM tab1";

#[tokio::test]
async fn query_returns_rows_and_sends_libsqli_frames() {
    for remove_64k_limit in [false, true] {
        let protocols = Protocols {
            remove_64k_limit,
            ..Protocols::default()
        };
        let (mut conn, mut peer, _server) = connected(protocols).await;
        let tuples = vec![int_tuple(&[1, 2]), int_tuple(&[2, 3]), int_tuple(&[3, 4])];
        let client = async {
            let result = conn.query(SELECT).await.expect("query");
            drop(conn);
            result
        };
        let (result, requests) = tokio::join!(
            client,
            peer.serve(cursor_server(two_int_describe(), tuples))
        );
        assert_eq!(result.columns.len(), 2);
        assert_eq!(result.columns[0].name, "a");
        let values: Vec<(i32, i32)> = result
            .rows
            .iter()
            .map(|r| {
                (
                    r.get_i32(0).unwrap().unwrap(),
                    r.get_i32(1).unwrap().unwrap(),
                )
            })
            .collect();
        assert_eq!(values, [(1, 2), (2, 3), (3, 4)]);
        assert_eq!(result.rows_affected, 3);

        // PREPARE: opcode, 0 placeholders, SQL length (u16, or u32 without the 64k limit),
        // SQL, NDESCRIBE, WANTDONE, EOT.
        let mut prepare = vec![0, 2, 0, 0];
        if remove_64k_limit {
            prepare.extend_from_slice(&u32::try_from(SELECT.len()).unwrap().to_be_bytes());
        } else {
            prepare.extend_from_slice(&u16::try_from(SELECT.len()).unwrap().to_be_bytes());
        }
        prepare.extend_from_slice(SELECT.as_bytes());
        if !SELECT.len().is_multiple_of(2) {
            prepare.push(0);
        }
        prepare.extend_from_slice(&[0, 22, 0, 49, 0, 12]);
        assert_eq!(requests[0], prepare, "PREPARE frame");

        // NFETCH: SQ_ID <id> SQ_NFETCH <buffer size u32> 0 SQ_EOT, 14 bytes, no
        // SQ_RET_TYPE. Without the 64k limit the buffer is capped at 32767.
        let fetch = requests
            .iter()
            .find(|r| command(r) == op::NFETCH)
            .expect("NFETCH");
        assert_eq!(fetch.len(), 14, "{fetch:?}");
        assert_eq!(&fetch[..6], &[0, 4, 0, 1, 0, 9]);
        let size = u32::from_be_bytes(fetch[6..10].try_into().unwrap());
        if remove_64k_limit {
            assert!(size > 32767, "{size}");
        } else {
            assert_eq!(size, 32767);
        }
        assert_eq!(&fetch[10..], &[0, 0, 0, 12]);
    }
}

#[tokio::test]
async fn query_without_columns_returns_nothing() {
    let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
    let prepare = [describe(0, 1, &[]), done(0), eot()].concat();
    let client = async {
        let result = conn.query("CREATE TABLE t (a INT)").await.expect("query");
        drop(conn);
        result
    };
    let (result, _requests) = tokio::join!(client, peer.serve(cursor_server(prepare, vec![])));
    assert!(result.columns.is_empty());
    assert!(result.rows.is_empty());
    assert_eq!(result.rows_affected, 0);
}

/// libsqli's `test_query_select_closes_once_and_destroy_sends_nothing`, for `query` and
/// `query_stream`: a stale reply left from earlier is drained first; the cursor is opened,
/// closed and released exactly once; no EXECUTE; dropping the connection sends nothing.
#[tokio::test]
async fn select_closes_once_and_drop_sends_nothing() {
    for streamed in [false, true] {
        let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
        peer.send(&[done(0), eot()].concat()).await; // stale reply
        // Let the stale reply reach the client's socket before the query starts.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let client = async {
            let rows = if streamed {
                let mut stream = conn.query_stream("SELECT 42 FROM t").await.unwrap();
                let mut rows = Vec::new();
                while let Some(row) = stream.next().await.unwrap() {
                    rows.push(row.get_i32(0).unwrap().unwrap());
                }
                rows
            } else {
                let result = conn.query("SELECT 42 FROM t").await.unwrap();
                result
                    .rows
                    .iter()
                    .map(|r| r.get_i32(0).unwrap().unwrap())
                    .collect()
            };
            drop(conn);
            rows
        };
        let prepare = [describe(2, 1, &[Col("c", INT, 4)]), done(0), eot()].concat();
        let (rows, requests) = tokio::join!(
            client,
            peer.serve(cursor_server(prepare, vec![int_tuple(&[42])]))
        );
        assert_eq!(rows, [42], "streamed={streamed}");
        assert_eq!(count(&requests, op::CURNAME), 1, "streamed={streamed}");
        assert!(count(&requests, op::NFETCH) >= 1);
        assert_eq!(count(&requests, op::CLOSE), 1, "streamed={streamed}");
        assert_eq!(count(&requests, op::RELEASE), 1, "streamed={streamed}");
        assert_eq!(count(&requests, op::EXECUTE), 0, "streamed={streamed}");
        assert_eq!(
            command(requests.last().unwrap()),
            op::RELEASE,
            "nothing after RELEASE"
        );
    }
}

/// A query that fails while fetching (here -1213, a conversion error) still closes and
/// releases its statement, as execute() does; nothing stays prepared on the server.
#[tokio::test]
async fn a_failing_query_still_releases_its_statement() {
    let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
    let client = async {
        let err = conn.query("SELECT 42 FROM t").await.unwrap_err();
        drop(conn);
        err
    };
    let prepare = [describe(2, 1, &[Col("c", INT, 4)]), done(0), eot()].concat();
    let server = peer.serve(move |request| match command(request) {
        op::PREPARE => prepare.clone(),
        op::NFETCH => [err(-1213, 0, ""), eot()].concat(),
        op::CLOSE | op::RELEASE => eot(),
        _ => [done(0), eot()].concat(),
    });
    let (error, requests) = tokio::join!(client, server);
    assert!(
        matches!(error, Error::Server { sqlcode: -1213, .. }),
        "{error:?}"
    );
    assert_eq!(count(&requests, op::RELEASE), 1);
    assert_eq!(command(requests.last().unwrap()), op::RELEASE);
}

#[tokio::test]
async fn prepare_reply_without_describe_discards_the_connection() {
    for streamed in [false, true] {
        let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
        let client = async {
            let err = if streamed {
                conn.query_stream(SELECT).await.err()
            } else {
                conn.query(SELECT).await.err()
            };
            let discarded = conn.is_discarded();
            drop(conn);
            (err, discarded)
        };
        let prepare = [done(0), eot()].concat();
        let ((err, discarded), requests) =
            tokio::join!(client, peer.serve(cursor_server(prepare, vec![])));
        let err = err.expect("a PREPARE without DESCRIBE must fail");
        assert!(matches!(err, Error::Protocol(_)), "{err:?}");
        assert!(discarded, "streamed={streamed}");
        assert_eq!(requests.len(), 1, "no OPEN after the failed PREPARE");
    }
}

#[tokio::test]
async fn closing_a_stream_early_closes_the_cursor_and_keeps_the_connection() {
    let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
    let tuples: Vec<Vec<u8>> = (1..=5).map(|i| int_tuple(&[i, i * 10])).collect();
    let client = async {
        let mut stream = conn.query_stream(SELECT).await.unwrap();
        let first = stream.next().await.unwrap().unwrap().get_i32(0).unwrap();
        let second = stream.next().await.unwrap().unwrap().get_i32(0).unwrap();
        stream.close().await.unwrap();
        assert!(conn.is_alive());
        let again = conn.query(SELECT).await.unwrap();
        drop(conn);
        (first, second, again.rows.len())
    };
    let mut prepares = 0;
    let mut inner = cursor_server(two_int_describe(), tuples.clone());
    let responder = move |request: &[u8]| {
        if command(request) == op::PREPARE {
            prepares += 1;
            if prepares == 2 {
                inner = cursor_server(two_int_describe(), tuples.clone());
            }
        }
        inner(request)
    };
    let ((first, second, again), requests) = tokio::join!(client, peer.serve(responder));
    assert_eq!((first, second), (Some(1), Some(2)));
    assert_eq!(again, 5, "the connection is reusable after the early close");
    assert_eq!(count(&requests, op::CLOSE), 2);
    assert_eq!(count(&requests, op::RELEASE), 2);
}

/// The commands of `requests` in order.
fn commands(requests: &[Vec<u8>]) -> Vec<u16> {
    requests.iter().map(|r| command(r)).collect()
}

/// A stream dropped mid-result leaves its cursor open; the next operation closes and
/// releases it before its own request.
#[tokio::test]
async fn a_dropped_stream_is_released_by_the_next_operation() {
    let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
    let client = async {
        let mut stream = conn.query_stream(SELECT).await.unwrap();
        let first = stream.next().await.unwrap().unwrap().get_i32(0).unwrap();
        drop(stream);
        conn.ping().await.unwrap();
        drop(conn);
        first
    };
    let responder = |request: &[u8]| match command(request) {
        op::PREPARE => two_int_describe(),
        // More rows than one batch: no DONE, the cursor stays open.
        op::NFETCH => [int_tuple(&[1, 10]), int_tuple(&[2, 20]), eot()].concat(),
        op::CLOSE | op::RELEASE => eot(),
        _ => [done(0), eot()].concat(),
    };
    let (first, requests) = tokio::join!(client, peer.serve(responder));
    assert_eq!(first, Some(1));
    let sent = commands(&requests);
    let fetch = sent.iter().position(|&c| c == op::NFETCH).unwrap();
    assert_eq!(
        sent[fetch + 1..fetch + 3],
        [op::CLOSE, op::RELEASE],
        "{sent:?}"
    );
}

/// A scroll cursor dropped without close() is closed and released by the next operation.
#[tokio::test]
async fn a_dropped_scroll_cursor_is_released_by_the_next_operation() {
    let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
    let sfetches = std::sync::Arc::default();
    let client = async {
        let mut cursor = conn.query_scrollable("SELECT n FROM t").await.unwrap();
        let first = cursor.first().await.unwrap().map(|r| r.get_i32(0).unwrap());
        drop(cursor);
        conn.ping().await.unwrap();
        drop(conn);
        first
    };
    let (first, requests) = tokio::join!(client, peer.serve(scroll_server(3, sfetches)));
    assert_eq!(first, Some(Some(1)));
    let sent = commands(&requests);
    let fetch = sent.iter().position(|&c| c == op::SFETCH).unwrap();
    assert_eq!(
        sent[fetch + 1..fetch + 3],
        [op::CLOSE, op::RELEASE],
        "{sent:?}"
    );
}

/// A fetch whose future is dropped before the reply arrives leaves the wire out of step:
/// the next operation fails and the connection is discarded instead of misreading the
/// late reply.
#[tokio::test]
async fn an_interrupted_fetch_discards_the_connection() {
    let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
    let client = async {
        let mut stream = conn.query_stream(SELECT).await.unwrap();
        let fetch = tokio::time::timeout(Duration::from_millis(200), stream.next()).await;
        assert!(fetch.is_err(), "the fetch must still be waiting");
        drop(stream);
        let err = conn.ping().await.unwrap_err();
        let discarded = conn.is_discarded();
        drop(conn);
        (err, discarded)
    };
    let responder = |request: &[u8]| match command(request) {
        op::PREPARE => two_int_describe(),
        op::NFETCH => Vec::new(), // never answered
        _ => [done(0), eot()].concat(),
    };
    let ((err, discarded), requests) = tokio::join!(client, peer.serve(responder));
    assert!(matches!(err, Error::InvalidState(_)), "{err:?}");
    assert!(discarded);
    assert_eq!(
        count(&requests, op::CLOSE),
        0,
        "nothing is sent after the interruption"
    );
}

/// libsqli fails the fetch on a short tuple; this port delivers the row and reports the
/// layout error when a column past the end is read.
#[tokio::test]
async fn a_short_tuple_is_reported_when_its_columns_are_read() {
    let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
    let tuples = vec![
        int_tuple(&[1, 2]),
        int_tuple(&[3]), // 4 bytes for a 8-byte row
        int_tuple(&[5, 6]),
    ];
    let client = async {
        let result = conn.query(SELECT).await.unwrap();
        drop(conn);
        result
    };
    let (result, _) = tokio::join!(
        client,
        peer.serve(cursor_server(two_int_describe(), tuples))
    );
    assert_eq!(result.rows[0].get_i32(1).unwrap(), Some(2));
    assert!(
        result.rows[1].get_i32(1).is_err(),
        "short row must not decode"
    );
    assert_eq!(result.rows[2].get_i32(1).unwrap(), Some(6));
}

#[tokio::test]
async fn prepared_select_with_a_bound_parameter_returns_rows() {
    let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
    let client = async {
        let stmt = conn
            .prepare("SELECT a, b FROM tab1 WHERE a = ?")
            .await
            .unwrap();
        let params = stmt.parameter_count();
        let result = conn
            .query_stmt(&stmt, &[ParameterValue::Int(1)])
            .await
            .unwrap();
        drop(conn);
        (params, result)
    };
    let ((params, result), requests) = tokio::join!(
        client,
        peer.serve(cursor_server(two_int_describe(), vec![int_tuple(&[1, 2])]))
    );
    assert_eq!(params, 1);
    assert_eq!(result.rows.len(), 1);
    assert_eq!(result.rows[0].get_i32(1).unwrap(), Some(2));
    // BIND goes in its own group, answered before the cursor is opened.
    let bind = requests
        .iter()
        .position(|r| command(r) == op::BIND)
        .expect("BIND");
    let open = requests
        .iter()
        .position(|r| words(r).contains(&op::OPEN))
        .expect("OPEN");
    assert!(bind < open, "BIND before OPEN");
}

#[tokio::test]
async fn commit_ends_the_transaction() {
    let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
    let client = async {
        conn.begin().await.unwrap();
        assert!(conn.in_transaction());
        conn.commit().await.unwrap();
        let open = conn.in_transaction();
        drop(conn);
        open
    };
    let (open, requests) = tokio::join!(client, peer.serve(|_| [done(0), eot()].concat()));
    assert!(!open);
    assert_eq!(
        requests.last().unwrap(),
        &[op::EOT.to_be_bytes(), op::COMMIT.to_be_bytes()].concat()
    );
}

const BATCH_START: u16 = 141;
const BATCH_END: u16 = 142;

fn strip_batch_start(request: &[u8]) -> &[u8] {
    match request {
        [0, 141, rest @ ..] if !rest.is_empty() => rest,
        other => other,
    }
}

/// libsqli's batch test, offline: a failing statement in the middle does not stop the batch.
#[tokio::test]
async fn a_failing_batch_item_does_not_stop_the_batch() {
    let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
    let client = async {
        let batch = conn
            .execute_batch(&[
                "INSERT INTO t1 VALUES (1)",
                "INSERT INTO nosuch VALUES (2)",
                "INSERT INTO t1 VALUES (3)",
            ])
            .await
            .unwrap();
        drop(conn);
        batch
    };
    let insert = [describe(6, 1, &[]), done(0), eot()].concat();
    let mut prepares = 0;
    // SQ_BATCHSTART/SQ_BATCHEND are single opcodes without a reply; the start arrives in
    // front of the first PREPARE.
    let responder = move |request: &[u8]| match command(strip_batch_start(request)) {
        BATCH_END => Vec::new(),
        op::PREPARE => {
            prepares += 1;
            if prepares == 2 {
                [err(-206, -111, "nosuch"), eot()].concat()
            } else {
                insert.clone()
            }
        }
        op::EXECUTE => [done(1), eot()].concat(),
        op::CLOSE | op::RELEASE => eot(),
        _ => [done(0), eot()].concat(),
    };
    let (batch, requests) = tokio::join!(client, peer.serve(responder));
    assert_eq!(words(&requests[0])[0], BATCH_START);
    assert_eq!(words(requests.last().unwrap()), [BATCH_END]);
    assert_eq!(batch.items.len(), 3);
    assert!(batch.items[0].status.is_ok());
    assert!(
        matches!(
            &batch.items[1].status,
            Err(Error::Server { sqlcode: -206, .. })
        ),
        "{:?}",
        batch.items[1].status
    );
    assert!(batch.items[2].status.is_ok());
    assert_eq!(batch.items[2].rows_affected, 1);
}

/// A scroll-cursor server over `total` one-INT rows (value = row number), after libsqli's
/// scroll tests. Records each SFETCH as (direction, index).
fn scroll_server(
    total: i32,
    sfetches: std::sync::Arc<std::sync::Mutex<Vec<(u16, i32)>>>,
) -> impl FnMut(&[u8]) -> Vec<u8> {
    let prepare = [describe(2, 1, &[Col("n", INT, 4)]), done(0), eot()].concat();
    move |request| match command(request) {
        op::PREPARE => prepare.clone(),
        op::SFETCH => {
            let at = request
                .windows(2)
                .position(|w| w == op::SFETCH.to_be_bytes())
                .unwrap();
            let direction = u16::from_be_bytes([request[at + 2], request[at + 3]]);
            let index = i32::from_be_bytes(request[at + 4..at + 8].try_into().unwrap());
            sfetches.lock().unwrap().push((direction, index));
            let row = match direction {
                SFETCH_LAST => total,
                SFETCH_ABSOLUTE => index,
                other => panic!("unexpected SFETCH direction {other}"),
            };
            if (1..=total).contains(&row) {
                let affected = if direction == SFETCH_LAST { total } else { 0 };
                [int_tuple(&[row]), done(affected), eot()].concat()
            } else {
                [done(0), eot()].concat()
            }
        }
        op::CLOSE | op::RELEASE => eot(),
        _ => [done(0), eot()].concat(),
    }
}

const SFETCH_LAST: u16 = 4;
const SFETCH_ABSOLUTE: u16 = 6;

#[tokio::test]
async fn scroll_cursor_positions_like_libsqli() {
    let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
    let sfetches = std::sync::Arc::default();
    let client = async {
        let mut cursor = conn.query_scrollable("SELECT n FROM t").await.unwrap();
        let first = cursor.first().await.unwrap().map(|r| r.get_i32(0).unwrap());
        let first_pos = cursor.position();
        let last = cursor.last().await.unwrap().map(|r| r.get_i32(0).unwrap());
        let last_pos = cursor.position();
        let prev = cursor
            .previous()
            .await
            .unwrap()
            .map(|r| r.get_i32(0).unwrap());
        let prev_pos = cursor.position();
        let past = cursor.absolute(9).await.unwrap();
        cursor.close().await.unwrap();
        drop(conn);
        (
            first,
            first_pos,
            last,
            last_pos,
            prev,
            prev_pos,
            past.is_none(),
        )
    };
    let (outcome, requests) = tokio::join!(
        client,
        peer.serve(scroll_server(5, std::sync::Arc::clone(&sfetches)))
    );
    assert_eq!(
        outcome,
        (
            Some(Some(1)),
            Some(1),
            Some(Some(5)),
            Some(5),
            Some(Some(4)),
            Some(4),
            true
        )
    );
    assert_eq!(
        *sfetches.lock().unwrap(),
        [
            (SFETCH_ABSOLUTE, 1),
            (SFETCH_LAST, 0),
            (SFETCH_ABSOLUTE, 4),
            (SFETCH_ABSOLUTE, 9)
        ]
    );
    // The cursor was opened scrollable: SQ_SCROLL between SQ_CURNAME and SQ_OPEN.
    let open = requests
        .iter()
        .map(|r| words(r))
        .find(|w| w.contains(&op::OPEN))
        .unwrap();
    let scroll = open
        .iter()
        .position(|&w| w == op::SCROLL)
        .expect("SQ_SCROLL");
    assert!(scroll < open.iter().rposition(|&w| w == op::OPEN).unwrap());
}

#[tokio::test]
async fn scroll_cursor_over_an_empty_result_returns_none() {
    let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
    let sfetches = std::sync::Arc::default();
    let client = async {
        let mut cursor = conn.query_scrollable("SELECT n FROM t").await.unwrap();
        let first = cursor.first().await.unwrap().is_none();
        let last = cursor.last().await.unwrap().is_none();
        cursor.close().await.unwrap();
        drop(conn);
        (first, last)
    };
    let (outcome, _) = tokio::join!(client, peer.serve(scroll_server(0, sfetches)));
    assert_eq!(outcome, (true, true));
}

/// A 56-byte BYTE/TEXT locator tagged `tag`; `null` sets bit 0 of byte 39 (NULL value).
fn locator(tag: u8, null: bool) -> Vec<u8> {
    let mut loc = vec![0u8; 56];
    loc[0] = tag;
    loc[55] = tag;
    if null {
        loc[39] = 1;
    }
    loc
}

fn blob_chunk(data: &[u8]) -> Vec<u8> {
    let mut out = op::BLOB.to_be_bytes().to_vec();
    out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    out.extend_from_slice(data);
    if !data.len().is_multiple_of(2) {
        out.push(0);
    }
    out
}

/// libsqli's `test_get_bytes_fetchblob_roundtrip` and `test_get_bytes_empty_blob_returns_zero`
/// end to end: each non-NULL BYTE/TEXT locator is resolved with SQ_ID <stmt> SQ_FETCHBLOB
/// <locator>, whose SQ_BLOB chunks (odd lengths padded) are joined; DONE without chunks is an
/// empty value; a NULL locator is not fetched.
#[tokio::test]
async fn byte_and_text_columns_are_fetched_with_fetchblob() {
    let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
    let prepare = [
        describe(2, 3, &[Col("b", BYTE, 56), Col("t", TEXT, 56)]),
        done(0),
        eot(),
    ]
    .concat();
    let tuples = vec![
        tuple(&[locator(1, false), locator(2, false)].concat()),
        tuple(&[locator(3, false), locator(4, true)].concat()),
    ];
    let mut cursor = cursor_server(prepare, tuples);
    let responder = move |request: &[u8]| {
        if command(request) != op::FETCHBLOB {
            return cursor(request);
        }
        match request[6] {
            1 => [blob_chunk(b"abc"), done(0), eot()].concat(),
            2 => [blob_chunk(b"hello"), blob_chunk(b", world"), done(0), eot()].concat(),
            3 => [done(0), eot()].concat(),
            other => panic!("FETCHBLOB for an unexpected locator {other}"),
        }
    };
    let client = async {
        let result = conn.query("SELECT b, t FROM blobs").await.unwrap();
        drop(conn);
        result
    };
    let (result, requests) = tokio::join!(client, peer.serve(responder));

    let rows = &result.rows;
    assert_eq!(rows[0].get_raw_column(0).unwrap(), Some(&b"abc"[..]));
    assert_eq!(
        rows[0].get_string(1).unwrap().as_deref(),
        Some("hello, world")
    );
    assert_eq!(rows[1].get_raw_column(0).unwrap(), Some(&b""[..]));
    assert_eq!(rows[1].get_raw_column(1).unwrap(), None);

    let fetches: Vec<&Vec<u8>> = requests
        .iter()
        .filter(|r| command(r) == op::FETCHBLOB)
        .collect();
    assert_eq!(fetches.len(), 3, "no FETCHBLOB for the NULL locator");
    let mut expected = vec![0, 4, 0, 3];
    expected.extend_from_slice(&op::FETCHBLOB.to_be_bytes());
    expected.extend_from_slice(&locator(1, false));
    expected.extend_from_slice(&[0, 12]);
    assert_eq!(fetches[0], &expected);
}

/// libsqli's `run_returning_routine_recovery`: a server whose cursor stays open after an
/// exception until SQ_CLOSE (reopening without it is -285, as in the live SPL failure).
/// The routine's second run fails with -746 at OPEN or at the first FETCH; the third run
/// must succeed, so every run must close its cursor even when it failed.
#[tokio::test]
async fn a_returning_routine_recovers_after_an_exception() {
    for fail_open in [false, true] {
        let (mut conn, mut peer, _server) = connected(Protocols::default()).await;
        let counts = std::sync::Arc::new(std::sync::Mutex::new((0usize, 0usize)));
        let server_counts = std::sync::Arc::clone(&counts);
        let mut open = false;
        let mut fetches = 0;
        let prepare = [
            describe(56, 0x42, &[Col("a", INT, 4), Col("b", INT, 4)]),
            done(0),
            eot(),
        ]
        .concat();
        let responder = move |request: &[u8]| {
            let mut counts = server_counts.lock().unwrap();
            match command(request) {
                op::PREPARE => prepare.clone(),
                op::CURNAME => {
                    counts.0 += 1;
                    if open {
                        [err(-285, 0, ""), eot()].concat()
                    } else {
                        open = true;
                        fetches = 0;
                        if fail_open && counts.0 == 2 {
                            [err(-746, 0, "routine failed"), eot()].concat()
                        } else {
                            [done(0), eot()].concat()
                        }
                    }
                }
                op::NFETCH => {
                    assert!(open, "FETCH on a closed cursor");
                    if counts.0 == 2 {
                        [err(-746, 0, "routine failed"), eot()].concat()
                    } else if fetches == 0 {
                        fetches += 1;
                        [int_tuple(&[42, 43]), done(1), eot()].concat()
                    } else {
                        [done(1), eot()].concat()
                    }
                }
                op::CLOSE => {
                    counts.1 += 1;
                    open = false;
                    eot()
                }
                op::RELEASE => eot(),
                _ => [done(0), eot()].concat(),
            }
        };
        let client = async {
            let stmt = conn.prepare("EXECUTE FUNCTION f()").await.unwrap();
            let first = conn.query_stmt(&stmt, &[]).await;
            let failed = conn.query_stmt(&stmt, &[]).await;
            let recovered = conn.query_stmt(&stmt, &[]).await;
            conn.close_statement(stmt.id()).await.unwrap();
            drop(conn);
            (first, failed, recovered)
        };
        let ((first, failed, recovered), _) = tokio::join!(client, peer.serve(responder));
        let first = first.unwrap();
        assert_eq!(first.rows[0].get_i32(0).unwrap(), Some(42));
        let failed = failed.unwrap_err();
        assert!(
            matches!(failed, Error::Server { sqlcode: -746, .. }),
            "fail_open={fail_open}: {failed:?}"
        );
        let recovered = recovered.expect("third run after the exception");
        assert_eq!(recovered.rows[0].get_i32(1).unwrap(), Some(43));
        assert_eq!(*counts.lock().unwrap(), (3, 3), "fail_open={fail_open}");
    }
}
