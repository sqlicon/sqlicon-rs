use sqlicon_rs::{ConnectParams, Connection, IsolationLevel, ParameterValue};

#[tokio::test]
async fn test_live_transactions_and_savepoints() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252");

    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live transaction test: cannot connect to engine ({e})");
            return;
        }
    };
    assert!(!conn.in_transaction());
    assert!(conn.autocommit());

    // savepoint_release/rollback must guard against "no active transaction" the same
    // way savepoint_set already does, matching libsqli's uniform savepoint_send_core check.
    assert!(conn.savepoint_release("nope").await.is_err());
    assert!(conn.savepoint_rollback("nope").await.is_err());
    assert!(!conn.in_transaction());

    let tbl = format!("test_tx_{}", std::process::id());
    let _ = conn.execute(&format!("DROP TABLE {}", tbl)).await;
    conn.execute(&format!("CREATE TABLE {} (id INT, val VARCHAR(30))", tbl))
        .await
        .expect("create table failed");

    // 1. Transaction commit test
    conn.begin().await.expect("begin failed");
    assert!(conn.in_transaction());

    conn.execute(&format!("INSERT INTO {} VALUES (1, 'commited_value')", tbl))
        .await
        .expect("insert failed");
    conn.commit().await.expect("commit failed");
    assert!(!conn.in_transaction());

    let res = conn
        .query(&format!("SELECT val FROM {} WHERE id = 1", tbl))
        .await
        .expect("select failed");
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0].get_string(0).unwrap().as_deref(), Some("commited_value"));

    // 2. Transaction rollback test
    conn.begin().await.expect("begin 2 failed");
    conn.execute(&format!("INSERT INTO {} VALUES (2, 'rolled_back_value')", tbl))
        .await
        .expect("insert 2 failed");
    conn.rollback().await.expect("rollback failed");
    assert!(!conn.in_transaction());

    let res2 = conn
        .query(&format!("SELECT val FROM {} WHERE id = 2", tbl))
        .await
        .expect("select 2 failed");
    assert_eq!(res2.rows.len(), 0);

    // 3. Savepoint test
    conn.begin().await.expect("begin 3 failed");
    conn.execute(&format!("INSERT INTO {} VALUES (3, 'before_sp')", tbl))
        .await
        .expect("insert 3 failed");

    conn.savepoint_set("sp1", true).await.expect("savepoint_set failed");

    conn.execute(&format!("INSERT INTO {} VALUES (4, 'after_sp')", tbl))
        .await
        .expect("insert 4 failed");

    conn.savepoint_rollback("sp1").await.expect("savepoint_rollback failed");
    conn.commit().await.expect("commit 3 failed");

    let res3 = conn
        .query(&format!("SELECT id FROM {} ORDER BY id", tbl))
        .await
        .expect("select 3 failed");
    assert_eq!(res3.rows.len(), 2); // id 1 and id 3

    // 4. Parameter binding test
    let stmt = conn
        .prepare(&format!("INSERT INTO {} VALUES (?, ?)", tbl))
        .await
        .expect("prepare failed");
    assert_eq!(stmt.parameter_count(), 2);

    let params_row = [ParameterValue::Int(10), ParameterValue::String("param_bound".into())];
    let result = conn
        .execute_stmt(&stmt, &params_row)
        .await
        .expect("execute_stmt failed");
    assert_eq!(result.rows_affected, 1);

    let res4 = conn
        .query(&format!("SELECT val FROM {} WHERE id = 10", tbl))
        .await
        .expect("select 4 failed");
    assert_eq!(res4.rows.len(), 1);
    assert_eq!(res4.rows[0].get_string(0).unwrap().as_deref(), Some("param_bound"));

    // 5. Isolation level test
    conn.set_isolation_level(IsolationLevel::CommittedRead)
        .await
        .expect("isolation level failed");

    // Cleanup
    let _ = conn.execute(&format!("DROP TABLE {}", tbl)).await;
}

/// A row locked by another session must surface as the lock ISAM code libsqli retries
/// (ISAM 107/154, classified as a retryable network-class error).
#[tokio::test]
async fn test_live_lock_conflict_is_retryable() {
    use sqlicon_rs::error::ErrorClass;

    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252");

    let mut holder = match Connection::connect(params.clone()).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live lock test: cannot connect to engine ({e})");
            return;
        }
    };
    let mut waiter = Connection::connect(params).await.expect("second connect");

    let tbl = format!("test_lock_{}", std::process::id());
    let _ = holder.execute(&format!("DROP TABLE {tbl}")).await;
    holder
        .execute(&format!("CREATE TABLE {tbl} (id INT) LOCK MODE ROW"))
        .await
        .expect("create table");
    holder
        .execute(&format!("INSERT INTO {tbl} VALUES (1)"))
        .await
        .expect("insert");

    holder.begin().await.expect("begin");
    holder
        .execute(&format!("UPDATE {tbl} SET id = 2 WHERE id = 1"))
        .await
        .expect("update under lock");

    waiter
        .execute("SET LOCK MODE TO NOT WAIT")
        .await
        .expect("set lock mode");
    let err = waiter
        .execute(&format!("UPDATE {tbl} SET id = 3 WHERE id = 1"))
        .await
        .expect_err("update of a locked row must fail");
    eprintln!("lock conflict error: {err:?}");

    holder.rollback().await.expect("rollback");
    let _ = holder.execute(&format!("DROP TABLE {tbl}")).await;

    assert_eq!(err.classify(), ErrorClass::Network, "{err:?}");
    assert!(err.is_retryable(), "{err:?}");
}

/// With autocommit off, only data access opens a transaction (libsqli `sqli_autobegin`), and
/// BEGIN/COMMIT/ROLLBACK WORK sent as SQL text keep `in_transaction` accurate.
#[tokio::test]
async fn test_live_autobegin_gating_and_sql_text_tracking() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live autobegin test: cannot connect to engine ({e})");
            return;
        }
    };
    let tbl = format!("test_autobegin_{}", std::process::id());
    let _ = conn.execute(&format!("DROP TABLE {tbl}")).await;

    conn.set_autocommit(false).unwrap();
    conn.execute("SET LOCK MODE TO WAIT 5")
        .await
        .expect("set lock mode");
    assert!(!conn.in_transaction(), "SET must not open a transaction");
    conn.execute(&format!("CREATE TABLE {tbl} (id INT)"))
        .await
        .expect("create table");
    assert!(!conn.in_transaction(), "DDL must not open a transaction");

    conn.execute(&format!("INSERT INTO {tbl} VALUES (1)"))
        .await
        .expect("insert");
    assert!(conn.in_transaction(), "INSERT must open a transaction");
    conn.execute("COMMIT WORK")
        .await
        .expect("commit as SQL text");
    assert!(
        !conn.in_transaction(),
        "COMMIT WORK must end the transaction"
    );

    conn.set_autocommit(true).unwrap();
    conn.execute("BEGIN WORK").await.expect("begin as SQL text");
    assert!(conn.in_transaction(), "BEGIN WORK must start a transaction");
    conn.execute(&format!("DELETE FROM {tbl}"))
        .await
        .expect("delete");
    conn.execute("ROLLBACK WORK")
        .await
        .expect("rollback as SQL text");
    assert!(
        !conn.in_transaction(),
        "ROLLBACK WORK must end the transaction"
    );

    let rows = conn
        .query(&format!("SELECT COUNT(*) FROM {tbl}"))
        .await
        .expect("count");
    assert_eq!(rows.rows.len(), 1);
    let count = rows.rows[0].get_display_value(0).unwrap();
    assert_eq!(count, "1", "rollback kept the row");
    conn.execute(&format!("DROP TABLE {tbl}"))
        .await
        .expect("drop");
}
/// An open transaction keeps the connection usable: an insert cursor works inside one
/// (before, `put` refused because the connection was not "alive").
#[tokio::test]
async fn test_live_insert_cursor_inside_transaction() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live insert cursor test: cannot connect to engine ({e})");
            return;
        }
    };
    let tbl = format!("test_inscur_{}", std::process::id());
    let _ = conn.execute(&format!("DROP TABLE {tbl}")).await;
    conn.execute(&format!("CREATE TABLE {tbl} (id INT)"))
        .await
        .expect("create table");

    conn.begin().await.expect("begin");
    assert!(
        conn.is_alive(),
        "open transaction must keep the connection alive"
    );
    {
        let mut cursor = conn
            .open_insert_cursor(&format!("INSERT INTO {tbl} VALUES (?)"), 4096)
            .await
            .expect("open insert cursor");
        for id in 1..=3 {
            cursor
                .put(&[ParameterValue::Int(id)])
                .expect("put inside transaction");
        }
        cursor.flush().await.expect("flush");
        cursor.close().await.expect("close");
    }
    conn.commit().await.expect("commit");

    let rows = conn
        .query(&format!("SELECT COUNT(*) FROM {tbl}"))
        .await
        .expect("count");
    let count = rows.rows[0].get_display_value(0).unwrap();
    assert_eq!(count, "3");
    conn.execute(&format!("DROP TABLE {tbl}"))
        .await
        .expect("drop");
}
/// Savepoint names are sent in the database code set: a non-ASCII name set, rolled back to
/// and released in a de_DE.1252 database must refer to the same savepoint each time.
#[tokio::test]
async fn test_live_savepoint_with_non_ascii_name() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live savepoint test: cannot connect to engine ({e})");
            return;
        }
    };
    let tbl = format!("test_svpt_{}", std::process::id());
    let _ = conn.execute(&format!("DROP TABLE {tbl}")).await;
    conn.execute(&format!("CREATE TABLE {tbl} (id INT)"))
        .await
        .expect("create table");

    let result = async {
        conn.begin().await?;
        conn.execute(&format!("INSERT INTO {tbl} VALUES (1)"))
            .await?;
        conn.savepoint_set("sp_ä", false).await?;
        conn.execute(&format!("INSERT INTO {tbl} VALUES (2)"))
            .await?;
        conn.savepoint_rollback("sp_ä").await?;
        conn.savepoint_release("sp_ä").await?;
        conn.commit().await
    }
    .await;
    if conn.in_transaction() {
        let _ = conn.rollback().await; // Leave the table droppable if a step failed.
    }
    let rows = conn
        .query(&format!("SELECT COUNT(*) FROM {tbl}"))
        .await
        .expect("count");
    let _ = conn.execute(&format!("DROP TABLE {tbl}")).await;

    result.expect("savepoint sequence");
    let count = rows.rows[0].get_display_value(0).unwrap();
    assert_eq!(
        count, "1",
        "rollback to the savepoint must undo the second insert"
    );
}
/// Batch items behave like libsqli's `sqli_query`: a SELECT item runs through a cursor
/// (before, it failed with -260), and an empty item is reported as an error, not a success.
#[tokio::test]
async fn test_live_batch_select_and_empty_items() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live batch test: cannot connect to engine ({e})");
            return;
        }
    };
    let batch = conn
        .execute_batch(&["SELECT tabid FROM systables WHERE tabid <= 3", "  "])
        .await
        .expect("batch");
    assert_eq!(batch.items.len(), 2);
    assert!(batch.items[0].status.is_ok(), "{:?}", batch.items[0].status);
    assert_eq!(batch.items[0].rows_affected, 3);
    assert!(batch.items[1].status.is_err(), "empty item must fail");
    assert!(!conn.in_batch(), "batch must be closed afterwards");
}

/// A procedure that runs ROLLBACK WORK itself ends the transaction without the client asking
/// for it. The server reports that in SQ_XACTSTAT; the connection must follow, or the next
/// commit() fails with -255 (no transaction).
#[tokio::test]
async fn test_live_server_side_rollback_ends_the_transaction() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live transaction test: cannot connect to engine ({e})");
            return;
        }
    };
    let proc_name = "p_xact_server_rollback";
    let _ = conn.execute(&format!("DROP PROCEDURE {proc_name}")).await;
    conn.execute(&format!(
        "CREATE PROCEDURE {proc_name}() ROLLBACK WORK; END PROCEDURE"
    ))
    .await
    .expect("create procedure");

    conn.begin().await.expect("begin");
    assert!(conn.in_transaction());
    conn.execute(&format!("EXECUTE PROCEDURE {proc_name}()"))
        .await
        .expect("procedure with ROLLBACK WORK");
    assert!(
        !conn.in_transaction(),
        "the server rolled the transaction back"
    );
    // A new transaction works as usual.
    conn.begin()
        .await
        .expect("begin after the server-side rollback");
    conn.commit().await.expect("commit");
    assert!(!conn.in_transaction());

    conn.execute(&format!("DROP PROCEDURE {proc_name}"))
        .await
        .expect("drop procedure");
}
