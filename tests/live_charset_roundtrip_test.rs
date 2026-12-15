//! Live round trip of non-ASCII text through an ISO-8859-1 database (skipped when
//! unreachable).

use sqlicon_rs::{ConnectParams, Connection, ParameterValue};

#[tokio::test]
async fn latin1_text_round_trips_and_unmappable_text_is_refused() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("stores_demo")
        .credentials("admin", "admin");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live charset test: cannot connect ({e})");
            return;
        }
    };
    let tbl = format!("test_charset_{}", std::process::id());
    let _ = conn.execute(&format!("DROP TABLE {tbl}")).await;
    conn.execute(&format!("CREATE TEMP TABLE {tbl} (id INT, v VARCHAR(40))"))
        .await
        .expect("create table failed");

    let insert = conn
        .prepare(&format!("INSERT INTO {tbl} VALUES (?, ?)"))
        .await
        .expect("prepare failed");
    // U+0080 is byte 0x80 in ISO-8859-1; windows-1252 tables have no such character.
    let text = "caf\u{e9} \u{80}\u{9f} \u{ff}";
    conn.execute_stmt(
        &insert,
        &[ParameterValue::from(1), ParameterValue::from(text)],
    )
    .await
    .expect("insert failed");
    conn.execute(&format!("INSERT INTO {tbl} VALUES (2, 'caf\u{e9} \u{80}')"))
        .await
        .expect("insert via SQL text failed");

    let res = conn
        .query(&format!("SELECT id, v, LENGTH(v) FROM {tbl} ORDER BY id"))
        .await
        .expect("select failed");
    assert_eq!(res.rows[0].get_string(1).unwrap().as_deref(), Some(text));
    assert_eq!(
        res.rows[0].get_i64(2).unwrap(),
        Some(9),
        "one byte per character"
    );
    assert_eq!(
        res.rows[1].get_string(1).unwrap().as_deref(),
        Some("caf\u{e9} \u{80}")
    );

    // The euro sign does not exist in ISO-8859-1.
    let refused = conn
        .execute_stmt(
            &insert,
            &[ParameterValue::from(3), ParameterValue::from("5 \u{20ac}")],
        )
        .await;
    assert!(refused.is_err(), "unmappable text was sent: {refused:?}");
    let count = conn
        .query(&format!("SELECT COUNT(*) FROM {tbl}"))
        .await
        .expect("count failed");
    assert_eq!(count.rows[0].get_i64(0).unwrap(), Some(2));
}
