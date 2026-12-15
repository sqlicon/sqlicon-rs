//! Live checks that typed NULL parameters arrive as SQL NULL (skipped when unreachable).

use sqlicon_rs::types::datetime::{TemporalField, TemporalRange};
use sqlicon_rs::{
    ColumnType, ConnectParams, Connection, DateTime, Decimal, Error, Interval, ParameterValue,
};

#[tokio::test]
async fn typed_null_parameters_store_sql_null() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live bind NULL test: cannot connect ({e})");
            return;
        }
    };
    let tbl = format!("test_bindnull_{}", std::process::id());
    let _ = conn.execute(&format!("DROP TABLE {tbl}")).await;
    conn.execute(&format!(
        "CREATE TABLE {tbl} (id INT, dec8 DECIMAL(8,4), dt DATETIME YEAR TO SECOND, \
         iv INTERVAL DAY(3) TO SECOND, bl BLOB, v VARCHAR(10))"
    ))
    .await
    .expect("create table failed");

    let ys = TemporalRange {
        first: TemporalField::Year,
        last: TemporalField::Second,
        fractional_digits: 0,
    };
    let ds = TemporalRange {
        first: TemporalField::Day,
        last: TemporalField::Second,
        fractional_digits: 0,
    };
    // Before the fix: DECIMAL and INTERVAL stored 0, DATETIME failed with -1263, and the
    // bare BLOB type code failed with -22555.
    let cases = [
        ("dec8", ParameterValue::Decimal(Decimal::null(), 0x0804)),
        ("dt", ParameterValue::DateTime(DateTime::null(ys), 0x0E0A)),
        ("iv", ParameterValue::Interval(Interval::null(ds), 0x094A)),
        ("bl", ParameterValue::NullTyped(ColumnType::Blob)),
    ];
    for (id, (col, value)) in (1..).zip(cases) {
        let stmt = conn
            .prepare(&format!("INSERT INTO {tbl} (id, {col}) VALUES (?, ?)"))
            .await
            .expect("prepare failed");
        conn.execute_stmt(&stmt, &[ParameterValue::Int(id), value])
            .await
            .unwrap_or_else(|e| panic!("insert NULL into {col} failed: {e}"));
        conn.close_statement(stmt.id())
            .await
            .expect("release failed");
        let res = conn
            .query(&format!(
                "SELECT COUNT(*) FROM {tbl} WHERE id = {id} AND {col} IS NULL"
            ))
            .await
            .expect("check failed");
        assert_eq!(
            res.rows[0].get_i64(0).expect("count"),
            Some(1),
            "{col} is not NULL"
        );
    }

    // Inline Bytes would hang the request; it is rejected before anything is sent.
    let stmt = conn
        .prepare(&format!("INSERT INTO {tbl} (id, v) VALUES (?, ?)"))
        .await
        .expect("prepare failed");
    let err = conn
        .execute_stmt(
            &stmt,
            &[
                ParameterValue::Int(9),
                ParameterValue::Bytes(b"abc".to_vec()),
            ],
        )
        .await
        .expect_err("Bytes into VARCHAR must be rejected");
    assert!(matches!(err, Error::InvalidArgument(_)), "got {err:?}");
    conn.close_statement(stmt.id())
        .await
        .expect("connection unusable after rejection");

    conn.execute(&format!("DROP TABLE {tbl}"))
        .await
        .expect("drop table failed");
}
