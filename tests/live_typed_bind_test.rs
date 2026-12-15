//! Live checks for the declared-type parameter builders and the epoch binders/getters
//! (skipped when unreachable).

use sqlicon_rs::types::datetime::{TemporalField, TemporalRange};
use sqlicon_rs::{ConnectParams, Connection, DateTime, Decimal, Interval, ParameterValue};

fn range(first: TemporalField, last: TemporalField, fractional_digits: u8) -> TemporalRange {
    TemporalRange {
        first,
        last,
        fractional_digits,
    }
}

#[tokio::test]
async fn declared_type_parameters_and_epoch_values_round_trip() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live typed bind test: cannot connect ({e})");
            return;
        }
    };
    let tbl = format!("test_typedbind_{}", std::process::id());
    let _ = conn.execute(&format!("DROP TABLE {tbl}")).await;
    conn.execute(&format!(
        "CREATE TABLE {tbl} (dec DECIMAL(10,2), dt DATETIME YEAR TO FRACTION(3), \
         iv INTERVAL DAY(5) TO SECOND, d DATE, es DATETIME YEAR TO SECOND, \
         ems DATETIME YEAR TO FRACTION(3), hm DATETIME HOUR TO SECOND)"
    ))
    .await
    .expect("create table failed");

    let dt = DateTime::parse(
        "2026-12-15 10:20:30.123",
        range(TemporalField::Year, TemporalField::Fraction, 3),
    )
    .expect("datetime");
    let iv = Interval::parse(
        "12345 01:02:03",
        range(TemporalField::Day, TemporalField::Second, 0),
    )
    .expect("interval");
    let hm = DateTime::parse(
        "01:02:03",
        range(TemporalField::Hour, TemporalField::Second, 0),
    )
    .expect("hour to second");
    let epoch_sec = 1_781_518_830; // 2026-06-15 10:20:30
    let values = [
        ParameterValue::decimal("12345678.91".parse::<Decimal>().unwrap(), 10, Some(2))
            .expect("decimal"),
        ParameterValue::datetime(dt).expect("datetime"),
        ParameterValue::interval(iv.clone(), 5).expect("interval"),
        ParameterValue::epoch_days(20_437).expect("epoch days"),
        ParameterValue::epoch_sec(epoch_sec).expect("epoch sec"),
        ParameterValue::epoch_ms(epoch_sec * 1000 + 456).expect("epoch ms"),
        ParameterValue::datetime(hm).expect("hour to second"),
    ];
    let stmt = conn
        .prepare(&format!("INSERT INTO {tbl} VALUES (?, ?, ?, ?, ?, ?, ?)"))
        .await
        .expect("prepare failed");
    conn.execute_stmt(&stmt, &values)
        .await
        .expect("insert failed");
    conn.close_statement(stmt.id())
        .await
        .expect("release failed");

    let res = conn
        .query(&format!("SELECT * FROM {tbl}"))
        .await
        .expect("select failed");
    let row = &res.rows[0];
    let text = |i| row.get_string(i).expect("get_string").expect("not NULL");
    assert_eq!(text(0), "12345678.91");
    assert_eq!(text(1), "2026-12-15 10:20:30.123");
    assert_eq!(text(2), "12345 01:02:03");
    assert_eq!(text(3), "2025-12-15");
    assert_eq!(text(4), "2026-06-15 10:20:30");
    assert_eq!(text(5), "2026-06-15 10:20:30.456");

    assert_eq!(row.get_epoch_days(3).unwrap(), Some(20_437));
    assert_eq!(row.get_epoch_sec(3).unwrap(), Some(20_437 * 86_400));
    assert_eq!(row.get_epoch_sec(4).unwrap(), Some(epoch_sec));
    assert_eq!(row.get_epoch_ms(5).unwrap(), Some(epoch_sec * 1000 + 456));
    assert_eq!(row.get_epoch_days(1).unwrap(), Some(20_802));
    // HOUR TO SECOND is completed with 1970-01-01, as in libsqli.
    assert_eq!(row.get_epoch_sec(6).unwrap(), Some(3_723));
    assert!(row.get_epoch_sec(0).is_err(), "DECIMAL is not a timestamp");

    // A value with more digits than declared is refused before anything is sent.
    assert!(ParameterValue::decimal("123.456".parse::<Decimal>().unwrap(), 5, Some(2)).is_err());
    assert!(ParameterValue::interval(iv, 4).is_err());

    conn.execute(&format!("DROP TABLE {tbl}"))
        .await
        .expect("drop table failed");
}
