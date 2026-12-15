//! Live check of the text accessors on non-character columns (skipped when unreachable).

use sqlicon_rs::{ConnectParams, Connection, Error};

#[tokio::test]
async fn text_accessors_format_or_reject_non_character_columns() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("sysmaster")
        .credentials("admin", "admin");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live string accessor test: cannot connect ({e})");
            return;
        }
    };
    let res = conn
        .query(
            "SELECT FIRST 1 name, partnum, flags, \
             MDY(12, 15, 2026), DATETIME(2026-12-15 10:30:05) YEAR TO SECOND, \
             INTERVAL(5 04:03:02) DAY TO SECOND, 12.50::DECIMAL(5,2), \
             CAST(NULL AS INTEGER) \
             FROM sysdatabases WHERE name = 'sysmaster'",
        )
        .await
        .expect("query failed");
    let row = &res.rows[0];

    assert_eq!(row.get_str(0).unwrap(), Some("sysmaster"));
    assert_eq!(row.get_string(0).unwrap().as_deref(), Some("sysmaster"));

    // INTEGER and SMALLINT wire bytes are not text.
    for col in [1, 2, 7] {
        assert!(
            matches!(row.get_str(col), Err(Error::TypeMismatch { .. })),
            "get_str({col}) = {:?}",
            row.get_str(col)
        );
        assert!(
            matches!(row.get_string(col), Err(Error::TypeMismatch { .. })),
            "get_string({col}) = {:?}",
            row.get_string(col)
        );
    }
    assert!(row.get_i64(1).unwrap().is_some());

    assert_eq!(row.get_string(3).unwrap().as_deref(), Some("2026-12-15"));
    assert_eq!(
        row.get_string(4).unwrap().as_deref(),
        Some("2026-12-15 10:30:05")
    );
    let interval = row.get_string(5).unwrap().unwrap();
    assert!(interval.contains("5 04:03:02"), "interval {interval}");
    assert_eq!(row.get_string(6).unwrap().as_deref(), Some("12.50"));
    assert!(matches!(row.get_str(3), Err(Error::TypeMismatch { .. })));
}
