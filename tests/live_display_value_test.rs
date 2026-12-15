//! Live check of Row::get_display_value (skipped when unreachable).

use sqlicon_rs::{ConnectParams, Connection};

#[tokio::test]
async fn display_values_match_the_checked_getters() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("stores_demo")
        .credentials("admin", "admin");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live display test: cannot connect ({e})");
            return;
        }
    };
    let res = conn
        .query(
            "SELECT FIRST 1 't'::BOOLEAN, 'f'::BOOLEAN, \
             DATETIME(2026-12-15 10:30:05) YEAR TO SECOND, 12.50::DECIMAL(5,2), \
             -7::INT8, 1.5::SMALLFLOAT, 'ab'::CHAR(4), CAST(NULL AS INT) \
             FROM systables",
        )
        .await
        .expect("query failed");
    let row = &res.rows[0];
    let shown: Vec<String> = (0..8)
        .map(|i| row.get_display_value(i).expect("display"))
        .collect();
    assert_eq!(
        shown,
        [
            "t",
            "f",
            "2026-12-15 10:30:05",
            "12.50",
            "-7",
            "1.5",
            "ab",
            "NULL"
        ]
    );
}
