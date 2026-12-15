//! Live check of the trailing-space rule for text getters (skipped when unreachable).

use sqlicon_rs::{ConnectParams, Connection};

#[tokio::test]
async fn trailing_spaces_follow_the_connection_setting_and_only_spaces_go() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("stores_demo")
        .credentials("admin", "admin");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live trim test: cannot connect ({e})");
            return;
        }
    };
    let sql = "SELECT FIRST 1 'ab'::CHAR(6), 'x\t'::VARCHAR(10), 'y  '::VARCHAR(10) \
               FROM systables";

    assert!(conn.trim_trailing_spaces(), "libsqli default is on");
    let res = conn.query(sql).await.expect("query failed");
    let row = &res.rows[0];
    assert_eq!(row.get_str(0).unwrap(), Some("ab"));
    assert_eq!(row.get_str(1).unwrap(), Some("x\t"), "a tab is not a space");
    assert_eq!(row.get_string(2).unwrap().as_deref(), Some("y"));

    conn.set_trim_trailing_spaces(false);
    let res = conn.query(sql).await.expect("query failed");
    let row = &res.rows[0];
    assert_eq!(row.get_str(0).unwrap(), Some("ab    "));
    assert_eq!(row.get_string(2).unwrap().as_deref(), Some("y  "));
}
