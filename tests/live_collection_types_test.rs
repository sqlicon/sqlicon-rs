//! Live check of SET/MULTISET/LIST/ROW columns and the columns after them (skipped when
//! unreachable).

use sqlicon_rs::{ColumnType, ConnectParams, Connection};

#[tokio::test]
async fn collection_and_row_values_read_as_text_without_shifting_later_columns() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("stores_demo")
        .credentials("admin", "admin");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live collection test: cannot connect ({e})");
            return;
        }
    };
    let cases = [
        ("SET{1,2}", ColumnType::Set, "SET{"),
        ("MULTISET{3}", ColumnType::MultiSet, "MULTISET{"),
        ("LIST{'a','b'}", ColumnType::List, "LIST{'a','b'}"),
        ("ROW(1,'x')", ColumnType::Row, "ROW("),
    ];
    for (expr, col_type, prefix) in cases {
        let res = conn
            .query(&format!(
                "SELECT FIRST 1 {expr}, 42, 'after' FROM systables"
            ))
            .await
            .unwrap_or_else(|e| panic!("{expr}: {e}"));
        assert_eq!(res.columns[0].col_type, col_type, "{expr}");
        let row = &res.rows[0];
        let text = row.get_string(0).unwrap().unwrap();
        assert!(text.starts_with(prefix), "{expr}: {text}");
        assert_eq!(row.get_i64(1).unwrap(), Some(42), "{expr}: column after it");
        assert_eq!(row.get_str(2).unwrap(), Some("after"), "{expr}");
    }

    let res = conn
        .query("SELECT FIRST 1 CAST(NULL AS SET(INT NOT NULL)), 42 FROM systables")
        .await
        .expect("NULL set");
    assert!(res.rows[0].is_null(0));
    assert_eq!(res.rows[0].get_i64(1).unwrap(), Some(42));
}
