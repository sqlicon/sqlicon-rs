//! SQ_IDESCRIBE must be parsed with the capabilities the server negotiated. The test
//! servers negotiate named parameters; ignoring that misread every input parameter type.

use sqlicon_rs::ColumnType;
use sqlicon_rs::{ConnectParams, Connection};

#[tokio::test]
async fn test_live_describe_parameters_reports_column_types() {
    let params = ConnectParams::new("127.0.0.1", "9089", "ol_ien")
        .database("stores_demo")
        .credentials("admin", "admin")
        .locales("en_US.utf8", "en_US.8859-1");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live describe test: cannot connect to engine ({e})");
            return;
        }
    };
    let stmt = conn
        .prepare("SELECT * FROM customer WHERE customer_num = ? AND lname = ?")
        .await
        .expect("prepare");
    let desc = conn.describe_parameters(&stmt).await.expect("describe");
    assert_eq!(desc.len(), 2);
    assert_eq!(desc.field(0).unwrap().col_type(), ColumnType::Serial);
    assert_eq!(desc.field(1).unwrap().col_type(), ColumnType::Char);

    // The connection stays in step for the next request.
    let rows = conn
        .query("SELECT FIRST 1 customer_num FROM customer")
        .await
        .expect("query after describe");
    assert_eq!(rows.rows.len(), 1);
}
