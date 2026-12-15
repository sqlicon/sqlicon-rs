//! Live check that names and error texts from the server are decoded via DB_LOCALE
//! (skipped when unreachable).

use sqlicon_rs::{ConnectParams, Connection, Error};

#[tokio::test]
async fn column_names_and_error_texts_use_the_database_codeset() {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("sqli_log_test")
        .credentials("admin", "admin")
        .locales("de_DE.1252", "de_DE.1252");
    let mut conn = match Connection::connect(params).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Skipping live server text test: cannot connect ({e})");
            return;
        }
    };

    let res = conn
        .query("SELECT FIRST 1 tabid größe FROM systables")
        .await
        .expect("query failed");
    assert_eq!(res.columns[0].name, "größe");

    let stmt = conn
        .prepare("SELECT FIRST 1 tabid maß FROM systables")
        .await
        .expect("prepare failed");
    assert_eq!(stmt.output_columns().expect("a query")[0].name, "maß");
    conn.close_statement(stmt.id()).await.expect("close failed");

    match conn.query("SELECT * FROM tabelle_größe").await {
        Err(Error::Server {
            sqlcode, message, ..
        }) => {
            assert_eq!(sqlcode, -206);
            assert_eq!(message, "tabelle_größe");
        }
        other => panic!("expected -206, got {other:?}"),
    }
}
