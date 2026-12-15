//! Live checks of the generated key reported for SERIAL, SERIAL8 and BIGSERIAL inserts
//! (skipped when the server is unreachable).

use sqlicon_rs::{ConnectParams, Connection};
use std::time::Duration;

async fn connect() -> Option<Connection> {
    let host = std::env::var("INFORMIX_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let params = ConnectParams::new(&host, "9089", "ol_iep")
        .database("stores_demo")
        .credentials("admin", "admin");
    match Connection::connect(params).await {
        Ok(c) => Some(c),
        Err(e) => {
            eprintln!("Skipping generated serial test: cannot connect ({e})");
            None
        }
    }
}

/// SQ_INSERTDONE carries SERIAL8 and BIGSERIAL; values above 16 bits used to desync the
/// reply and hang the insert.
#[tokio::test]
async fn generated_keys_of_every_serial_type_are_reported() {
    let Some(mut conn) = connect().await else {
        return;
    };
    for (serial_type, explicit) in [
        ("SERIAL", 70_000),
        ("SERIAL8", 70_000),
        ("BIGSERIAL", 70_000),
    ] {
        let table = format!("t_gen_{}", serial_type.to_lowercase());
        conn.execute(&format!(
            "CREATE TEMP TABLE {table} (id {serial_type}, v INT) WITH NO LOG"
        ))
        .await
        .unwrap();
        for (value, expected) in [(0, 1), (explicit, explicit), (0, explicit + 1)] {
            let sql = format!("INSERT INTO {table} VALUES ({value}, 0)");
            let insert = conn.execute(&sql);
            let result = tokio::time::timeout(Duration::from_secs(10), insert)
                .await
                .unwrap_or_else(|_| panic!("{serial_type} insert of {value} hung"))
                .unwrap();
            assert_eq!(
                result.generated_serial,
                Some(expected),
                "{serial_type} insert of {value}"
            );
        }
        // The connection stayed in step.
        let rows = conn
            .query(&format!("SELECT COUNT(*) FROM {table}"))
            .await
            .unwrap();
        assert_eq!(rows.rows[0].get_i64(0).unwrap(), Some(3));
        conn.execute(&format!("DROP TABLE {table}")).await.unwrap();
    }
}
