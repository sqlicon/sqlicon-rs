//! Tests verifying Informix connection URI parsing in Rust according to spec and C test_sqli_uri.c

use sqlicon_rs::ConnectParams;

#[test]
fn test_uri_onsoctcp_valid_full() {
    let uri = "informix+onsoctcp://admin:secret@db-host:9088/customer_db?INFORMIXSERVER=ol_informix1&CLIENT_LOCALE=en_US.utf8&DB_LOCALE=de_DE.1252";
    let params = ConnectParams::from_uri(uri).expect("Should parse valid URI");
    assert_eq!(params.hostname, "db-host");
    assert_eq!(params.service, "9088");
    assert_eq!(params.server, "ol_informix1");
    assert_eq!(params.database.as_deref(), Some("customer_db"));
    assert_eq!(params.username, "admin");
    assert_eq!(params.password, "secret");
    assert_eq!(params.client_locale, "en_US.utf8");
    assert_eq!(params.db_locale, "de_DE.1252");
}

#[test]
fn test_uri_onsoctcp_default_db_and_url_decoding() {
    let uri = "informix+onsoctcp://user:p%40ss%3Dword@db-host:9088/?INFORMIXSERVER=srv";
    let params = ConnectParams::from_uri(uri).expect("Should parse URI with default DB");
    assert_eq!(params.hostname, "db-host");
    assert_eq!(params.service, "9088");
    assert_eq!(params.server, "srv");
    assert_eq!(params.database.as_deref(), Some("informix"));
    assert_eq!(params.username, "user");
    assert_eq!(params.password, "p@ss=word");
}

#[test]
fn test_uri_url_decoding_multibyte_utf8() {
    // %C3%A9 is the two-byte UTF-8 encoding of 'é'; byte-by-byte decoding
    // (treating each decoded byte as its own char) would mangle this.
    let uri = "informix+onsoctcp://caf%C3%A9:p%C3%A4ss@db-host:9088/?INFORMIXSERVER=srv";
    let params = ConnectParams::from_uri(uri).expect("Should parse URI with UTF-8 userinfo");
    assert_eq!(params.username, "café");
    assert_eq!(params.password, "päss");
}

#[test]
fn test_uri_invalid_cases() {
    // Missing '://'
    assert!(ConnectParams::from_uri("not-a-uri").is_err());
    // Unsupported scheme
    assert!(ConnectParams::from_uri("mysql://user:pass@host:3306/db").is_err());
    // Missing INFORMIXSERVER
    assert!(ConnectParams::from_uri("informix+onsoctcp://user:pass@host:9088/db").is_err());
    // Missing port for onsoctcp
    assert!(ConnectParams::from_uri("informix+onsoctcp://user:pass@host/db?INFORMIXSERVER=srv").is_err());
}

#[test]
fn test_uri_onipcstr_full() {
    let uri = "informix+onipcstr:///customer_db?INFORMIXSERVER=ol_informix1_str";
    let params = ConnectParams::from_uri(uri).expect("Should parse onipcstr URI");
    assert_eq!(params.server, "ol_informix1_str");
    assert_eq!(params.database.as_deref(), Some("customer_db"));
    assert!(params.service.ends_with("ol_informix1_str.str") || params.service.contains("ol_informix1_str"));
}

#[test]
fn test_uri_onipcstr_custom_socket() {
    let uri = "informix+onipcstr:///db?INFORMIXSERVER=s&SOCKET_PATH=/var/lib/informix/socket";
    let params = ConnectParams::from_uri(uri).expect("Should parse onipcstr custom socket");
    assert_eq!(params.service, "/var/lib/informix/socket");
    assert_eq!(params.server, "s");
}

#[test]
fn test_uri_onipcstr_explicit_user() {
    let uri = "informix+onipcstr://custom_user@/db?INFORMIXSERVER=srv1";
    let params = ConnectParams::from_uri(uri).expect("Should parse explicit user");
    assert_eq!(params.username, "custom_user");
    assert_eq!(params.server, "srv1");
}

#[test]
fn test_uri_onsocssl_verifies_peer_by_default() {
    // libsqli's sqli_connect_uri verifies the peer unless SSL_VERIFY_PEER disables it.
    let uri = "informix+onsocssl://admin:secret@db-host:9443/db?INFORMIXSERVER=srv";
    let params = ConnectParams::from_uri(uri).expect("Should parse onsocssl URI");
    assert!(params.ssl_enable);
    assert!(params.ssl_verify_peer);

    let empty = ConnectParams::from_uri(&format!("{uri}&SSL_VERIFY_PEER=")).unwrap();
    assert!(empty.ssl_verify_peer, "an empty value keeps the default");
}

#[test]
fn test_uri_onsocssl_verify_peer_can_be_disabled_explicitly() {
    let base = "informix+onsocssl://admin:secret@db-host:9443/db?INFORMIXSERVER=srv";
    for off in ["0", "false", "no"] {
        let params = ConnectParams::from_uri(&format!("{base}&SSL_VERIFY_PEER={off}")).unwrap();
        assert!(
            !params.ssl_verify_peer,
            "SSL_VERIFY_PEER={off} must disable verification"
        );
    }
    for on in ["1", "true", "YES"] {
        let params = ConnectParams::from_uri(&format!("{base}&SSL_VERIFY_PEER={on}")).unwrap();
        assert!(
            params.ssl_verify_peer,
            "SSL_VERIFY_PEER={on} must enable verification"
        );
    }
}

#[test]
fn test_connect_params_debug_redacts_password() {
    let uri = "informix+onsoctcp://admin:s3cret-pw@db-host:9088/db?INFORMIXSERVER=srv";
    let params = ConnectParams::from_uri(uri).unwrap();
    let debug = format!("{params:?}");
    assert!(!debug.contains("s3cret-pw"), "password leaked: {debug}");
    assert!(debug.contains("<redacted>"));
    assert!(debug.contains("admin"), "non-secret fields stay visible");
}

#[test]
fn test_uri_bracketed_ipv6_host() {
    let uri = "informix+onsoctcp://admin:pw@[::1]:9089/db?INFORMIXSERVER=srv";
    let params = ConnectParams::from_uri(uri).expect("bracketed IPv6 host must parse");
    assert_eq!(params.hostname, "::1");
    assert_eq!(params.service, "9089");
    assert_eq!(params.database.as_deref(), Some("db"));

    let uri = "informix+onsoctcp://admin:pw@[fe80::1%25eth0]:sqlexec/db?INFORMIXSERVER=srv";
    let params = ConnectParams::from_uri(uri).expect("service name after IPv6 host");
    assert_eq!(params.service, "sqlexec");
}

#[test]
fn test_uri_malformed_ipv6_host_is_rejected() {
    for uri in [
        "informix+onsoctcp://admin:pw@[::1/db?INFORMIXSERVER=srv",
        "informix+onsoctcp://admin:pw@[::1]/db?INFORMIXSERVER=srv",
        "informix+onsoctcp://admin:pw@[::1]9089/db?INFORMIXSERVER=srv",
    ] {
        assert!(ConnectParams::from_uri(uri).is_err(), "accepted {uri}");
    }
}
