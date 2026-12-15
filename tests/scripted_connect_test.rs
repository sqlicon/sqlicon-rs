//! Connect and PAM scenarios from libsqli's `test/test_integration.c`, run against
//! [`support::ScriptedServer`] instead of a real server.

#[cfg(test)]
mod support;

use sqlicon_rs::{Connection, Error};
use std::time::Duration;
use support::{Protocols, SL_CONACC, SL_CONREJ, SL_REDIRECT, ScriptedServer, op};

#[tokio::test]
async fn connect_succeeds_through_a_replayed_handshake() {
    let server = ScriptedServer::bind().await;
    let params = server.params();
    let script = async {
        let mut peer = server.accept().await;
        peer.handshake(Protocols::default(), true).await;
        peer
    };
    let (conn, _peer) = tokio::join!(Connection::connect(params), script);
    let conn = conn.expect("connect");
    assert!(conn.is_alive());
}

#[tokio::test]
async fn fragmented_conacc_is_reassembled() {
    let server = ScriptedServer::bind().await;
    let params = server.params();
    let script = async {
        let mut peer = server.accept().await;
        peer.read_sl_packet().await;
        let conacc = support::sl_packet(SL_CONACC, &support::hex(support::CAPTURED_CONACC));
        peer.send_fragmented(&conacc, 11).await; // SL header + 5 body bytes first
        let request = peer.read_group().await;
        assert_eq!(support::command(&request), op::PROTOCOLS);
        peer.send(&Protocols::default().reply()).await;
        peer.accept_info().await;
        peer.read_group().await; // DBOPEN
        peer.send(&[support::done(0), support::eot()].concat())
            .await;
        peer
    };
    let (conn, _peer) = tokio::join!(Connection::connect(params), script);
    conn.expect("connect");
}

#[tokio::test]
async fn conrej_with_svc_error_is_the_servers_error() {
    let server = ScriptedServer::bind().await;
    let params = server.params();
    let script = async {
        let mut peer = server.accept().await;
        peer.read_sl_packet().await;
        let conrej = support::sl_packet(SL_CONREJ, &support::conrej_body(-951));
        peer.send_fragmented(&conrej, 9).await;
        peer
    };
    let (conn, _peer) = tokio::join!(Connection::connect(params), script);
    let err = conn.err().expect("CONREJ must fail the connect");
    assert!(
        matches!(&err, Error::Server { sqlcode: -951, .. }),
        "{err:?}"
    );
}

#[tokio::test]
async fn conrej_without_a_reason_is_still_a_rejection() {
    let server = ScriptedServer::bind().await;
    let params = server.params();
    let script = async {
        let mut peer = server.accept().await;
        peer.read_sl_packet().await;
        peer.send(&support::sl_packet(SL_CONREJ, &support::conrej_body(0)))
            .await;
        // The client must not go on to SQ_PROTOCOLS: it closes without another byte.
        assert!(peer.read_to_end().await.is_empty());
    };
    let (conn, ()) = tokio::join!(Connection::connect(params), script);
    let err = conn.err().expect("CONREJ must fail the connect");
    assert!(
        matches!(&err, Error::Authentication(m) if m.contains("CONREJ")),
        "{err:?}"
    );
}

#[tokio::test]
async fn redirect_is_a_protocol_error() {
    let server = ScriptedServer::bind().await;
    let params = server.params();
    let script = async {
        let mut peer = server.accept().await;
        peer.read_sl_packet().await;
        peer.send(&support::sl_packet(SL_REDIRECT, &[0, 127])).await;
        peer
    };
    let (conn, _peer) = tokio::join!(Connection::connect(params), script);
    let err = conn.err().expect("redirect must fail");
    assert!(
        matches!(&err, Error::Protocol(m) if m.contains("redirect")),
        "{err:?}"
    );
}

#[tokio::test]
async fn connect_to_a_closed_port_is_an_io_error() {
    let port = {
        let server = ScriptedServer::bind().await;
        server.port
    };
    let mut params = sqlicon_rs::ConnectParams::new("127.0.0.1", port.to_string(), "ol_test")
        .credentials("test", "test");
    params.io_timeout = Some(Duration::from_secs(5));
    let err = Connection::connect(params).await.err().expect("must fail");
    assert!(matches!(err, Error::Io(_)), "{err:?}");
}

#[tokio::test]
async fn oversized_credentials_are_rejected_before_connecting() {
    let server = ScriptedServer::bind().await;
    let long = "x".repeat(256);
    let cases = [
        server.params().credentials(&long, "test"),
        server.params().credentials("test", &long),
        server.params().database(&long),
        server.params().locales(&long, "en_US.819"),
        {
            let mut p = server.params();
            p.server = long.clone();
            p
        },
    ];
    for params in cases {
        let err = Connection::connect(params).await.err().expect("must fail");
        assert!(
            matches!(&err, Error::InvalidArgument(m) if m.contains("255-byte")),
            "{err:?}"
        );
    }
    let mut params = server.params();
    params.service = "9".repeat(64);
    let err = Connection::connect(params).await.err().expect("must fail");
    assert!(
        matches!(&err, Error::InvalidArgument(m) if m.contains("63-byte")),
        "{err:?}"
    );
    // None of these opened a socket.
    assert!(!server.connects_within(Duration::from_millis(100)).await);
}

/// libsqli's PAM test: an informational challenge (no reply), then a password challenge
/// answered with the whole password, then SQ_EXIT. The password response is checked byte for byte against
/// the Informix client's `_sqpamverify`: SQ_RESPONSE, the password length (no NUL counted
/// or sent), the password, a pad byte for an odd length, SQ_EOT.
#[tokio::test]
async fn pam_dialog_sends_the_whole_password_and_reports_exit() {
    for len in [255, 254] {
        let server = ScriptedServer::bind().await;
        let password = "p".repeat(len);
        let params = server.params().credentials("test", &password);
        let script = async {
            let mut peer = server.accept().await;
            peer.read_sl_packet().await;
            peer.send(&support::sl_packet(
                SL_CONACC,
                &support::hex(support::CAPTURED_CONACC),
            ))
            .await;
            peer.read_group().await; // SQ_PROTOCOLS
            let pam = Protocols {
                pam: true,
                ..Protocols::default()
            };
            peer.send(&pam.reply()).await;
            let ack = [op::ACK.to_be_bytes(), op::EOT.to_be_bytes()].concat();
            assert_eq!(peer.read_exact(4).await, ack, "PAM start");
            // SQ_CHALLENGE as _sqpamverify reads it: style, prompt length, prompt (padded
            // to an even size), SQ_EOT. An informational message (style 4) gets no reply.
            peer.send(&[0, 129, 0, 4, 0, 5, b'H', b'e', b'l', b'l', b'o', 0, 0, 12])
                .await;
            // Password prompt (style 1); its first bytes used to be misread as the length.
            let mut challenge = vec![0, 129, 0, 1, 0, 10];
            challenge.extend_from_slice(b"Password: ");
            challenge.extend_from_slice(&[0, 12]);
            peer.send(&challenge).await;
            let mut expected = op::RESPONSE.to_be_bytes().to_vec();
            expected.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            expected.extend_from_slice(password.as_bytes());
            if len % 2 != 0 {
                expected.push(0);
            }
            expected.extend_from_slice(&[0, 12]);
            let response = peer.read_group().await;
            assert_eq!(response, expected, "password response, length {len}");
            peer.send(&op::EXIT.to_be_bytes()).await;
            peer
        };
        let (conn, _peer) = tokio::join!(Connection::connect(params), script);
        let err = conn.err().expect("SQ_EXIT must fail the login");
        assert!(matches!(err, Error::Authentication(_)), "{err:?}");
    }
}
