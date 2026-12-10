//! `X-Forwarded-For` at the edge's forward path: a client's value is never passed to the origin
//! unless the client is a configured trusted proxy, and the peer address is always appended.
//!
//! RED before the fix: the loop copied every non-hop-by-hop header, so an origin behind the
//! static/dialkey route received the client's own `X-Forwarded-For` verbatim (a spoofable
//! client IP for rate limits, ACLs and audit logs).

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: deterministic assertions"
)]

use std::sync::{Arc, Mutex};

use edge_lb::edge_state::EdgeState;
use edge_lb::proxy::TrustedProxies;
use edge_lb::{BackendSpec, EdgeLb, EdgeOptions};
use servelet_core::{HeaderValue, Method, Request, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A recording upstream: keeps the head of every request it receives, answers 200 with no body.
async fn recording_upstream() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let Ok(n) = sock.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).to_string());
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
                let _ = sock.flush().await;
            });
        }
    });
    (port, seen)
}

async fn edge_for(port: u16, trusted: TrustedProxies) -> Arc<EdgeLb> {
    EdgeLb::build_with_options(
        vec![(
            "static.test".to_string(),
            BackendSpec::Static {
                host: "127.0.0.1".into(),
                port,
            },
        )],
        EdgeState::ephemeral(),
        EdgeOptions {
            trusted_proxies: trusted,
        },
    )
    .await
}

/// One request through `edge` from `peer`, carrying `xff` when given; returns the head the
/// upstream saw.
async fn forwarded_head(
    edge: Arc<EdgeLb>,
    seen: Arc<Mutex<Vec<String>>>,
    peer: &str,
    xff: Option<&str>,
) -> String {
    let mut req = Request::new(Method::GET, "http://static.test/x".parse().unwrap())
        .with_peer_addr(peer.parse().unwrap());
    req.headers_mut()
        .insert("host", HeaderValue::from_static("static.test"));
    if let Some(xff) = xff {
        req.headers_mut()
            .insert("x-forwarded-for", xff.parse::<HeaderValue>().unwrap());
        req.headers_mut()
            .insert("x-real-ip", xff.parse::<HeaderValue>().unwrap());
    }
    let resp = edge.handle(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let heads = seen.lock().unwrap();
    heads.last().expect("the upstream saw a request").clone()
}

fn header_line<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .find(|line| {
            line.split_once(':')
                .is_some_and(|(n, _)| n.eq_ignore_ascii_case(name))
        })
        .and_then(|line| line.split_once(':').map(|(_, v)| v.trim()))
}

#[tokio::test]
async fn an_untrusted_peer_cannot_choose_its_forwarded_for() {
    let (port, seen) = recording_upstream().await;
    let edge = edge_for(port, TrustedProxies::default()).await;
    let head = forwarded_head(edge, seen, "203.0.113.7:4444", Some("1.2.3.4")).await;
    assert_eq!(
        header_line(&head, "x-forwarded-for"),
        Some("203.0.113.7"),
        "the client's value must not survive: {head}"
    );
    assert_eq!(
        header_line(&head, "x-real-ip"),
        None,
        "x-real-ip is edge-owned and must not be passed through: {head}"
    );
}

#[tokio::test]
async fn a_trusted_proxy_extends_the_chain() {
    let (port, seen) = recording_upstream().await;
    let trusted = TrustedProxies::parse("203.0.113.0/24").unwrap();
    let edge = edge_for(port, trusted).await;
    let head = forwarded_head(edge, seen, "203.0.113.7:4444", Some("1.2.3.4")).await;
    assert_eq!(
        header_line(&head, "x-forwarded-for"),
        Some("1.2.3.4, 203.0.113.7"),
        "{head}"
    );
}

#[tokio::test]
async fn a_trusted_proxy_without_a_chain_still_gets_the_peer() {
    let (port, seen) = recording_upstream().await;
    let trusted = TrustedProxies::parse("203.0.113.0/24").unwrap();
    let edge = edge_for(port, trusted).await;
    let head = forwarded_head(edge, seen, "203.0.113.7:4444", None).await;
    assert_eq!(header_line(&head, "x-forwarded-for"), Some("203.0.113.7"));
}

#[tokio::test]
async fn the_host_header_still_reaches_the_origin() {
    let (port, seen) = recording_upstream().await;
    let edge = edge_for(port, TrustedProxies::default()).await;
    let head = forwarded_head(edge, seen, "203.0.113.7:4444", None).await;
    assert_eq!(
        header_line(&head, "host"),
        Some("static.test"),
        "virtual hosts on the origin depend on it: {head}"
    );
}
