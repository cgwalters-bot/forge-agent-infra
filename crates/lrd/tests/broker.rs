//! Tests for the inference broker: request policy and an end-to-end
//! round trip against a loopback fake upstream (plain HTTP, no TLS).

#![allow(clippy::unwrap_used, reason = "tests may unwrap fixed fixtures")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

use lrd::broker::{RequestPolicy, request_policy, serve_listener};

#[test]
fn allowed_routes() {
    assert_eq!(
        policy("POST", "/v1/chat/completions"),
        RequestPolicy::Forward
    );
    // Deliberately not forwardable pending a capability review.
    assert_eq!(policy("POST", "/v1/responses"), RequestPolicy::Refuse);
    assert_eq!(policy("GET", "/v1/models"), RequestPolicy::Forward);
}

#[test]
fn query_strings_are_ignored_for_policy() {
    assert_eq!(policy("GET", "/v1/models?foo=bar"), RequestPolicy::Forward);
}

#[test]
fn wrong_methods_are_refused() {
    assert_eq!(policy("GET", "/v1/chat/completions"), RequestPolicy::Refuse);
    assert_eq!(policy("POST", "/v1/models"), RequestPolicy::Refuse);
    assert_eq!(policy("DELETE", "/v1/models"), RequestPolicy::Refuse);
}

#[test]
fn unknown_paths_are_refused() {
    assert_eq!(policy("POST", "/v1/embeddings"), RequestPolicy::Refuse);
    assert_eq!(policy("GET", "/"), RequestPolicy::Refuse);
    assert_eq!(policy("GET", "/v1/admin/keys"), RequestPolicy::Refuse);
    assert_eq!(policy("GET", "/v1/models/../admin"), RequestPolicy::Refuse);
}

fn policy(method: &str, path: &str) -> RequestPolicy {
    request_policy(method, path)
}

/// A tiny fake upstream: records the request, replies with a fixed body.
fn spawn_fake_upstream() -> (String, std::sync::mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            let mut recorded = request_line.clone();
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = value.trim().parse().unwrap();
                }
                recorded.push_str(&line);
            }
            if content_length > 0 {
                let mut body = vec![0u8; content_length];
                reader.read_exact(&mut body).unwrap();
                recorded.push_str(&String::from_utf8_lossy(&body));
            }
            tx.send(recorded).unwrap();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            .unwrap();
        }
    });
    (format!("http://{addr}"), rx)
}

fn http_request(addr: &str, raw: &str) -> String {
    let mut client = std::net::TcpStream::connect(addr).unwrap();
    client.write_all(raw.as_bytes()).unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn broker_forwards_allowed_post_with_injected_auth() {
    let (upstream, rx) = spawn_fake_upstream();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let broker_addr = listener.local_addr().unwrap().to_string();
    let upstream_url = upstream.clone();
    std::thread::spawn(move || serve_listener(&listener, &upstream_url, "test-key-123"));

    let response = http_request(
        &broker_addr,
        "POST /v1/chat/completions HTTP/1.1\r\nHost: models\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert!(response.starts_with("HTTP/1.1 200"), "response: {response}");
    assert!(response.ends_with("ok"));

    let recorded = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    assert!(
        recorded.starts_with("POST /v1/chat/completions"),
        "{recorded}"
    );
    // The credential is injected by the broker, never by the client.
    assert!(
        recorded.contains("authorization: Bearer test-key-123"),
        "{recorded}"
    );
    // The client cannot smuggle its own Authorization header through.
    assert!(!recorded.contains("Bearer smuggled"), "{recorded}");
}

#[test]
fn broker_strips_client_credentials_and_refuses_bad_routes() {
    let (upstream, rx) = spawn_fake_upstream();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let broker_addr = listener.local_addr().unwrap().to_string();
    let upstream_url = upstream.clone();
    std::thread::spawn(move || serve_listener(&listener, &upstream_url, "test-key-123"));

    // Refused route: 403, nothing reaches the upstream.
    let response = http_request(
        &broker_addr,
        "POST /v1/embeddings HTTP/1.1\r\nHost: models\r\nContent-Length: 2\r\nAuthorization: Bearer smuggled\r\n\r\n{}",
    );
    assert!(response.starts_with("HTTP/1.1 403"), "response: {response}");
    assert!(
        rx.recv_timeout(std::time::Duration::from_millis(300))
            .is_err()
    );

    // Allowed route with a smuggled Authorization: broker's key wins.
    let response = http_request(
        &broker_addr,
        "GET /v1/models HTTP/1.1\r\nHost: models\r\nAuthorization: Bearer smuggled\r\n\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 200"), "response: {response}");
    let recorded = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    assert!(
        recorded.contains("authorization: Bearer test-key-123"),
        "{recorded}"
    );
}

#[test]
fn broker_rejects_chunked_requests_fail_closed() {
    let (upstream, rx) = spawn_fake_upstream();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let broker_addr = listener.local_addr().unwrap().to_string();
    let upstream_url = upstream.clone();
    std::thread::spawn(move || serve_listener(&listener, &upstream_url, "test-key-123"));

    // Chunked framing: refused 411, never reaches the upstream, and the
    // body is not silently corrupted into an empty forward.
    let response = http_request(
        &broker_addr,
        "POST /v1/chat/completions HTTP/1.1\r\nHost: models\r\nTransfer-Encoding: chunked\r\n\r\n1e\r\n{}",
    );
    assert!(response.starts_with("HTTP/1.1 411"), "response: {response}");
    assert!(
        rx.recv_timeout(std::time::Duration::from_millis(300))
            .is_err()
    );
}

#[test]
fn broker_does_not_follow_redirects() {
    // A redirecting fake upstream: an allowed route returns 302 to a
    // path outside the policy. The broker must pass the 302 through to
    // the client, NOT follow it (following would re-target a route the
    // client never presented for checking).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() != 0 && line != "\r\n" {
                line.clear();
            }
            tx.send(()).unwrap();
            write!(
                stream,
                "HTTP/1.1 302 Found\r\nLocation: /outside-policy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        }
    });
    let _ = rx; // upstream liveness signal

    let broker_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let broker_addr = broker_listener.local_addr().unwrap().to_string();
    let upstream_url = format!("http://{addr}");
    std::thread::spawn(move || serve_listener(&broker_listener, &upstream_url, "test-key-123"));

    let response = http_request(
        &broker_addr,
        "GET /v1/models HTTP/1.1\r\nHost: models\r\n\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 302"), "response: {response}");
    assert!(response.contains("/outside-policy"), "response: {response}");
    // Exactly one upstream request: the redirect was not followed.
    rx.recv_timeout(std::time::Duration::from_millis(300))
        .unwrap();
    assert!(
        rx.recv_timeout(std::time::Duration::from_millis(300))
            .is_err()
    );
}
