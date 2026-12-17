//! The egress broker TEST DOUBLE: a small trusted-side proxy for model
//! APIs.
//!
//! PRODUCTION USE IS agentgateway (see the design doc's "The
//! inference tier" section). This hand-rolled proxy was found exploitable
//! in review cycle 4 (redirect bypass, chunked-body corruption) within
//! hours of writing it; it is retained ONLY as the loopback integration
//! test double and as the recorded reason we do not own HTTP parsing.
//! Do not deploy it.
//!
//! The dev VM holds no inference credential. It sends requests to this
//! broker (inside the appliance, reachable on the internal network);
//! the broker validates the request shape, injects the upstream
//! credential, forwards to the fixed upstream, and streams the response
//! back. The key lives only in the appliance process, read at startup
//! from a file (later: Secret Manager via the metadata token).
//!
//! Hardening rules, each tied to a review finding:
//! - redirects are disabled (an upstream 3xx is passed through, never
//!   followed: following would re-target policy-checked routes)
//! - only a minimal allowlist of client headers is forwarded
//! - requests with `Transfer-Encoding` (chunked framing) are refused
//!   before upstream contact rather than silently corrupted
//! - request line, header count, and header size are bounded; the
//!   worker count is capped (fail closed with 503, not unbounded
//!   threads); client and upstream I/O have deadlines

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Maximum concurrent connections served.
const MAX_WORKERS: usize = 16;
/// Maximum request or header line length, bytes.
const MAX_LINE: usize = 16 * 1024;
/// Maximum number of request headers.
const MAX_HEADERS: usize = 64;
/// Maximum accepted request body, bytes.
const MAX_BODY: usize = 10 * 1024 * 1024;
/// Client I/O deadline.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Client headers forwarded upstream, by lowercase name. Everything
/// else - credentials, routing, proxy, and forwarding headers - is
/// dropped: the broker decides the destination and the credential.
const FORWARDED_HEADERS: &[&str] = &["content-type", "accept", "user-agent"];

/// Configuration for the broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerArgs {
    /// Listen address, e.g. `0.0.0.0:8080`.
    pub listen: String,
    /// Fixed upstream base URL, e.g. `https://inference.example.com`.
    pub upstream: String,
    /// Path to a file containing the API key (read at startup).
    pub api_key_file: String,
}

/// What the broker does with a client request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestPolicy {
    /// Forward to the upstream path with the injected credential.
    Forward,
    /// Refuse: wrong method or path.
    Refuse,
}

/// Decide whether a (method, path) pair is forwardable.
///
/// Allowed: `POST /v1/chat/completions` and `GET /v1/models`.
/// `/v1/responses` is deliberately NOT allowed pending a capability
/// review (the roadmap disables it).
#[must_use]
pub fn request_policy(method: &str, path_with_query: &str) -> RequestPolicy {
    let path = path_with_query.split('?').next().unwrap_or_default();
    match (method, path) {
        ("POST", "/v1/chat/completions") | ("GET", "/v1/models") => RequestPolicy::Forward,
        _ => RequestPolicy::Refuse,
    }
}

/// Errors from running the broker.
#[derive(Debug)]
pub enum BrokerError {
    /// The listener could not be bound.
    Bind(std::io::Error),
    /// The API key file could not be read.
    KeyFile(std::io::Error),
}

impl std::fmt::Display for BrokerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bind(e) => write!(f, "cannot bind listener: {e}"),
            Self::KeyFile(e) => write!(f, "cannot read api key file: {e}"),
        }
    }
}

impl std::error::Error for BrokerError {}

/// Run the broker until the process is terminated.
///
/// # Errors
///
/// [`BrokerError::Bind`] if the listener cannot be bound;
/// [`BrokerError::KeyFile`] if the key file cannot be read.
pub fn serve(args: &BrokerArgs) -> Result<(), BrokerError> {
    let api_key = std::fs::read_to_string(&args.api_key_file)
        .map_err(BrokerError::KeyFile)?
        .trim()
        .to_string();

    let listener = TcpListener::bind(&args.listen).map_err(BrokerError::Bind)?;
    eprintln!("lrd broker: listening on {}", args.listen);
    serve_listener(&listener, &args.upstream, &api_key);
    Ok(())
}

/// Serve connections on an already-bound listener. Public so tests can
/// bind an ephemeral port and drive the full loop.
pub fn serve_listener(listener: &TcpListener, upstream: &str, api_key: &str) {
    // Redirects are policy: never follow a 3xx to a route or host the
    // client did not present for checking.
    let agent: ureq::Agent = ureq::config::Config::builder()
        .max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(Duration::from_mins(5)))
        .build()
        .into();
    let state = Arc::new((agent, upstream.to_string(), api_key.to_string()));
    let workers = Arc::new(AtomicUsize::new(0));

    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        if workers.load(Ordering::SeqCst) >= MAX_WORKERS {
            // Fail closed: refuse the connection rather than grow
            // without bound.
            let _ = write_response(&mut stream, 503, "Too Many Requests", "busy\n");
            continue;
        }
        workers.fetch_add(1, Ordering::SeqCst);
        let state = Arc::clone(&state);
        let workers = Arc::clone(&workers);
        let workers_for_thread = Arc::clone(&workers);
        let spawned = std::thread::Builder::new().spawn(move || {
            let (agent, upstream, key) = (&state.0, &state.1, &state.2);
            if let Err(e) = handle(&stream, agent, upstream, key) {
                eprintln!("lrd broker: request error: {e}");
            }
            workers_for_thread.fetch_sub(1, Ordering::SeqCst);
        });
        if spawned.is_err() {
            workers.fetch_sub(1, Ordering::SeqCst);
            // The stream moved into the failed spawn and is gone; the
            // client sees a closed connection, which fails closed.
            eprintln!("lrd broker: worker spawn failed; connection dropped");
        }
    }
}

/// Read one line with a hard size bound.
fn read_bounded_line<R: BufRead>(reader: &mut R, out: &mut String) -> std::io::Result<usize> {
    let mut limited = reader.take(MAX_LINE.saturating_add(1) as u64);
    limited.read_line(out)
}

#[allow(clippy::too_many_lines, reason = "one request lifecycle, linear flow")]
fn handle(
    client: &TcpStream,
    agent: &ureq::Agent,
    upstream: &str,
    key: &str,
) -> std::io::Result<()> {
    client.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    client.set_write_timeout(Some(CLIENT_TIMEOUT))?;

    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    let n = read_bounded_line(&mut reader, &mut request_line)?;
    if n == 0 || request_line.len() > MAX_LINE {
        let mut client = reader.into_inner();
        return write_response(&mut client, 400, "Bad Request", "malformed request\n");
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();

    if request_policy(&method, target.as_str()) == RequestPolicy::Refuse {
        // Refuse before reading anything else; nothing reaches the
        // trusted side's resolver for refused routes.
        let mut client = reader.into_inner();
        return write_response(&mut client, 403, "Forbidden", "refused by policy\n");
    }

    // Read headers; capture content-length, drop everything not on the
    // forwarding allowlist.
    let mut content_length: Option<usize> = None;
    let mut forwarded: Vec<(String, String)> = Vec::new();
    let mut header_count = 0usize;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        let n = read_bounded_line(&mut reader, &mut line)?;
        if n == 0 || line.len() > MAX_LINE {
            let mut client = reader.into_inner();
            return write_response(&mut client, 400, "Bad Request", "malformed headers\n");
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            let mut client = reader.into_inner();
            return write_response(&mut client, 400, "Bad Request", "too many headers\n");
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            match value.parse::<usize>() {
                Ok(len) if content_length.is_none() => content_length = Some(len),
                _ => {
                    // Duplicate or unparsable framing: ambiguous, refuse.
                    let mut client = reader.into_inner();
                    return write_response(&mut client, 400, "Bad Request", "bad framing\n");
                }
            }
        }
        if name == "transfer-encoding" {
            // We do not decode chunked requests; refusing is fail-closed
            // (forwarding the framing would corrupt the body).
            chunked = true;
        }
        if FORWARDED_HEADERS.contains(&name.as_str()) {
            forwarded.push((name, value.to_string()));
        }
    }

    let content_length = content_length.unwrap_or(0);
    if chunked {
        let mut client = reader.into_inner();
        return write_response(
            &mut client,
            411,
            "Length Required",
            "chunked bodies not supported\n",
        );
    }
    if content_length > MAX_BODY {
        let mut client = reader.into_inner();
        return write_response(&mut client, 413, "Payload Too Large", "body too large\n");
    }

    // The body must come from the SAME buffered reader: the request
    // line/headers may have buffered it already, and a fresh reader on
    // a cloned socket would block on nothing (found live: 30s hang).
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body)?;
    let mut client = reader.into_inner();

    let path = target.split('?').next().unwrap_or_default();
    let url = format!("{upstream}{path}");
    let auth = format!("Bearer {key}");

    let result = if method == "GET" {
        let mut request = agent.get(&url);
        for (name, value) in &forwarded {
            request = request.header(name, value);
        }
        request.header("Authorization", &auth).call()
    } else {
        let mut request = agent.post(&url);
        for (name, value) in &forwarded {
            request = request.header(name, value);
        }
        request.header("Authorization", &auth).send(&body)
    };

    match result {
        Ok(response) => {
            let status = response.status().as_u16();
            write!(client, "HTTP/1.1 {status} OK\r\n")?;
            for (name, value) in response.headers() {
                let n = name.as_str().to_ascii_lowercase();
                if matches!(
                    n.as_str(),
                    "transfer-encoding"
                        | "connection"
                        | "content-length"
                        | "keep-alive"
                        | "upgrade"
                        | "te"
                        | "proxy-authenticate"
                        | "proxy-authorization"
                        | "trailer"
                ) {
                    continue;
                }
                write!(
                    client,
                    "{}: {}\r\n",
                    name.as_str(),
                    value.to_str().unwrap_or("")
                )?;
            }
            write!(client, "Connection: close\r\n\r\n")?;
            let mut body = response.into_body().into_reader();
            std::io::copy(&mut body, &mut client)?;
            let _ = client.flush();
            Ok(())
        }
        Err(ureq::Error::StatusCode(code)) => {
            write_response(&mut client, code, "Upstream Error", "upstream refused\n")
        }
        Err(_) => write_response(&mut client, 502, "Bad Gateway", "upstream unreachable\n"),
    }
}

fn write_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}
