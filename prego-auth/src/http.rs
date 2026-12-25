//! A small blocking HTTP client over `ureq` with `rustls`.

use std::fs::File;
use std::io::Read;
use std::time::Duration;

use ureq::tls::{parse_pem, Certificate, PemItem, RootCerts, TlsConfig};

/// Timeout for the whole of one control request (token exchange, lookups, reads of small JSON). The registry
/// can wait up to about 14.5 s for a busy database before it answers `503` (registry 1.44.1), so this is that
/// wait, plus time for a slow network and TLS, with a margin.
pub const TIMEOUT: Duration = Duration::from_secs(30);
/// Timeout to open a connection (TCP and TLS), for every client.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Times a `GET` or `HEAD` is sent again after `503` with `Retry-After` (a busy database). With the server's
/// own wait of about 14.5 s and `Retry-After: 10`, three tries cover a stall of about 60 s.
pub const BUSY_RETRIES: usize = 2;
/// The longest `Retry-After` wait for a `503` before a new try.
pub const MAX_BUSY_WAIT: Duration = Duration::from_secs(30);
/// Largest CA bundle that the client reads.
const MAX_CA_FILE: u64 = 1024 * 1024;
/// Largest response body that the client reads.
const MAX_BODY: u64 = 64 * 1024;
/// Timeout for one socket read or write of a transfer client ([`Http::for_transfers`]).
pub const TRANSFER_IO_TIMEOUT: Duration = Duration::from_secs(120);

/// The read timeout of the request that closes an upload of `size` bytes: max(120 s, 60 s + 40 s per GiB).
///
/// The server reads the whole upload back and checks its sha256 before it answers (about 27 s of wall time per
/// GiB), so a 5 GiB close can answer after more than [`TRANSFER_IO_TIMEOUT`]. The server counts a close as dead
/// after the same time.
pub fn close_read_timeout(size: u64) -> Duration {
    const GIB: u128 = 1 << 30;
    let extra_ms = (u128::from(size) * 40_000).div_ceil(GIB);
    let ms = u64::try_from(extra_ms)
        .unwrap_or(u64::MAX)
        .saturating_add(60_000);
    Duration::from_millis(ms).max(TRANSFER_IO_TIMEOUT)
}

/// A request body for [`Http::send`].
pub enum Body<'a> {
    /// No body.
    Empty,
    /// Bytes in memory.
    Bytes(&'a [u8]),
    /// `len` bytes from a reader. They are streamed, not read into memory. `Content-Length` is `len`.
    Reader(&'a mut dyn Read, u64),
}

/// A status, the response headers and the body (at most 64 KiB, as text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullResponse {
    /// HTTP status code.
    pub status: u16,
    /// Headers with lowercase names, in order.
    pub headers: Vec<(String, String)>,
    /// Response body as text.
    pub body: String,
}

impl FullResponse {
    /// Returns the first header with this name (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A status and body. Non-2xx statuses are not errors at this level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// Response body as text.
    pub body: String,
    /// The `Retry-After` header in seconds, if it is a number.
    pub retry_after: Option<u64>,
}

/// Blocking HTTP client. It never follows redirects, so a token never goes to another host.
///
/// A `GET` or `HEAD` that gets `503` with a numeric `Retry-After` is sent again after that wait (at most
/// [`MAX_BUSY_WAIT`], plus up to 500 ms of jitter), at most [`BUSY_RETRIES`] times. Other methods are never
/// sent again here: a `PUT`, `POST`, `PATCH` or `DELETE` can be half done.
#[derive(Debug, Clone)]
pub struct Http {
    agent: ureq::Agent,
    sleep: fn(Duration),
}

/// True if `res` is a `503` with a numeric `Retry-After` to a `GET` or `HEAD`. [`Http`] has then already
/// waited and sent the request again [`BUSY_RETRIES`] times, so a caller with its own retry loop must not
/// send it again.
pub fn busy_retried(method: &str, res: &FullResponse) -> bool {
    matches!(method, "GET" | "HEAD") && busy_wait(res).is_some()
}

/// The wait that a `503` asks for in `Retry-After` (at most [`MAX_BUSY_WAIT`]), or `None` for another status
/// or no numeric `Retry-After`.
pub fn busy_wait(res: &FullResponse) -> Option<Duration> {
    if res.status != 503 {
        return None;
    }
    let secs: u64 = res.header("retry-after")?.trim().parse().ok()?;
    Some(Duration::from_secs(secs).min(MAX_BUSY_WAIT))
}

/// 0 to 499 ms from the clock, so that parallel jobs do not retry at the same moment.
pub(crate) fn jitter() -> Duration {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    Duration::from_millis(u64::from(nanos % 500))
}

/// The host of `url`, for messages.
fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?']).next().unwrap_or(rest)
}

impl Http {
    /// Makes a client with a [`TIMEOUT`] of 30 s per request and the given `User-Agent`. It trusts the Mozilla root set.
    pub fn new(user_agent: &str) -> Self {
        Self::build(user_agent, TlsConfig::default())
    }

    /// Like [`Http::new`], and also trusts the CA certificates in the PEM file `ca_file`, if given.
    ///
    /// The extra roots are added to the Mozilla root set; they do not replace it. TLS certificate
    /// checks are always on. There is no way to turn them off.
    pub fn with_ca_file(user_agent: &str, ca_file: Option<&str>) -> Result<Self, String> {
        let Some(path) = ca_file else {
            return Ok(Self::new(user_agent));
        };
        let mut roots: Vec<Certificate<'static>> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|c| Certificate::from_der(c.as_ref()))
            .collect();
        roots.extend(load_pem_bundle(path)?);
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(&roots))
            .build();
        Ok(Self::build(user_agent, tls))
    }

    /// Like [`Http::with_ca_file`], for large uploads: no limit on the total time of a request,
    /// [`CONNECT_TIMEOUT`] to connect, and [`TRANSFER_IO_TIMEOUT`] for each socket read or write.
    pub fn for_transfers(user_agent: &str, ca_file: Option<&str>) -> Result<Self, String> {
        let base = Self::with_ca_file(user_agent, ca_file)?;
        let tls = base.agent.config().tls_config().clone();
        let agent = ureq::Agent::config_builder()
            .timeout_global(None)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_per_read(Some(TRANSFER_IO_TIMEOUT))
            .timeout_per_write(Some(TRANSFER_IO_TIMEOUT))
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .user_agent(user_agent)
            .tls_config(tls)
            .build()
            .new_agent();
        Ok(Http {
            agent,
            sleep: base.sleep,
        })
    }

    /// Replaces the wait before a new try after `503`. For tests.
    pub fn with_sleep(mut self, sleep: fn(Duration)) -> Self {
        self.sleep = sleep;
        self
    }

    fn build(user_agent: &str, tls: TlsConfig) -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .user_agent(user_agent)
            .tls_config(tls)
            .build()
            .new_agent();
        Http {
            agent,
            sleep: std::thread::sleep,
        }
    }

    /// Runs `send` again after a `503` with `Retry-After` to a `GET` or `HEAD`, at most [`BUSY_RETRIES`]
    /// times. It tells the person on stderr that it waits.
    fn busy_loop<T>(
        &self,
        method: &str,
        url: &str,
        mut send: impl FnMut() -> Result<T, String>,
        res_of: impl Fn(&T) -> &FullResponse,
    ) -> Result<T, String> {
        let mut tries = 0;
        loop {
            let out = send()?;
            let wait = match busy_wait(res_of(&out)) {
                Some(w) if matches!(method, "GET" | "HEAD") && tries < BUSY_RETRIES => w,
                _ => return Ok(out),
            };
            tries += 1;
            eprintln!(
                "prego: {} is busy (HTTP 503); trying again in {} s ({tries} of {BUSY_RETRIES})",
                host_of(url),
                wait.as_secs()
            );
            (self.sleep)(wait + jitter());
        }
    }

    /// Sends a form-encoded `POST`. An `Err` is a network or protocol error.
    pub fn post_form(&self, url: &str, fields: &[(&str, &str)]) -> Result<Response, String> {
        let res = self
            .agent
            .post(url)
            .header("Accept", "application/json")
            .send_form(fields.iter().copied());
        read(res)
    }

    /// Sends a `POST` with a JSON body. An `Err` is a network or protocol error.
    pub fn post_json(&self, url: &str, body: &serde_json::Value) -> Result<Response, String> {
        let bytes = body.to_string();
        let res = self.send(
            "POST",
            url,
            &[
                ("Accept", "application/json"),
                ("Content-Type", "application/json"),
            ],
            Body::Bytes(bytes.as_bytes()),
        )?;
        let retry_after = res
            .header("retry-after")
            .and_then(|v| v.trim().parse().ok());
        Ok(Response {
            status: res.status,
            body: res.body,
            retry_after,
        })
    }

    /// Sends a `GET` with one query parameter and a bearer token.
    pub fn get_with_bearer(
        &self,
        url: &str,
        query: (&str, &str),
        bearer: &str,
    ) -> Result<Response, String> {
        let res = self
            .agent
            .get(url)
            .query(query.0, query.1)
            .header("Accept", "application/json")
            .header("Authorization", format!("bearer {bearer}"))
            .call();
        read(res)
    }

    /// Sends a `GET` with query parameters and HTTP Basic auth. `basic` is the base64 of `user:password`.
    pub fn get_with_basic(
        &self,
        url: &str,
        query: &[(&str, &str)],
        basic: &crate::Secret,
    ) -> Result<Response, String> {
        let res = self
            .agent
            .get(url)
            .query_pairs(query.iter().copied())
            .header("Accept", "application/json")
            .header("Authorization", format!("Basic {}", basic.expose()))
            .call();
        read(res)
    }
}

impl Http {
    /// Sends one request with the given headers and body, and returns the status, headers and body.
    /// Non-2xx statuses are not errors. An `Err` is a network or protocol error. Redirects are not followed.
    pub fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Body<'_>,
    ) -> Result<FullResponse, String> {
        self.send_with_read_timeout(method, url, headers, body, None)
    }

    /// Like [`Http::send`]. With `read`, each socket read of this request may take up to `read` (for example
    /// [`close_read_timeout`] for the request that closes a large upload). Other requests keep the timeout
    /// of the client.
    pub fn send_with_read_timeout(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Body<'_>,
        read: Option<Duration>,
    ) -> Result<FullResponse, String> {
        match body {
            Body::Empty => self.busy_loop(
                method,
                url,
                || self.send_one(method, url, headers, Body::Empty, read),
                |r| r,
            ),
            body => self.send_one(method, url, headers, body, read),
        }
    }

    fn send_one(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Body<'_>,
        read: Option<Duration>,
    ) -> Result<FullResponse, String> {
        let mut builder = ureq::http::Request::builder().method(method).uri(url);
        for (n, v) in headers {
            builder = builder.header(*n, *v);
        }
        let res = match body {
            Body::Empty => {
                let builder = if matches!(method, "POST" | "PUT" | "PATCH") {
                    builder.header("Content-Length", "0")
                } else {
                    builder
                };
                let req = builder.body(()).map_err(|e| e.to_string())?;
                self.run(req, read)
            }
            Body::Bytes(b) => {
                let req = builder
                    .header("Content-Length", b.len().to_string())
                    .body(b)
                    .map_err(|e| e.to_string())?;
                self.run(req, read)
            }
            Body::Reader(r, len) => {
                let req = builder
                    .header("Content-Length", len.to_string())
                    .body(ureq::SendBody::from_reader(r))
                    .map_err(|e| e.to_string())?;
                self.run(req, read)
            }
        };
        let mut res = res.map_err(|e| e.to_string())?;
        let status = res.status().as_u16();
        let headers = res
            .headers()
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_ascii_lowercase(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let body = if method == "HEAD" {
            String::new()
        } else {
            res.body_mut()
                .with_config()
                .limit(MAX_BODY)
                .read_to_string()
                .unwrap_or_default()
        };
        Ok(FullResponse {
            status,
            headers,
            body,
        })
    }
}

impl Http {
    /// Runs a request, with a per-request read timeout if `read` is given.
    fn run<S: ureq::AsSendBody>(
        &self,
        req: ureq::http::Request<S>,
        read: Option<Duration>,
    ) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
        match read {
            Some(d) => {
                let req = self
                    .agent
                    .configure_request(req)
                    .timeout_per_read(Some(d))
                    .build();
                self.agent.run(req)
            }
            None => self.agent.run(req),
        }
    }

    /// Sends a `GET` with the given headers. A `200` body is streamed into `out`, at most `max` bytes, and
    /// the number of bytes is returned; the `body` of the response is then empty. For any other status the
    /// body is read as text (at most 64 KiB) and `out` gets nothing. Redirects are not followed.
    pub fn get_to(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        out: &mut dyn std::io::Write,
        max: u64,
    ) -> Result<(FullResponse, u64), String> {
        // A 503 writes nothing to `out`, so the request can go again.
        self.busy_loop(
            "GET",
            url,
            || self.get_to_once(url, headers, &mut *out, max),
            |(r, _)| r,
        )
    }

    fn get_to_once(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        out: &mut dyn std::io::Write,
        max: u64,
    ) -> Result<(FullResponse, u64), String> {
        let mut builder = ureq::http::Request::builder().method("GET").uri(url);
        for (n, v) in headers {
            builder = builder.header(*n, *v);
        }
        let req = builder.body(()).map_err(|e| e.to_string())?;
        let mut res = self.agent.run(req).map_err(|e| e.to_string())?;
        let status = res.status().as_u16();
        let headers = res
            .headers()
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_ascii_lowercase(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        if status != 200 {
            let body = res
                .body_mut()
                .with_config()
                .limit(MAX_BODY)
                .read_to_string()
                .unwrap_or_default();
            return Ok((
                FullResponse {
                    status,
                    headers,
                    body,
                },
                0,
            ));
        }
        // One byte over the limit tells a body that is too large from one that fits exactly.
        let mut reader = res.body_mut().as_reader().take(max.saturating_add(1));
        let n = std::io::copy(&mut reader, out).map_err(|e| e.to_string())?;
        if n > max {
            return Err(format!("the response is larger than {max} bytes"));
        }
        Ok((
            FullResponse {
                status,
                headers,
                body: String::new(),
            },
            n,
        ))
    }
}

fn read(res: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Response, String> {
    let mut res = res.map_err(|e| e.to_string())?;
    let status = res.status().as_u16();
    let retry_after = res
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok());
    let body = res
        .body_mut()
        .with_config()
        .limit(MAX_BODY)
        .read_to_string()
        .map_err(|e| e.to_string())?;
    Ok(Response {
        status,
        body,
        retry_after,
    })
}

/// Reads the CA certificates from a PEM file. Fails if the file has no certificate.
fn load_pem_bundle(path: &str) -> Result<Vec<Certificate<'static>>, String> {
    let file = File::open(path).map_err(|e| format!("cannot open CA file `{path}`: {e}"))?;
    let mut pem = Vec::new();
    file.take(MAX_CA_FILE + 1)
        .read_to_end(&mut pem)
        .map_err(|e| format!("cannot read CA file `{path}`: {e}"))?;
    if pem.len() as u64 > MAX_CA_FILE {
        return Err(format!(
            "CA file `{path}` is larger than {MAX_CA_FILE} bytes"
        ));
    }
    let mut certs = Vec::new();
    for item in parse_pem(&pem) {
        match item {
            Ok(PemItem::Certificate(c)) => certs.push(c),
            Ok(_) => {}
            Err(e) => return Err(format!("CA file `{path}` is not valid PEM: {e}")),
        }
    }
    if certs.is_empty() {
        return Err(format!("CA file `{path}` holds no PEM certificate"));
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file in its own temp directory. The directory is removed when the returned guard is dropped.
    fn temp_file(name: &str, content: &str) -> (crate::testing::TempDir, String) {
        let dir = crate::testing::TempDir::new(&format!("prego-auth-http-{name}"));
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        let path = path.to_string_lossy().into_owned();
        (dir, path)
    }

    // PEM framing with arbitrary DER bytes. The parser checks the framing; rustls checks the DER later.
    const PEM: &str =
        "-----BEGIN CERTIFICATE-----\nMIIBAAAAAAAAAAAAAAAAAAAAAAAA\n-----END CERTIFICATE-----\n";

    #[test]
    fn no_ca_file_is_the_default_client() {
        assert!(Http::with_ca_file("test", None).is_ok());
    }

    #[test]
    fn loads_pem_bundle() {
        let (_d, p) = temp_file("two.pem", &format!("{PEM}{PEM}"));
        assert_eq!(load_pem_bundle(&p).unwrap().len(), 2);
        assert!(Http::with_ca_file("test", Some(&p)).is_ok());
    }

    #[test]
    fn refuses_bad_ca_files() {
        assert!(load_pem_bundle("/nonexistent/prego/ca.pem")
            .unwrap_err()
            .contains("cannot open"));
        let (_d, empty) = temp_file("empty.pem", "no pem here\n");
        assert!(load_pem_bundle(&empty)
            .unwrap_err()
            .contains("no PEM certificate"));
    }

    fn no_sleep(_: Duration) {}

    fn busy() -> crate::testing::MockResponse {
        crate::testing::MockResponse::json(
            503,
            r#"{"error":{"code":"d1_busy","message":"The database did not answer in time. Try again."}}"#,
        )
        .with_header("Retry-After", "10")
    }

    #[test]
    fn control_timeout_covers_the_busy_database_wait() {
        // The registry waits up to about 14.5 s for a busy database before it answers 503.
        assert!(TIMEOUT >= Duration::from_secs(20), "{TIMEOUT:?}");
        assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(10));
    }

    #[test]
    fn a_get_is_sent_again_after_503_with_retry_after() {
        use crate::testing::{MockResponse, MockServer};
        let server = MockServer::start(vec![busy(), busy(), MockResponse::json(200, "{}")]);
        let http = Http::new("test").with_sleep(no_sleep);
        let url = format!("{}/v1/x", server.base_url());
        let res = http.send("GET", &url, &[], Body::Empty).unwrap();
        assert_eq!(res.status, 200);
        assert_eq!(server.requests().len(), 3);
    }

    #[test]
    fn a_get_stops_after_two_new_tries_and_keeps_the_message() {
        use crate::testing::MockServer;
        let server = MockServer::start(vec![busy(), busy(), busy(), busy()]);
        let http = Http::new("test").with_sleep(no_sleep);
        let url = format!("{}/v1/x", server.base_url());
        let res = http.send("GET", &url, &[], Body::Empty).unwrap();
        assert_eq!(res.status, 503);
        assert!(res.body.contains("The database did not answer in time"));
        assert!(busy_retried("GET", &res));
        assert_eq!(server.requests().len(), 1 + BUSY_RETRIES);
    }

    #[test]
    fn get_to_is_sent_again_and_writes_only_the_200_body() {
        use crate::testing::{MockResponse, MockServer};
        let server = MockServer::start(vec![
            busy(),
            MockResponse::bytes(200, "application/octet-stream", b"abc".to_vec()),
        ]);
        let http = Http::new("test").with_sleep(no_sleep);
        let mut out = Vec::new();
        let url = format!("{}/v1/blob", server.base_url());
        let (res, n) = http.get_to(&url, &[], &mut out, 10).unwrap();
        assert_eq!((res.status, n, out.as_slice()), (200, 3, &b"abc"[..]));
        assert_eq!(server.requests().len(), 2);
    }

    #[test]
    fn writes_and_503_without_retry_after_are_not_sent_again() {
        use crate::testing::{MockResponse, MockServer};
        let server = MockServer::start(vec![
            busy(),
            busy(),
            busy(),
            busy(),
            MockResponse::json(503, "{}"),
        ]);
        let http = Http::new("test").with_sleep(no_sleep);
        let url = format!("{}/v1/x", server.base_url());
        for m in ["PUT", "POST", "PATCH", "DELETE"] {
            let res = http.send(m, &url, &[], Body::Empty).unwrap();
            assert_eq!(res.status, 503, "{m}");
            assert!(!busy_retried(m, &res), "{m}");
        }
        let res = http.send("GET", &url, &[], Body::Empty).unwrap();
        assert_eq!(res.status, 503);
        assert_eq!(server.requests().len(), 5);
    }

    #[test]
    fn busy_wait_has_a_cap() {
        let res = |status, ra: &str| FullResponse {
            status,
            headers: vec![("retry-after".into(), ra.into())],
            body: String::new(),
        };
        assert_eq!(busy_wait(&res(503, "10")), Some(Duration::from_secs(10)));
        assert_eq!(busy_wait(&res(503, "3600")), Some(MAX_BUSY_WAIT));
        assert_eq!(busy_wait(&res(503, "Wed, 21 Oct 2026 07:28:00 GMT")), None);
        assert_eq!(busy_wait(&res(429, "10")), None);
        assert_eq!(
            host_of("https://api.prego.k8skill.com/v1/x?y=1"),
            "api.prego.k8skill.com"
        );
    }

    #[test]
    fn close_read_timeouts() {
        const GIB: u64 = 1 << 30;
        assert_eq!(close_read_timeout(0), TRANSFER_IO_TIMEOUT);
        assert_eq!(close_read_timeout(GIB), TRANSFER_IO_TIMEOUT);
        // 60 s + 40 s per GiB is more than 120 s from 1.5 GiB.
        assert_eq!(close_read_timeout(2 * GIB), Duration::from_secs(140));
        assert_eq!(close_read_timeout(5 * GIB), Duration::from_secs(260));
        assert_eq!(close_read_timeout(10 * GIB), Duration::from_secs(460));
        // No overflow: 2^34 GiB is about 6.9e11 s.
        assert!(close_read_timeout(u64::MAX) > Duration::from_secs(1 << 39));
    }

    /// A server that answers each request after `delay`.
    fn slow_server(delay: Duration) -> String {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                        line.clear();
                    }
                    std::thread::sleep(delay);
                    let _ = reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
                });
            }
        });
        format!("http://127.0.0.1:{port}/close")
    }

    #[test]
    fn per_request_read_timeout() {
        let url = slow_server(Duration::from_millis(1500));
        let http = Http::for_transfers("test", None).unwrap();
        let short = http.send_with_read_timeout(
            "PUT",
            &url,
            &[],
            Body::Empty,
            Some(Duration::from_millis(300)),
        );
        assert!(short.is_err(), "{short:?}");
        let long = http
            .send_with_read_timeout("PUT", &url, &[], Body::Empty, Some(Duration::from_secs(20)))
            .unwrap();
        assert_eq!(long.status, 201);
    }
}
