//! HTTP client for the untrusted storage behind the gateway. Every failure here is a transport failure:
//! nothing in this module decides whether bytes are authentic.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use bytes::{Bytes, BytesMut};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, RANGE, RETRY_AFTER};
use reqwest::{Method, StatusCode};
use crate::crypto::{sha256_bytes, to_hex};
use crate::sigv4::{self, AwsCreds, EMPTY_SHA256};

const ATTEMPTS: u32 = 4;

#[derive(Debug, Clone)]
pub enum UpstreamError {
    NotFound,
    /// Worth another try: network trouble, 429 or 5xx.
    Transient(String),
    Permanent(String),
    /// Storage answered, but not with the extent the sidecar describes: the object was replaced or truncated.
    Changed(String),
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("not found"),
            Self::Transient(e) | Self::Permanent(e) | Self::Changed(e) => f.write_str(e),
        }
    }
}

pub struct UpstreamClient {
    client: reqwest::Client,
    creds: Option<AwsCreds>,
    pub calls: AtomicU64,
    pub retries: AtomicU64,
    pub failures: AtomicU64,
}

fn net(e: reqwest::Error) -> UpstreamError {
    // Without the URL: presigned ones carry credentials, and this text reaches the logs.
    UpstreamError::Transient(format!("network: {}", e.without_url()))
}

impl UpstreamClient {
    pub fn new_from_env() -> Result<Self, String> {
        let var = |k: &str| std::env::var(k).ok().filter(|s| !s.is_empty());
        let creds = match (var("UPSTREAM_AWS_ACCESS_KEY_ID"), var("UPSTREAM_AWS_SECRET_ACCESS_KEY")) {
            (Some(access_key), Some(secret_key)) => Some(AwsCreds {
                access_key,
                secret_key,
                session_token: var("UPSTREAM_AWS_SESSION_TOKEN"),
                region: var("UPSTREAM_AWS_REGION").unwrap_or_else(|| "us-east-1".into()),
                service: "s3".into(),
            }),
            (None, None) => None,
            _ => return Err("set both UPSTREAM_AWS_ACCESS_KEY_ID and UPSTREAM_AWS_SECRET_ACCESS_KEY, or neither".into()),
        };
        // Signed requests are valid for one host only, and following a redirect would hand the session token to
        // whichever host it names. Unsigned sources such as Hugging Face do need redirects.
        let redirects = if creds.is_some() { reqwest::redirect::Policy::none() } else { reqwest::redirect::Policy::limited(5) };
        let client = reqwest::Client::builder()
            .http2_adaptive_window(true)
            .redirect(redirects)
            .pool_max_idle_per_host(1024)
            .pool_idle_timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(5))
            // Time without progress, not total time: big transfers are fine, stuck ones are not.
            .read_timeout(Duration::from_secs(30))
            .tcp_nodelay(true)
            .build()
            .map_err(|e| format!("HTTP client: {}", e))?;
        Ok(Self { client, creds, calls: AtomicU64::new(0), retries: AtomicU64::new(0), failures: AtomicU64::new(0) })
    }

    fn headers(&self, method: &str, url: &str, range: Option<&str>, payload_sha256: &str) -> Result<HeaderMap, UpstreamError> {
        let bad = |e: String| UpstreamError::Permanent(format!("bad request: {}", e));
        let mut hdrs = HeaderMap::new();
        if let Some(r) = range { hdrs.insert(RANGE, HeaderValue::from_str(r).map_err(|e| bad(e.to_string()))?); }
        if let Some(creds) = &self.creds {
            let u = reqwest::Url::parse(url).map_err(|e| bad(e.to_string()))?;
            let host = match u.port() {
                Some(p) => format!("{}:{}", u.host_str().unwrap_or(""), p),
                None => u.host_str().unwrap_or("").to_string(),
            };
            let req = sigv4::Request { method, host: &host, path: u.path(), query: u.query().unwrap_or(""), range, payload_sha256 };
            for (k, v) in sigv4::sign(creds, &req) {
                hdrs.insert(HeaderName::from_static(k), HeaderValue::from_str(&v).map_err(|e| bad(e.to_string()))?);
            }
        }
        Ok(hdrs)
    }

    /// Run `op` until it succeeds, fails permanently or runs out of attempts, with jittered backoff between tries.
    async fn retrying<T, F: std::future::Future<Output = Result<T, UpstreamError>>>(&self, op: impl Fn() -> F) -> Result<T, UpstreamError> {
        let mut attempt = 0;
        loop {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let res = op().await;
            attempt += 1;
            match res {
                Err(UpstreamError::Transient(_)) if attempt < ATTEMPTS => {
                    self.retries.fetch_add(1, Ordering::Relaxed);
                    let full = 50u64 << (2 * (attempt - 1)); // 50, 200, 800 ms
                    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().subsec_nanos() as u64;
                    tokio::time::sleep(Duration::from_millis(full / 2 + (nanos / 1000) % (full / 2 + 1))).await;
                }
                Err(e) => {
                    if !matches!(e, UpstreamError::NotFound) { self.failures.fetch_add(1, Ordering::Relaxed); }
                    return Err(e);
                }
                ok => return ok,
            }
        }
    }

    async fn send(&self, method: Method, url: &str, range: Option<&str>, body: Option<(Bytes, &str)>) -> Result<reqwest::Response, UpstreamError> {
        let hash = body.as_ref().map_or(EMPTY_SHA256, |b| b.1);
        // Signed afresh for every attempt, because SigV4 timestamps expire.
        let mut req = self.client.request(method.clone(), url).headers(self.headers(method.as_str(), url, range, hash)?);
        if let Some((b, _)) = body { req = req.body(b); }
        let resp = req.send().await.map_err(net)?;
        let st = resp.status();
        if st.is_success() { return Ok(resp); }
        let msg = format!("HTTP {}{}", st.as_u16(), resp.headers().get(RETRY_AFTER).map_or("", |_| " (throttled)"));
        Err(match st {
            StatusCode::NOT_FOUND => UpstreamError::NotFound,
            StatusCode::RANGE_NOT_SATISFIABLE => UpstreamError::Changed(msg),
            StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT => UpstreamError::Transient(msg),
            s if s.is_server_error() => UpstreamError::Transient(msg),
            _ => UpstreamError::Permanent(msg),
        })
    }

    /// Read a body of at most `max` bytes, whatever its Content-Length claims.
    async fn read_body(mut resp: reqwest::Response, max: usize) -> Result<Bytes, UpstreamError> {
        let hint = resp.content_length().unwrap_or(0) as usize;
        let too_big = || UpstreamError::Permanent(format!("response larger than {} bytes", max));
        if hint > max { return Err(too_big()); }
        let mut buf = BytesMut::with_capacity(hint);
        while let Some(c) = resp.chunk().await.map_err(net)? {
            if buf.len() + c.len() > max { return Err(too_big()); }
            buf.extend_from_slice(&c);
        }
        Ok(buf.freeze())
    }

    pub async fn fetch_range(&self, url: &str, start: usize, end_excl: usize) -> Result<Bytes, UpstreamError> {
        let want = end_excl - start;
        let range = format!("bytes={}-{}", start, end_excl - 1);
        self.retrying(|| async {
            let resp = self.send(Method::GET, url, Some(&range), None).await?;
            // A server that ignores Range answers 200 with the whole file. That is usable only if we asked for all of it.
            let whole = resp.status() == StatusCode::OK && start == 0 && resp.content_length() == Some(want as u64);
            if resp.status() != StatusCode::PARTIAL_CONTENT && !whole {
                return Err(UpstreamError::Changed("no partial content: Range unsupported, or the object changed size".into()));
            }
            let body = Self::read_body(resp, want).await?;
            if body.len() != want {
                // The transfer itself completed (an interrupted one is a network error), so the object is shorter.
                return Err(UpstreamError::Changed(format!("got {} of {} bytes", body.len(), want)));
            }
            Ok(body)
        })
        .await
    }

    pub async fn fetch_full(&self, url: &str, max: usize) -> Result<Bytes, UpstreamError> {
        self.retrying(|| async { Self::read_body(self.send(Method::GET, url, None, None).await?, max).await }).await
    }

    pub async fn put_object(&self, url: &str, body: Bytes) -> Result<(), UpstreamError> {
        let hashed = body.clone();
        let sha = tokio::task::spawn_blocking(move || to_hex(&sha256_bytes(&hashed))).await.map_err(|e| UpstreamError::Permanent(e.to_string()))?;
        self.retrying(|| async { self.send(Method::PUT, url, None, Some((body.clone(), &sha))).await.map(drop) }).await
    }
}
