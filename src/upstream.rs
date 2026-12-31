//! HTTP client for the untrusted storage behind the gateway. Every failure here is a transport failure:
//! nothing in this module decides whether bytes are authentic.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use bytes::{Bytes, BytesMut};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ETAG};
use reqwest::{Method, StatusCode};
use crate::creds::{aws_region, var, CredentialProvider};
use crate::crypto::{sha256_bytes, to_hex};
use crate::s3::{usable_etag, xml_field};
use crate::sigv4::{self, uri_encode, AwsCreds, EMPTY_SHA256};

const ATTEMPTS: u32 = 4;
const MAX_XML: usize = 64 * 1024;
/// Uploads get this long plus one second per `SLOWEST_UPLOAD` bytes.
const UPLOAD_GRACE: Duration = Duration::from_secs(60);
const SLOWEST_UPLOAD: u64 = 512 * 1024;
/// Storage may take minutes to put a big multipart upload together.
const COMPLETE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone)]
pub enum UpstreamError {
    NotFound,
    /// Worth another try: network trouble, 429 or 5xx.
    Transient(String),
    /// Anything else. Holds the S3 error code if there was one.
    Refused { code: String, detail: String },
    /// Storage answered, but not with the extent the sidecar describes: the object was replaced or truncated.
    Changed(String),
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("not found"),
            Self::Transient(e) | Self::Refused { detail: e, .. } | Self::Changed(e) => f.write_str(e),
        }
    }
}

fn refused(detail: impl Into<String>) -> UpstreamError {
    UpstreamError::Refused { code: String::new(), detail: detail.into() }
}

fn net(e: reqwest::Error) -> UpstreamError {
    // Without the URL: presigned ones carry credentials, and this text reaches the logs.
    UpstreamError::Transient(format!("network: {}", e.without_url()))
}

/// What storage says about something it just stored. Untrusted, and used only to find it again.
#[derive(Debug, Default)]
pub struct Stored {
    pub etag: Option<String>,
    /// Set if the bucket keeps versions.
    pub version: Option<String>,
}

impl Stored {
    fn from(h: &HeaderMap) -> Self {
        let get = |k: HeaderName| h.get(k).and_then(|v| v.to_str().ok()).map(|v| v.trim_matches('"').to_string());
        // Buckets with versioning suspended call every version "null", which identifies nothing.
        let version = get(HeaderName::from_static("x-amz-version-id")).filter(|v| !v.is_empty() && v != "null" && v.len() <= 1024);
        Self { etag: get(ETAG).filter(|e| usable_etag(e)), version }
    }
}

struct Call<'a> {
    method: Method,
    url: &'a str,
    /// One more header, with a lower-case name.
    header: Option<(&'a str, &'a str)>,
    /// Body and its SHA-256 in hex.
    body: Option<(Bytes, &'a str)>,
    timeout: Option<Duration>,
}

pub struct UpstreamClient {
    client: reqwest::Client,
    /// Without a limit on time between reads. The clock for that one also runs while a request body is being sent.
    uploader: reqwest::Client,
    creds: Option<Arc<CredentialProvider>>,
    region: String,
    pub calls: AtomicU64,
    pub retries: AtomicU64,
    pub failures: AtomicU64,
}

impl UpstreamClient {
    /// `auth` is `aws` for the standard AWS credential chain, or None for `UPSTREAM_AWS_*` keys if there are any.
    pub fn new(auth: Option<&str>) -> Result<Self, String> {
        let region = var("UPSTREAM_AWS_REGION");
        let creds = match (auth, var("UPSTREAM_AWS_ACCESS_KEY_ID"), var("UPSTREAM_AWS_SECRET_ACCESS_KEY")) {
            (Some("aws"), None, None) => Some(CredentialProvider::aws_chain(&region.clone().unwrap_or_else(aws_region))?),
            (Some("aws"), ..) => return Err("--upstream-auth aws and UPSTREAM_AWS_ACCESS_KEY_ID contradict each other".into()),
            (Some(other), ..) => return Err(format!("--upstream-auth: unknown value {}; use aws, or leave it out", other)),
            (None, Some(access_key), Some(secret_key)) => {
                Some(CredentialProvider::fixed(AwsCreds { access_key, secret_key, session_token: var("UPSTREAM_AWS_SESSION_TOKEN"), expires: None }))
            }
            (None, None, None) => None,
            _ => return Err("set both UPSTREAM_AWS_ACCESS_KEY_ID and UPSTREAM_AWS_SECRET_ACCESS_KEY, or neither".into()),
        };
        let region = region.unwrap_or_else(|| if auth.is_some() { aws_region() } else { "us-east-1".into() });
        // Signed requests are valid for one host only, and following a redirect would hand the session token to
        // whichever host it names. Unsigned sources such as Hugging Face do need redirects.
        let signed = creds.is_some();
        let http = || {
            reqwest::Client::builder()
                .http2_adaptive_window(true)
                .redirect(if signed { reqwest::redirect::Policy::none() } else { reqwest::redirect::Policy::limited(5) })
                .pool_max_idle_per_host(1024)
                .pool_idle_timeout(Duration::from_secs(60))
                .connect_timeout(Duration::from_secs(5))
                .tcp_nodelay(true)
        };
        let err = |e| format!("HTTP client: {}", e);
        Ok(Self {
            // Time without progress, not total time: big downloads are fine, stuck ones are not.
            client: http().read_timeout(Duration::from_secs(30)).build().map_err(err)?,
            uploader: http().build().map_err(err)?,
            creds,
            region,
            calls: AtomicU64::new(0),
            retries: AtomicU64::new(0),
            failures: AtomicU64::new(0),
        })
    }

    /// Get credentials now, so that a gateway without any fails at startup and not on its first request.
    pub async fn check_credentials(&self) -> Result<(), String> {
        match &self.creds { Some(c) => c.get().await.map(drop), None => Ok(()) }
    }

    /// Seconds until the current credentials expire, if they do.
    pub fn credentials_left(&self) -> Option<u64> {
        Some(self.creds.as_ref()?.expires()?.saturating_sub(crate::token::now_secs()))
    }

    fn headers(&self, creds: Option<&AwsCreds>, call: &Call) -> Result<HeaderMap, UpstreamError> {
        let mut hdrs = HeaderMap::new();
        let mut put = |k: &str, v: &str| -> Result<(), UpstreamError> {
            let (Ok(k), Ok(v)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) else { return Err(refused("bad request header")) };
            hdrs.insert(k, v);
            Ok(())
        };
        let Some(creds) = creds else {
            if let Some((k, v)) = call.header { put(k, v)?; }
            return Ok(hdrs);
        };
        let u = reqwest::Url::parse(call.url).map_err(|e| refused(e.to_string()))?;
        let req = sigv4::Request {
            method: call.method.as_str(), host: &sigv4::host_of(&u), path: u.path(), query: u.query().unwrap_or(""),
            payload_sha256: call.body.as_ref().map_or(EMPTY_SHA256, |b| b.1), region: &self.region, service: "s3", extra: call.header.as_slice(),
        };
        for (k, v) in sigv4::sign(creds, &req) { put(&k, &v)?; }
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

    async fn send(&self, call: Call<'_>) -> Result<reqwest::Response, UpstreamError> {
        let creds = match &self.creds {
            Some(p) => Some(p.get().await.map_err(UpstreamError::Transient)?),
            None => None,
        };
        // Signed afresh for every attempt, because SigV4 timestamps expire.
        let headers = self.headers(creds.as_deref(), &call)?;
        let client = if call.timeout.is_some() { &self.uploader } else { &self.client };
        let conditional = call.header.is_some_and(|(k, _)| k == "if-none-match");
        let mut req = client.request(call.method, call.url).headers(headers);
        if let Some((b, _)) = call.body { req = req.body(b); }
        if let Some(t) = call.timeout { req = req.timeout(t); }
        let resp = req.send().await.map_err(net)?;
        let st = resp.status();
        if st.is_success() || (st == StatusCode::NOT_MODIFIED && conditional) { return Ok(resp); }

        let body = tokio::time::timeout(Duration::from_secs(5), Self::read_body(resp, MAX_XML)).await;
        let code = body.ok().and_then(Result::ok).and_then(|b| xml_field(&String::from_utf8_lossy(&b), "Code")).unwrap_or_default();
        // The text is storage's to choose, and it ends up in our logs.
        let code: String = code.chars().filter(char::is_ascii_alphanumeric).take(64).collect();
        let detail = format!("HTTP {} {}", st.as_u16(), code).trim_end().to_string();
        let expired = matches!(code.as_str(), "ExpiredToken" | "ExpiredTokenException" | "InvalidToken" | "TokenRefreshRequired");
        if let (true, Some(p), Some(used)) = (expired, &self.creds, &creds) {
            if p.reject(used) { return Err(UpstreamError::Transient(detail)); }
        }
        Err(match st {
            StatusCode::NOT_FOUND => UpstreamError::NotFound,
            StatusCode::RANGE_NOT_SATISFIABLE => UpstreamError::Changed(detail),
            StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT => UpstreamError::Transient(detail),
            s if s.is_server_error() => UpstreamError::Transient(detail),
            // S3 reports an upload that stalled as a client error.
            _ if code == "RequestTimeout" => UpstreamError::Transient(detail),
            _ => UpstreamError::Refused { code, detail },
        })
    }

    /// Read a body of at most `max` bytes, whatever its Content-Length claims.
    async fn read_body(mut resp: reqwest::Response, max: usize) -> Result<Bytes, UpstreamError> {
        let hint = resp.content_length().unwrap_or(0) as usize;
        let too_big = || refused(format!("response larger than {} bytes", max));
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
            let resp = self.send(Call { method: Method::GET, url, header: Some(("range", &range)), body: None, timeout: None }).await?;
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
        self.retrying(|| async { Self::read_body(self.send(Call { method: Method::GET, url, header: None, body: None, timeout: None }).await?, max).await }).await
    }

    /// Fetch a small object together with its ETag, or None if it still has the ETag `seen`.
    pub async fn fetch_if_changed(&self, url: &str, seen: Option<&str>, max: usize) -> Result<Option<(Bytes, Option<String>)>, UpstreamError> {
        let quoted = seen.map(|e| format!("\"{}\"", e));
        self.retrying(|| async {
            let resp = self.send(Call { method: Method::GET, url, header: quoted.as_deref().map(|q| ("if-none-match", q)), body: None, timeout: None }).await?;
            if resp.status() == StatusCode::NOT_MODIFIED { return Ok(None); }
            let etag = Stored::from(resp.headers()).etag;
            Ok(Some((Self::read_body(resp, max).await?, etag)))
        })
        .await
    }

    /// Store an object or, if the URL says so, one part of an upload. `sha256` is the hash of `body`.
    pub async fn put(&self, url: &str, body: Bytes, sha256: &[u8; 32]) -> Result<Stored, UpstreamError> {
        let sha = to_hex(sha256);
        let timeout = Some(UPLOAD_GRACE + Duration::from_secs(body.len() as u64 / SLOWEST_UPLOAD));
        self.retrying(|| async {
            let resp = self.send(Call { method: Method::PUT, url, header: None, body: Some((body.clone(), &sha)), timeout }).await?;
            Ok(Stored::from(resp.headers()))
        })
        .await
    }

    /// Start a multipart upload and return its id.
    pub async fn create_multipart(&self, url: &str) -> Result<String, UpstreamError> {
        let url = format!("{}?uploads=", url);
        self.retrying(|| async {
            let resp = self.send(Call { method: Method::POST, url: &url, header: None, body: None, timeout: None }).await?;
            let xml = Self::read_body(resp, MAX_XML).await?;
            xml_field(&String::from_utf8_lossy(&xml), "UploadId").filter(|i| !i.is_empty()).ok_or_else(|| refused("no upload id in the response"))
        })
        .await
    }

    pub async fn complete_multipart(&self, url: &str, upload_id: &str, xml: String) -> Result<Stored, UpstreamError> {
        let url = format!("{}?uploadId={}", url, uri_encode(upload_id.as_bytes(), false));
        let body = Bytes::from(xml);
        let sha = to_hex(&sha256_bytes(&body));
        self.retrying(|| async {
            let resp = self.send(Call { method: Method::POST, url: &url, header: None, body: Some((body.clone(), &sha)), timeout: Some(COMPLETE_TIMEOUT) }).await?;
            let stored = Stored::from(resp.headers());
            // S3 sends 200 before it is done, so the body may still report a failure.
            let raw = Self::read_body(resp, MAX_XML).await?;
            let text = String::from_utf8_lossy(&raw);
            let text = text.trim_start();
            if !text.contains("<Error>") { return Ok(stored); }
            let code: String = xml_field(text, "Code").unwrap_or_default().chars().filter(char::is_ascii_alphanumeric).take(64).collect();
            let detail = format!("HTTP 200 {}", code);
            Err(match code.as_str() {
                "InternalError" | "SlowDown" | "ServiceUnavailable" | "" => UpstreamError::Transient(detail),
                "NoSuchUpload" => UpstreamError::NotFound,
                _ => UpstreamError::Refused { code, detail },
            })
        })
        .await
    }

    pub async fn abort_multipart(&self, url: &str, upload_id: &str) -> Result<(), UpstreamError> {
        let url = format!("{}?uploadId={}", url, uri_encode(upload_id.as_bytes(), false));
        self.retrying(|| async { self.send(Call { method: Method::DELETE, url: &url, header: None, body: None, timeout: None }).await.map(drop) }).await
    }

    pub async fn head(&self, url: &str) -> Result<Stored, UpstreamError> {
        self.retrying(|| async { Ok(Stored::from(self.send(Call { method: Method::HEAD, url, header: None, body: None, timeout: None }).await?.headers())) }).await
    }
}
