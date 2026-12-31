//! HTTP front end: authentication, routing, and the lifecycle of the listener.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering::Relaxed};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper::http::request::Parts;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

use crate::audit::{json_str, AuditLog, Receipt};
use crate::cache::{BlockCache, SidecarCache};
use crate::crypto::{sha256_bytes, to_hex, HashAlgo};
use crate::pipeline::{self, Fault, Job, Plan, Verified};
use crate::s3::{self, ByteRange, ListParams};
use crate::sidecar::{load_sidecar, parse_sidecar, seal_bytes, write_atomic, SidecarError, SidecarVault};
use crate::metrics::Metrics;
use crate::token::{mint, now_secs, Mint, RevocationList, Token, TokenVerifier};
use crate::upstream::{UpstreamClient, UpstreamError};

/// Responses up to this size are sent whole, and their leaves are cached.
const STREAM_THRESHOLD: usize = 2 * 1024 * 1024;
const MAX_SIDECAR: usize = 256 * 1024 * 1024;
const MAX_LISTING: usize = 16 * 1024 * 1024;
/// A client that takes longer than this over one chunk is dropped, which frees the memory it holds.
const CLIENT_STALL: Duration = Duration::from_secs(60);
/// How much of a refused upload to read, and for how long, so that the refusal gets through.
const REFUSED_BODY_MAX: usize = 32 * 1024 * 1024;
const REFUSED_BODY_WAIT: Duration = Duration::from_secs(3);
const FIRST_REQUEST: Duration = Duration::from_secs(15);
/// Longer than the usual 60 s idle timeout of load balancers, so that they close idle connections first.
const HEADER_TIMEOUT: Duration = Duration::from_secs(75);
const DRAIN: Duration = Duration::from_secs(25);
/// Receipts per second for requests with a bad token. Without a cap, anyone could fill the audit disk.
const UNAUTHENTICATED_RECEIPTS_PER_SEC: u64 = 50;

type RespBody = UnsyncBoxBody<Bytes, io::Error>;
type Resp = Response<RespBody>;

/// Bytes of segment buffers allowed in memory at once, across all requests.
pub struct MemoryBudget {
    sem: Arc<Semaphore>,
    kib: usize,
}

impl MemoryBudget {
    pub fn new(bytes: usize) -> Self {
        let kib = (bytes / 1024).clamp(1, u32::MAX as usize / 2);
        Self { sem: Arc::new(Semaphore::new(kib)), kib }
    }
    /// Waits in line. A request bigger than the whole budget takes all of it instead of waiting forever.
    pub async fn acquire(&self, bytes: usize) -> OwnedSemaphorePermit {
        let n = bytes.div_ceil(1024).clamp(1, self.kib) as u32;
        Arc::clone(&self.sem).acquire_many_owned(n).await.expect("never closed")
    }
    fn used(&self) -> u64 {
        ((self.kib - self.sem.available_permits()) * 1024) as u64
    }
}

pub enum ProxyMode {
    SingleRemote { vault: Arc<SidecarVault>, remote_url: String },
    S3Gateway { upstream_base: String, sidecar_dir: Option<PathBuf> },
}

pub struct AppState {
    pub mode: ProxyMode,
    pub upstream: UpstreamClient,
    pub sidecars: SidecarCache,
    pub blocks: BlockCache,
    /// Keys trusted to sign sidecars and tokens. Never empty.
    pub owners: Vec<[u8; 32]>,
    pub tokens: TokenVerifier,
    pub revoked: RevocationList,
    /// Set only with `--demo`, which also opens the control endpoints to everyone.
    pub demo_seed: Option<[u8; 32]>,
    pub admin_token_hash: Option<[u8; 32]>,
    pub sealer_seed: Option<[u8; 32]>,
    pub seal_algo: HashAlgo,
    pub require_binding: bool,
    pub max_put: usize,
    pub proxy_pk: [u8; 32],
    pub audit: AuditLog,
    pub metrics: Metrics,
    pub memory: MemoryBudget,
    pub hash_slots: Semaphore,
    pub put_slots: Semaphore,
    /// Keeps two uploads of one key from pairing one's data with the other's sidecar.
    pub put_locks: [tokio::sync::Mutex<()>; 64],
    pub attack: AtomicU8,
    pub draining: AtomicBool,
    /// Current second and the receipts written in it, for `UNAUTHENTICATED_RECEIPTS_PER_SEC`.
    pub anon_receipts: (AtomicU64, AtomicU64),
}

impl AppState {
    pub fn attack_mode(&self) -> u8 {
        if self.demo_seed.is_some() { self.attack.load(Relaxed) } else { 0 }
    }
}

struct ChannelBody(mpsc::Receiver<Result<Frame<Bytes>, io::Error>>);

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        self.0.poll_recv(cx)
    }
}

fn full(data: impl Into<Bytes>) -> RespBody {
    Full::new(data.into()).map_err(|never| match never {}).boxed_unsync()
}

fn typed(content_type: &str, body: String) -> Resp {
    Response::builder().header("Content-Type", content_type).header("Content-Length", body.len()).body(full(body)).unwrap()
}

/// A refusal. `verdict` goes to the client, the metrics and usually the audit log.
fn deny(status: StatusCode, verdict: &'static str) -> Resp {
    // Codes that S3 SDKs act on; everything else is for humans, who get the verdict.
    let code = match status {
        StatusCode::SERVICE_UNAVAILABLE => "SlowDown",
        StatusCode::NOT_FOUND => "NoSuchKey",
        StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => "AccessDenied",
        StatusCode::RANGE_NOT_SATISFIABLE => "InvalidRange",
        StatusCode::PRECONDITION_FAILED => "PreconditionFailed",
        StatusCode::PAYLOAD_TOO_LARGE => "EntityTooLarge",
        StatusCode::NOT_IMPLEMENTED => "NotImplemented",
        _ => verdict,
    };
    let body = s3::error_xml(code, verdict);
    let mut b = Response::builder()
        .status(status)
        .header("Content-Type", "application/xml")
        .header("Content-Length", body.len())
        .header("X-Verislice-Verdict", verdict);
    if status == StatusCode::SERVICE_UNAVAILABLE { b = b.header("Retry-After", "1"); }
    b.body(full(body)).unwrap()
}

fn log_event(level: &str, event: &str, object: &str, detail: &str) {
    let line = format!("{{\"level\":\"{}\",\"ts\":{},\"event\":\"{}\",\"object\":{},\"detail\":{}}}\n", level, now_secs(), event, json_str(object), json_str(detail));
    // One write per line: `eprintln!` sends fragments, which mix with those of other processes on the same stderr.
    let _ = io::Write::write_all(&mut io::stderr(), line.as_bytes());
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// Outcome of one request: the response, and the verdict to count it under.
type Outcome = (Resp, &'static str);

fn refuse(status: StatusCode, verdict: &'static str) -> Outcome {
    (deny(status, verdict), verdict)
}

/// Counts a request until it is dropped, which also covers clients that hang up halfway.
struct InFlight(Arc<AppState>);

impl InFlight {
    fn enter(st: &Arc<AppState>) -> Self {
        st.metrics.inflight.fetch_add(1, Relaxed);
        Self(Arc::clone(st))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.metrics.inflight.fetch_sub(1, Relaxed);
    }
}

pub async fn handle(req: Request<Incoming>, st: Arc<AppState>) -> Result<Resp, Infallible> {
    let t0 = Instant::now();
    let head = req.method() == Method::HEAD;
    let _inflight = InFlight::enter(&st);
    let (parts, body) = req.into_parts();
    let mut body = Some(body);
    let (mut resp, verdict) = if parts.uri.path().starts_with("/__") { control(&parts, &st).await } else { data(&parts, &mut body, &st).await };
    // Closing a socket with unread data resets it, and the client may never see why it was refused. Clients that
    // sent `Expect: 100-continue` are still waiting and have sent nothing.
    if let Some(b) = body.filter(|b| !b.is_end_stream() && !parts.headers.contains_key("expect")) {
        let _ = tokio::time::timeout(REFUSED_BODY_WAIT, drain(b)).await;
    }
    if verdict != "CONTROL" { st.metrics.finish(verdict, t0.elapsed()); }
    if head { *resp.body_mut() = full(Bytes::new()); }
    Ok(resp)
}

async fn drain(body: Incoming) {
    let mut b = Limited::new(body, REFUSED_BODY_MAX);
    while let Some(Ok(_)) = b.frame().await {}
}

// ---------------------------------------------------------------------------------------------- control plane

fn is_admin(st: &AppState, h: &HeaderMap) -> bool {
    let given = header(h, "authorization").and_then(|v| v.strip_prefix("Bearer "));
    // Comparing digests keeps the timing independent of how much of the token matches.
    st.demo_seed.is_some() || matches!((given, st.admin_token_hash), (Some(g), Some(want)) if sha256_bytes(g.as_bytes()) == want)
}

async fn control(req: &Parts, st: &Arc<AppState>) -> Outcome {
    let (path, query) = (req.uri.path(), req.uri.query().unwrap_or(""));
    let json = |s: String| (typed("application/json", s + "\n"), "CONTROL");
    let admin = is_admin(st, &req.headers);

    match path {
        "/__healthz" => return json("{\"ok\":true}".into()),
        "/__readyz" => {
            return if st.draining.load(Relaxed) {
                (deny(StatusCode::SERVICE_UNAVAILABLE, "DRAINING"), "CONTROL")
            } else if !st.audit.healthy() {
                (deny(StatusCode::SERVICE_UNAVAILABLE, "AUDIT_UNAVAILABLE"), "CONTROL")
            } else {
                json("{\"ready\":true}".into())
            };
        }
        "/__info" => {
            let zero_secrets = st.demo_seed.is_none() && st.sealer_seed.is_none();
            let owners: Vec<String> = st.owners.iter().map(|k| to_hex(k)).collect();
            let mut b = format!(
                "{{\"version\":\"{}\",\"mode\":\"{}\",\"demo\":{},\"zero_secrets\":{},\"write_sealing\":{},\"pinned_owner_pk\":\"{}\",\"proxy_pk\":\"{}\"",
                env!("CARGO_PKG_VERSION"), if matches!(st.mode, ProxyMode::S3Gateway { .. }) { "serve-s3" } else { "serve-remote" },
                st.demo_seed.is_some(), zero_secrets, st.sealer_seed.is_some(), owners.join(","), to_hex(&st.proxy_pk)
            );
            if admin {
                match &st.mode {
                    ProxyMode::SingleRemote { vault, remote_url } => b.push_str(&format!(
                        ",\"file_size\":{},\"hash_algo\":\"{}\",\"leaves\":{},\"root\":\"{}\",\"remote_url\":{}",
                        vault.file_size, vault.hash_algo.as_str(), vault.leaves_meta.len(), to_hex(&vault.root), json_str(remote_url)
                    )),
                    ProxyMode::S3Gateway { upstream_base, .. } => b.push_str(&format!(",\"upstream_base\":{}", json_str(upstream_base))),
                }
            }
            return json(b + "}");
        }
        _ => {}
    }

    if path == "/__mint" || path.starts_with("/__attack/") {
        let Some(seed) = &st.demo_seed else { return refuse(StatusCode::FORBIDDEN, "CONTROL_PLANE_DISABLED") };
        if let Some(name) = path.strip_prefix("/__attack/") {
            let mode = match name { "bitflip" => 1, "colswap" => 2, _ => 0 };
            st.attack.store(mode, Relaxed);
            return json(format!("{{\"attack_mode\":{}}}", mode));
        }
        let key = s3::query_param(query, "key").and_then(|k| s3::object_key(&k)).unwrap_or_default();
        let Ok((vault, _)) = resolve(st, &key).await else { return refuse(StatusCode::NOT_FOUND, "SIDECAR_NOT_FOUND") };
        let cols = s3::query_param(query, "cols").unwrap_or_else(|| "timestamp,episode_index".into());
        let ttl = s3::query_param(query, "ttl").and_then(|v| v.parse().ok()).unwrap_or(600);
        let id = crate::random_token_id();
        let root = to_hex(&vault.root);
        return match mint(seed, &Mint { id: &id, ttl, scope: &format!("root:{}", root), perms: "r", cols: &cols }) {
            Ok((tok, exp)) => json(format!(
                "{{\"token_id\":\"{}\",\"exp\":{},\"cols\":{},\"root\":\"{}\",\"token\":{}}}", id, exp, json_str(&cols), root, json_str(&tok)
            )),
            Err(_) => refuse(StatusCode::BAD_REQUEST, "BAD_MINT_REQUEST"),
        };
    }

    if !admin { return refuse(StatusCode::FORBIDDEN, "ADMIN_TOKEN_REQUIRED"); }
    if let Some(raw) = path.strip_prefix("/__revoke/") {
        let id = s3::percent_decode(raw);
        return match st.revoked.revoke(&id) {
            Ok(()) => json(format!("{{\"revoked\":{},\"persisted\":true}}", json_str(&id))),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => refuse(StatusCode::BAD_REQUEST, "INVALID_TOKEN_ID"),
            Err(e) => {
                log_event("error", "revocation_not_persisted", &id, &e.to_string());
                refuse(StatusCode::INTERNAL_SERVER_ERROR, "REVOKED_HERE_BUT_NOT_PERSISTED")
            }
        };
    }
    let m = &st.metrics;
    match path {
        "/__reset_stats" => { m.reset(); json("{\"reset\":true}".into()) }
        "/__metrics" => {
            let (entries, bytes, _) = st.sidecars.stats().await;
            let up = &st.upstream;
            let extra = [
                ("upstream_requests_total", "counter", up.calls.load(Relaxed)),
                ("upstream_retries_total", "counter", up.retries.load(Relaxed)),
                ("upstream_failures_total", "counter", up.failures.load(Relaxed)),
                ("sidecar_cache_entries", "gauge", entries),
                ("sidecar_cache_bytes", "gauge", bytes),
                ("buffer_bytes", "gauge", st.memory.used()),
                ("audit_queue_depth", "gauge", st.audit.queue_depth() as u64),
                ("audit_healthy", "gauge", st.audit.healthy() as u64),
                ("revoked_tokens", "gauge", st.revoked.len() as u64),
            ];
            (typed("text/plain; version=0.0.4", m.prometheus(&extra)), "CONTROL")
        }
        "/__stats" => {
            let (entries, bytes, max) = st.sidecars.stats().await;
            let remote = m.remote_bytes.load(Relaxed);
            let size = if let ProxyMode::SingleRemote { vault, .. } = &st.mode { vault.file_size } else { 0 };
            let untouched = if size > 0 { (1.0 - (remote as f64 / size as f64).min(1.0)) * 100.0 } else { 0.0 };
            json(format!(
                "{{\"verified\":{},\"tamper_blocks\":{},\"scope_denials\":{},\"untrusted_owner_blocks\":{},\"upstream_errors\":{},\"put_sealed_objects\":{},\"list_v2_calls\":{},\"streamed_responses\":{},\"remote_https_calls\":{},\"file_size\":{},\"remote_bytes_fetched\":{},\"remote_untouched_pct\":{:.3},\"bytes_sent_to_client\":{},\"bytes_redacted_zero_leak\":{},\"footer_stats_scrubbed_bytes\":{},\"cache_entries\":{},\"cache_bytes\":{},\"cache_max_bytes\":{}}}",
                m.verdict("VERIFIED"), m.verdict("REJECTED_TAMPER"), m.verdict("DENIED_SCOPE") + m.verdict("TOKEN_SCOPE_MISMATCH") + m.verdict("DENIED_LIST_SCOPE"),
                m.verdict("UNTRUSTED_OWNER_PK"), m.verdict("UPSTREAM_UNAVAILABLE"), m.verdict("PUT_SEALED"), m.verdict("LISTED"), m.streamed.load(Relaxed),
                st.upstream.calls.load(Relaxed), size, remote, untouched, m.bytes_sent.load(Relaxed), m.bytes_redacted.load(Relaxed), m.footer_scrubbed.load(Relaxed),
                entries, bytes, max
            ))
        }
        _ => refuse(StatusCode::NOT_FOUND, "NOT_FOUND"),
    }
}

// ------------------------------------------------------------------------------------------------- data plane

async fn resolve(st: &Arc<AppState>, key: &str) -> Result<(Arc<SidecarVault>, String), SidecarError> {
    let (base, dir) = match &st.mode {
        ProxyMode::SingleRemote { vault, remote_url } => return Ok((Arc::clone(vault), remote_url.clone())),
        ProxyMode::S3Gateway { upstream_base, sidecar_dir } => (upstream_base, sidecar_dir),
    };
    if key.is_empty() { return Err(SidecarError::NotFound); }
    let url = format!("{}/{}", base, s3::encode_key(key));
    let load = async {
        let owners = st.owners.clone();
        let text = match dir {
            Some(_) => None,
            None => match st.upstream.fetch_full(&format!("{}.vslice", url), MAX_SIDECAR).await {
                Ok(raw) => Some(raw),
                Err(UpstreamError::NotFound) => return Err(SidecarError::NotFound),
                Err(e) => return Err(SidecarError::Unavailable(e.to_string())),
            },
        };
        let path = dir.as_ref().map(|d| d.join(format!("{}.vslice", key)));
        let vault = tokio::task::spawn_blocking(move || match (text, path) {
            (Some(raw), _) => parse_sidecar(std::str::from_utf8(&raw).map_err(|_| "not UTF-8")?, &owners),
            (None, Some(p)) => load_sidecar(&p, &owners),
            (None, None) => Err(SidecarError::NotFound),
        })
        .await
        .map_err(|e| SidecarError::Rejected(e.to_string()))??;
        match &vault.object {
            // Otherwise storage could answer for one object with another that is just as validly sealed.
            Some(o) if o != key => Err(SidecarError::WrongObject),
            None if st.require_binding => Err(SidecarError::WrongObject),
            _ => Ok(vault),
        }
    };
    Ok((st.sidecars.get_or_load(key, load).await?, url))
}

fn sidecar_refusal(key: &str, e: SidecarError) -> Outcome {
    let (status, verdict) = match &e {
        SidecarError::NotFound => return refuse(StatusCode::NOT_FOUND, "SIDECAR_NOT_FOUND"),
        SidecarError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "UPSTREAM_UNAVAILABLE"),
        SidecarError::UntrustedOwner => (StatusCode::FORBIDDEN, "UNTRUSTED_OWNER_PK"),
        SidecarError::WrongObject => (StatusCode::BAD_GATEWAY, "OBJECT_BINDING_MISMATCH"),
        SidecarError::Rejected(_) => (StatusCode::BAD_GATEWAY, "SIDECAR_REJECTED"),
    };
    log_event(if status == StatusCode::SERVICE_UNAVAILABLE { "warn" } else { "error" }, verdict, key, &e.to_string());
    refuse(status, verdict)
}

/// Record a refusal of a request whose token did not check out.
async fn audit_anonymous(st: &AppState, verdict: &'static str, raw_token: &str, object: &str) {
    let (second, count) = &st.anon_receipts;
    let now = now_secs();
    if second.swap(now, Relaxed) != now { count.store(0, Relaxed); }
    if count.fetch_add(1, Relaxed) >= UNAUTHENTICATED_RECEIPTS_PER_SEC {
        st.metrics.receipts_suppressed.fetch_add(1, Relaxed);
        return;
    }
    // The id is whatever the client claimed, so keep it short. The log escapes it.
    let mut parts = raw_token.split('~');
    let id = match parts.next() { Some("v2" | "v3") => parts.next(), first => first };
    let token_id: String = id.unwrap_or("").chars().take(64).collect();
    let object = object.chars().take(1024).collect();
    st.audit.record(Receipt { verdict, token_id, object, ..Default::default() }).await;
}

async fn data(req: &Parts, body: &mut Option<Incoming>, st: &Arc<AppState>) -> Outcome {
    if st.draining.load(Relaxed) { return refuse(StatusCode::SERVICE_UNAVAILABLE, "DRAINING"); }
    // Serving what cannot be recorded would defeat the audit log.
    if !st.audit.healthy() { return refuse(StatusCode::SERVICE_UNAVAILABLE, "AUDIT_UNAVAILABLE"); }

    let (path, query) = (req.uri.path(), req.uri.query().unwrap_or(""));
    let has = |k: &str| query.split('&').any(|kv| kv.split('=').next() == Some(k));
    let (path_tok, obj_path) = match path.strip_prefix("/tok/") {
        Some(rest) => { let (t, k) = rest.split_once('/').unwrap_or((rest, "")); (Some(t), k) }
        None => (None, path),
    };
    let raw_tok = s3::percent_decode(path_tok.or(header(&req.headers, "x-amz-security-token")).unwrap_or(""));

    // Before anything else, so that nobody without a valid token can cause work or probe for objects.
    let tok = match st.tokens.verify(&raw_tok, &st.revoked) {
        Ok(t) => t,
        Err(reason) => {
            audit_anonymous(st, reason, &raw_tok, obj_path).await;
            return refuse(if reason == "TOKEN_REVOKED" { StatusCode::FORBIDDEN } else { StatusCode::UNAUTHORIZED }, reason);
        }
    };
    let method = &req.method;
    if method == Method::GET && query.split('&').any(|kv| kv == "list-type=2") { return list(st, &tok, path, query).await; }
    let Some(key) = s3::object_key(obj_path) else { return refuse(StatusCode::BAD_REQUEST, "INVALID_KEY") };

    match *method {
        Method::GET | Method::HEAD => {
            if !tok.read { return denied(st, "DENIED_READ", &tok, &key).await; }
            read(st, &tok, &key, method, &req.headers).await
        }
        Method::PUT => {
            // Sealing a single part, or an ACL document, as if it were the object would sign garbage.
            if ["partNumber", "uploadId", "acl", "tagging", "retention", "legal-hold"].iter().any(|k| has(k)) || req.headers.contains_key("x-amz-copy-source") {
                return refuse(StatusCode::NOT_IMPLEMENTED, "UNSUPPORTED_S3_OPERATION");
            }
            put(st, &tok, &key, &req.headers, body).await
        }
        Method::POST if has("uploads") || has("uploadId") => refuse(StatusCode::NOT_IMPLEMENTED, "UNSUPPORTED_S3_OPERATION"),
        _ => refuse(StatusCode::METHOD_NOT_ALLOWED, "METHOD_NOT_ALLOWED"),
    }
}

async fn denied(st: &AppState, verdict: &'static str, tok: &Token, object: &str) -> Outcome {
    st.audit.record(Receipt { verdict, token_id: tok.id.clone(), object: object.into(), ..Default::default() }).await;
    refuse(StatusCode::FORBIDDEN, verdict)
}

async fn list(st: &Arc<AppState>, tok: &Arc<Token>, path: &str, query: &str) -> Outcome {
    let ProxyMode::S3Gateway { upstream_base, sidecar_dir } = &st.mode else { return refuse(StatusCode::NOT_FOUND, "NOT_FOUND") };
    let Some(p) = ListParams::parse(path, query) else { return refuse(StatusCode::BAD_REQUEST, "INVALID_LIST_PREFIX") };
    if !tok.read || !tok.overlaps_prefix(&p.scope_prefix()) { return denied(st, "DENIED_LIST_SCOPE", tok, &p.scope_prefix()).await; }
    let xml = match sidecar_dir {
        Some(dir) => {
            let (dir, tok, owners) = (dir.clone(), Arc::clone(tok), st.owners.clone());
            tokio::task::spawn_blocking(move || s3::list_local(&dir, &p, &tok, &owners)).await.map_err(|e| e.to_string())
        }
        None => {
            let url = format!("{}/{}?{}", upstream_base, s3::encode_key(&p.bucket), p.upstream_query());
            match st.upstream.fetch_full(&url, MAX_LISTING).await {
                Ok(raw) => s3::filter_listing(&String::from_utf8_lossy(&raw), &p, tok),
                Err(UpstreamError::NotFound) => return refuse(StatusCode::NOT_FOUND, "BUCKET_NOT_FOUND"),
                Err(e) => Err(e.to_string()),
            }
        }
    };
    match xml {
        Ok(x) => (typed("application/xml", x), "LISTED"),
        Err(e) => {
            log_event("warn", "list_failed", path, &e);
            refuse(StatusCode::BAD_GATEWAY, "UPSTREAM_LIST_FAILED")
        }
    }
}

/// Whether the token's scope covers this object, now that its root is known.
fn in_scope(st: &AppState, tok: &Token, key: &str, vault: &SidecarVault) -> bool {
    // With a single remote file the client makes up the key, so it proves nothing; go by the sealed name.
    let key = if matches!(st.mode, ProxyMode::SingleRemote { .. }) { vault.object.as_deref().unwrap_or("") } else { key };
    tok.allows_object(key, Some(&to_hex(&vault.root)))
}

async fn read(st: &Arc<AppState>, tok: &Arc<Token>, key: &str, method: &Method, headers: &HeaderMap) -> Outcome {
    if matches!(st.mode, ProxyMode::S3Gateway { .. }) && !tok.allows_object(key, None) {
        return denied(st, "TOKEN_SCOPE_MISMATCH", tok, key).await;
    }
    let mut retried = false;
    loop {
        let (vault, url) = match resolve(st, key).await {
            Ok(v) => v,
            Err(e) => return sidecar_refusal(key, e),
        };
        if !in_scope(st, tok, key, &vault) { return denied(st, "TOKEN_SCOPE_MISMATCH", tok, key).await; }

        let etag = tok.etag(&vault.root);
        if let Some(want) = header(headers, "if-match") {
            if !want.split(',').any(|t| t.trim() == "*" || t.trim().trim_matches('"') == etag.trim_matches('"')) {
                return refuse(StatusCode::PRECONDITION_FAILED, "PRECONDITION_FAILED");
            }
        }
        let size = vault.file_size;
        let mut b = Response::builder()
            .header("Accept-Ranges", "bytes")
            .header("ETag", &etag)
            .header("Cache-Control", "private")
            .header("X-Verislice-Hash", vault.hash_algo.as_str());
        if method == Method::HEAD {
            return (b.header("Content-Length", size).header("Content-Type", "application/octet-stream").body(full(Bytes::new())).unwrap(), "HEAD");
        }
        let (start, end) = match s3::parse_range(header(headers, "range"), size) {
            ByteRange::Full => (0, size),
            ByteRange::Part(s, e) => {
                b = b.status(StatusCode::PARTIAL_CONTENT).header("Content-Range", format!("bytes {}-{}/{}", s, e - 1, size));
                (s, e)
            }
            ByteRange::Unsatisfiable => {
                let mut r = refuse(StatusCode::RANGE_NOT_SATISFIABLE, "RANGE_NOT_SATISFIABLE");
                r.0.headers_mut().insert("Content-Range", format!("bytes */{}", size).parse().unwrap());
                return r;
            }
        };

        let plan = pipeline::plan(&vault, tok, start, end);
        let mut rec = Receipt { token_id: tok.id.clone(), object: key.into(), range: (start, end), root: vault.root, ..Default::default() };
        if plan.columns.is_empty() {
            rec.verdict = "DENIED_SCOPE";
            rec.redacted = plan.redacted;
            st.audit.record(rec).await;
            return refuse(StatusCode::FORBIDDEN, "DENIED_SCOPE");
        }
        b = b.header("Content-Length", end - start).header("X-Verislice-Verdict", "VERIFIED");
        if plan.redacted_bytes > 0 { b = b.header("X-Verislice-Redacted-Bytes", plan.redacted_bytes); }

        match respond(st, tok, &vault, url, plan, rec, b).await {
            Ok(r) => return (r, "VERIFIED"),
            Err(failed) => {
                let (fault, mut rec) = *failed;
                // The object may have been re-sealed since its sidecar was cached. Look again before raising an alarm.
                let mismatch = matches!(fault, Fault::Tamper(_) | Fault::Upstream(UpstreamError::Changed(_)));
                if mismatch && !retried && matches!(st.mode, ProxyMode::S3Gateway { .. }) {
                    st.sidecars.invalidate_if(key, &vault).await;
                    retried = true;
                    if resolve(st, key).await.is_ok_and(|(v, _)| v.root != vault.root) { continue; }
                }
                let (status, verdict, detail) = match fault {
                    Fault::Tamper(col) => { rec.columns = vec![col.clone()]; (StatusCode::BAD_GATEWAY, "REJECTED_TAMPER", format!("hash mismatch in {}", col)) }
                    Fault::Upstream(UpstreamError::Changed(e)) => (StatusCode::BAD_GATEWAY, "OBJECT_CHANGED", e),
                    Fault::Upstream(UpstreamError::NotFound) => (StatusCode::NOT_FOUND, "OBJECT_NOT_FOUND", "sidecar exists, object does not".into()),
                    Fault::Upstream(e @ UpstreamError::Transient(_)) => (StatusCode::SERVICE_UNAVAILABLE, "UPSTREAM_UNAVAILABLE", e.to_string()),
                    Fault::Upstream(e) => (StatusCode::BAD_GATEWAY, "UPSTREAM_REFUSED", e.to_string()),
                    Fault::Overloaded => (StatusCode::SERVICE_UNAVAILABLE, "OVERLOADED", "no memory budget left".into()),
                };
                log_event(if verdict == "REJECTED_TAMPER" { "error" } else { "warn" }, verdict, key, &detail);
                rec.verdict = verdict;
                st.audit.record(rec).await;
                return refuse(status, verdict);
            }
        }
    }
}

fn absorb(rec: &mut Receipt, v: &Verified) {
    rec.remote_bytes += v.remote_bytes;
    rec.footer_scrubbed += v.scrubbed;
    rec.verify_us += v.verify_us;
}

/// Write the final receipt for bytes that did go out.
async fn settle(st: &AppState, plan: &Plan, mut rec: Receipt, verdict: &'static str) {
    st.metrics.bytes_sent.fetch_add(rec.bytes_forwarded as u64, Relaxed);
    st.metrics.footer_scrubbed.fetch_add(rec.footer_scrubbed as u64, Relaxed);
    if verdict == "VERIFIED" { st.metrics.bytes_redacted.fetch_add(plan.redacted_bytes as u64, Relaxed); }
    rec.verdict = verdict;
    if rec.columns.is_empty() { rec.columns = plan.columns.clone(); }
    rec.redacted = plan.redacted.clone();
    st.audit.record(rec).await;
}

/// Send the response, or give the fault back if it happened before anything was sent.
async fn respond(
    st: &Arc<AppState>, tok: &Arc<Token>, vault: &Arc<SidecarVault>, url: String, mut plan: Plan, mut rec: Receipt,
    b: hyper::http::response::Builder,
) -> Result<Resp, Box<(Fault, Receipt)>> {
    let (start, end) = rec.range;
    let small = end - start <= STREAM_THRESHOLD;
    let job = Job { state: Arc::clone(st), vault: Arc::clone(vault), url, tok: Arc::clone(tok), start, end, cache: small };
    let segments = std::mem::take(&mut plan.segments);
    let first_real = segments.iter().position(|s| !s.blank).unwrap_or(0);
    let mut parts = pipeline::run(Arc::new(job), segments);

    // Headers promise VERIFIED, so hold them back until real data has passed: all of it if small, else the first segment.
    let mut ready = Vec::new();
    while small || ready.len() <= first_real {
        match parts.next().await {
            Some(Ok(v)) => { absorb(&mut rec, &v); ready.push(v); }
            Some(Err(f)) => return Err(Box::new((f, rec))),
            None => break,
        }
    }
    if small {
        rec.bytes_forwarded = end - start;
        settle(st, &plan, rec, "VERIFIED").await;
        let mut chunks: Vec<Bytes> = ready.into_iter().flat_map(|v| v.chunks).collect();
        let body = if chunks.len() == 1 { chunks.pop().unwrap() } else { Bytes::from(chunks.concat()) };
        return Ok(b.body(full(body)).unwrap());
    }

    st.metrics.streamed.fetch_add(1, Relaxed);
    let (tx, rx) = mpsc::channel(1);
    let st = Arc::clone(st);
    tokio::spawn(async move {
        let (mut queue, mut verdict) = (ready.into_iter(), "VERIFIED");
        'send: loop {
            let v = match queue.next() {
                Some(v) => v,
                None => match parts.next().await {
                    Some(Ok(v)) => { absorb(&mut rec, &v); v }
                    Some(Err(f)) => {
                        // Some verified bytes are out already. Breaking the connection is the only honest signal left.
                        verdict = if let Fault::Tamper(col) = &f { rec.columns = vec![col.clone()]; "REJECTED_TAMPER" } else { "UPSTREAM_UNAVAILABLE" };
                        log_event("error", verdict, &rec.object, &format!("mid-stream after {} bytes: {:?}", rec.bytes_forwarded, f));
                        st.metrics.count(if verdict == "REJECTED_TAMPER" { "REJECTED_TAMPER" } else { "ABORTED_UPSTREAM" });
                        let _ = tx.send(Err(io::Error::new(io::ErrorKind::InvalidData, verdict))).await;
                        break 'send;
                    }
                    None => break 'send,
                },
            };
            for c in &v.chunks {
                if !matches!(tokio::time::timeout(CLIENT_STALL, tx.send(Ok(Frame::data(c.clone())))).await, Ok(Ok(()))) {
                    // Still leave a receipt: the client did get these bytes.
                    verdict = "CLIENT_ABORTED";
                    st.metrics.count(verdict);
                    break 'send;
                }
                rec.bytes_forwarded += c.len();
            }
        }
        settle(&st, &plan, rec, verdict).await;
    });
    Ok(b.header("X-Verislice-Mode", "streaming").body(ChannelBody(rx).boxed_unsync()).unwrap())
}

async fn put(st: &Arc<AppState>, tok: &Arc<Token>, key: &str, h: &HeaderMap, body_slot: &mut Option<Incoming>) -> Outcome {
    let ProxyMode::S3Gateway { upstream_base, sidecar_dir } = &st.mode else { return refuse(StatusCode::METHOD_NOT_ALLOWED, "METHOD_NOT_ALLOWED") };
    let Some(seed) = st.sealer_seed else { return refuse(StatusCode::FORBIDDEN, "WRITE_SEALING_DISABLED") };
    // A root-scoped token names existing content, so it can never authorise new content.
    if !tok.write || !tok.allows_object(key, Some("")) { return denied(st, "DENIED_WRITE", tok, key).await; }
    if key.ends_with(".vslice") { return refuse(StatusCode::BAD_REQUEST, "INVALID_KEY"); }

    let chunked = header(h, "content-encoding").is_some_and(|e| e.contains("aws-chunked")) || header(h, "x-amz-content-sha256").is_some_and(|v| v.starts_with("STREAMING-"));
    let decoded_len = header(h, "x-amz-decoded-content-length").and_then(|v| v.parse::<usize>().ok());
    let want_sha = header(h, "x-amz-content-sha256").filter(|v| v.len() == 64).map(str::to_ascii_lowercase);
    if body_slot.as_ref().is_some_and(|b| b.size_hint().lower() > st.max_put as u64) { return refuse(StatusCode::PAYLOAD_TOO_LARGE, "ENTITY_TOO_LARGE"); }
    // Uploads are held in memory while they are sealed, so only a few may run at once.
    let Ok(Ok(_slot)) = tokio::time::timeout(Duration::from_secs(10), st.put_slots.acquire()).await else {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "OVERLOADED");
    };
    let Some(incoming) = body_slot.take() else { return refuse(StatusCode::BAD_REQUEST, "BAD_PUT_BODY") };
    let mut incoming = Limited::new(incoming, st.max_put);
    let mut buf = bytes::BytesMut::new();
    loop {
        match tokio::time::timeout(CLIENT_STALL, incoming.frame()).await {
            Ok(Some(Ok(f))) => if let Ok(d) = f.into_data() { buf.extend_from_slice(&d) },
            Ok(None) => break,
            Ok(Some(Err(e))) if e.is::<http_body_util::LengthLimitError>() => return refuse(StatusCode::PAYLOAD_TOO_LARGE, "ENTITY_TOO_LARGE"),
            _ => return refuse(StatusCode::BAD_REQUEST, "BAD_PUT_BODY"),
        }
    }
    let mut body = buf.freeze();
    if chunked {
        match s3::decode_aws_chunked(body, decoded_len) {
            Ok(b) => body = b,
            Err(_) => return refuse(StatusCode::BAD_REQUEST, "BAD_PUT_BODY"),
        }
    }

    let (data, algo, object) = (body.clone(), st.seal_algo, key.to_string());
    let sealed = tokio::task::spawn_blocking(move || {
        if want_sha.is_some_and(|w| w != to_hex(&sha256_bytes(&data))) { return Err("SHA256"); }
        let v = seal_bytes(&data, &seed, 1024 * 1024, algo, Some(object)).map_err(|_| "SEAL")?;
        Ok((v.to_text(), v))
    })
    .await;
    let (text, vault) = match sealed {
        Ok(Ok(v)) => v,
        Ok(Err("SHA256")) => return refuse(StatusCode::BAD_REQUEST, "CONTENT_SHA256_MISMATCH"),
        _ => return refuse(StatusCode::UNPROCESSABLE_ENTITY, "SEAL_FAILED"),
    };

    // Finish even if the client hangs up: stopping between the two writes would leave the object unreadable.
    let (st2, key2) = (Arc::clone(st), key.to_string());
    let (url, dir) = (format!("{}/{}", upstream_base, s3::encode_key(key)), sidecar_dir.clone());
    let vault = Arc::new(vault);
    let (v2, size) = (Arc::clone(&vault), body.len());
    let written = tokio::spawn(async move {
        let _guard = st2.put_locks[sha256_bytes(key2.as_bytes())[0] as usize % st2.put_locks.len()].lock().await;
        st2.upstream.put_object(&url, body).await.map_err(|e| ("UPSTREAM_PUT_FAILED", e.to_string()))?;
        let side = match dir {
            Some(d) => {
                let dst = d.join(format!("{}.vslice", key2));
                tokio::task::spawn_blocking(move || {
                    std::fs::create_dir_all(dst.parent().ok_or("no parent")?).map_err(|e| e.to_string())?;
                    write_atomic(&dst, text.as_bytes())
                }).await.map_err(|e| e.to_string()).and_then(|r| r)
            }
            None => st2.upstream.put_object(&format!("{}.vslice", url), text.into()).await.map_err(|e| e.to_string()),
        };
        side.map_err(|e| ("SIDECAR_WRITE_FAILED", e))?;
        st2.sidecars.insert(&key2, v2).await;
        Ok(())
    })
    .await
    .unwrap_or_else(|e| Err(("PUT_FAILED", e.to_string())));

    let mut rec = Receipt { token_id: tok.id.clone(), object: key.into(), range: (0, size), root: vault.root, ..Default::default() };
    if let Err((verdict, e)) = written {
        log_event("error", verdict, key, &e);
        rec.verdict = verdict;
        st.audit.record(rec).await;
        return refuse(StatusCode::BAD_GATEWAY, verdict);
    }
    rec.verdict = "PUT_SEALED";
    st.audit.record(rec).await;
    let root = to_hex(&vault.root);
    let resp = Response::builder()
        .header("Content-Length", "0")
        .header("ETag", format!("\"{}\"", root))
        .header("X-Verislice-Sealed", "true")
        .header("X-Verislice-Root", root)
        .header("X-Verislice-Hash", algo.as_str());
    (resp.body(full(Bytes::new())).unwrap(), "PUT_SEALED")
}

// -------------------------------------------------------------------------------------------------- listener

async fn stop_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let (mut term, mut int) = (signal(SignalKind::terminate()).expect("SIGTERM"), signal(SignalKind::interrupt()).expect("SIGINT"));
    tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
}

pub async fn serve(st: Arc<AppState>, addr: SocketAddr, max_conns: usize, banner: String) -> Result<(), String> {
    let listener = {
        let s = if addr.is_ipv4() { tokio::net::TcpSocket::new_v4() } else { tokio::net::TcpSocket::new_v6() }.map_err(|e| e.to_string())?;
        s.set_reuseaddr(true).map_err(|e| e.to_string())?;
        s.bind(addr).map_err(|e| format!("bind {}: {}", addr, e))?;
        s.listen(4096).map_err(|e| e.to_string())?
    };
    println!("{}", banner);
    let _ = io::Write::flush(&mut io::stdout());

    let reloader = Arc::clone(&st);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let s = Arc::clone(&reloader);
            if let Ok(Err(e)) = tokio::task::spawn_blocking(move || s.revoked.reload()).await { log_event("error", "revocation_reload_failed", "", &e.to_string()); }
        }
    });

    let mut http = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    http.http1().timer(TokioTimer::new()).header_read_timeout(HEADER_TIMEOUT);
    http.http2().timer(TokioTimer::new()).max_concurrent_streams(256).keep_alive_interval(Duration::from_secs(30));
    let graceful = GracefulShutdown::new();
    let conns = Arc::new(Semaphore::new(max_conns));
    let mut stop = std::pin::pin!(stop_signal());

    loop {
        // At the limit new connections wait in the kernel's backlog rather than being accepted and starved.
        let accept = async {
            let slot = Arc::clone(&conns).acquire_owned().await.expect("never closed");
            (listener.accept().await, slot)
        };
        let (stream, slot) = tokio::select! {
            _ = &mut stop => break,
            (r, slot) = accept => match r {
                Ok((s, _)) => (s, slot),
                Err(e) => {
                    // Usually out of file descriptors. Retrying at once would only spin.
                    log_event("error", "accept_failed", "", &e.to_string());
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let _ = stream.set_nodelay(true);
        let (st, active) = (Arc::clone(&st), Arc::new(AtomicBool::new(false)));
        let seen = Arc::clone(&active);
        let svc = hyper::service::service_fn(move |req| {
            seen.store(true, Relaxed);
            handle(req, Arc::clone(&st))
        });
        let conn = graceful.watch(http.serve_connection(TokioIo::new(stream), svc).into_owned());
        tokio::spawn(async move {
            let _slot = slot;
            let mut conn = std::pin::pin!(conn);
            tokio::select! {
                _ = &mut conn => return,
                _ = tokio::time::sleep(FIRST_REQUEST) => if !active.load(Relaxed) { return },
            }
            let _ = conn.await;
        });
    }

    log_event("info", "draining", "", "stop signal received");
    st.draining.store(true, Relaxed);
    drop(listener);
    if tokio::time::timeout(DRAIN, graceful.shutdown()).await.is_err() { log_event("warn", "drain_timeout", "", "closing remaining connections"); }
    // Response tasks write their receipt right after the last byte, so let them get that far before flushing.
    tokio::time::sleep(Duration::from_millis(50)).await;
    st.audit.flush().await;
    Ok(())
}
