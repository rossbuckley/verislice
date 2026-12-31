//! Writes: single PUTs and multipart uploads, sealed on their way to storage.
//!
//! A single PUT is hashed in memory before anything is stored. A multipart upload can be far larger than
//! memory and its parts may pass through different replicas, so it is sealed at the end by reading it back.
//! Storage is not trusted with that: each part's SHA-256 travels to the client inside the part's ETag and
//! back again, and what is read back has to match it.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::{stream, StreamExt};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper::{HeaderMap, Method, Response, StatusCode};
use ring::digest::{Context, SHA256};
use tokio::sync::{mpsc, OwnedSemaphorePermit};

use crate::audit::Receipt;
use crate::cache::Cached;
use crate::crypto::{hash_subleaf, sha256_bytes, to_hex, HashAlgo};
use crate::s3::{self, Part};
use crate::server::{denied, full, header, log_event, refuse, typed, AppState, Caller, ChannelBody, Outcome, ProxyMode, CLIENT_STALL, MAX_SIDECAR};
use crate::sidecar::{assemble, hash_bytes, write_atomic, LeafStream, Shape, SidecarVault, SUB_CHUNK_SIZE};
use crate::signer::OwnerSigner;
use crate::upstream::UpstreamError;

const ST_CHUNK: usize = 1024 * 1024;
/// How long an upload may wait for memory before the client is told to try again.
const ADMISSION_WAIT: Duration = Duration::from_secs(20);
const MAX_COMPLETE_BODY: usize = 8 * 1024 * 1024;
const READ_BACK: usize = 8 * 1024 * 1024;
const READ_BACK_PARALLEL: usize = 4;
/// Largest Parquet footer or SafeTensors header accepted from a multipart upload.
const MAX_META: usize = 128 * 1024 * 1024;
/// Upper bound for one leaf's line in a sidecar, not counting unusually long column names.
const SIDECAR_LINE: usize = 160;
/// After this long, answer with 200 and keep the connection busy until sealing is done, as S3 does.
const QUIET: Duration = Duration::from_secs(6);
const KEEP_BUSY: Duration = Duration::from_secs(3);

/// One lock per object being written, so that two uploads of a key through this gateway cannot pair one's
/// data with the other's sidecar.
#[derive(Default)]
pub struct KeyLocks(Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>);

impl KeyLocks {
    async fn lock(&self, key: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let m = {
            let mut all = self.0.lock().unwrap();
            if all.len() >= 1024 { all.retain(|_, w| w.strong_count() > 0); }
            let known = all.get(key).and_then(Weak::upgrade);
            known.unwrap_or_else(|| {
                let m = Arc::default();
                all.insert(key.into(), Arc::downgrade(&m));
                m
            })
        };
        m.lock_owned().await
    }
}

struct Target<'a> {
    st: &'a Arc<AppState>,
    who: &'a Caller,
    key: &'a str,
    url: String,
    dir: Option<PathBuf>,
}

/// Every write. `query` has been checked for operations the gateway does not support.
pub async fn write(
    st: &Arc<AppState>, who: &Caller, key: &str, method: &Method, query: &str, h: &HeaderMap, body: &mut Option<Incoming>,
) -> Outcome {
    let tok = &who.tok;
    let ProxyMode::S3Gateway { upstream_base, sidecar_dir } = &st.mode else { return refuse(StatusCode::METHOD_NOT_ALLOWED, "METHOD_NOT_ALLOWED") };
    if st.sealer.is_none() { return refuse(StatusCode::FORBIDDEN, "WRITE_SEALING_DISABLED"); }
    // A root-scoped token names existing content, so it can never authorise new content.
    if !tok.write || !tok.allows_object(key, Some("")) { return denied(st, "DENIED_WRITE", tok, key).await; }
    if key.ends_with(".vslice") || !key.contains('/') { return refuse(StatusCode::BAD_REQUEST, "INVALID_KEY"); }
    let t = Target { st, who, key, url: s3::encode_url(upstream_base, key), dir: sidecar_dir.clone() };

    let upload = s3::query_param(query, "uploadId").filter(|u| !u.is_empty());
    let part = s3::query_param(query, "partNumber").map(|n| n.parse::<u32>().ok().filter(|n| (1..=10_000).contains(n)));
    let starts = query.split('&').any(|kv| kv == "uploads" || kv == "uploads=");
    match (method, upload, part) {
        (&Method::PUT, None, None) if !starts => put(t, h, body).await,
        (&Method::PUT, Some(id), Some(Some(n))) => put_part(t, h, body, &id, n).await,
        (&Method::POST, None, None) if starts => create(t).await,
        (&Method::POST, Some(id), None) => complete(t, body, id).await,
        (&Method::DELETE, Some(id), None) => abort(t, &id).await,
        (&Method::PUT | &Method::POST, ..) => refuse(StatusCode::BAD_REQUEST, "INVALID_UPLOAD_REQUEST"),
        _ => refuse(StatusCode::METHOD_NOT_ALLOWED, "METHOD_NOT_ALLOWED"),
    }
}

/// Read a request body of at most `max` bytes.
async fn collect(body: &mut Option<Incoming>, max: usize) -> Result<Bytes, Outcome> {
    let mut incoming = Limited::new(body.take().ok_or_else(|| refuse(StatusCode::BAD_REQUEST, "BAD_PUT_BODY"))?, max);
    let mut buf = BytesMut::new();
    loop {
        match tokio::time::timeout(CLIENT_STALL, incoming.frame()).await {
            Ok(Some(Ok(f))) => if let Ok(d) = f.into_data() { buf.extend_from_slice(&d) },
            Ok(None) => return Ok(buf.freeze()),
            Ok(Some(Err(e))) if e.is::<http_body_util::LengthLimitError>() => return Err(refuse(StatusCode::PAYLOAD_TOO_LARGE, "ENTITY_TOO_LARGE")),
            _ => return Err(refuse(StatusCode::BAD_REQUEST, "BAD_PUT_BODY")),
        }
    }
}

struct Received {
    body: Bytes,
    sha256: [u8; 32],
    _memory: OwnedSemaphorePermit,
}

/// Take in an object or a part: wait for memory, read it, remove the SDK's framing and check its hash.
async fn receive(t: &Target<'_>, h: &HeaderMap, slot: &mut Option<Incoming>) -> Result<Received, Outcome> {
    let st = t.st;
    let chunked = header(h, "content-encoding").is_some_and(|e| e.contains("aws-chunked")) || header(h, "x-amz-content-sha256").is_some_and(|v| v.starts_with("STREAMING-"));
    let decoded_len = header(h, "x-amz-decoded-content-length").and_then(|v| v.parse::<usize>().ok());
    let want_sha = header(h, "x-amz-content-sha256").filter(|v| v.len() == 64).map(str::to_ascii_lowercase);

    let hint = slot.as_ref().map(Body::size_hint).unwrap_or_default();
    if hint.lower() > st.max_put as u64 { return Err(refuse(StatusCode::PAYLOAD_TOO_LARGE, "ENTITY_TOO_LARGE")); }
    let size = hint.exact().map_or(st.max_put, |n| n as usize);
    if let Some(l) = &t.who.lim {
        // Without a Content-Length, wait for earlier traffic only. The bill follows once the size is known.
        if l.pace(if hint.exact().is_some() { size } else { 0 }, true).await.is_err() { return Err(refuse(StatusCode::SERVICE_UNAVAILABLE, "RATE_LIMITED")); }
    }
    // Framed bodies exist twice for a moment while the framing is removed.
    let need = st.upload_memory.acquire(size * (1 + chunked as usize));
    let Ok(memory) = tokio::time::timeout(ADMISSION_WAIT, need).await else { return Err(refuse(StatusCode::SERVICE_UNAVAILABLE, "OVERLOADED")) };

    let mut body = collect(slot, st.max_put).await?;
    if let (Some(l), None) = (&t.who.lim, hint.exact()) { l.charge(body.len()); }
    if chunked { body = s3::decode_aws_chunked(body, decoded_len).map_err(|_| refuse(StatusCode::BAD_REQUEST, "BAD_PUT_BODY"))?; }
    let data = body.clone();
    let sha256 = cpu(st, move || sha256_bytes(&data)).await.map_err(|_| refuse(StatusCode::INTERNAL_SERVER_ERROR, "PUT_FAILED"))?;
    if want_sha.is_some_and(|w| w != to_hex(&sha256)) { return Err(refuse(StatusCode::BAD_REQUEST, "CONTENT_SHA256_MISMATCH")); }
    Ok(Received { body, sha256, _memory: memory })
}

/// Run CPU-bound work off the async threads, with no more of it at once than there are cores.
async fn cpu<T: Send + 'static>(st: &AppState, f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    let _slot = st.hash_slots.acquire().await.expect("never closed");
    tokio::task::spawn_blocking(f).await.map_err(|e| e.to_string())
}

/// Why an upload failed: status, verdict and what to log.
type Failure = (StatusCode, &'static str, String);

fn upstream_failure(e: UpstreamError) -> Failure {
    let detail = e.to_string();
    match e {
        // Mistakes only the client can fix, under the names its SDK knows.
        UpstreamError::Refused { code, .. } => match code.as_str() {
            "EntityTooSmall" => (StatusCode::BAD_REQUEST, "EntityTooSmall", detail),
            "InvalidPart" => (StatusCode::BAD_REQUEST, "InvalidPart", detail),
            "InvalidPartOrder" => (StatusCode::BAD_REQUEST, "InvalidPartOrder", detail),
            _ => (StatusCode::BAD_GATEWAY, "UPSTREAM_PUT_FAILED", detail),
        },
        UpstreamError::Transient(_) => (StatusCode::SERVICE_UNAVAILABLE, "UPSTREAM_UNAVAILABLE", detail),
        _ => (StatusCode::BAD_GATEWAY, "UPSTREAM_PUT_FAILED", detail),
    }
}

fn fail(key: &str, f: Failure) -> Outcome {
    log_event(if f.0.is_server_error() { "error" } else { "warn" }, f.1, key, &f.2);
    refuse(f.0, f.1)
}

/// Sign the seal and put it where readers look for it. From then on it is the current one.
async fn publish(st: &Arc<AppState>, key: &str, url: &str, dir: Option<PathBuf>, vault: SidecarVault) -> Result<Arc<SidecarVault>, Failure> {
    let text = vault.to_text();
    let failed = |e: String| (StatusCode::BAD_GATEWAY, "SIDECAR_WRITE_FAILED", e);
    let etag = match dir {
        Some(d) => {
            let dst = d.join(format!("{}.vslice", key));
            tokio::task::spawn_blocking(move || {
                std::fs::create_dir_all(dst.parent().ok_or("no parent")?).map_err(|e| e.to_string())?;
                write_atomic(&dst, text.as_bytes())
            })
            .await
            .map_err(|e| failed(e.to_string()))?
            .map_err(failed)?;
            None
        }
        None => {
            let body = Bytes::from(text);
            let sha = sha256_bytes(&body);
            st.upstream.put(&format!("{}.vslice", url), body, &sha).await.map_err(|e| failed(e.to_string()))?.etag
        }
    };
    let vault = Arc::new(vault);
    st.sidecars.insert(key, Cached::new(Arc::clone(&vault), etag)).await;
    Ok(vault)
}

fn sealer(st: &AppState) -> &OwnerSigner {
    st.sealer.as_ref().expect("checked by write()")
}

fn sign_failure(e: String) -> Failure {
    (StatusCode::SERVICE_UNAVAILABLE, "SIGNER_UNAVAILABLE", e)
}

async fn put(t: Target<'_>, h: &HeaderMap, slot: &mut Option<Incoming>) -> Outcome {
    let got = match receive(&t, h, slot).await { Ok(r) => r, Err(o) => return o };
    let (data, algo, object) = (got.body.clone(), t.st.seal_algo, t.key.to_string());
    let hashed = cpu(t.st, move || hash_bytes(&data, ST_CHUNK, algo, Some(object))).await.and_then(|r| r);
    let mut vault = match hashed { Ok(v) => v, Err(e) => return fail(t.key, (StatusCode::UNPROCESSABLE_ENTITY, "SEAL_FAILED", e)) };
    // Signed before anything is stored, so that a signer that is down costs nothing.
    if let Err(e) = vault.sign(sealer(t.st)).await { return fail(t.key, sign_failure(e)); }

    let (st, key, url, dir, tok) = (Arc::clone(t.st), t.key.to_string(), t.url, t.dir, Arc::clone(&t.who.tok));
    let mut rec = Receipt { token_id: tok.id.clone(), object: key.clone(), range: (0, got.body.len()), root: vault.root, ..Default::default() };
    // Finish even if the client hangs up: stopping between the two writes would leave the object unreadable.
    let task = tokio::spawn(async move {
        let _guard = st.put_locks.lock(&key).await;
        let res = async {
            let stored = st.upstream.put(&url, got.body.clone(), &got.sha256).await.map_err(upstream_failure)?;
            vault.version_id = stored.version;
            publish(&st, &key, &url, dir, vault).await
        }
        .await;
        rec.verdict = res.as_ref().map_or_else(|f| f.1, |_| "PUT_SEALED");
        st.audit.record(rec).await;
        res
    });
    match task.await {
        Ok(Ok(v)) => (sealed(&v).header("Content-Length", "0").body(full(Bytes::new())).unwrap(), "PUT_SEALED"),
        Ok(Err(f)) => fail(t.key, f),
        Err(e) => fail(t.key, (StatusCode::INTERNAL_SERVER_ERROR, "PUT_FAILED", e.to_string())),
    }
}

fn sealed(v: &SidecarVault) -> hyper::http::response::Builder {
    let root = to_hex(&v.root);
    Response::builder()
        .header("ETag", format!("\"{}\"", root))
        .header("X-Verislice-Sealed", "true")
        .header("X-Verislice-Root", root)
        .header("X-Verislice-Hash", v.hash_algo.as_str())
}

// ------------------------------------------------------------------------------------------------- multipart

fn no_such_upload(e: UpstreamError) -> Failure {
    match e {
        UpstreamError::NotFound => (StatusCode::NOT_FOUND, "NO_SUCH_UPLOAD", "unknown upload id".into()),
        e => upstream_failure(e),
    }
}

async fn create(t: Target<'_>) -> Outcome {
    match t.st.upstream.create_multipart(&t.url).await {
        Ok(id) => (typed("application/xml", s3::upload_xml("InitiateMultipartUploadResult", t.key, &[("UploadId", &id)])), "MULTIPART_CREATED"),
        Err(e) => fail(t.key, upstream_failure(e)),
    }
}

async fn put_part(t: Target<'_>, h: &HeaderMap, slot: &mut Option<Incoming>, upload: &str, number: u32) -> Outcome {
    let got = match receive(&t, h, slot).await { Ok(r) => r, Err(o) => return o };
    let url = format!("{}?partNumber={}&uploadId={}", t.url, number, crate::sigv4::uri_encode(upload.as_bytes(), false));
    match t.st.upstream.put(&url, got.body.clone(), &got.sha256).await {
        Ok(stored) => {
            let Some(upstream_etag) = stored.etag else { return fail(t.key, (StatusCode::BAD_GATEWAY, "UPSTREAM_PUT_FAILED", "part stored without a usable ETag".into())) };
            let p = Part { number, sha256: got.sha256, size: got.body.len(), upstream_etag };
            (Response::builder().header("Content-Length", "0").header("ETag", format!("\"{}\"", p.etag())).body(full(Bytes::new())).unwrap(), "PART_STORED")
        }
        Err(e) => fail(t.key, no_such_upload(e)),
    }
}

async fn abort(t: Target<'_>, upload: &str) -> Outcome {
    match t.st.upstream.abort_multipart(&t.url, upload).await {
        Ok(()) => (Response::builder().status(StatusCode::NO_CONTENT).body(full(Bytes::new())).unwrap(), "MULTIPART_ABORTED"),
        Err(e) => fail(t.key, no_such_upload(e)),
    }
}

async fn complete(t: Target<'_>, slot: &mut Option<Incoming>, upload: String) -> Outcome {
    let body = match collect(slot, MAX_COMPLETE_BODY).await { Ok(b) => b, Err(o) => return o };
    let parts = match s3::parse_complete(&String::from_utf8_lossy(&body)) { Ok(p) => p, Err(code) => return refuse(StatusCode::BAD_REQUEST, code) };
    let size = parts.iter().try_fold(0usize, |a, p| a.checked_add(p.size)).unwrap_or(usize::MAX);
    // Checked before storage puts the object together, because afterwards the previous one may be gone.
    if size.div_ceil(SUB_CHUNK_SIZE).saturating_mul(SIDECAR_LINE) > MAX_SIDECAR { return refuse(StatusCode::PAYLOAD_TOO_LARGE, "ENTITY_TOO_LARGE"); }

    let (st, key, url, dir) = (Arc::clone(t.st), t.key.to_string(), t.url, t.dir);
    let (mut rec, lim) = (Receipt { token_id: t.who.tok.id.clone(), object: key.clone(), range: (0, size), ..Default::default() }, t.who.lim.clone());
    // Runs on if the client hangs up. A client that retries finds the object already sealed, or seals it again.
    let mut task = tokio::spawn(async move {
        let _lim = lim;
        let _guard = st.put_locks.lock(&key).await;
        let res = finish(&st, &key, &url, dir, &upload, parts, size).await;
        rec.verdict = match &res {
            Ok(v) => { (rec.root, rec.remote_bytes) = (v.root, size); "PUT_SEALED" }
            Err(f) => f.1,
        };
        st.audit.record(rec).await;
        res
    });

    let xml = |key: &str, v: &SidecarVault| s3::upload_xml("CompleteMultipartUploadResult", key, &[("ETag", &format!("\"{}\"", to_hex(&v.root)))]);
    let lost = |e: tokio::task::JoinError| (StatusCode::INTERNAL_SERVER_ERROR, "PUT_FAILED", e.to_string());
    if let Ok(done) = tokio::time::timeout(QUIET, &mut task).await {
        return match done.map_err(lost).and_then(|r| r) {
            Ok(v) => {
                let body = xml(t.key, &v);
                (sealed(&v).header("Content-Type", "application/xml").header("Content-Length", body.len()).body(full(body)).unwrap(), "PUT_SEALED")
            }
            Err(f) => fail(t.key, f),
        };
    }

    let (tx, rx) = mpsc::channel(4);
    let (st, key) = (Arc::clone(t.st), t.key.to_string());
    tokio::spawn(async move {
        let _ = tx.send(Ok(Frame::data(Bytes::from_static(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")))).await;
        let done = loop {
            match tokio::time::timeout(KEEP_BUSY, &mut task).await {
                Ok(r) => break r.map_err(lost).and_then(|r| r),
                // Does nothing if the client is gone or not reading. The work goes on either way.
                Err(_) => { let _ = tx.try_send(Ok(Frame::data(Bytes::from_static(b" ")))); }
            }
        };
        let (body, verdict) = match done {
            Ok(v) => (xml(&key, &v), "PUT_SEALED"),
            Err(f) => {
                let verdict = fail(&key, f.clone()).1;
                // The status line is long gone, so this has to say whether a retry can help.
                let code = if f.0 == StatusCode::SERVICE_UNAVAILABLE { "InternalError" } else { verdict };
                (format!("<Error><Code>{}</Code><Message>{}</Message></Error>", code, verdict), verdict)
            }
        };
        st.metrics.count(verdict);
        let _ = tokio::time::timeout(CLIENT_STALL, tx.send(Ok(Frame::data(Bytes::from(body))))).await;
    });
    (Response::builder().header("Content-Type", "application/xml").body(ChannelBody(rx).boxed_unsync()).unwrap(), "MULTIPART_SEALING")
}

/// Have storage assemble the object, then prove it is what the client sent and seal it.
async fn finish(st: &Arc<AppState>, key: &str, url: &str, dir: Option<PathBuf>, upload: &str, parts: Vec<Part>, size: usize) -> Result<Arc<SidecarVault>, Failure> {
    let (version, resumed) = match st.upstream.complete_multipart(url, upload, s3::render_complete(&parts)).await {
        Ok(s) => (s.version, false),
        // Perhaps an earlier attempt got this far and was cut off before sealing. The part hashes will tell.
        Err(UpstreamError::NotFound) => match st.upstream.head(url).await {
            Ok(s) => (s.version, true),
            Err(e) => return Err(no_such_upload(e)),
        },
        Err(e) => return Err(upstream_failure(e)),
    };
    let at = version_url(url, version.as_deref());
    let mut vault = read_back(st, &at, parts, size, st.seal_algo, key).await.map_err(|e| match e {
        ReadBack::Upstream(e @ UpstreamError::Transient(_)) => upstream_failure(e),
        ReadBack::Format(e) if !resumed => (StatusCode::UNPROCESSABLE_ENTITY, "SEAL_FAILED", e),
        // After a resume the object at this key is simply another one.
        _ if resumed => (StatusCode::NOT_FOUND, "NO_SUCH_UPLOAD", "unknown upload id, and the stored object is not this upload".into()),
        ReadBack::Upstream(e) => (StatusCode::BAD_GATEWAY, "OBJECT_CHANGED", e.to_string()),
        ReadBack::Mismatch(e) | ReadBack::Format(e) => (StatusCode::BAD_GATEWAY, "REJECTED_TAMPER", e),
    })?;
    vault.version_id = version;
    vault.sign(sealer(st)).await.map_err(sign_failure)?;
    publish(st, key, url, dir, vault).await
}

/// URL of one stored version, or of whatever is current if the bucket keeps none.
pub fn version_url(url: &str, version: Option<&str>) -> String {
    version.map_or_else(|| url.to_string(), |v| format!("{}?versionId={}", url, crate::sigv4::uri_encode(v.as_bytes(), false)))
}

#[derive(Debug)]
enum ReadBack {
    Upstream(UpstreamError),
    /// Not a file the gateway can seal.
    Format(String),
    /// Not the bytes the client uploaded.
    Mismatch(String),
}

/// Checks a stream of bytes against the hashes of the parts it is made of.
struct PartStream {
    parts: std::vec::IntoIter<Part>,
    current: Option<(Part, Context, usize)>,
}

impl PartStream {
    fn feed(&mut self, mut data: &[u8]) -> Result<(), ReadBack> {
        while !data.is_empty() {
            let (part, mut ctx, left) = match self.current.take() {
                Some(c) => c,
                None => {
                    let p = self.parts.next().ok_or_else(|| ReadBack::Mismatch("object is longer than its parts".into()))?;
                    let n = p.size;
                    (p, Context::new(&SHA256), n)
                }
            };
            let (now, later) = data.split_at(data.len().min(left));
            ctx.update(now);
            data = later;
            if now.len() < left {
                self.current = Some((part, ctx, left - now.len()));
            } else if ctx.finish().as_ref() != part.sha256 {
                return Err(ReadBack::Mismatch(format!("part {} does not match what was uploaded", part.number)));
            }
        }
        Ok(())
    }
}

/// Hash the leaves of a stored object while checking every byte against the client's part hashes.
async fn read_back(st: &Arc<AppState>, url: &str, parts: Vec<Part>, size: usize, algo: HashAlgo, key: &str) -> Result<SidecarVault, ReadBack> {
    let _memory = st.upload_memory.acquire(READ_BACK * (READ_BACK_PARALLEL + 1)).await;
    let fetch = |r: std::ops::Range<usize>| {
        let (st, url) = (Arc::clone(st), url.to_string());
        async move { st.upstream.fetch_range(&url, r.start, r.end).await.map_err(ReadBack::Upstream) }
    };
    if size < 12 { return Err(ReadBack::Format("Not a Parquet or SafeTensors file".into())); }

    // The leaves depend on the footer or header, which therefore has to be read ahead of the rest.
    let (head, tail) = tokio::try_join!(fetch(0..12), fetch(size - 12..size))?;
    let shape = Shape::detect(size, &head, &tail).map_err(ReadBack::Format)?;
    let range = shape.meta_range(size);
    if range.len() > MAX_META { return Err(ReadBack::Format("file metadata is too large".into())); }
    let meta = fetch(range.clone()).await?;
    let early = meta.clone();
    let leaves = cpu(st, move || shape.leaves(size, &early, ST_CHUNK)).await.and_then(|r| r).map_err(ReadBack::Format)?;
    let labels: usize = leaves.iter().map(|l| l.column.len() + 100).sum();
    if labels > MAX_SIDECAR { return Err(ReadBack::Format("too many columns or tensors to seal".into())); }

    // Nothing vouches for these bytes yet. Remember what they hash to, and compare once they come by again.
    let mut early: Vec<(usize, [u8; 32])> = Vec::new();
    for (i, l) in leaves.iter().enumerate() {
        if l.abs_start == range.start && l.abs_end == range.end { early.push((i, hash_subleaf(algo, l, &meta))); }
        if l.abs_end == 4 { early.push((i, hash_subleaf(algo, l, &head[..4]))); }
    }
    drop(meta);

    let mut chunks = stream::iter((0..size).step_by(READ_BACK).map(|s| fetch(s..(s + READ_BACK).min(size)))).buffered(READ_BACK_PARALLEL);
    let mut check = PartStream { parts: parts.into_iter(), current: None };
    let mut hash = LeafStream::new(algo, leaves);
    while let Some(c) = chunks.next().await {
        let a = c?;
        st.metrics.remote_bytes.fetch_add(a.len() as u64, Relaxed);
        let b = a.clone();
        // Two hashes over the same bytes, side by side.
        let (x, y) = tokio::join!(
            cpu(st, move || { let r = check.feed(&a); (check, r) }),
            cpu(st, move || { hash.feed(&b); hash }),
        );
        let died = |e: String| ReadBack::Upstream(UpstreamError::Transient(e));
        let (c, r) = x.map_err(died)?;
        r?;
        (check, hash) = (c, y.map_err(died)?);
    }
    if early.iter().any(|(i, h)| hash.hashes.get(*i) != Some(h)) { return Err(ReadBack::Mismatch("storage returned two versions of the file's metadata".into())); }
    assemble(size, algo, hash.leaves, hash.hashes, Some(key.into())).map_err(ReadBack::Format)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(sizes: &[usize], data: &[u8]) -> PartStream {
        let mut at = 0;
        let parts: Vec<Part> = sizes.iter().enumerate().map(|(i, &size)| {
            at += size;
            Part { number: i as u32 + 1, sha256: sha256_bytes(&data[at - size..at]), size, upstream_etag: "x".into() }
        }).collect();
        PartStream { parts: parts.into_iter(), current: None }
    }

    #[test]
    fn parts_are_checked_across_piece_boundaries() {
        let data: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        for n in [1, 3, 256, 1000] {
            assert!(data.chunks(n).try_fold(stream(&[400, 0, 1, 599], &data), |mut s, c| s.feed(c).map(|_| s)).is_ok(), "{n}");
            let mut bad = data.clone();
            bad[700] ^= 1;
            assert!(bad.chunks(n).try_fold(stream(&[400, 600], &data), |mut s, c| s.feed(c).map(|_| s)).is_err(), "{n}");
        }
        assert!(stream(&[400], &data).feed(&data).is_err(), "longer than its parts");
    }
}
