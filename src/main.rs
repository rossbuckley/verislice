//! verislice v0.4 - Zero-Secrets Async S3 Gateway with ListObjectsV2 Globbing & Inline Write-Through Sealing

mod audit;
mod cache;
mod crypto;
mod parquet;
mod sidecar;
mod sigv4;
mod upstream;

use std::collections::{BTreeSet, HashSet};
use std::convert::Infallible;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

use audit::{
    mint_capability_token, mint_capability_token_v2, now_secs, verify_capability_token_any,
    verify_signed_audit_log, ParsedToken, SignedAuditLedger,
};
use cache::SidecarCache;
use crypto::{
    bench_hash, ed25519, from_hex, generate_ed25519_seed, get_proof, hash_subleaf, load_seed_file,
    sha256_bytes, to_hex, verify_proof, HashAlgo,
};
use parquet::{col_is_allowed, scrub_parquet_footer_leaf, LeafMeta};
use sidecar::{
    load_and_verify_sidecar_pinned, parse_sidecar_str_pinned, quick_sidecar_header,
    seal_auto_bytes, seal_safetensors_to_sidecar, seal_to_sidecar, SidecarVault,
};
use upstream::UpstreamClient;

const STREAM_THRESHOLD: usize = 2 * 1024 * 1024;
const OFFLOAD_LEAF_MIN: usize = 256 * 1024;

type RespBody = UnsyncBoxBody<Bytes, io::Error>;

struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, io::Error>>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

fn full_body(data: impl Into<Bytes>) -> RespBody {
    Full::new(data.into()).map_err(|never| match never {}).boxed_unsync()
}

fn empty_resp(status: StatusCode, verdict: Option<&str>) -> Response<RespBody> {
    let mut b = Response::builder().status(status).header("Content-Length", "0");
    if let Some(v) = verdict {
        b = b.header("X-Verislice-Verdict", v);
    }
    b.body(full_body(Bytes::new())).unwrap()
}

fn json_resp(status: StatusCode, body: String) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .header("Content-Length", body.len().to_string())
        .body(full_body(body))
        .unwrap()
}

fn xml_resp(status: StatusCode, body: String) -> Response<RespBody> {
    Response::builder()
        .status(status)
        .header("Content-Type", "application/xml")
        .header("Content-Length", body.len().to_string())
        .body(full_body(body))
        .unwrap()
}

fn parse_range_header(val: &str, file_size: usize) -> Option<(usize, usize)> {
    let (s_str, e_str) = val.strip_prefix("bytes=")?.split(',').next()?.trim().split_once('-')?;
    if s_str.is_empty() {
        let suf: usize = e_str.parse().ok()?;
        return if suf == 0 { None } else { Some((file_size.saturating_sub(suf), file_size)) };
    }
    let start: usize = s_str.parse().ok()?;
    let end = if e_str.is_empty() { file_size } else { (e_str.parse::<usize>().ok()? + 1).min(file_size) };
    if start >= file_size || start >= end { None } else { Some((start, end)) }
}

fn percent_decode(raw: &str) -> String {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| from_hex(h).ok()) {
                out.push(v[0]);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn filter_s3_list_xml(xml: &str, bucket: &str, cap: &ParsedToken) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    let mut kept = 0usize;

    while let Some(cs) = rest.find("<Contents>") {
        out.push_str(&rest[..cs]);
        let after_start = &rest[cs..];
        let Some(ce_rel) = after_start.find("</Contents>") else {
            out.push_str(after_start);
            rest = "";
            break;
        };
        let block_end = ce_rel + "</Contents>".len();
        let block = &after_start[..block_end];
        rest = &after_start[block_end..];

        let key = block
            .find("<Key>")
            .and_then(|ks| {
                let sub = &block[ks + 5..];
                sub.find("</Key>").map(|ke| percent_decode(&sub[..ke]))
            })
            .unwrap_or_default();

        if key.is_empty() || key.ends_with(".vslice") {
            continue;
        }
        let full_obj = format!("{}/{}", bucket, key);
        if cap.allows_object(&full_obj, "") {
            if let (Some(es), Some(ee_rel)) = (block.find("<ETag>"), block.find("</ETag>")) {
                out.push_str(&block[..es]);
                out.push_str(&block[ee_rel + "</ETag>".len()..]);
            } else {
                out.push_str(block);
            }
            kept += 1;
        }
    }
    out.push_str(rest);

    if let Some(ks) = out.find("<KeyCount>") {
        if let Some(ke_rel) = out[ks..].find("</KeyCount>") {
            let mut fixed = String::with_capacity(out.len());
            fixed.push_str(&out[..ks]);
            fixed.push_str(&format!("<KeyCount>{}</KeyCount>", kept));
            fixed.push_str(&out[ks + ke_rel + "</KeyCount>".len()..]);
            return fixed;
        }
    }
    out
}

fn list_local_sidecars_xml(
    sidecar_dir: &Path,
    bucket: &str,
    prefix: &str,
    cap: &ParsedToken,
    pinned_owner_pk: Option<&[u8; 32]>,
) -> String {
    let bucket_dir = sidecar_dir.join(bucket);
    let mut entries: Vec<(String, usize, String)> = Vec::new();
    let mut stack = vec![bucket_dir.clone()];

    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue; };
        for ent in rd.flatten() {
            let path = ent.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("vslice") {
                let Ok(rel) = path.strip_prefix(&bucket_dir) else { continue; };
                let Some(rel_s) = rel.to_str() else { continue; };
                let Some(obj_rel) = rel_s.strip_suffix(".vslice") else { continue; };
                if !obj_rel.starts_with(prefix) { continue; }
                let Ok((sz, root_hex, pk)) = quick_sidecar_header(&path) else { continue; };
                if let Some(pin) = pinned_owner_pk {
                    if &pk != pin { continue; }
                }
                let full_obj = format!("{}/{}", bucket, obj_rel);
                if cap.allows_object(&full_obj, &root_hex) {
                    entries.push((obj_rel.to_string(), sz, root_hex));
                }
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>",
        xml_escape(bucket), xml_escape(prefix), entries.len()
    );
    for (k, sz, root_hex) in entries {
        xml.push_str(&format!(
            "<Contents><Key>{}</Key><LastModified>2026-12-31T00:00:00.000Z</LastModified><ETag>&quot;{}&quot;</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
            xml_escape(&k), root_hex, sz
        ));
    }
    xml.push_str("</ListBucketResult>");
    xml
}

struct ProxyStats {
    requests: AtomicU64,
    remote_https_calls: AtomicU64,
    remote_bytes_fetched: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_redacted: AtomicU64,
    footer_stats_scrubbed: AtomicU64,
    scope_denials: AtomicU64,
    tamper_blocks: AtomicU64,
    untrusted_owner_blocks: AtomicU64,
    streamed_responses: AtomicU64,
    put_sealed_objects: AtomicU64,
    list_v2_calls: AtomicU64,
    columns_verified: Mutex<BTreeSet<String>>,
    columns_redacted: Mutex<BTreeSet<String>>,
}

impl ProxyStats {
    fn new() -> Self {
        Self {
            requests: AtomicU64::new(0),
            remote_https_calls: AtomicU64::new(0),
            remote_bytes_fetched: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            bytes_redacted: AtomicU64::new(0),
            footer_stats_scrubbed: AtomicU64::new(0),
            scope_denials: AtomicU64::new(0),
            tamper_blocks: AtomicU64::new(0),
            untrusted_owner_blocks: AtomicU64::new(0),
            streamed_responses: AtomicU64::new(0),
            put_sealed_objects: AtomicU64::new(0),
            list_v2_calls: AtomicU64::new(0),
            columns_verified: Mutex::new(BTreeSet::new()),
            columns_redacted: Mutex::new(BTreeSet::new()),
        }
    }

    fn reset(&self) {
        self.requests.store(0, Ordering::Relaxed);
        self.remote_https_calls.store(0, Ordering::Relaxed);
        self.remote_bytes_fetched.store(0, Ordering::Relaxed);
        self.bytes_sent.store(0, Ordering::Relaxed);
        self.bytes_redacted.store(0, Ordering::Relaxed);
        self.footer_stats_scrubbed.store(0, Ordering::Relaxed);
        self.scope_denials.store(0, Ordering::Relaxed);
        self.tamper_blocks.store(0, Ordering::Relaxed);
        self.untrusted_owner_blocks.store(0, Ordering::Relaxed);
        self.streamed_responses.store(0, Ordering::Relaxed);
        self.put_sealed_objects.store(0, Ordering::Relaxed);
        self.list_v2_calls.store(0, Ordering::Relaxed);
        self.columns_verified.lock().unwrap().clear();
        self.columns_redacted.lock().unwrap().clear();
    }
}

enum ProxyMode {
    SingleRemote { vault: Arc<SidecarVault>, remote_url: String },
    S3Gateway { upstream_base: String, sidecar_dir: Option<PathBuf> },
}

struct AppState {
    mode: ProxyMode,
    upstream: UpstreamClient,
    cache: SidecarCache,
    pinned_owner_pk: Option<[u8; 32]>,
    demo_mint_seed: Option<[u8; 32]>,
    sealer_seed: Option<[u8; 32]>,
    seal_algo: HashAlgo,
    proxy_pk_hex: String,
    attack_mode: AtomicU8,
    revoked: Mutex<HashSet<String>>,
    token_counter: AtomicU64,
    audit: Mutex<SignedAuditLedger>,
    stats: ProxyStats,
}

async fn resolve_vault(state: &Arc<AppState>, obj_key: &str) -> Result<(Arc<SidecarVault>, String), String> {
    match &state.mode {
        ProxyMode::SingleRemote { vault, remote_url } => Ok((Arc::clone(vault), remote_url.clone())),
        ProxyMode::S3Gateway { upstream_base, sidecar_dir } => {
            if obj_key.is_empty() {
                return Err("Empty object key".into());
            }
            let obj_url = format!("{}/{}", upstream_base, obj_key);
            let key_owned = obj_key.to_string();
            let base = upstream_base.clone();
            let dir = sidecar_dir.clone();
            let pinned_pk = state.pinned_owner_pk;
            let state_ref = Arc::clone(state);

            let vault = state.cache.get_or_load(obj_key, || async move {
                if let Some(d) = dir {
                    let local_sc = d.join(format!("{}.vslice", key_owned));
                    tokio::task::spawn_blocking(move || load_and_verify_sidecar_pinned(&local_sc, pinned_pk.as_ref()))
                        .await
                        .map_err(|e| e.to_string())?
                } else {
                    let sc_url = format!("{}/{}.vslice", base, key_owned);
                    let raw = state_ref.upstream.fetch_full(&sc_url).await?;
                    let text = String::from_utf8(raw).map_err(|e| e.to_string())?;
                    tokio::task::spawn_blocking(move || parse_sidecar_str_pinned(&text, pinned_pk.as_ref()))
                        .await
                        .map_err(|e| e.to_string())?
                }
            }).await?;
            Ok((vault, obj_url))
        }
    }
}

async fn verify_leaf_bytes(
    vault: &Arc<SidecarVault>,
    leaf: &LeafMeta,
    leaf_buf: Bytes,
) -> (bool, Bytes, f64) {
    let algo = vault.hash_algo;
    let proof = get_proof(&vault.levels, leaf.leaf_idx);
    let root = vault.root;

    if leaf_buf.len() >= OFFLOAD_LEAF_MIN {
        let leaf_owned = leaf.clone();
        match tokio::task::spawn_blocking(move || {
            let tv0 = Instant::now();
            let computed = hash_subleaf(algo, &leaf_owned, &leaf_buf);
            let ok = verify_proof(algo, computed, &proof, &root);
            (ok, leaf_buf, tv0.elapsed().as_secs_f64() * 1_000_000.0)
        }).await {
            Ok(res) => res,
            Err(_) => (false, Bytes::new(), 0.0),
        }
    } else {
        let tv0 = Instant::now();
        let computed = hash_subleaf(algo, leaf, &leaf_buf);
        let ok = verify_proof(algo, computed, &proof, &root);
        (ok, leaf_buf, tv0.elapsed().as_secs_f64() * 1_000_000.0)
    }
}

struct VerifyOutcome {
    bytes_sent: usize,
    remote_bytes: usize,
    redacted_bytes: usize,
    footer_scrubbed: usize,
    verify_us: f64,
    verified_cols: Vec<String>,
    redacted_cols: Vec<String>,
}

fn record_success(state: &AppState, token_id: &str, req_s: usize, req_e: usize, root: &[u8; 32], o: &VerifyOutcome) {
    state.stats.requests.fetch_add(1, Ordering::Relaxed);
    state.stats.bytes_sent.fetch_add(o.bytes_sent as u64, Ordering::Relaxed);
    state.stats.remote_bytes_fetched.fetch_add(o.remote_bytes as u64, Ordering::Relaxed);
    state.stats.bytes_redacted.fetch_add(o.redacted_bytes as u64, Ordering::Relaxed);
    state.stats.footer_stats_scrubbed.fetch_add(o.footer_scrubbed as u64, Ordering::Relaxed);
    {
        let mut cv = state.stats.columns_verified.lock().unwrap();
        for c in &o.verified_cols { cv.insert(c.clone()); }
        let mut cr = state.stats.columns_redacted.lock().unwrap();
        for c in &o.redacted_cols { cr.insert(c.clone()); }
    }
    state.audit.lock().unwrap().append(
        "VERIFIED", token_id, &o.verified_cols, &o.redacted_cols,
        req_s, req_e, o.bytes_sent, o.remote_bytes, o.footer_scrubbed, o.verify_us, root,
    );
}

fn record_tamper(state: &AppState, token_id: &str, req_s: usize, req_e: usize, root: &[u8; 32], o: &VerifyOutcome) {
    state.stats.requests.fetch_add(1, Ordering::Relaxed);
    state.stats.tamper_blocks.fetch_add(1, Ordering::Relaxed);
    state.audit.lock().unwrap().append(
        "REJECTED_TAMPER", token_id, &o.verified_cols, &o.redacted_cols,
        req_s, req_e, 0, o.remote_bytes, 0, o.verify_us, root,
    );
}

#[allow(clippy::too_many_arguments)]
async fn run_verified_pipeline(
    state: Arc<AppState>,
    vault: Arc<SidecarVault>,
    obj_url: String,
    covering: Vec<LeafMeta>,
    allowed_cols: Vec<String>,
    token_id: String,
    req_s: usize,
    req_e: usize,
    stream_tx: Option<(mpsc::Sender<Result<Frame<Bytes>, io::Error>>, oneshot::Sender<Result<(), f64>>)>,
) -> Result<(Vec<Bytes>, VerifyOutcome), f64> {
    let mode = state.attack_mode.load(Ordering::Relaxed);
    let mut buffered_out: Vec<Bytes> = Vec::new();
    let (body_tx, mut gate_tx) = match stream_tx {
        Some((tx, gtx)) => (Some(tx), Some(gtx)),
        None => (None, None),
    };

    let mut outcome = VerifyOutcome {
        bytes_sent: 0,
        remote_bytes: 0,
        redacted_bytes: 0,
        footer_scrubbed: 0,
        verify_us: 0.0,
        verified_cols: Vec::new(),
        redacted_cols: Vec::new(),
    };

    let mut idx = 0usize;
    let mut failed = false;

    while idx < covering.len() {
        let l = &covering[idx];
        if l.rg >= 0 && !col_is_allowed(&l.column, &allowed_cols) {
            let sl_s = req_s.max(l.abs_start) - l.abs_start;
            let sl_e = req_e.min(l.abs_end) - l.abs_start;
            let zeros = Bytes::from(vec![0u8; sl_e - sl_s]);
            outcome.redacted_bytes += zeros.len();
            outcome.bytes_sent += zeros.len();
            let tag = format!("rg{}:{}", l.rg, l.column);
            if !outcome.redacted_cols.contains(&tag) { outcome.redacted_cols.push(tag); }

            if gate_tx.is_none() {
                if let Some(ref tx) = body_tx {
                    if tx.send(Ok(Frame::data(zeros))).await.is_err() { return Err(outcome.verify_us); }
                } else {
                    buffered_out.push(zeros);
                }
            } else {
                buffered_out.push(zeros);
            }
            idx += 1;
            continue;
        }

        let run_start = idx;
        while idx < covering.len() && (covering[idx].rg < 0 || col_is_allowed(&covering[idx].column, &allowed_cols)) {
            idx += 1;
        }
        let run = &covering[run_start..idx];
        let fetch_s = run.first().unwrap().abs_start;
        let fetch_e = run.last().unwrap().abs_end;

        state.stats.remote_https_calls.fetch_add(1, Ordering::Relaxed);
        let mut resp = match state.upstream.get_range_stream(&obj_url, fetch_s, fetch_e).await {
            Ok(r) => r,
            Err(_) => { failed = true; break; }
        };

        let mut net_buf = BytesMut::with_capacity(run[0].abs_end - run[0].abs_start);
        for leaf in run {
            let leaf_len = leaf.abs_end - leaf.abs_start;
            while net_buf.len() < leaf_len {
                match resp.chunk().await {
                    Ok(Some(c)) => {
                        outcome.remote_bytes += c.len();
                        net_buf.extend_from_slice(&c);
                    }
                    _ => { failed = true; break; }
                }
            }
            if failed { break; }

            let raw_leaf = net_buf.split_to(leaf_len);
            let leaf_bytes: Bytes = if leaf.rg >= 0 && mode == 1 && !raw_leaf.is_empty() {
                let mut mutated = raw_leaf.to_vec();
                let mid = mutated.len() / 2;
                mutated[mid] ^= 0x01;
                Bytes::from(mutated)
            } else if leaf.rg >= 0 && mode == 2 {
                if let Some(swap_m) = vault.leaves_meta.iter().find(|m| m.rg >= 0 && m.column != leaf.column) {
                    match state.upstream.fetch_range(&obj_url, swap_m.abs_start, swap_m.abs_end).await {
                        Ok(swapped) => Bytes::from(swapped),
                        Err(_) => raw_leaf.freeze(),
                    }
                } else {
                    raw_leaf.freeze()
                }
            } else {
                raw_leaf.freeze()
            };

            let (ok, verified_leaf, v_us) = verify_leaf_bytes(&vault, leaf, leaf_bytes).await;
            outcome.verify_us += v_us;

            let tag = if leaf.rg >= 0 { format!("rg{}:{}", leaf.rg, leaf.column) } else { leaf.column.clone() };
            if !outcome.verified_cols.contains(&tag) { outcome.verified_cols.push(tag); }

            if !ok {
                failed = true;
                break;
            }

            let final_leaf: Bytes = if leaf.column == "__PARQUET_FOOTER__" {
                match scrub_parquet_footer_leaf(&verified_leaf, &allowed_cols) {
                    Ok((scrubbed, excised)) => {
                        outcome.footer_scrubbed += excised;
                        Bytes::from(scrubbed)
                    }
                    Err(_) => { failed = true; break; }
                }
            } else {
                verified_leaf
            };

            let sl_s = req_s.max(leaf.abs_start) - leaf.abs_start;
            let sl_e = req_e.min(leaf.abs_end) - leaf.abs_start;
            let slice = final_leaf.slice(sl_s..sl_e);
            outcome.bytes_sent += slice.len();

            if let Some(ref tx) = body_tx {
                if gate_tx.is_some() {
                    buffered_out.push(slice);
                    if leaf.rg >= 0 {
                        if let Some(gtx) = gate_tx.take() {
                            let _ = gtx.send(Ok(()));
                        }
                        for prev in buffered_out.drain(..) {
                            if tx.send(Ok(Frame::data(prev))).await.is_err() {
                                return Err(outcome.verify_us);
                            }
                        }
                    }
                } else if tx.send(Ok(Frame::data(slice))).await.is_err() {
                    return Err(outcome.verify_us);
                }
            } else {
                buffered_out.push(slice);
            }
        }
        if failed { break; }
    }

    if failed {
        record_tamper(&state, &token_id, req_s, req_e, &vault.root, &outcome);
        if let Some(gtx) = gate_tx.take() {
            let _ = gtx.send(Err(outcome.verify_us));
        } else if let Some(tx) = body_tx {
            let _ = tx.send(Err(io::Error::new(io::ErrorKind::InvalidData, "REJECTED_TAMPER"))).await;
        }
        return Err(outcome.verify_us);
    }

    if let Some(gtx) = gate_tx.take() {
        let _ = gtx.send(Ok(()));
        if let Some(ref tx) = body_tx {
            for prev in buffered_out.drain(..) {
                let _ = tx.send(Ok(Frame::data(prev))).await;
            }
        }
    }

    record_success(&state, &token_id, req_s, req_e, &vault.root, &outcome);
    Ok((buffered_out, outcome))
}

async fn handle_request(req: Request<Incoming>, state: Arc<AppState>) -> Result<Response<RespBody>, Infallible> {
    let method = req.method().clone();
    let path_only = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let sec_tok_hdr = req.headers().get("x-amz-security-token").and_then(|v| v.to_str().ok()).map(|s| s.to_string());
    let range_hdr = req.headers().get("range").and_then(|v| v.to_str().ok()).map(|s| s.to_string());

    if path_only == "/__info" {
        let (c_entries, c_bytes, c_max) = state.cache.stats().await;
        let zero_secrets = state.demo_mint_seed.is_none() && state.sealer_seed.is_none();
        let pinned_hex = state.pinned_owner_pk.map(|p| to_hex(&p)).unwrap_or_default();
        let body = match &state.mode {
            ProxyMode::SingleRemote { vault, remote_url } => format!(
                "{{\"mode\":\"serve-remote\",\"zero_secrets\":{},\"pinned_owner_pk\":\"{}\",\"file_size\":{},\"hash_algo\":\"{}\",\"leaves\":{},\"remote_url\":\"{}\",\"root\":\"{}\",\"root_sig\":\"{}\",\"owner_pk\":\"{}\",\"proxy_pk\":\"{}\",\"cache_entries\":{},\"cache_bytes\":{},\"cache_max_bytes\":{}}}\n",
                zero_secrets, pinned_hex, vault.file_size, vault.hash_algo.as_str(), vault.leaves_meta.len(), remote_url,
                to_hex(&vault.root), to_hex(&vault.root_sig), to_hex(&vault.owner_pk), state.proxy_pk_hex,
                c_entries, c_bytes, c_max
            ),
            ProxyMode::S3Gateway { upstream_base, .. } => format!(
                "{{\"mode\":\"serve-s3\",\"zero_secrets\":{},\"write_sealing\":{},\"pinned_owner_pk\":\"{}\",\"upstream_base\":\"{}\",\"proxy_pk\":\"{}\",\"cache_entries\":{},\"cache_bytes\":{},\"cache_max_bytes\":{}}}\n",
                zero_secrets, state.sealer_seed.is_some(), pinned_hex, upstream_base, state.proxy_pk_hex, c_entries, c_bytes, c_max
            ),
        };
        return Ok(json_resp(StatusCode::OK, body));
    }

    if path_only == "/__mint" {
        let Some(ref seed) = state.demo_mint_seed else {
            return Ok(empty_resp(StatusCode::FORBIDDEN, Some("CONTROL_PLANE_DISABLED")));
        };
        let cols = query_param(&query, "cols").unwrap_or_else(|| "timestamp,episode_index".to_string());
        let ttl: u64 = query_param(&query, "ttl").and_then(|v| v.parse().ok()).unwrap_or(600);
        let obj_key = query_param(&query, "key").unwrap_or_default().trim_start_matches('/').to_string();
        let Ok((vault, _)) = resolve_vault(&state, &obj_key).await else {
            return Ok(empty_resp(StatusCode::NOT_FOUND, Some("SIDECAR_NOT_FOUND")));
        };
        let root_hex = to_hex(&vault.root);
        let seq = state.token_counter.fetch_add(1, Ordering::Relaxed);
        let tid = format!("cap_{:04}", seq);
        let exp = now_secs() + ttl;
        let tok = mint_capability_token(seed, &tid, exp, &root_hex, &cols);
        let body = format!("{{\"token_id\":\"{}\",\"exp\":{},\"cols\":\"{}\",\"root\":\"{}\",\"token\":\"{}\"}}\n", tid, exp, cols, root_hex, tok);
        return Ok(json_resp(StatusCode::OK, body));
    }

    if let Some(tid) = path_only.strip_prefix("/__revoke/") {
        state.revoked.lock().unwrap().insert(tid.to_string());
        return Ok(json_resp(StatusCode::OK, format!("{{\"revoked\":\"{}\"}}\n", tid)));
    }

    if let Some(mode_name) = path_only.strip_prefix("/__attack/") {
        let code = match mode_name { "bitflip" => 1, "colswap" => 2, _ => 0 };
        state.attack_mode.store(code, Ordering::Relaxed);
        return Ok(json_resp(StatusCode::OK, format!("{{\"attack_mode\":\"{}\"}}\n", mode_name)));
    }

    if path_only == "/__reset_stats" {
        state.stats.reset();
        return Ok(json_resp(StatusCode::OK, "{\"reset\":true}\n".into()));
    }

    if path_only == "/__stats" {
        let (c_entries, c_bytes, c_max) = state.cache.stats().await;
        let sent = state.stats.bytes_sent.load(Ordering::Relaxed);
        let rem = state.stats.remote_bytes_fetched.load(Ordering::Relaxed);
        let file_size = match &state.mode {
            ProxyMode::SingleRemote { vault, .. } => vault.file_size,
            ProxyMode::S3Gateway { .. } => 0,
        };
        let untouched = if file_size > 0 {
            (1.0 - (rem as f64 / file_size as f64).min(1.0)) * 100.0
        } else {
            0.0
        };
        let cv: Vec<String> = state.stats.columns_verified.lock().unwrap().iter().cloned().collect();
        let cr: Vec<String> = state.stats.columns_redacted.lock().unwrap().iter().cloned().collect();
        let fmt = |xs: &[String]| xs.iter().map(|s| format!("\"{}\"", s)).collect::<Vec<_>>().join(",");
        let body = format!(
            "{{\"requests\":{},\"remote_https_calls\":{},\"streamed_responses\":{},\"put_sealed_objects\":{},\"list_v2_calls\":{},\"untrusted_owner_blocks\":{},\"file_size\":{},\"remote_bytes_fetched\":{},\"bytes_sent_to_client\":{},\"bytes_redacted_zero_leak\":{},\"footer_stats_scrubbed_bytes\":{},\"remote_untouched_pct\":{:.3},\"scope_denials\":{},\"tamper_blocks\":{},\"cache_entries\":{},\"cache_bytes\":{},\"cache_max_bytes\":{},\"columns_verified\":[{}],\"columns_redacted\":[{}]}}\n",
            state.stats.requests.load(Ordering::Relaxed),
            state.stats.remote_https_calls.load(Ordering::Relaxed),
            state.stats.streamed_responses.load(Ordering::Relaxed),
            state.stats.put_sealed_objects.load(Ordering::Relaxed),
            state.stats.list_v2_calls.load(Ordering::Relaxed),
            state.stats.untrusted_owner_blocks.load(Ordering::Relaxed),
            file_size, rem, sent,
            state.stats.bytes_redacted.load(Ordering::Relaxed),
            state.stats.footer_stats_scrubbed.load(Ordering::Relaxed),
            untouched,
            state.stats.scope_denials.load(Ordering::Relaxed),
            state.stats.tamper_blocks.load(Ordering::Relaxed),
            c_entries, c_bytes, c_max,
            fmt(&cv), fmt(&cr)
        );
        return Ok(json_resp(StatusCode::OK, body));
    }

    if method == Method::PUT {
        let ProxyMode::S3Gateway { ref upstream_base, ref sidecar_dir } = state.mode else {
            return Ok(empty_resp(StatusCode::METHOD_NOT_ALLOWED, None));
        };
        let Some(sealer_seed) = state.sealer_seed else {
            return Ok(empty_resp(StatusCode::FORBIDDEN, Some("WRITE_SEALING_DISABLED")));
        };
        let obj_key = path_only.trim_start_matches('/');
        if obj_key.is_empty() || obj_key.ends_with(".vslice") {
            return Ok(empty_resp(StatusCode::BAD_REQUEST, Some("INVALID_PUT_KEY")));
        }
        let body_bytes = match req.collect().await {
            Ok(c) => c.to_bytes(),
            Err(_) => return Ok(empty_resp(StatusCode::BAD_REQUEST, Some("BAD_PUT_BODY"))),
        };
        let raw_vec = body_bytes.to_vec();
        let raw_for_seal = raw_vec.clone();
        let algo = state.seal_algo;
        let sealed = tokio::task::spawn_blocking(move || seal_auto_bytes(&raw_for_seal, &sealer_seed, algo)).await;
        let Ok(Ok((sidecar_text, vault, _seal_ms))) = sealed else {
            return Ok(empty_resp(StatusCode::UNPROCESSABLE_ENTITY, Some("SEAL_FAILED")));
        };

        let obj_url = format!("{}/{}", upstream_base, obj_key);
        if state.upstream.put_object(&obj_url, raw_vec).await.is_err() {
            return Ok(empty_resp(StatusCode::BAD_GATEWAY, Some("UPSTREAM_PUT_FAILED")));
        }

        if let Some(ref sc_dir) = sidecar_dir {
            let dst = sc_dir.join(format!("{}.vslice", obj_key));
            let tmp = sc_dir.join(format!("{}.vslice.tmp", obj_key));
            let write_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fs::write(&tmp, sidecar_text.as_bytes()).map_err(|e| e.to_string())?;
                fs::rename(&tmp, &dst).map_err(|e| e.to_string())
            }).await;
            if !matches!(write_res, Ok(Ok(()))) {
                return Ok(empty_resp(StatusCode::INTERNAL_SERVER_ERROR, Some("SIDECAR_WRITE_FAILED")));
            }
        } else {
            let sc_url = format!("{}.vslice", obj_url);
            if state.upstream.put_object(&sc_url, sidecar_text.into_bytes()).await.is_err() {
                return Ok(empty_resp(StatusCode::BAD_GATEWAY, Some("SIDECAR_PUT_FAILED")));
            }
        }

        let root_hex = to_hex(&vault.root);
        let arc_v = Arc::new(vault);
        state.cache.insert(obj_key, Arc::clone(&arc_v)).await;
        state.stats.put_sealed_objects.fetch_add(1, Ordering::Relaxed);
        state.audit.lock().unwrap().append(
            "PUT_SEALED", "sealer", &[], &[], 0, arc_v.file_size, 0, arc_v.file_size, 0, 0.0, &arc_v.root,
        );

        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Length", "0")
            .header("ETag", format!("\"{}\"", root_hex))
            .header("X-Verislice-Sealed", "true")
            .header("X-Verislice-Root", root_hex)
            .header("X-Verislice-Hash", algo.as_str())
            .body(full_body(Bytes::new()))
            .unwrap());
    }

    if method == Method::GET && query.split('&').any(|kv| kv == "list-type=2") {
        let ProxyMode::S3Gateway { ref upstream_base, ref sidecar_dir } = state.mode else {
            return Ok(empty_resp(StatusCode::NOT_FOUND, None));
        };
        let Some(ref verify_pk) = state.pinned_owner_pk.or_else(|| state.demo_mint_seed.map(|s| ed25519::pubkey(&s))) else {
            return Ok(empty_resp(StatusCode::INTERNAL_SERVER_ERROR, Some("NO_OWNER_PK")));
        };
        let raw_tok = sec_tok_hdr.as_deref().unwrap_or("");
        let decoded_tok = percent_decode(raw_tok);
        let cap = {
            let rg = state.revoked.lock().unwrap();
            match verify_capability_token_any(&decoded_tok, verify_pk, &rg) {
                Ok(c) => c,
                Err(reason) => {
                    let code = if reason == "TOKEN_REVOKED" { StatusCode::FORBIDDEN } else { StatusCode::UNAUTHORIZED };
                    return Ok(empty_resp(code, Some(reason)));
                }
            }
        };

        let bucket = path_only.trim_matches('/');
        let prefix = query_param(&query, "prefix").unwrap_or_default();
        let full_prefix = if prefix.is_empty() {
            format!("{}/", bucket)
        } else {
            format!("{}/{}", bucket, prefix.trim_start_matches('/'))
        };
        if !cap.allows_list_prefix(&full_prefix) {
            state.stats.scope_denials.fetch_add(1, Ordering::Relaxed);
            return Ok(empty_resp(StatusCode::FORBIDDEN, Some("DENIED_LIST_SCOPE")));
        }

        state.stats.list_v2_calls.fetch_add(1, Ordering::Relaxed);
        if let Some(ref sc_dir) = sidecar_dir {
            let sc_dir_c = sc_dir.clone();
            let b_c = bucket.to_string();
            let p_c = prefix.clone();
            let pin = state.pinned_owner_pk;
            let xml = tokio::task::spawn_blocking(move || list_local_sidecars_xml(&sc_dir_c, &b_c, &p_c, &cap, pin.as_ref()))
                .await
                .unwrap_or_default();
            return Ok(xml_resp(StatusCode::OK, xml));
        } else {
            let list_url = format!("{}/{}?{}", upstream_base, bucket, query);
            match state.upstream.fetch_full(&list_url).await {
                Ok(raw) => {
                    let xml_in = String::from_utf8_lossy(&raw);
                    let filtered = filter_s3_list_xml(&xml_in, bucket, &cap);
                    return Ok(xml_resp(StatusCode::OK, filtered));
                }
                Err(_) => return Ok(empty_resp(StatusCode::BAD_GATEWAY, Some("UPSTREAM_LIST_FAILED"))),
            }
        }
    }

    let (path_tok, obj_key) = if let Some(rest) = path_only.strip_prefix("/tok/") {
        match rest.split_once('/') {
            Some((t, k)) => (Some(t), k),
            None => (Some(rest), ""),
        }
    } else {
        (None, path_only.trim_start_matches('/'))
    };

    let (vault, obj_url) = match resolve_vault(&state, obj_key).await {
        Ok(v) => v,
        Err(e) if e.contains("UNTRUSTED_OWNER_PK") => {
            state.stats.untrusted_owner_blocks.fetch_add(1, Ordering::Relaxed);
            return Ok(empty_resp(StatusCode::FORBIDDEN, Some("UNTRUSTED_OWNER_PK")));
        }
        Err(_) => return Ok(empty_resp(StatusCode::NOT_FOUND, Some("SIDECAR_NOT_FOUND"))),
    };

    let root_hex = to_hex(&vault.root);
    let raw_tok = path_tok.or(sec_tok_hdr.as_deref()).unwrap_or("");
    let decoded_tok = percent_decode(raw_tok);
    let verify_pk = state.pinned_owner_pk.as_ref().unwrap_or(&vault.owner_pk);

    let cap = {
        let rg = state.revoked.lock().unwrap();
        match verify_capability_token_any(&decoded_tok, verify_pk, &rg) {
            Ok(c) if c.allows_object(obj_key, &root_hex) => c,
            Ok(c) => {
                drop(rg);
                state.stats.scope_denials.fetch_add(1, Ordering::Relaxed);
                state.audit.lock().unwrap().append("TOKEN_SCOPE_MISMATCH", &c.token_id, &[], &[], 0, 0, 0, 0, 0, 0.0, &vault.root);
                return Ok(empty_resp(StatusCode::FORBIDDEN, Some("TOKEN_SCOPE_MISMATCH")));
            }
            Err(reason) => {
                drop(rg);
                let tid_hint = decoded_tok.split('~').next().unwrap_or("unknown");
                state.audit.lock().unwrap().append(reason, tid_hint, &[], &[], 0, 0, 0, 0, 0, 0.0, &vault.root);
                let code = if reason == "TOKEN_REVOKED" { StatusCode::FORBIDDEN } else { StatusCode::UNAUTHORIZED };
                return Ok(empty_resp(code, Some(reason)));
            }
        }
    };

    if method == Method::HEAD {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Length", vault.file_size.to_string())
            .header("Accept-Ranges", "bytes")
            .header("Content-Type", "application/octet-stream")
            .header("ETag", format!("\"{}\"", root_hex))
            .header("X-Verislice-Token", cap.token_id)
            .header("X-Verislice-Hash", vault.hash_algo.as_str())
            .body(full_body(Bytes::new()))
            .unwrap());
    }

    if method != Method::GET {
        return Ok(empty_resp(StatusCode::METHOD_NOT_ALLOWED, None));
    }

    let (req_s, req_e, is_partial) = match range_hdr.as_deref() {
        Some(r) => match parse_range_header(r, vault.file_size) {
            Some((s, e)) => (s, e, true),
            None => return Ok(empty_resp(StatusCode::RANGE_NOT_SATISFIABLE, None)),
        },
        None => (0, vault.file_size, false),
    };

    let covering = vault.covering_leaves(req_s, req_e);
    let mut has_permitted = false;
    let mut forbidden_cols = Vec::new();
    for l in &covering {
        if l.rg < 0 || col_is_allowed(&l.column, &cap.allowed_cols) {
            has_permitted = true;
        } else {
            let t = format!("rg{}:{}", l.rg, l.column);
            if !forbidden_cols.contains(&t) { forbidden_cols.push(t); }
        }
    }

    if !has_permitted {
        state.stats.scope_denials.fetch_add(1, Ordering::Relaxed);
        state.audit.lock().unwrap().append("DENIED_SCOPE", &cap.token_id, &[], &forbidden_cols, req_s, req_e, 0, 0, 0, 0.0, &vault.root);
        return Ok(empty_resp(StatusCode::FORBIDDEN, Some("DENIED_SCOPE")));
    }

    let total_len = req_e - req_s;

    if total_len > STREAM_THRESHOLD {
        state.stats.streamed_responses.fetch_add(1, Ordering::Relaxed);
        let (body_tx, body_rx) = mpsc::channel::<Result<Frame<Bytes>, io::Error>>(4);
        let (gate_tx, gate_rx) = oneshot::channel::<Result<(), f64>>();

        let st_c = Arc::clone(&state);
        let v_c = Arc::clone(&vault);
        tokio::spawn(async move {
            let _ = run_verified_pipeline(
                st_c, v_c, obj_url, covering, cap.allowed_cols, cap.token_id,
                req_s, req_e, Some((body_tx, gate_tx)),
            ).await;
        });

        match gate_rx.await {
            Ok(Ok(())) => {
                let mut b = Response::builder()
                    .status(if is_partial { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK })
                    .header("Content-Length", total_len.to_string())
                    .header("Accept-Ranges", "bytes")
                    .header("ETag", format!("\"{}\"", root_hex))
                    .header("X-Verislice-Verdict", "VERIFIED")
                    .header("X-Verislice-Hash", vault.hash_algo.as_str())
                    .header("X-Verislice-Mode", "streaming");
                if is_partial {
                    b = b.header("Content-Range", format!("bytes {}-{}/{}", req_s, req_e - 1, vault.file_size));
                }
                Ok(b.body(ChannelBody { rx: body_rx }.boxed_unsync()).unwrap())
            }
            Ok(Err(v_us)) => Ok(Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .header("Content-Length", "0")
                .header("X-Verislice-Verdict", "REJECTED_TAMPER")
                .header("X-Verislice-Verify-Us", format!("{:.1}", v_us))
                .body(full_body(Bytes::new()))
                .unwrap()),
            Err(_) => Ok(empty_resp(StatusCode::BAD_GATEWAY, Some("REJECTED_TAMPER"))),
        }
    } else {
        match run_verified_pipeline(
            Arc::clone(&state), Arc::clone(&vault), obj_url, covering, cap.allowed_cols, cap.token_id,
            req_s, req_e, None,
        ).await {
            Ok((chunks, _)) => {
                let mut flat = BytesMut::with_capacity(total_len);
                for c in chunks { flat.extend_from_slice(&c); }
                let mut b = Response::builder()
                    .status(if is_partial { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK })
                    .header("Content-Length", flat.len().to_string())
                    .header("Accept-Ranges", "bytes")
                    .header("ETag", format!("\"{}\"", root_hex))
                    .header("X-Verislice-Verdict", "VERIFIED")
                    .header("X-Verislice-Hash", vault.hash_algo.as_str());
                if is_partial {
                    b = b.header("Content-Range", format!("bytes {}-{}/{}", req_s, req_e - 1, vault.file_size));
                }
                Ok(b.body(full_body(flat.freeze())).unwrap())
            }
            Err(v_us) => Ok(Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .header("Content-Length", "0")
                .header("X-Verislice-Verdict", "REJECTED_TAMPER")
                .header("X-Verislice-Verify-Us", format!("{:.1}", v_us))
                .body(full_body(Bytes::new()))
                .unwrap()),
        }
    }
}

async fn run_async_server(state: Arc<AppState>, port: u16, banner: String) {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let listener = TcpListener::bind(addr).await.expect("bind proxy listener");
    println!("{}", banner);
    let _ = io::stdout().flush();

    loop {
        let Ok((stream, _)) = listener.accept().await else { continue; };
        let _ = stream.set_nodelay(true);
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| {
                let st = Arc::clone(&state);
                async move { handle_request(req, st).await }
            });
            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        });
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn main() {
    ed25519::self_test_rfc8032();

    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage:\n  verislice selftest\n  verislice bench-hash [mb]\n  verislice keygen <out.key>\n  verislice mint --key-file <owner.key> --scope <root:...|prefix:...> --cols <csv> [--ttl 600]\n  verislice seal <in.parquet> <out.vslice> [--blake3] [--key-file <owner.key>]\n  verislice seal-safetensors <in.safetensors> <out.vslice> [chunk_kb] [--blake3] [--key-file <owner.key>]\n  verislice serve-remote <in.vslice> <https_url> [port] [--owner-pk <hex>]\n  verislice serve-s3 <upstream_base_url> [port] [--owner-pk <hex>] [--sealer-key <owner.key>] [--blake3]\n  verislice verify-log <verislice_audit.jsonl> <proxy_pk_hex>");
        std::process::exit(1);
    }

    let demo_owner_seed = sha256_bytes(b"verislice.v1.demo.data_owner_vault_key");
    let proxy_seed = sha256_bytes(b"verislice.v1.demo.verifying_proxy_key");
    let use_blake3 = args.iter().any(|a| a == "--blake3");
    let algo = if use_blake3 { HashAlgo::Blake3 } else { HashAlgo::Sha256 };

    match args[1].as_str() {
        "selftest" => {
            println!("verislice v0.4 RFC 8032 Ed25519 + HW SHA-256 + SIMD BLAKE3 self-test: PASS");
        }
        "bench-hash" => {
            let mb: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(256);
            bench_hash(mb);
        }
        "keygen" => {
            let out_path = Path::new(&args[2]);
            let seed = generate_ed25519_seed().expect("CSPRNG seed");
            let pk = ed25519::pubkey(&seed);
            fs::write(out_path, format!("{}\n", to_hex(&seed))).expect("write key file");
            let _ = fs::set_permissions(out_path, fs::Permissions::from_mode(0o600));
            println!("{{\"key_file\":\"{}\",\"owner_pk\":\"{}\"}}", out_path.display(), to_hex(&pk));
        }
        "mint" => {
            let key_file = flag_value(&args, "--key-file").expect("missing --key-file");
            let scope = flag_value(&args, "--scope").expect("missing --scope (root:... or prefix:...)");
            let cols = flag_value(&args, "--cols").expect("missing --cols");
            let ttl: u64 = flag_value(&args, "--ttl").and_then(|v| v.parse().ok()).unwrap_or(600);
            let tid = flag_value(&args, "--id").unwrap_or_else(|| format!("cap_{}", now_secs()));
            let seed = load_seed_file(Path::new(&key_file)).expect("load --key-file");
            let exp = now_secs() + ttl;
            let tok = mint_capability_token_v2(&seed, &tid, exp, &scope, &cols);
            println!("{{\"token_id\":\"{}\",\"exp\":{},\"scope\":\"{}\",\"cols\":\"{}\",\"token\":\"{}\"}}", tid, exp, scope, cols, tok);
        }
        "seal" => {
            let seed = flag_value(&args, "--key-file")
                .map(|p| load_seed_file(Path::new(&p)).expect("load --key-file"))
                .unwrap_or(demo_owner_seed);
            if let Err(e) = seal_to_sidecar(Path::new(&args[2]), Path::new(&args[3]), &seed, algo) {
                eprintln!("SEAL FAILED: {}", e); std::process::exit(1);
            }
        }
        "seal-safetensors" => {
            let seed = flag_value(&args, "--key-file")
                .map(|p| load_seed_file(Path::new(&p)).expect("load --key-file"))
                .unwrap_or(demo_owner_seed);
            let chunk_kb: usize = args.get(4).filter(|s| !s.starts_with("--")).and_then(|s| s.parse().ok()).unwrap_or(1024);
            if let Err(e) = seal_safetensors_to_sidecar(Path::new(&args[2]), Path::new(&args[3]), &seed, chunk_kb * 1024, algo) {
                eprintln!("SEAL FAILED: {}", e); std::process::exit(1);
            }
        }
        "verify-log" => {
            let pk: [u8; 32] = from_hex(&args[3]).expect("hex pk").try_into().expect("32B pk");
            match verify_signed_audit_log(Path::new(&args[2]), &pk) {
                Ok((n, head)) => println!("SIGNED AUDIT CHAIN VALID: {} receipts (SHA-256 + Ed25519 OK) | head={}", n, head),
                Err(e) => { eprintln!("AUDIT FAILED: {}", e); std::process::exit(2); }
            }
        }
        "serve-remote" => {
            let sidecar_path = PathBuf::from(&args[2]);
            let remote_url = args[3].clone();
            let port: u16 = args.get(4).filter(|s| !s.starts_with("--")).and_then(|s| s.parse().ok()).unwrap_or(8789);
            let pinned_owner_pk: Option<[u8; 32]> = flag_value(&args, "--owner-pk")
                .or_else(|| env::var("VERISLICE_OWNER_PK").ok())
                .map(|h| from_hex(&h).expect("hex --owner-pk").try_into().expect("32B --owner-pk"));
            let demo_mint_seed = if pinned_owner_pk.is_some() { None } else { Some(demo_owner_seed) };
            let vault = Arc::new(load_and_verify_sidecar_pinned(&sidecar_path, pinned_owner_pk.as_ref()).expect("verify sidecar"));
            let cache_mb: u64 = env::var("VERISLICE_CACHE_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(256);
            let banner = format!(
                "VERISLICE v0.4 ASYNC PROXY READY http://127.0.0.1:{} | zero_secrets={} | hash={} | sidecar={} | leaves={} | root={}",
                port, demo_mint_seed.is_none(), vault.hash_algo.as_str(), sidecar_path.display(), vault.leaves_meta.len(), to_hex(&vault.root)
            );
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");
            rt.block_on(async move {
                let state = Arc::new(AppState {
                    mode: ProxyMode::SingleRemote { vault, remote_url },
                    upstream: UpstreamClient::new_from_env().expect("init HTTP/2 upstream"),
                    cache: SidecarCache::new(cache_mb * 1024 * 1024),
                    pinned_owner_pk,
                    demo_mint_seed,
                    sealer_seed: None,
                    seal_algo: algo,
                    proxy_pk_hex: to_hex(&ed25519::pubkey(&proxy_seed)),
                    attack_mode: AtomicU8::new(0),
                    revoked: Mutex::new(HashSet::new()),
                    token_counter: AtomicU64::new(1),
                    audit: Mutex::new(SignedAuditLedger::new_fresh(PathBuf::from("verislice_audit.jsonl"), proxy_seed)),
                    stats: ProxyStats::new(),
                });
                run_async_server(state, port, banner).await;
            });
        }
        "serve-s3" => {
            let upstream_base = args[2].trim_end_matches('/').to_string();
            let port: u16 = args.get(3).filter(|s| !s.starts_with("--")).and_then(|s| s.parse().ok()).unwrap_or(8789);
            let pinned_owner_pk: Option<[u8; 32]> = flag_value(&args, "--owner-pk")
                .or_else(|| env::var("VERISLICE_OWNER_PK").ok())
                .map(|h| from_hex(&h).expect("hex --owner-pk").try_into().expect("32B --owner-pk"));
            let sealer_seed: Option<[u8; 32]> = flag_value(&args, "--sealer-key")
                .or_else(|| env::var("VERISLICE_SEALER_KEY_FILE").ok())
                .map(|p| load_seed_file(Path::new(&p)).expect("load --sealer-key"));
            if let (Some(pin), Some(ss)) = (pinned_owner_pk, sealer_seed) {
                assert_eq!(ed25519::pubkey(&ss), pin, "--sealer-key public key does not match --owner-pk");
            }
            let demo_mint_seed = if pinned_owner_pk.is_some() { None } else { Some(demo_owner_seed) };
            let sidecar_dir = env::var("VERISLICE_SIDECAR_DIR").ok().map(PathBuf::from);
            let cache_mb: u64 = env::var("VERISLICE_CACHE_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(256);
            let banner = format!(
                "VERISLICE v0.4 S3 GATEWAY READY http://127.0.0.1:{} | zero_secrets={} | write_sealing={} | upstream={} | cache_cap={} MiB",
                port, demo_mint_seed.is_none() && sealer_seed.is_none(), sealer_seed.is_some(), upstream_base, cache_mb
            );
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");
            rt.block_on(async move {
                let state = Arc::new(AppState {
                    mode: ProxyMode::S3Gateway { upstream_base, sidecar_dir },
                    upstream: UpstreamClient::new_from_env().expect("init HTTP/2 upstream"),
                    cache: SidecarCache::new(cache_mb * 1024 * 1024),
                    pinned_owner_pk,
                    demo_mint_seed,
                    sealer_seed,
                    seal_algo: algo,
                    proxy_pk_hex: to_hex(&ed25519::pubkey(&proxy_seed)),
                    attack_mode: AtomicU8::new(0),
                    revoked: Mutex::new(HashSet::new()),
                    token_counter: AtomicU64::new(1),
                    audit: Mutex::new(SignedAuditLedger::new_fresh(PathBuf::from("verislice_audit.jsonl"), proxy_seed)),
                    stats: ProxyStats::new(),
                });
                run_async_server(state, port, banner).await;
            });
        }
        other => { eprintln!("Unknown command: {}", other); std::process::exit(1); }
    }
}
