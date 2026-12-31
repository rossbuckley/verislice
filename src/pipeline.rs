//! Turns "bytes a..b of this object, for this token" into verified output.
//!
//! The leaves a request touches are grouped into segments. Several segments are fetched and verified at once
//! and handed on in order. Nothing leaves [`run_segment`] unverified, so a failed fetch can be retried without
//! the client noticing, and tampered bytes are never forwarded.

use std::ops::Range;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};
use bytes::Bytes;
use futures_util::{stream, Stream, StreamExt};
use tokio::sync::OwnedSemaphorePermit;
use crate::cache::{Block, BlockKey};
use crate::parquet::scrub_parquet_footer_leaf;
use crate::server::{AppState, Caller};
use crate::sidecar::SidecarVault;
use crate::token::Token;
use crate::upstream::UpstreamError;

/// The first segment is small to get the first byte out quickly, later ones are large for throughput.
const FIRST_SEGMENT: usize = 1024 * 1024;
const SEGMENT: usize = 4 * 1024 * 1024;
const PARALLEL_SEGMENTS: usize = 4;
/// Hashing less than this is quicker than a trip to the blocking thread pool.
const OFFLOAD_MIN: usize = 256 * 1024;
const MAX_TAGS: usize = 256;
/// How long a new request may wait for memory before it is told to back off.
const ADMISSION_WAIT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub enum Fault {
    /// Bytes from storage do not match the owner's seal. Carries the column they were meant to belong to.
    Tamper(String),
    Upstream(UpstreamError),
    Overloaded,
    /// The customer is over its bandwidth.
    Throttled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    leaves: Range<usize>,
    /// Bytes this token may not read, sent as zeros.
    pub blank: bool,
}

pub struct Plan {
    pub segments: Vec<Segment>,
    pub columns: Vec<String>,
    pub redacted: Vec<String>,
    pub redacted_bytes: usize,
}

pub fn plan(vault: &SidecarVault, tok: &Token, start: usize, end: usize) -> Plan {
    let mut p = Plan { segments: Vec::new(), columns: Vec::new(), redacted: Vec::new(), redacted_bytes: 0 };
    let (mut hidden_tags, mut shown_tags) = (0, 0);
    let (mut prev, mut size, mut visible) = (None, 0usize, false);
    for i in vault.covering(start, end) {
        let m = &vault.leaves_meta[i];
        let id = (m.rg, Arc::as_ptr(&m.column));
        // Neighbouring leaves of one column share the answer.
        if prev != Some(id) {
            visible = m.visible_to(&tok.cols);
            let (list, n) = if visible { (&mut p.columns, &mut shown_tags) } else { (&mut p.redacted, &mut hidden_tags) };
            *n += 1;
            if *n <= MAX_TAGS { list.push(if m.rg >= 0 { format!("rg{}:{}", m.rg, m.column) } else { m.column.to_string() }); }
            prev = Some(id);
        }
        if !visible { p.redacted_bytes += m.abs_end.min(end) - m.abs_start.max(start); }

        let len = m.abs_end - m.abs_start;
        // Blanking needs no memory when the labels are signed, so such a segment can be any size.
        let limit = if !visible && vault.labels_signed { usize::MAX } else if p.segments.len() <= 1 { FIRST_SEGMENT } else { SEGMENT };
        match p.segments.last_mut() {
            Some(s) if s.blank != visible && size.saturating_add(len) <= limit => { s.leaves.end = i + 1; size += len; }
            _ => { p.segments.push(Segment { leaves: i..i + 1, blank: !visible }); size = len; }
        }
    }
    for (list, n) in [(&mut p.columns, shown_tags), (&mut p.redacted, hidden_tags)] {
        if n > MAX_TAGS { list.push(format!("+{} more", n - MAX_TAGS)); }
    }
    p
}

pub struct Job {
    pub state: Arc<AppState>,
    pub vault: Arc<SidecarVault>,
    pub url: String,
    /// Keeps the request counted against its customer until the last segment is done.
    pub who: Caller,
    pub start: usize,
    pub end: usize,
    /// Keep verified leaves for later requests. Off for big scans, which would flush out the hot set.
    pub cache: bool,
}

#[derive(Default)]
pub struct Verified {
    pub chunks: Vec<Bytes>,
    pub remote_bytes: usize,
    pub scrubbed: usize,
    pub verify_us: f64,
    /// Memory budget, given back once the chunks have been passed on.
    _permit: Option<OwnedSemaphorePermit>,
}

pub fn run(job: Arc<Job>, segments: Vec<Segment>) -> impl Stream<Item = Result<Verified, Fault>> + Send + Unpin {
    let futs = segments.into_iter().enumerate().map(move |(i, s)| run_segment(Arc::clone(&job), s, i == 0));
    stream::iter(futs).buffered(PARALLEL_SEGMENTS)
}

fn push_zeros(out: &mut Vec<Bytes>, mut n: usize) {
    static ZEROS: [u8; 256 * 1024] = [0; 256 * 1024];
    while n > 0 {
        let k = n.min(ZEROS.len());
        out.push(Bytes::from_static(&ZEROS[..k]));
        n -= k;
    }
}

async fn run_segment(job: Arc<Job>, seg: Segment, first: bool) -> Result<Verified, Fault> {
    let (st, vault) = (&job.state, &job.vault);
    let (seg_s, seg_e) = (vault.leaves_meta[seg.leaves.start].abs_start, vault.leaves_meta[seg.leaves.end - 1].abs_end);
    let (out_s, out_e) = (seg_s.max(job.start), seg_e.min(job.end));
    let mut out = Verified::default();

    // Before taking any memory, so that a customer being slowed down does not hold on to what others need.
    if let Some(l) = &job.who.lim { l.pace(out_e - out_s, first).await.map_err(|_| Fault::Throttled)?; }
    if seg.blank && vault.labels_signed {
        push_zeros(&mut out.chunks, out_e - out_s);
        return Ok(out);
    }
    let attack = st.attack_mode();
    let use_cache = job.cache && attack == 0 && !seg.blank;
    if use_cache {
        if let Some(hit) = from_cache(&job, &seg) {
            st.metrics.block_hits.fetch_add(1, Relaxed);
            return Ok(hit);
        }
        st.metrics.block_misses.fetch_add(1, Relaxed);
    }

    // First come, first served, so the segment a client is waiting for always gets memory before later ones.
    let acquire = st.memory.acquire(seg_e - seg_s);
    out._permit = Some(if first { tokio::time::timeout(ADMISSION_WAIT, acquire).await.map_err(|_| Fault::Overloaded)? } else { acquire.await });

    let mut raw = st.upstream.fetch_range(&job.url, seg_s, seg_e).await.map_err(Fault::Upstream)?;
    out.remote_bytes = raw.len();
    st.metrics.remote_bytes.fetch_add(raw.len() as u64, Relaxed);
    if attack != 0 { raw = sabotage(&job, &seg, raw, attack).await; }

    let work = {
        let job = Arc::clone(&job);
        move || check(&job, seg, raw, (out_s, out_e), use_cache)
    };
    let done = if seg_e - seg_s >= OFFLOAD_MIN {
        let _cpu = job.state.hash_slots.acquire().await.expect("never closed");
        tokio::task::spawn_blocking(work).await.map_err(|e| Fault::Tamper(e.to_string()))?
    } else {
        work()
    }?;
    Ok(Verified { remote_bytes: out.remote_bytes, _permit: out._permit, ..done })
}

/// Verify every leaf of a fetched segment, then cut out what the client asked for. Synchronous and CPU-bound.
fn check(job: &Job, seg: Segment, raw: Bytes, (out_s, out_e): (usize, usize), use_cache: bool) -> Result<Verified, Fault> {
    let vault = &job.vault;
    let t0 = Instant::now();
    let base = vault.leaves_meta[seg.leaves.start].abs_start;
    for i in seg.leaves.clone() {
        let m = &vault.leaves_meta[i];
        if !vault.leaf_matches(i, &raw[m.abs_start - base..m.abs_end - base]) { return Err(Fault::Tamper(m.column.to_string())); }
    }
    let mut out = Verified::default();
    if seg.blank {
        // Fetched only to prove, for an older sidecar, that these leaves really are the forbidden column.
        push_zeros(&mut out.chunks, out_e - out_s);
        out.verify_us = t0.elapsed().as_secs_f64() * 1e6;
        return Ok(out);
    }
    let mut pending = out_s;
    for i in seg.leaves {
        let m = &vault.leaves_meta[i];
        let bytes = &raw[m.abs_start - base..m.abs_end - base];
        let mut key = BlockKey { root: vault.root, leaf: i, view: [0; 32] };
        if !m.is_footer() {
            if use_cache { job.state.blocks.put(key, bytes, 0); }
            continue;
        }
        let (scrubbed, n) = scrub_parquet_footer_leaf(bytes, &job.who.tok.cols).map_err(|_| Fault::Tamper(m.column.to_string()))?;
        out.scrubbed += n;
        if use_cache {
            key.view = job.who.tok.view();
            job.state.blocks.put(key, &scrubbed, n);
        }
        if pending < m.abs_start { out.chunks.push(raw.slice(pending - base..m.abs_start - base)); }
        let (s, e) = (out_s.max(m.abs_start), out_e.min(m.abs_end));
        out.chunks.push(Bytes::from(scrubbed).slice(s - m.abs_start..e - m.abs_start));
        pending = e;
    }
    if pending < out_e { out.chunks.push(raw.slice(pending - base..out_e - base)); }
    out.verify_us = t0.elapsed().as_secs_f64() * 1e6;
    Ok(out)
}

fn from_cache(job: &Job, seg: &Segment) -> Option<Verified> {
    let mut out = Verified::default();
    for i in seg.leaves.clone() {
        let m = &job.vault.leaves_meta[i];
        let view = if m.is_footer() { job.who.tok.view() } else { [0; 32] };
        let Block { bytes, scrubbed } = job.state.blocks.get(&BlockKey { root: job.vault.root, leaf: i, view })?;
        out.scrubbed += scrubbed;
        out.chunks.push(bytes.slice(job.start.max(m.abs_start) - m.abs_start..job.end.min(m.abs_end) - m.abs_start));
    }
    Some(out)
}

/// `--demo` only: act as hostile storage. 1 flips a bit, 2 swaps in authentic bytes from another column.
async fn sabotage(job: &Job, seg: &Segment, raw: Bytes, mode: u8) -> Bytes {
    let v = &job.vault;
    let base = v.leaves_meta[seg.leaves.start].abs_start;
    let Some(m) = seg.leaves.clone().map(|i| &v.leaves_meta[i]).find(|m| m.rg >= 0) else { return raw };
    let (s, len) = (m.abs_start - base, m.abs_end - m.abs_start);
    let mut bad = raw.to_vec();
    if mode == 1 {
        bad[s + len / 2] ^= 1;
    } else if let Some(o) = v.leaves_meta.iter().find(|o| o.rg >= 0 && o.column != m.column) {
        if let Ok(b) = job.state.upstream.fetch_range(&job.url, o.abs_start, o.abs_end).await {
            let n = len.min(b.len());
            bad[s..s + n].copy_from_slice(&b[..n]);
        }
    }
    Bytes::from(bad)
}
