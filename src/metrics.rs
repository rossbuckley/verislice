//! Counters, rendered as Prometheus text (`/__metrics`) and JSON (`/__stats`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::Duration;

const BUCKETS_MS: [u64; 12] = [1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 10_000];

#[derive(Default)]
pub struct Metrics {
    /// Finished requests by verdict.
    verdicts: Mutex<BTreeMap<&'static str, u64>>,
    latency: [AtomicU64; BUCKETS_MS.len() + 1],
    latency_us: AtomicU64,
    pub inflight: AtomicU64,
    pub bytes_sent: AtomicU64,
    pub bytes_redacted: AtomicU64,
    pub remote_bytes: AtomicU64,
    pub footer_scrubbed: AtomicU64,
    pub streamed: AtomicU64,
    pub block_hits: AtomicU64,
    pub block_misses: AtomicU64,
    pub receipts_suppressed: AtomicU64,
}

impl Metrics {
    pub fn finish(&self, verdict: &'static str, to_headers: Duration) {
        let ms = to_headers.as_millis() as u64;
        let slot = BUCKETS_MS.iter().position(|&b| ms < b).unwrap_or(BUCKETS_MS.len());
        self.latency[slot].fetch_add(1, Relaxed);
        self.latency_us.fetch_add(to_headers.as_micros() as u64, Relaxed);
        self.count(verdict);
    }

    pub fn count(&self, verdict: &'static str) {
        *self.verdicts.lock().unwrap().entry(verdict).or_default() += 1;
    }

    pub fn verdict(&self, v: &str) -> u64 {
        self.verdicts.lock().unwrap().get(v).copied().unwrap_or(0)
    }

    pub fn reset(&self) {
        self.verdicts.lock().unwrap().clear();
        for c in [&self.bytes_sent, &self.bytes_redacted, &self.remote_bytes, &self.footer_scrubbed, &self.streamed, &self.block_hits, &self.block_misses] {
            c.store(0, Relaxed);
        }
    }

    /// `extra` holds `(name, type, value)` for figures owned by other parts of the gateway.
    pub fn prometheus(&self, extra: &[(&str, &str, u64)]) -> String {
        let mut o = String::from("# TYPE verislice_requests_total counter\n");
        for (v, n) in self.verdicts.lock().unwrap().iter() {
            o.push_str(&format!("verislice_requests_total{{verdict=\"{}\"}} {}\n", v, n));
        }
        o.push_str("# TYPE verislice_time_to_headers_seconds histogram\n");
        let mut acc = 0;
        for (i, c) in self.latency.iter().enumerate() {
            acc += c.load(Relaxed);
            let le = BUCKETS_MS.get(i).map_or("+Inf".to_string(), |b| (*b as f64 / 1000.0).to_string());
            o.push_str(&format!("verislice_time_to_headers_seconds_bucket{{le=\"{}\"}} {}\n", le, acc));
        }
        o.push_str(&format!(
            "verislice_time_to_headers_seconds_sum {}\nverislice_time_to_headers_seconds_count {}\n",
            self.latency_us.load(Relaxed) as f64 / 1e6, acc
        ));
        let own = [
            ("inflight_requests", "gauge", &self.inflight),
            ("sent_bytes_total", "counter", &self.bytes_sent),
            ("redacted_bytes_total", "counter", &self.bytes_redacted),
            ("upstream_bytes_total", "counter", &self.remote_bytes),
            ("footer_scrubbed_bytes_total", "counter", &self.footer_scrubbed),
            ("streamed_responses_total", "counter", &self.streamed),
            ("block_cache_hits_total", "counter", &self.block_hits),
            ("block_cache_misses_total", "counter", &self.block_misses),
            ("audit_receipts_suppressed_total", "counter", &self.receipts_suppressed),
        ];
        for (n, t, v) in own.iter().map(|(n, t, v)| (*n, *t, v.load(Relaxed))).chain(extra.iter().copied()) {
            o.push_str(&format!("# TYPE verislice_{n} {t}\nverislice_{n} {v}\n"));
        }
        o
    }
}
