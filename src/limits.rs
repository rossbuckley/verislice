//! Per-customer limits on request rate, bandwidth and concurrency.
//!
//! A customer is the part of a token id before the first `:`, so `acme:job-1` and `acme:job-2` share one
//! allowance. Ids are signed by the owner, so nobody can bill their traffic to someone else.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};
use serde_json::Value;

/// Unused allowance a customer can save up, in seconds.
const BURST: f64 = 1.0;
/// How far behind its bandwidth a customer may be before new requests are refused instead of queued.
const MAX_QUEUE: Duration = Duration::from_secs(5);

/// Zero means unlimited.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Limit {
    pub rps: f64,
    pub mb_per_sec: f64,
    pub concurrency: usize,
}

impl Limit {
    fn is_none(&self) -> bool { *self == Self::default() }

    pub fn checked(self) -> Result<Self, String> {
        let ok = |v: f64| v.is_finite() && v >= 0.0;
        if ok(self.rps) && ok(self.mb_per_sec) { Ok(self) } else { Err("limits must be zero or positive numbers".into()) }
    }
}

/// Holds the time, in seconds, until which everything admitted so far uses up the allowance.
#[derive(Default)]
struct Meter(Mutex<f64>);

impl Meter {
    /// Charge `cost` seconds of allowance. Returns how long to wait first, or None (and no charge) if that is
    /// more than `max_wait`.
    fn charge(&self, now: f64, cost: f64, max_wait: f64) -> Option<f64> {
        let mut paid_until = self.0.lock().unwrap();
        let from = paid_until.max(now);
        let wait = (from - now - BURST).max(0.0);
        if wait > max_wait { return None; }
        *paid_until = from + cost;
        Some(wait)
    }
}

#[derive(Default)]
struct Usage {
    requests: Meter,
    bytes: Meter,
    active: AtomicUsize,
}

pub struct Limiter {
    default: Limit,
    file: Option<PathBuf>,
    overrides: RwLock<HashMap<String, Limit>>,
    stamp: Mutex<Option<(u64, SystemTime)>>,
    customers: moka::sync::Cache<String, Arc<Usage>>,
    epoch: Instant,
}

pub struct Throttled;

/// One admitted request. Counts towards the customer's concurrency until it is dropped.
pub struct Admission {
    limit: Limit,
    usage: Arc<Usage>,
    epoch: Instant,
}

impl Limiter {
    pub fn open(default: Limit, file: Option<PathBuf>) -> Result<Self, String> {
        let customers = moka::sync::Cache::builder().max_capacity(100_000).time_to_idle(Duration::from_secs(600)).build();
        let l = Self { default: default.checked()?, file, overrides: RwLock::default(), stamp: Mutex::default(), customers, epoch: Instant::now() };
        l.reload().map_err(|e| format!("--limits-file: {}", e))?;
        Ok(l)
    }

    /// Re-read the overrides if the file changed. On error the previous ones stay in force.
    pub fn reload(&self) -> Result<(), String> {
        let Some(path) = &self.file else { return Ok(()) };
        let md = std::fs::metadata(path).and_then(|m| Ok((m.len(), m.modified()?)));
        let stamp = md.map_err(|e: io::Error| format!("{}: {}", path.display(), e))?;
        let mut seen = self.stamp.lock().unwrap();
        if *seen == Some(stamp) { return Ok(()); }
        // Remember a broken file too, or it would be reported every two seconds.
        *seen = Some(stamp);
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        *self.overrides.write().unwrap() = parse(&text, self.default)?;
        Ok(())
    }

    /// Admit a request of the customer behind `token_id`, or refuse it. None means there is nothing to track.
    pub fn admit(&self, token_id: &str) -> Result<Option<Arc<Admission>>, Throttled> {
        let customer = token_id.split(':').next().unwrap_or("");
        let limit = self.overrides.read().unwrap().get(customer).copied().unwrap_or(self.default);
        if limit.is_none() { return Ok(None); }
        let usage = self.customers.get(customer).unwrap_or_else(|| self.customers.get_with(customer.to_string(), Arc::default));
        let active = usage.active.fetch_add(1, Relaxed);
        let a = Admission { limit, usage, epoch: self.epoch }; // from here on, dropping it undoes the count
        if limit.concurrency > 0 && active >= limit.concurrency { return Err(Throttled); }
        if limit.rps > 0.0 && a.usage.requests.charge(a.now(), 1.0 / limit.rps, 0.0).is_none() { return Err(Throttled); }
        Ok(Some(Arc::new(a)))
    }
}

impl Admission {
    fn now(&self) -> f64 { self.epoch.elapsed().as_secs_f64() }

    /// Wait until the customer's bandwidth allows `bytes` more. A request that has not produced anything yet
    /// (`first`) is refused if the queue is long. One that has is always seen through.
    pub async fn pace(&self, bytes: usize, first: bool) -> Result<(), Throttled> {
        if self.limit.mb_per_sec <= 0.0 { return Ok(()); }
        let max = if first { MAX_QUEUE.as_secs_f64() } else { f64::MAX };
        let wait = self.usage.bytes.charge(self.now(), bytes as f64 / (self.limit.mb_per_sec * 1e6), max).ok_or(Throttled)?;
        if wait > 0.0 { tokio::time::sleep(Duration::from_secs_f64(wait.min(86_400.0))).await; }
        Ok(())
    }

    /// Bill `bytes` that have already moved.
    pub fn charge(&self, bytes: usize) {
        if self.limit.mb_per_sec > 0.0 { self.usage.bytes.charge(self.now(), bytes as f64 / (self.limit.mb_per_sec * 1e6), f64::MAX); }
    }
}

impl Drop for Admission {
    fn drop(&mut self) { self.usage.active.fetch_sub(1, Relaxed); }
}

/// `{"customer": {"rps": 100, "mb_per_sec": 50, "concurrency": 20}}`. Missing fields take the default.
fn parse(text: &str, default: Limit) -> Result<HashMap<String, Limit>, String> {
    let all: serde_json::Map<String, Value> = serde_json::from_str(text).map_err(|e| e.to_string())?;
    all.into_iter()
        .map(|(name, v)| {
            let mut l = default;
            for (k, v) in v.as_object().ok_or_else(|| format!("{}: not an object", name))? {
                let bad = || format!("{}: bad value for {}", name, k);
                match k.as_str() {
                    "rps" => l.rps = v.as_f64().ok_or_else(bad)?,
                    "mb_per_sec" => l.mb_per_sec = v.as_f64().ok_or_else(bad)?,
                    "concurrency" => l.concurrency = v.as_u64().ok_or_else(bad)? as usize,
                    _ => return Err(format!("{}: unknown limit {}", name, k)),
                }
            }
            Ok((name.clone(), l.checked().map_err(|e| format!("{}: {}", name, e))?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meter_allows_a_burst_then_the_steady_rate() {
        let m = Meter::default();
        let burst = (0..1000).filter(|_| m.charge(100.0, 0.01, 0.0).is_some()).count();
        assert!((100..=102).contains(&burst), "{burst}");
        let steady = (0..1000).filter(|i| m.charge(100.0 + *i as f64 * 0.002, 0.01, 0.0).is_some()).count();
        assert!((195..=205).contains(&steady), "{steady}");
        // One charge far above the allowance goes through, and the next one waits for it.
        let m = Meter::default();
        assert_eq!(m.charge(0.0, 10.0, 0.0), Some(0.0));
        assert_eq!((m.charge(0.0, 1.0, 5.0), m.charge(0.0, 1.0, 20.0)), (None, Some(9.0)));
    }

    #[test]
    fn customers_are_separate_and_tokens_of_one_share() {
        let l = Limiter::open(Limit { concurrency: 1, ..Default::default() }, None).unwrap();
        let a = l.admit("acme:1").ok().flatten();
        assert!(a.is_some() && l.admit("acme:2").is_err() && l.admit("acme").is_err() && l.admit("other").is_ok());
        drop(a);
        assert!(l.admit("acme:2").is_ok());
        assert!(matches!(Limiter::open(Limit::default(), None).unwrap().admit("x"), Ok(None)));
    }

    #[test]
    fn override_file() {
        let d = Limit { rps: 5.0, mb_per_sec: 1.0, concurrency: 2 };
        let m = parse(r#"{"acme":{"rps":100},"free":{"concurrency":0,"rps":0,"mb_per_sec":0}}"#, d).unwrap();
        assert_eq!((m["acme"], m["free"]), (Limit { rps: 100.0, ..d }, Limit::default()));
        for bad in ["[]", r#"{"a":{"rsp":1}}"#, r#"{"a":{"rps":-1}}"#, r#"{"a":{"concurrency":1.5}}"#, r#"{"a":3}"#] { assert!(parse(bad, d).is_err(), "{bad}"); }
    }
}
