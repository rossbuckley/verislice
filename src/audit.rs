//! Tamper-evident audit log: JSON lines, SHA-256 hash-chained, each signed with the proxy's Ed25519 key.
//!
//! One dedicated thread owns the file. Requests hand it receipts over a bounded queue and it writes them in
//! batches, so signing and disk I/O never block a request thread. Nothing is dropped: a full queue makes
//! requests wait, and a failing disk makes the gateway stop serving (`healthy`) until writes succeed again.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};
use crate::crypto::{ed25519, from_hex, sha256_bytes, to_hex};

const QUEUE: usize = 8192;
const MAX_BATCH: usize = 512;

#[derive(Default, Clone, Debug)]
pub struct Receipt {
    pub verdict: &'static str,
    pub token_id: String,
    pub object: String,
    pub columns: Vec<String>,
    pub redacted: Vec<String>,
    pub range: (usize, usize),
    pub bytes_forwarded: usize,
    pub remote_bytes: usize,
    pub footer_scrubbed: usize,
    pub verify_us: f64,
    pub root: [u8; 32],
}

enum Msg {
    Receipt(Box<Receipt>, u128),
    Flush(oneshot::Sender<()>),
}

#[derive(Clone)]
pub struct AuditLog {
    tx: mpsc::Sender<Msg>,
    healthy: Arc<AtomicBool>,
    written: Arc<AtomicU64>,
}

pub struct AuditConfig {
    pub path: PathBuf,
    pub fsync: bool,
    /// Start a new file once the current one reaches this size. 0 never rotates.
    pub rotate_bytes: u64,
}

impl AuditLog {
    /// Open the log and continue its existing chain.
    pub fn open(cfg: AuditConfig, seed: &[u8; 32]) -> Result<Self, String> {
        let mut w = Writer::open(cfg, ed25519::Signer::new(seed))?;
        let (tx, mut rx) = mpsc::channel(QUEUE);
        let healthy = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&healthy);
        let written = Arc::new(AtomicU64::new(w.seq));
        let count = Arc::clone(&written);
        std::thread::Builder::new()
            .name("audit".into())
            .spawn(move || {
                let mut batch = Vec::with_capacity(MAX_BATCH);
                while rx.blocking_recv_many(&mut batch, MAX_BATCH) > 0 {
                    let (mut buf, mut flushes) = (Vec::new(), Vec::new());
                    for m in batch.drain(..) {
                        match m {
                            Msg::Receipt(r, ts) => w.encode(&r, ts, &mut buf),
                            Msg::Flush(done) => flushes.push(done),
                        }
                    }
                    while let Err(e) = w.commit(&buf) {
                        if flag.swap(false, Ordering::Relaxed) {
                            eprintln!("{{\"level\":\"error\",\"event\":\"audit_write_failed\",\"error\":{}}}", json_str(&e.to_string()));
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                    flag.store(true, Ordering::Relaxed);
                    count.store(w.seq, Ordering::Relaxed);
                    for f in flushes { let _ = f.send(()); }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self { tx, healthy, written })
    }

    pub async fn record(&self, r: Receipt) {
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
        if self.tx.send(Msg::Receipt(Box::new(r), ts)).await.is_err() {
            self.healthy.store(false, Ordering::Relaxed);
        }
    }

    pub async fn flush(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Msg::Flush(tx)).await.is_ok() { let _ = rx.await; }
    }

    pub fn healthy(&self) -> bool { self.healthy.load(Ordering::Relaxed) }
    /// Length of the chain on disk. Monitoring that records it can tell if receipts are later cut off the end.
    pub fn receipts(&self) -> u64 { self.written.load(Ordering::Relaxed) }
    pub fn queue_depth(&self) -> usize { QUEUE - self.tx.capacity() }
}

pub fn json_str(s: &str) -> String {
    serde_json::Value::from(s).to_string()
}

struct Writer {
    cfg: AuditConfig,
    signer: ed25519::Signer,
    file: File,
    len: u64,
    seq: u64,
    prev_hash: String,
}

impl Writer {
    fn open(cfg: AuditConfig, signer: ed25519::Signer) -> Result<Self, String> {
        let at = |e: io::Error| format!("audit log {}: {}", cfg.path.display(), e);
        let mut file = Self::open_locked(&cfg.path).map_err(at)?;
        let mut len = file.metadata().map_err(at)?.len();

        // A crash can leave half a line at the end. It was never a complete receipt, so drop it.
        let mut last = last_line(&mut file, len).map_err(at)?;
        if let Some((line, end)) = &last {
            if *end != len {
                eprintln!("{{\"level\":\"warn\",\"event\":\"audit_torn_line_dropped\",\"bytes\":{}}}", len - end);
                file.set_len(*end).map_err(at)?;
                len = *end;
            }
            if line.is_empty() { last = None; }
        }
        // Empty current file: the chain may continue from the newest rotated segment.
        if last.is_none() {
            if let Some(seg) = rotated_segments(&cfg.path).map_err(at)?.pop() {
                let mut f = File::open(&seg).map_err(at)?;
                let n = f.metadata().map_err(at)?.len();
                last = last_line(&mut f, n).map_err(at)?;
            }
        }
        let (seq, prev_hash) = match last {
            Some((line, _)) => {
                let r = check_line(&line, &signer.public_key()).map_err(|e| {
                    format!("audit log {}: cannot continue its chain ({}). If the proxy key changed, move the old log away first.", cfg.path.display(), e)
                })?;
                (r.seq + 1, r.hash)
            }
            None => (0, GENESIS.to_string()),
        };
        Ok(Self { cfg, signer, file, len, seq, prev_hash })
    }

    fn open_locked(path: &Path) -> io::Result<File> {
        let f = OpenOptions::new().create(true).read(true).append(true).open(path)?;
        // Two writers would interleave their chains and make the log unverifiable.
        f.try_lock().map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "in use by another process; give each one its own --audit-log"))?;
        Ok(f)
    }

    fn encode(&mut self, r: &Receipt, ts_ms: u128, out: &mut Vec<u8>) {
        let list = |xs: &[String]| serde_json::Value::from(xs.to_vec()).to_string();
        let payload = format!(
            "{{\"seq\":{},\"ts_ms\":{},\"prev_hash\":\"{}\",\"token_id\":{},\"verdict\":\"{}\",\"object\":{},\"columns\":{},\"redacted\":{},\"req_range\":[{},{}],\"bytes_forwarded\":{},\"remote_bytes_fetched\":{},\"footer_stats_scrubbed_bytes\":{},\"verify_us\":{:.1},\"root\":\"{}\"",
            self.seq, ts_ms, self.prev_hash, json_str(&r.token_id), r.verdict, json_str(&r.object), list(&r.columns), list(&r.redacted),
            r.range.0, r.range.1, r.bytes_forwarded, r.remote_bytes, r.footer_scrubbed, r.verify_us, to_hex(&r.root),
        );
        let hash = to_hex(&sha256_bytes(payload.as_bytes()));
        let sig = self.signer.sign(format!("verislice.receipt.v1|{}", hash).as_bytes());
        let _ = writeln!(out, "{},\"receipt_hash\":\"{}\",\"proxy_sig\":\"{}\"}}", payload, hash, to_hex(&sig));
        self.seq += 1;
        self.prev_hash = hash;
    }

    /// Append the batch as a whole or not at all, so that a retry cannot duplicate lines.
    fn commit(&mut self, buf: &[u8]) -> io::Result<()> {
        if buf.is_empty() { return Ok(()); }
        if self.cfg.rotate_bytes > 0 && self.len >= self.cfg.rotate_bytes { self.rotate()?; }
        let res = self.file.write_all(buf).and_then(|_| if self.cfg.fsync { self.file.sync_data() } else { Ok(()) });
        match res {
            Ok(()) => self.len += buf.len() as u64,
            Err(_) => self.file.set_len(self.len)?,
        }
        res
    }

    fn rotate(&mut self) -> io::Result<()> {
        let n = rotated_segments(&self.cfg.path)?.last().and_then(|p| segment_no(&self.cfg.path, p)).map_or(1, |n| n + 1);
        self.file.sync_all()?;
        // Already moved if an earlier attempt failed between the rename and the open below.
        if self.cfg.path.exists() && self.len > 0 {
            fs::rename(&self.cfg.path, format!("{}.{:06}", self.cfg.path.display(), n))?;
        }
        self.file = Self::open_locked(&self.cfg.path)?;
        self.len = 0;
        Ok(())
    }
}

fn segment_no(base: &Path, p: &Path) -> Option<u64> {
    p.file_name()?.to_str()?.strip_prefix(base.file_name()?.to_str()?)?.strip_prefix('.')?.parse().ok()
}

/// Rotated files `<path>.000001`, `<path>.000002`, ... oldest first.
fn rotated_segments(base: &Path) -> io::Result<Vec<PathBuf>> {
    let dir = base.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut out: Vec<PathBuf> = fs::read_dir(dir)?.filter_map(|e| Some(e.ok()?.path())).filter(|p| segment_no(base, p).is_some()).collect();
    out.sort_by_key(|p| segment_no(base, p));
    Ok(out)
}

/// The last newline-terminated line and the offset just past it. None for an empty file.
fn last_line(f: &mut File, len: u64) -> io::Result<Option<(String, u64)>> {
    let mut window = 64 * 1024u64;
    loop {
        if len == 0 { return Ok(None); }
        let start = len.saturating_sub(window);
        let mut buf = vec![0u8; (len - start) as usize];
        f.seek(SeekFrom::Start(start))?;
        f.read_exact(&mut buf)?;
        if let Some(end) = buf.iter().rposition(|&b| b == b'\n') {
            let begin = buf[..end].iter().rposition(|&b| b == b'\n').map(|p| p + 1);
            if begin.is_some() || start == 0 {
                let line = String::from_utf8_lossy(&buf[begin.unwrap_or(0)..end]).into_owned();
                return Ok(Some((line, start + end as u64 + 1)));
            }
        } else if start == 0 {
            return Ok(Some((String::new(), 0)));
        }
        window *= 4;
    }
}

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

struct Checked {
    seq: u64,
    prev: String,
    hash: String,
}

/// Check one receipt's own hash and signature.
fn check_line(raw: &str, pk: &[u8; 32]) -> Result<Checked, String> {
    // Quotes inside strings are escaped in the payload, so these markers match only at the real boundary.
    let (payload, rest) = raw.split_once(",\"receipt_hash\":\"").ok_or("bad format")?;
    let (hash, rest) = rest.split_once("\",\"proxy_sig\":\"").ok_or("bad signature format")?;
    let sig_hex = rest.strip_suffix("\"}").ok_or("bad suffix")?;
    if to_hex(&sha256_bytes(payload.as_bytes())) != hash { return Err("hash mismatch".into()); }
    let sig: [u8; 64] = from_hex(sig_hex)?.try_into().map_err(|_| "bad signature length")?;
    if !ed25519::verify(pk, format!("verislice.receipt.v1|{}", hash).as_bytes(), &sig) {
        return Err("INVALID Ed25519 signature".into());
    }
    let v: serde_json::Value = serde_json::from_str(&format!("{}}}", payload)).map_err(|e| e.to_string())?;
    Ok(Checked {
        seq: v["seq"].as_u64().ok_or("missing seq")?,
        prev: v["prev_hash"].as_str().ok_or("missing prev_hash")?.to_string(),
        hash: hash.to_string(),
    })
}

/// Verify a chain spread over `paths`, oldest file first. Returns the receipt count and head hash.
///
/// A chain cannot show that receipts are missing from its *end*. To detect that, store the head hash and
/// count somewhere else and compare.
pub fn verify_log(paths: &[PathBuf], pk: &[u8; 32]) -> Result<(u64, String), String> {
    use std::io::BufRead;
    let (mut n, mut head) = (0u64, GENESIS.to_string());
    for path in paths {
        let f = File::open(path).map_err(|e| format!("{}: {}", path.display(), e))?;
        for (ln, raw) in io::BufReader::new(f).lines().enumerate() {
            let at = |e: String| format!("{} line {}: {}", path.display(), ln + 1, e);
            let raw = raw.map_err(|e| at(e.to_string()))?;
            if raw.trim().is_empty() { continue; }
            let r = check_line(&raw, pk).map_err(at)?;
            if r.prev != head || r.seq != n { return Err(at("broken chain".into())); }
            head = r.hash;
            n += 1;
        }
    }
    Ok((n, head))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [6; 32];

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("verislice-audit-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    fn writer(p: &Path, rotate: u64) -> Result<Writer, String> {
        Writer::open(AuditConfig { path: p.into(), fsync: false, rotate_bytes: rotate }, ed25519::Signer::new(&SEED))
    }
    fn add(w: &mut Writer, id: &str) {
        let mut b = Vec::new();
        w.encode(&Receipt { verdict: "VERIFIED", token_id: id.into(), columns: vec!["a\"b\n".into()], ..Default::default() }, 1, &mut b);
        w.commit(&b).unwrap();
    }

    #[test]
    fn chain_survives_restart_torn_writes_and_hostile_ids() {
        let p = dir("restart").join("a.jsonl");
        let pk = ed25519::pubkey(&SEED);
        let mut w = writer(&p, 0).unwrap();
        add(&mut w, "x\",\"receipt_hash\":\"\n");
        assert!(writer(&p, 0).is_err(), "a second writer must be refused");
        drop(w);
        OpenOptions::new().append(true).open(&p).unwrap().write_all(b"{\"seq\":1,\"half").unwrap();
        let mut w = writer(&p, 0).unwrap();
        add(&mut w, "after");
        drop(w);
        assert_eq!(verify_log(std::slice::from_ref(&p), &pk).unwrap().0, 2);
        assert!(verify_log(std::slice::from_ref(&p), &[1; 32]).is_err());

        let text = fs::read_to_string(&p).unwrap();
        fs::write(&p, text.replace("after", "aftex")).unwrap();
        assert!(verify_log(std::slice::from_ref(&p), &pk).is_err());
        fs::write(&p, text.split_once('\n').unwrap().1).unwrap();
        assert!(verify_log(&[p], &pk).is_err(), "a removed receipt must be noticed");
    }

    #[test]
    fn rotation_keeps_one_chain() {
        let p = dir("rotate").join("a.jsonl");
        let mut w = writer(&p, 1).unwrap();
        for _ in 0..3 { add(&mut w, "t"); }
        w.rotate().unwrap(); // stopped right after rotating, with an empty current file
        drop(w);
        let mut w = writer(&p, 1).unwrap();
        add(&mut w, "t");
        drop(w);
        let mut files = rotated_segments(&p).unwrap();
        assert_eq!(files.len(), 3);
        files.push(p);
        assert_eq!(verify_log(&files, &ed25519::pubkey(&SEED)).unwrap().0, 4);
    }

    #[test]
    fn a_log_from_another_key_is_not_continued() {
        let p = dir("key").join("a.jsonl");
        let mut w = writer(&p, 0).unwrap();
        add(&mut w, "t");
        drop(w);
        let other = Writer::open(AuditConfig { path: p, fsync: false, rotate_bytes: 0 }, ed25519::Signer::new(&[7; 32]));
        assert!(other.err().unwrap().contains("proxy key"));
    }
}
