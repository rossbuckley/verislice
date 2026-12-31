//! verislice: an S3 gateway that verifies, scopes and audits every byte range it serves.

mod audit;
mod cache;
mod creds;
mod crypto;
mod limits;
mod metrics;
mod parquet;
mod pipeline;
mod s3;
mod server;
mod sidecar;
mod signer;
mod sigv4;
mod token;
mod upload;
mod upstream;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8};
use std::sync::Arc;
use std::time::Duration;

use crypto::{ed25519, load_seed_file, parse_public_key, sha256_bytes, to_hex, HashAlgo};
use server::{AppState, MemoryBudget, ProxyMode};
use signer::OwnerSigner;

const USAGE: &str = "\
verislice: verified, column-scoped, audited reads from untrusted storage

Keys, tokens and sealing
  verislice keygen <out.key>
  verislice pubkey <KEY>
  verislice mint --key-file <KEY> --scope <root:HEX|prefix:BUCKET/PATH/|prefix:*> --cols <csv|*>
                 [--perms r|w|rw] [--ttl SECONDS] [--customer NAME] [--id ID]
  verislice seal <in.parquet|in.safetensors> <out.vslice> --key-file <KEY>
                 [--object BUCKET/KEY] [--blake3] [--chunk-kb 1024]
  verislice verify-log <log> [<newer log> ...] <proxy_pk_hex>

  KEY is a file from `keygen`, `awskms:<key id, ARN or alias>` for an Ed25519 key in AWS KMS, or
  `exec:<program>` for one held elsewhere. The program is run as `<program> pubkey`, which prints the public
  key in hex, and as `<program> sign`, which reads a message in hex and prints its Ed25519 signature in hex.

Gateways
  verislice serve-s3 <upstream_base_url> [port] --owner-pk <hex>[,<hex>...] [options]
  verislice serve-remote <in.vslice> <url> [port] --owner-pk <hex>[,<hex>...] [options]

  Every option can also be set as VERISLICE_<NAME>, e.g. VERISLICE_OWNER_PK.
  --bind ADDR              listen address (127.0.0.1)
  --sidecar-dir DIR        read sidecars from DIR instead of next to the objects
  --upstream-auth aws      sign with the standard AWS credential chain (roles, IRSA, ECS, EC2), renewed automatically
  --sealer-key KEY         accept uploads from tokens with write permission, sealing them with this key
  --require-binding        refuse sidecars that are not sealed for one specific object
  --proxy-key FILE         key that signs the audit log (created next to the log if missing)
  --audit-log FILE         (verislice_audit.jsonl); one per process
  --audit-rotate-mb N      start a new audit file at this size (1024, 0 = never)
  --audit-fsync            fsync the audit log after every batch
  --revocation-file FILE   (verislice_revoked.txt); replicas may share one
  --admin-token TOKEN      enables /__stats, /__metrics and /__revoke/<id> for `Authorization: Bearer TOKEN`
  --cache-mb N             sidecar cache (256)
  --sidecar-ttl SECONDS    how long to use a cached sidecar before checking for a newer one (5, 0 = always check)
  --block-cache-mb N       cache of verified leaves for small reads (256, 0 = off)
  --memory-mb N            memory for in-flight segments (512)
  --max-connections N      (10000)
  --max-put-mb N           largest single PUT or part (512)
  --upload-memory-mb N     memory for uploads in progress (1024)
  --limit-rps N            requests per second for each customer: the part of a token id before the first `:`
  --limit-mb-per-sec N     bandwidth for each customer
  --limit-concurrency N    requests in progress for each customer
  --limits-file FILE       JSON overrides, e.g. {\"acme\": {\"rps\": 500, \"mb_per_sec\": 200, \"concurrency\": 64}}
  --blake3                 seal uploads with BLAKE3
  --demo                   public demo keys, open control endpoints, loopback only. Never for real data.

Diagnostics
  verislice selftest
  verislice bench-hash [mb]";

/// Flags that stand alone; all others take a value.
const SWITCHES: [&str; 5] = ["blake3", "demo", "audit-fsync", "require-binding", "help"];
const VALUES: [&str; 30] = [
    "key-file", "scope", "cols", "perms", "ttl", "id", "object", "chunk-kb", "owner-pk", "bind", "sidecar-dir", "sealer-key", "proxy-key", "audit-log",
    "audit-rotate-mb", "revocation-file", "admin-token", "cache-mb", "sidecar-ttl", "block-cache-mb", "memory-mb", "max-connections", "max-put-mb",
    "upload-memory-mb", "upstream-auth", "customer", "limit-rps", "limit-mb-per-sec", "limit-concurrency", "limits-file",
];

struct Args {
    pos: Vec<String>,
    flags: HashMap<String, String>,
}

impl Args {
    /// Unknown flags are errors. A mistyped `--owner-pk` must not quietly start an unpinned gateway.
    fn parse(argv: impl Iterator<Item = String>) -> Result<Self, String> {
        let (mut pos, mut flags) = (Vec::new(), HashMap::new());
        let mut it = argv.peekable();
        while let Some(a) = it.next() {
            let Some(body) = a.strip_prefix("--") else { pos.push(a); continue };
            let (name, inline) = body.split_once('=').map_or((body, None), |(n, v)| (n, Some(v.to_string())));
            let val = if SWITCHES.contains(&name) && inline.is_none() {
                "1".to_string()
            } else if VALUES.contains(&name) {
                inline.or_else(|| it.next()).ok_or_else(|| format!("--{} needs a value", name))?
            } else {
                return Err(format!("unknown option {}", a));
            };
            if flags.insert(name.to_string(), val).is_some() { return Err(format!("--{} given twice", name)); }
        }
        Ok(Self { pos, flags })
    }

    fn get(&self, name: &str) -> Option<String> {
        let env = || std::env::var(format!("VERISLICE_{}", name.replace('-', "_").to_uppercase())).ok().filter(|v| !v.is_empty());
        self.flags.get(name).cloned().or_else(env)
    }
    fn on(&self, name: &str) -> bool {
        self.get(name).is_some_and(|v| v != "0" && v != "false")
    }
    fn need(&self, name: &str) -> Result<String, String> {
        self.get(name).ok_or_else(|| format!("missing --{}", name))
    }
    fn num<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        self.get(name).map_or(Ok(default), |v| v.parse().map_err(|_| format!("--{}: not a valid number: {}", name, v)))
    }
    fn at(&self, i: usize, what: &str) -> Result<&str, String> {
        self.pos.get(i).map(String::as_str).ok_or_else(|| format!("missing {}\n\n{}", what, USAGE))
    }
}

fn demo_owner_seed() -> [u8; 32] {
    sha256_bytes(b"verislice.v1.demo.data_owner_vault_key")
}

#[cfg(test)]
fn demo_owner_pk() -> [u8; 32] {
    ed25519::pubkey(&demo_owner_seed())
}

/// Random, because revocation goes by id: two tokens that share one can only be revoked together.
fn random_token_id() -> String {
    let seed = crypto::generate_ed25519_seed().expect("system randomness");
    format!("cap_{}", to_hex(&seed[..8]))
}

async fn seal(a: &Args) -> Result<(), String> {
    let owner = match a.get("key-file") {
        Some(k) => OwnerSigner::open(&k).await?,
        None if a.on("demo") => OwnerSigner::local(&demo_owner_seed()),
        None => return Err("missing --key-file (or --demo to seal with the public demo key)".into()),
    };
    let object = match a.get("object") {
        Some(o) => Some(s3::object_key(&s3::encode_key(&o)).ok_or("--object must look like bucket/path/file")?),
        None => None,
    };
    let algo = if a.on("blake3") { HashAlgo::Blake3 } else { HashAlgo::Sha256 };
    let chunk_kb: usize = a.num("chunk-kb", 1024)?;
    if !(1..=65_536).contains(&chunk_kb) { return Err("--chunk-kb must be between 1 and 65536".into()); }
    sidecar::seal_file(Path::new(a.at(1, "input file")?), Path::new(a.at(2, "output sidecar")?), &owner, chunk_kb * 1024, algo, object).await
}

/// Load the audit signing key, creating it on first use.
fn proxy_seed(a: &Args, audit_log: &Path, demo: bool) -> Result<[u8; 32], String> {
    if let Some(p) = a.get("proxy-key") { return load_seed_file(Path::new(&p)); }
    if demo { return Ok(sha256_bytes(b"verislice.v1.demo.verifying_proxy_key")); }
    let path = PathBuf::from(format!("{}.key", audit_log.display()));
    if !path.exists() {
        crypto::write_seed_file(&path, &crypto::generate_ed25519_seed()?)?;
        eprintln!("Created audit signing key {}. Back it up; its public half verifies this gateway's log.", path.display());
    }
    load_seed_file(&path)
}

async fn serve(a: &Args, s3_mode: bool) -> Result<(), String> {
    let demo = a.on("demo");
    let owners: Vec<[u8; 32]> = match a.get("owner-pk") {
        Some(_) if demo => return Err("--demo trusts a public key pair, so it cannot be combined with --owner-pk".into()),
        Some(v) => v.split(',').map(parse_public_key).collect::<Result<_, _>>()?,
        None if demo => vec![ed25519::pubkey(&demo_owner_seed())],
        None => return Err("missing --owner-pk: without it the gateway would trust whatever the storage host signed. Use --demo to try it with demo keys.".into()),
    };
    let ip: IpAddr = a.get("bind").unwrap_or_else(|| "127.0.0.1".into()).parse().map_err(|_| "--bind: not an IP address")?;
    if demo && !ip.is_loopback() { return Err("--demo lets anyone mint tokens, so it only listens on loopback".into()); }
    let port_at = if s3_mode { 2 } else { 3 };
    let port: u16 = a.pos.get(port_at).map_or(Ok(8789), |p| p.parse().map_err(|_| format!("not a port: {}", p)))?;

    let sealer = match a.get("sealer-key").or_else(|| std::env::var("VERISLICE_SEALER_KEY_FILE").ok()) {
        Some(k) => Some(OwnerSigner::open(&k).await?),
        None => None,
    };
    if sealer.as_ref().is_some_and(|s| !owners.contains(&s.public_key())) {
        return Err("--sealer-key does not belong to any --owner-pk, so this gateway could not read its own uploads".into());
    }

    let audit_log = PathBuf::from(a.get("audit-log").unwrap_or_else(|| "verislice_audit.jsonl".into()));
    let proxy_seed = proxy_seed(a, &audit_log, demo)?;
    let mb = 1024 * 1024;
    let audit = audit::AuditLog::open(
        audit::AuditConfig { path: audit_log, fsync: a.on("audit-fsync"), rotate_bytes: a.num::<u64>("audit-rotate-mb", 1024)?.saturating_mul(mb) },
        &proxy_seed,
    )?;

    let mode = if s3_mode {
        ProxyMode::S3Gateway { upstream_base: a.at(1, "upstream base URL")?.trim_end_matches('/').to_string(), sidecar_dir: a.get("sidecar-dir").map(PathBuf::from) }
    } else {
        let vault = sidecar::load_sidecar(Path::new(a.at(1, "sidecar")?), &owners).map_err(|e| e.to_string())?;
        ProxyMode::SingleRemote { vault: Arc::new(vault), remote_url: a.at(2, "remote URL")?.to_string() }
    };
    let target = match &mode {
        ProxyMode::S3Gateway { upstream_base, .. } => upstream_base.clone(),
        ProxyMode::SingleRemote { remote_url, .. } => remote_url.clone(),
    };
    reqwest::Url::parse(&target).map_err(|e| format!("bad upstream URL: {}", e))?;

    let addr = SocketAddr::new(ip, port);
    let banner = format!(
        "VERISLICE v{} READY http://{} | mode={} | demo={} | write_sealing={} | upstream={}",
        env!("CARGO_PKG_VERSION"), addr, a.pos[0], demo, sealer.is_some(), target
    );
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let upstream = upstream::UpstreamClient::new(a.get("upstream-auth").as_deref())?;
    upstream.check_credentials().await?;
    let limit = limits::Limit { rps: a.num("limit-rps", 0.0)?, mb_per_sec: a.num("limit-mb-per-sec", 0.0)?, concurrency: a.num("limit-concurrency", 0)? };
    let max_conns = a.num("max-connections", 10_000usize)?.max(1);
    let state = AppState {
        mode,
        upstream,
        sidecars: cache::SidecarCache::new(a.num::<u64>("cache-mb", 256)?.saturating_mul(mb), Duration::from_secs(a.num("sidecar-ttl", 5)?)),
        blocks: cache::BlockCache::new(a.num::<u64>("block-cache-mb", 256)?.saturating_mul(mb)),
        tokens: token::TokenVerifier::new(owners.clone()),
        owners,
        revoked: token::RevocationList::open(a.get("revocation-file").unwrap_or_else(|| "verislice_revoked.txt".into()).into())?,
        demo_seed: demo.then(demo_owner_seed),
        admin_token_hash: a.get("admin-token").map(|t| sha256_bytes(t.as_bytes())),
        sealer,
        seal_algo: if a.on("blake3") { HashAlgo::Blake3 } else { HashAlgo::Sha256 },
        require_binding: a.on("require-binding"),
        max_put: a.num("max-put-mb", 512usize)?.saturating_mul(mb as usize),
        proxy_pk: ed25519::pubkey(&proxy_seed),
        audit,
        metrics: metrics::Metrics::default(),
        memory: MemoryBudget::new(a.num("memory-mb", 512usize)?.saturating_mul(mb as usize)),
        hash_slots: tokio::sync::Semaphore::new(cpus),
        upload_memory: MemoryBudget::new(a.num("upload-memory-mb", 1024usize)?.saturating_mul(mb as usize)),
        put_locks: upload::KeyLocks::default(),
        limiter: limits::Limiter::open(limit, a.get("limits-file").map(PathBuf::from))?,
        attack: AtomicU8::new(0),
        draining: AtomicBool::new(false),
        anon_receipts: (AtomicU64::new(0), AtomicU64::new(0)),
    };
    server::serve(Arc::new(state), addr, max_conns, banner).await
}

async fn run() -> Result<(), String> {
    let a = Args::parse(std::env::args().skip(1))?;
    if a.on("help") { println!("{}", USAGE); return Ok(()); }
    match a.at(0, "command")? {
        "selftest" => {
            crypto::self_test()?;
            println!("verislice v{} self-test (Ed25519, SHA-256, BLAKE3 known answers): PASS", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "bench-hash" => { crypto::bench_hash(a.pos.get(1).and_then(|s| s.parse().ok()).unwrap_or(256)); Ok(()) }
        "keygen" => {
            let (path, seed) = (Path::new(a.at(1, "output file")?), crypto::generate_ed25519_seed()?);
            crypto::write_seed_file(path, &seed)?;
            println!("{{\"key_file\":{},\"owner_pk\":\"{}\"}}", audit::json_str(&path.to_string_lossy()), to_hex(&ed25519::pubkey(&seed)));
            Ok(())
        }
        "pubkey" => { println!("{}", to_hex(&OwnerSigner::open(a.at(1, "key")?).await?.public_key())); Ok(()) }
        "mint" => {
            let owner = OwnerSigner::open(&a.need("key-file")?).await?;
            let (scope, perms) = (a.need("scope")?, a.get("perms").unwrap_or_else(|| "r".into()));
            let cols = if perms == "w" { a.get("cols").unwrap_or_default() } else { a.need("cols")? };
            let mut id = a.get("id").unwrap_or_else(random_token_id);
            if let Some(c) = a.get("customer") {
                if c.is_empty() || c.contains(':') { return Err("--customer cannot be empty or contain ':'".into()); }
                id = format!("{}:{}", c, id);
            }
            let new = token::prepare(&token::Mint { id: &id, ttl: a.num("ttl", 600)?, scope: &scope, perms: &perms, cols: &cols })?;
            let (sig, exp) = (owner.sign(new.message.as_bytes()).await?, new.exp);
            let tok = new.with(&sig);
            println!(
                "{{\"token_id\":\"{}\",\"exp\":{},\"scope\":{},\"perms\":\"{}\",\"cols\":{},\"token\":{}}}",
                id, exp, audit::json_str(&scope), perms, audit::json_str(&cols), audit::json_str(&tok)
            );
            Ok(())
        }
        "seal" | "seal-safetensors" => seal(&a).await,
        "verify-log" => {
            let (pk, logs) = a.pos[1..].split_last().filter(|(_, l)| !l.is_empty()).ok_or("usage: verislice verify-log <log> [<newer log> ...] <proxy_pk_hex>")?;
            let logs: Vec<PathBuf> = logs.iter().map(PathBuf::from).collect();
            let (n, head) = audit::verify_log(&logs, &parse_public_key(pk)?).map_err(|e| format!("AUDIT FAILED: {}", e))?;
            println!("SIGNED AUDIT CHAIN VALID: {} receipts (SHA-256 + Ed25519 OK) | head={}", n, head);
            Ok(())
        }
        "serve-remote" => serve(&a, false).await,
        "serve-s3" => serve(&a, true).await,
        other => Err(format!("unknown command {}\n\n{}", other, USAGE)),
    }
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("async runtime");
    if let Err(e) = rt.block_on(run()) {
        eprintln!("verislice: {}", e);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mistyped_flags_are_errors() {
        let p = |s: &str| Args::parse(s.split(' ').map(String::from));
        assert!(p("serve-s3 http://x --owner-pkk ab").is_err());
        assert!(p("serve-s3 http://x --owner-pk").is_err());
        assert!(p("serve-s3 http://x --bind a --bind b").is_err());
        let a = p("serve-s3 http://x 80 --blake3 --owner-pk=ab").unwrap();
        assert_eq!((a.pos.len(), a.flags["owner-pk"].as_str(), a.on("blake3")), (3, "ab", true));
    }
}
