//! Capability tokens and their revocation.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use crate::crypto::{ed25519, from_hex, sha256_bytes, to_hex};

const MAX_TOKEN_LEN: usize = 16 * 1024;

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenScope {
    Root(String),
    Prefix(String),
}

#[derive(Clone, Debug)]
pub struct Token {
    pub id: String,
    pub exp: u64,
    pub scope: TokenScope,
    pub read: bool,
    pub write: bool,
    pub cols: Vec<String>,
}

impl Token {
    /// Whether the scope covers `key`. `root_hex` is None while the object's root is still unknown; a
    /// root-scoped token then passes for now and must be checked again once the sidecar is loaded.
    pub fn allows_object(&self, key: &str, root_hex: Option<&str>) -> bool {
        match &self.scope {
            TokenScope::Root(r) => root_hex.is_none_or(|h| h == r),
            TokenScope::Prefix(p) => p == "*" || key.starts_with(p.as_str()),
        }
    }

    /// Whether a listing under `prefix` could contain anything in scope. Entries are still filtered one by one.
    pub fn overlaps_prefix(&self, prefix: &str) -> bool {
        match &self.scope {
            TokenScope::Root(_) => true,
            TokenScope::Prefix(p) => p == "*" || prefix.starts_with(p.as_str()) || p.starts_with(prefix),
        }
    }

    pub fn sees_all_columns(&self) -> bool {
        self.cols.iter().any(|c| c == "*")
    }

    /// Identifies what this token can see. Footers differ between column scopes, so their ETags and cache
    /// entries must too.
    pub fn view(&self) -> [u8; 32] {
        if self.sees_all_columns() { return [0; 32]; }
        let mut cols: Vec<&str> = self.cols.iter().map(String::as_str).collect();
        cols.sort_unstable();
        cols.dedup();
        sha256_bytes(cols.join(",").as_bytes())
    }

    pub fn etag(&self, root: &[u8; 32]) -> String {
        if self.sees_all_columns() { return format!("\"{}\"", to_hex(root)); }
        format!("\"{}\"", to_hex(&sha256_bytes(&[root.as_slice(), &self.view()].concat())))
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.:@".contains(&b))
}

pub struct Mint<'a> {
    pub id: &'a str,
    pub ttl: u64,
    pub scope: &'a str,
    pub perms: &'a str,
    pub cols: &'a str,
}

/// A token that still needs the owner's signature.
pub struct Unsigned {
    pub message: String,
    unsigned: String,
    pub exp: u64,
}

impl Unsigned {
    pub fn with(self, sig: &[u8; 64]) -> String {
        format!("{}~{}", self.unsigned, to_hex(sig))
    }
}

/// Read-only tokens use the v2 format, so gateways that predate v3 accept them.
pub fn prepare(m: &Mint) -> Result<Unsigned, String> {
    if !valid_id(m.id) { return Err("token id: use 1-128 characters from A-Z a-z 0-9 _ - . : @".into()); }
    if m.scope.contains('~') || m.cols.contains('~') { return Err("scope and cols cannot contain '~'".into()); }
    parse_scope(m.scope).ok_or("scope must be root:<hex>, prefix:<bucket/path/> or prefix:*")?;
    if m.perms != "w" && split_cols(m.cols).is_empty() { return Err("cols is empty, so the token could not read anything".into()); }
    let exp = now_secs().saturating_add(m.ttl);
    let (ver, body) = match m.perms {
        "r" => ("v2", format!("{}~{}~{}~{}", m.id, exp, m.scope, m.cols)),
        "w" | "rw" => ("v3", format!("{}~{}~{}~{}~{}", m.id, exp, m.scope, m.perms, m.cols)),
        _ => return Err("perms must be r, w or rw".into()),
    };
    Ok(Unsigned { message: format!("verislice.cap.{}|{}", ver, body), unsigned: format!("{}~{}", ver, body), exp })
}

/// Returns `(token, expiry)`.
pub fn mint(owner_seed: &[u8; 32], m: &Mint) -> Result<(String, u64), String> {
    let u = prepare(m)?;
    let (sig, exp) = (ed25519::sign(owner_seed, u.message.as_bytes()), u.exp);
    Ok((u.with(&sig), exp))
}

fn split_cols(csv: &str) -> Vec<String> {
    csv.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()
}

fn parse_scope(s: &str) -> Option<TokenScope> {
    if let Some(r) = s.strip_prefix("root:") {
        return (r.len() == 64).then(|| TokenScope::Root(r.to_ascii_lowercase()));
    }
    // An empty prefix would match every object. Full access has to be spelled out as `*`.
    let p = s.strip_prefix("prefix:")?.trim_start_matches('/');
    (!p.is_empty()).then(|| TokenScope::Prefix(p.to_string()))
}

fn parse_signed(token: &str, owners: &[[u8; 32]]) -> Result<Token, &'static str> {
    if token.is_empty() { return Err("MISSING_TOKEN"); }
    if token.len() > MAX_TOKEN_LEN { return Err("MALFORMED_TOKEN"); }
    let p: Vec<&str> = token.split('~').collect();
    let (ver, f) = match (p[0], p.len()) {
        ("v3", 7) => ("v3", &p[1..]),
        ("v2", 6) => ("v2", &p[1..]),
        (_, 5) => ("v1", &p[..]),
        _ => return Err("MALFORMED_TOKEN"),
    };
    let (sig_hex, body) = f.split_last().ok_or("MALFORMED_TOKEN")?;
    let sig: [u8; 64] = from_hex(sig_hex).ok().and_then(|v| v.try_into().ok()).ok_or("INVALID_TOKEN_SIG")?;
    let msg = format!("verislice.cap.{}|{}", ver, body.join("~"));
    if !owners.iter().any(|pk| ed25519::verify(pk, msg.as_bytes(), &sig)) { return Err("INVALID_TOKEN_SIG"); }

    let (scope, perms, cols) = match ver {
        "v1" => (Some(TokenScope::Root(body[2].to_string())), "r", body[3]),
        "v2" => (parse_scope(body[2]), "r", body[3]),
        _ => (parse_scope(body[2]), body[3], body[4]),
    };
    if !matches!(perms, "r" | "w" | "rw") { return Err("MALFORMED_TOKEN"); }
    Ok(Token {
        id: body[0].to_string(),
        exp: body[1].parse().map_err(|_| "MALFORMED_TOKEN")?,
        scope: scope.ok_or("MALFORMED_TOKEN")?,
        read: perms.contains('r'),
        write: perms.contains('w'),
        cols: split_cols(cols),
    })
}

/// Verifies tokens against the pinned owner keys, remembering which signatures it has already checked.
pub struct TokenVerifier {
    owners: Vec<[u8; 32]>,
    seen: moka::sync::Cache<String, Arc<Token>>,
}

impl TokenVerifier {
    pub fn new(owners: Vec<[u8; 32]>) -> Self {
        let seen = moka::sync::Cache::builder().max_capacity(50_000).time_to_live(Duration::from_secs(300)).build();
        Self { owners, seen }
    }

    /// Only the signature check is cached. Expiry and revocation are evaluated on every call.
    pub fn verify(&self, raw: &str, revoked: &RevocationList) -> Result<Arc<Token>, &'static str> {
        let tok = match self.seen.get(raw) {
            Some(t) => t,
            None => {
                let t = Arc::new(parse_signed(raw, &self.owners)?);
                self.seen.insert(raw.to_string(), Arc::clone(&t));
                t
            }
        };
        if now_secs() > tok.exp { return Err("TOKEN_EXPIRED"); }
        if revoked.contains(&tok.id) { return Err("TOKEN_REVOKED"); }
        Ok(tok)
    }
}

/// Revoked token ids, kept in an append-only file with one id per line.
///
/// The file is the source of truth: it survives restarts, and replicas that share it pick up each other's
/// revocations through [`RevocationList::reload`].
pub struct RevocationList {
    path: PathBuf,
    ids: RwLock<HashSet<String>>,
    stamp: RwLock<Option<(u64, SystemTime)>>,
}

impl RevocationList {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        let list = Self { path, ids: RwLock::default(), stamp: RwLock::default() };
        // Starting with an unreadable list would silently bring revoked tokens back to life.
        list.reload().map_err(|e| format!("revocation file {}: {}", list.path.display(), e))?;
        Ok(list)
    }

    pub fn contains(&self, id: &str) -> bool {
        self.ids.read().unwrap().contains(id)
    }

    pub fn len(&self) -> usize {
        self.ids.read().unwrap().len()
    }

    /// Takes effect here at once, then on disk. An error means only that it may not survive a restart.
    pub fn revoke(&self, id: &str) -> io::Result<()> {
        if id.is_empty() || id.len() > 512 || id.chars().any(char::is_control) || id.trim() != id {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid token id"));
        }
        self.ids.write().unwrap().insert(id.to_string());
        let mut f = OpenOptions::new().create(true).append(true).open(&self.path)?;
        f.write_all(format!("{}\n", id).as_bytes())?;
        f.sync_all()
    }

    /// Merge in ids added by other processes. Never removes one, so a truncated file cannot un-revoke.
    pub fn reload(&self) -> io::Result<()> {
        let md = match fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let stamp = Some((md.len(), md.modified()?));
        if *self.stamp.read().unwrap() == stamp { return Ok(()); }
        let text = fs::read_to_string(&self.path)?;
        self.ids.write().unwrap().extend(text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(String::from));
        *self.stamp.write().unwrap() = stamp;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [5; 32];

    fn revocations(name: &str) -> RevocationList {
        let p = std::env::temp_dir().join(format!("verislice-{}-{}", name, std::process::id()));
        let _ = fs::remove_file(&p);
        RevocationList::open(p).unwrap()
    }
    fn m<'a>(scope: &'a str, perms: &'a str) -> Mint<'a> {
        Mint { id: "t1", ttl: 60, scope, perms, cols: "ts, b" }
    }

    #[test]
    fn scopes_and_permissions() {
        let v = TokenVerifier::new(vec![[1; 32], ed25519::pubkey(&SEED)]); // the second key matches: rotation works
        let r = revocations("scopes");
        let t = v.verify(&mint(&SEED, &m("prefix:b/pub/", "r")).unwrap().0, &r).unwrap();
        assert!(t.read && !t.write && t.cols == ["ts", "b"]);
        assert!(t.allows_object("b/pub/x", None) && !t.allows_object("b/secret/x", None));
        assert!(t.overlaps_prefix("b/") && t.overlaps_prefix("b/pub/deep/") && !t.overlaps_prefix("b/secret/"));
        let t = v.verify(&mint(&SEED, &m("prefix:*", "w")).unwrap().0, &r).unwrap();
        assert!(!t.read && t.write);
    }

    #[test]
    fn unsafe_tokens_cannot_be_minted() {
        for scope in ["prefix:", "prefix:/", "root:abc", "b/", "prefix:a~b"] {
            assert!(mint(&SEED, &m(scope, "r")).is_err(), "{scope}");
        }
        assert!(mint(&SEED, &m("prefix:b/", "admin")).is_err());
        assert!(mint(&SEED, &Mint { cols: " ,", ..m("prefix:b/", "r") }).is_err());
        assert!(mint(&SEED, &Mint { id: "a\nb", ..m("prefix:b/", "r") }).is_err());
    }

    #[test]
    fn edits_expiry_and_revocation_are_caught_even_when_cached() {
        let v = TokenVerifier::new(vec![ed25519::pubkey(&SEED)]);
        let r = revocations("edits");
        let (tok, _) = mint(&SEED, &m("prefix:b/", "rw")).unwrap();
        assert!(v.verify(&tok, &r).is_ok());
        assert_eq!(v.verify(&tok.replace("ts, b", "ts, b,secret"), &r).err(), Some("INVALID_TOKEN_SIG"));
        assert_eq!(v.verify(&tok.replacen("v3~", "v2~", 1), &r).err(), Some("MALFORMED_TOKEN"));
        assert_eq!(v.verify("", &r).err(), Some("MISSING_TOKEN"));
        r.revoke("t1").unwrap();
        assert_eq!(v.verify(&tok, &r).err(), Some("TOKEN_REVOKED"));

        // A signed-but-empty prefix from an older minting tool must not mean "everything".
        let body = "x~99999999999~prefix:~*";
        let sig = to_hex(&ed25519::sign(&SEED, format!("verislice.cap.v2|{}", body).as_bytes()));
        assert_eq!(v.verify(&format!("v2~{}~{}", body, sig), &r).err(), Some("MALFORMED_TOKEN"));
        let body = "x~1~prefix:b/~*";
        let sig = to_hex(&ed25519::sign(&SEED, format!("verislice.cap.v2|{}", body).as_bytes()));
        assert_eq!(v.verify(&format!("v2~{}~{}", body, sig), &r).err(), Some("TOKEN_EXPIRED"));
    }

    #[test]
    fn revocations_survive_restart_and_reach_other_replicas() {
        let a = revocations("shared");
        let b = RevocationList::open(a.path.clone()).unwrap();
        a.revoke("gone").unwrap();
        assert!(!b.contains("gone"));
        b.reload().unwrap();
        assert!(b.contains("gone"));
        assert!(RevocationList::open(a.path.clone()).unwrap().contains("gone"));
        assert!(a.revoke("two\nlines").is_err());
        fs::write(&a.path, "").unwrap();
        b.reload().unwrap();
        assert!(b.contains("gone"));
    }

    #[test]
    fn etags_differ_by_scope() {
        let t = |cols: &[&str]| Token {
            id: "x".into(), exp: 0, scope: TokenScope::Prefix("*".into()), read: true, write: false,
            cols: cols.iter().map(|s| s.to_string()).collect(),
        };
        assert_eq!(t(&["a", "b"]).etag(&[1; 32]), t(&["b", "a", "a"]).etag(&[1; 32]));
        assert_ne!(t(&["a"]).etag(&[1; 32]), t(&["b"]).etag(&[1; 32]));
        assert_eq!(t(&["*"]).etag(&[1; 32]), format!("\"{}\"", "01".repeat(32)));
    }
}
