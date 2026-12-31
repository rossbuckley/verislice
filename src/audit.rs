use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use crate::crypto::{ed25519, from_hex, sha256_bytes, to_hex};

#[derive(Clone, Debug)]
pub enum TokenScope {
    Root(String),
    Prefix(String),
}

pub struct ParsedToken {
    pub token_id: String,
    pub scope: TokenScope,
    pub allowed_cols: Vec<String>,
}

impl ParsedToken {
    pub fn allows_object(&self, obj_key: &str, root_hex: &str) -> bool {
        match &self.scope {
            TokenScope::Root(r) => !root_hex.is_empty() && r == root_hex,
            TokenScope::Prefix(pref) => pref == "*" || obj_key.starts_with(pref.as_str()),
        }
    }

    pub fn allows_list_prefix(&self, full_prefix: &str) -> bool {
        match &self.scope {
            TokenScope::Root(_) => true,
            TokenScope::Prefix(pref) => {
                pref == "*" || full_prefix.starts_with(pref.as_str()) || pref.starts_with(full_prefix)
            }
        }
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub fn mint_capability_token(owner_seed: &[u8; 32], tok_id: &str, exp: u64, root_hex: &str, cols_csv: &str) -> String {
    let body = format!("{}~{}~{}~{}", tok_id, exp, root_hex, cols_csv);
    let sig = ed25519::sign(owner_seed, format!("verislice.cap.v1|{}", body).as_bytes());
    format!("{}~{}", body, to_hex(&sig))
}

pub fn mint_capability_token_v2(owner_seed: &[u8; 32], tok_id: &str, exp: u64, scope_str: &str, cols_csv: &str) -> String {
    let body = format!("{}~{}~{}~{}", tok_id, exp, scope_str, cols_csv);
    let sig = ed25519::sign(owner_seed, format!("verislice.cap.v2|{}", body).as_bytes());
    format!("v2~{}~{}", body, to_hex(&sig))
}

pub fn verify_capability_token_any(
    token: &str,
    owner_pk: &[u8; 32],
    revoked: &HashSet<String>,
) -> Result<ParsedToken, &'static str> {
    let p: Vec<&str> = token.split('~').collect();
    if p.len() == 6 && p[0] == "v2" {
        let Ok(sv) = from_hex(p[5]) else { return Err("INVALID_TOKEN_SIG"); };
        if sv.len() != 64 { return Err("INVALID_TOKEN_SIG"); }
        let sig: [u8; 64] = sv.try_into().unwrap();
        let msg = format!("verislice.cap.v2|{}~{}~{}~{}", p[1], p[2], p[3], p[4]);
        if !ed25519::verify(owner_pk, msg.as_bytes(), &sig) { return Err("INVALID_TOKEN_SIG"); }
        let Ok(exp) = p[2].parse::<u64>() else { return Err("MALFORMED_TOKEN"); };
        if now_secs() > exp { return Err("TOKEN_EXPIRED"); }
        if revoked.contains(p[1]) { return Err("TOKEN_REVOKED"); }
        let scope = if let Some(r) = p[3].strip_prefix("root:") {
            TokenScope::Root(r.to_string())
        } else if let Some(pref) = p[3].strip_prefix("prefix:") {
            TokenScope::Prefix(pref.trim_start_matches('/').to_string())
        } else {
            return Err("MALFORMED_TOKEN");
        };
        return Ok(ParsedToken {
            token_id: p[1].to_string(),
            scope,
            allowed_cols: p[4].split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        });
    }

    if p.len() != 5 { return Err("MALFORMED_TOKEN"); }
    let Ok(sv) = from_hex(p[4]) else { return Err("INVALID_TOKEN_SIG"); };
    if sv.len() != 64 { return Err("INVALID_TOKEN_SIG"); }
    let sig: [u8; 64] = sv.try_into().unwrap();
    if !ed25519::verify(owner_pk, format!("verislice.cap.v1|{}~{}~{}~{}", p[0], p[1], p[2], p[3]).as_bytes(), &sig) {
        return Err("INVALID_TOKEN_SIG");
    }
    let Ok(exp) = p[1].parse::<u64>() else { return Err("MALFORMED_TOKEN"); };
    if now_secs() > exp { return Err("TOKEN_EXPIRED"); }
    if revoked.contains(p[0]) { return Err("TOKEN_REVOKED"); }
    Ok(ParsedToken {
        token_id: p[0].to_string(),
        scope: TokenScope::Root(p[2].to_string()),
        allowed_cols: p[3].split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
    })
}

pub struct SignedAuditLedger {
    path: PathBuf,
    seq: u64,
    prev_hash: [u8; 32],
    proxy_seed: [u8; 32],
}

impl SignedAuditLedger {
    pub fn new_fresh(path: PathBuf, proxy_seed: [u8; 32]) -> Self {
        let _ = fs::remove_file(&path);
        Self { path, seq: 0, prev_hash: [0u8; 32], proxy_seed }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self, verdict: &str, token_id: &str, columns: &[String], redacted: &[String],
        req_s: usize, req_e: usize, bytes_fwd: usize, bytes_remote: usize,
        footer_scrubbed: usize, verify_us: f64, root: &[u8; 32],
    ) {
        let ts_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
        let fmt = |xs: &[String]| xs.iter().map(|c| format!("\"{}\"", c)).collect::<Vec<_>>().join(",");
        let payload = format!(
            "{{\"seq\":{},\"ts_ms\":{},\"prev_hash\":\"{}\",\"token_id\":\"{}\",\"verdict\":\"{}\",\"columns\":[{}],\"redacted\":[{}],\"req_range\":[{},{}],\"bytes_forwarded\":{},\"remote_bytes_fetched\":{},\"footer_stats_scrubbed_bytes\":{},\"verify_us\":{:.1},\"root\":\"{}\"",
            self.seq, ts_ms, to_hex(&self.prev_hash), token_id, verdict,
            fmt(columns), fmt(redacted), req_s, req_e, bytes_fwd, bytes_remote, footer_scrubbed, verify_us, to_hex(root),
        );
        let rh = sha256_bytes(payload.as_bytes());
        let sig = ed25519::sign(&self.proxy_seed, format!("verislice.receipt.v1|{}", to_hex(&rh)).as_bytes());
        let line = format!("{},\"receipt_hash\":\"{}\",\"proxy_sig\":\"{}\"}}\n", payload, to_hex(&rh), to_hex(&sig));
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = f.write_all(line.as_bytes());
        }
        self.seq += 1;
        self.prev_hash = rh;
    }
}

pub fn verify_signed_audit_log(path: &Path, proxy_pk: &[u8; 32]) -> Result<(usize, String), String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut expected_prev = to_hex(&[0u8; 32]);
    let mut count = 0usize;
    for (ln, raw) in text.lines().enumerate() {
        if raw.trim().is_empty() { continue; }
        let Some((payload, r1)) = raw.split_once(",\"receipt_hash\":\"") else { return Err(format!("Line {}: bad format", ln)); };
        let Some((stored_h, r2)) = r1.split_once("\",\"proxy_sig\":\"") else { return Err(format!("Line {}: bad sig format", ln)); };
        let Some(sig_hex) = r2.strip_suffix("\"}") else { return Err(format!("Line {}: bad suffix", ln)); };
        if !payload.contains(&format!("\"prev_hash\":\"{}\"", expected_prev)) { return Err(format!("Line {}: broken chain", ln)); }
        if to_hex(&sha256_bytes(payload.as_bytes())) != stored_h { return Err(format!("Line {}: hash mismatch", ln)); }
        let sig: [u8; 64] = from_hex(sig_hex)?.try_into().map_err(|_| "Bad sig len")?;
        if !ed25519::verify(proxy_pk, format!("verislice.receipt.v1|{}", stored_h).as_bytes(), &sig) {
            return Err(format!("Line {}: INVALID Ed25519 signature", ln));
        }
        expected_prev = stored_h.to_string();
        count += 1;
    }
    Ok((count, expected_prev))
}
