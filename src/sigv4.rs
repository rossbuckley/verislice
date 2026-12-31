use std::time::{SystemTime, UNIX_EPOCH};

pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub struct AwsCreds {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
    pub region: String,
    pub service: String,
}

pub fn hmac_sha256(key: &[u8], data: &[u8], sha256_fn: fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 { k_block[..32].copy_from_slice(&sha256_fn(key)); } else { k_block[..key.len()].copy_from_slice(key); }
    let (mut o_key_pad, mut i_key_pad) = ([0x5cu8; 64], [0x36u8; 64]);
    for i in 0..64 { o_key_pad[i] ^= k_block[i]; i_key_pad[i] ^= k_block[i]; }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&i_key_pad); inner.extend_from_slice(data);
    let inner_hash = sha256_fn(&inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&o_key_pad); outer.extend_from_slice(&inner_hash);
    sha256_fn(&outer)
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes { s.push(HEX[(b >> 4) as usize] as char); s.push(HEX[(b & 0x0F) as usize] as char); }
    s
}

pub fn utc_amz_timestamps() -> (String, String) {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    if mo <= 2 { y += 1; }
    let date = format!("{:04}{:02}{:02}", y, mo, d);
    (date.clone(), format!("{}T{:02}{:02}{:02}Z", date, h, m, s))
}

fn canonicalize_query(raw_query: &str) -> String {
    if raw_query.is_empty() { return String::new(); }
    let mut pairs: Vec<(&str, &str)> = raw_query.split('&').filter(|p| !p.is_empty()).map(|p| p.split_once('=').unwrap_or((p, ""))).collect();
    pairs.sort();
    pairs.into_iter().map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join("&")
}

#[allow(clippy::too_many_arguments)]
pub fn sign_s3_request_with_hash(
    creds: &AwsCreds, method: &str, host: &str, canonical_uri: &str,
    raw_query: &str, range_header: Option<&str>, payload_sha256: &str,
    sha256_fn: fn(&[u8]) -> [u8; 32],
) -> Vec<(String, String)> {
    let (date_stamp, amz_date) = utc_amz_timestamps();
    let canonical_query = canonicalize_query(raw_query);
    let mut hdrs: Vec<(&str, String)> = vec![
        ("host", host.to_string()),
        ("x-amz-content-sha256", payload_sha256.to_string()),
        ("x-amz-date", amz_date.clone()),
    ];
    if let Some(r) = range_header { hdrs.push(("range", r.to_string())); }
    if let Some(ref tok) = creds.session_token { hdrs.push(("x-amz-security-token", tok.clone())); }
    hdrs.sort_by(|a, b| a.0.cmp(b.0));

    let canonical_headers: String = hdrs.iter().map(|(k, v)| format!("{}:{}\n", k, v.trim())).collect();
    let signed_headers: String = hdrs.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(";");
    let canonical_request = format!("{}\n{}\n{}\n{}\n{}\n{}", method, canonical_uri, canonical_query, canonical_headers, signed_headers, payload_sha256);
    let cr_hash = to_hex(&sha256_fn(canonical_request.as_bytes()));
    let scope = format!("{}/{}/{}/aws4_request", date_stamp, creds.region, creds.service);
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{}\n{}\n{}", amz_date, scope, cr_hash);

    let k_date = hmac_sha256(format!("AWS4{}", creds.secret_key).as_bytes(), date_stamp.as_bytes(), sha256_fn);
    let k_region = hmac_sha256(&k_date, creds.region.as_bytes(), sha256_fn);
    let k_service = hmac_sha256(&k_region, creds.service.as_bytes(), sha256_fn);
    let k_signing = hmac_sha256(&k_service, b"aws4_request", sha256_fn);
    let signature = to_hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes(), sha256_fn));

    let auth = format!("AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}", creds.access_key, scope, signed_headers, signature);
    let mut out = vec![
        ("Authorization".into(), auth),
        ("x-amz-date".into(), amz_date),
        ("x-amz-content-sha256".into(), payload_sha256.to_string()),
    ];
    if let Some(ref tok) = creds.session_token { out.push(("x-amz-security-token".into(), tok.clone())); }
    out
}
