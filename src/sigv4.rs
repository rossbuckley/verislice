//! AWS Signature Version 4 for S3.

use crate::crypto::{sha256_bytes, to_hex};
use crate::s3::percent_decode_bytes;

pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub struct AwsCreds {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
    /// Unix seconds. None for keys that do not expire.
    pub expires: Option<u64>,
}

/// `Host` header for a URL: the port appears only if it is not the scheme's default.
pub fn host_of(url: &reqwest::Url) -> String {
    let host = url.host_str().unwrap_or("");
    url.port().map_or_else(|| host.to_string(), |p| format!("{}:{}", host, p))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    ring::hmac::sign(&key, data).as_ref().try_into().expect("HMAC-SHA256 is 32 bytes")
}

/// Percent-encode exactly as SigV4 requires: everything but `A-Z a-z 0-9 - . _ ~`, and `/` in paths.
pub fn uri_encode(s: &[u8], keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for &b in s {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || (keep_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// `(year, month, day, hour, minute, second)` in UTC.
fn civil(secs: u64) -> (i64, u64, u64, u64, u64, u64) {
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe as i64 + era * 400 + i64::from(mo <= 2);
    (y, mo, doy - (153 * mp + 2) / 5 + 1, rem / 3600, (rem % 3600) / 60, rem % 60)
}

pub fn iso8601(secs: u64) -> String {
    let (y, mo, d, h, m, s) = civil(secs);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z", y, mo, d, h, m, s)
}

fn utc_amz_timestamps() -> (String, String) {
    let (y, mo, d, h, m, s) = civil(crate::token::now_secs());
    (format!("{:04}{:02}{:02}", y, mo, d), format!("{:04}{:02}{:02}T{:02}{:02}{:02}Z", y, mo, d, h, m, s))
}

fn canonicalize_query(raw_query: &str) -> String {
    let enc = |s: &str| uri_encode(&percent_decode_bytes(s), false);
    let mut pairs: Vec<(String, String)> = raw_query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .map(|(k, v)| (enc(k), enc(v)))
        .collect();
    pairs.sort();
    pairs.into_iter().map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join("&")
}

pub struct Request<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub payload_sha256: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    /// More headers to send and sign, with lower-case names.
    pub extra: &'a [(&'a str, &'a str)],
}

/// Every header the request needs except `Host`.
pub fn sign(creds: &AwsCreds, req: &Request) -> Vec<(String, String)> {
    let (date, amz_date) = utc_amz_timestamps();
    sign_at(creds, req, &date, &amz_date)
}

fn sign_at(creds: &AwsCreds, req: &Request, date: &str, amz_date: &str) -> Vec<(String, String)> {
    let mut hdrs: Vec<(&str, &str)> =
        vec![("host", req.host), ("x-amz-content-sha256", req.payload_sha256), ("x-amz-date", amz_date)];
    hdrs.extend_from_slice(req.extra);
    if let Some(tok) = &creds.session_token { hdrs.push(("x-amz-security-token", tok)); }
    hdrs.sort();

    let canonical_headers: String = hdrs.iter().map(|(k, v)| format!("{}:{}\n", k, v.trim())).collect();
    let signed_headers = hdrs.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(";");
    // S3 re-encodes the path it receives, so characters the URL crate leaves alone (`=` in Hive partitions,
    // for one) have to be encoded here or the signatures differ.
    let canonical_path = uri_encode(&percent_decode_bytes(req.path), true);
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method, canonical_path, canonicalize_query(req.query), canonical_headers, signed_headers, req.payload_sha256
    );
    let scope = format!("{}/{}/{}/aws4_request", date, req.region, req.service);
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{}\n{}\n{}", amz_date, scope, to_hex(&sha256_bytes(canonical_request.as_bytes())));

    let mut key = hmac_sha256(format!("AWS4{}", creds.secret_key).as_bytes(), date.as_bytes());
    for part in [req.region, req.service, "aws4_request"] {
        key = hmac_sha256(&key, part.as_bytes());
    }
    let signature = to_hex(&hmac_sha256(&key, string_to_sign.as_bytes()));

    let auth = format!("AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}", creds.access_key, scope, signed_headers, signature);
    let sent = hdrs.iter().filter(|(k, _)| *k != "host").map(|(k, v)| (k.to_string(), v.to_string()));
    std::iter::once(("authorization".to_string(), auth)).chain(sent).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(req: &Request) -> String {
        let creds = AwsCreds {
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
            expires: None,
        };
        sign_at(&creds, req, "20130524", "20130524T000000Z")[0].1.rsplit('=').next().unwrap().to_string()
    }
    fn get<'a>(path: &'a str, query: &'a str, extra: &'a [(&'a str, &'a str)]) -> Request<'a> {
        Request { method: "GET", host: "examplebucket.s3.amazonaws.com", path, query, payload_sha256: EMPTY_SHA256, region: "us-east-1", service: "s3", extra }
    }

    /// Worked examples from the S3 documentation, "Signature Calculations for the Authorization Header".
    #[test]
    fn aws_published_vectors() {
        assert_eq!(sig(&get("/test.txt", "", &[("range", "bytes=0-9")])), "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");
        assert_eq!(sig(&get("/", "max-keys=2&prefix=J", &[])), "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7");
        assert_eq!(sig(&get("/", "lifecycle", &[])), "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543");
    }

    #[test]
    fn dates() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso8601(951_782_400), "2000-02-29T00:00:00.000Z");
        assert_eq!(iso8601(1_798_761_599), "2026-12-31T23:59:59.000Z");
    }

    #[test]
    fn equivalent_encodings_sign_the_same() {
        assert_eq!(sig(&get("/b/date=2024-01-01/x", "", &[])), sig(&get("/b/date%3D2024-01-01/x", "", &[])));
        assert_eq!(sig(&get("/", "prefix=a/b&list-type=2", &[])), sig(&get("/", "list-type=2&prefix=a%2Fb", &[])));
    }
}
