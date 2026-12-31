use std::time::Duration;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, RANGE};
use crate::crypto::{sha256_bytes, to_hex};
use crate::sigv4::{self, AwsCreds, EMPTY_SHA256};

pub struct UpstreamClient {
    client: reqwest::Client,
    creds: Option<AwsCreds>,
}

impl UpstreamClient {
    pub fn new_from_env() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .http2_adaptive_window(true)
            .pool_max_idle_per_host(64)
            .pool_idle_timeout(Duration::from_secs(90))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| format!("reqwest client error: {}", e))?;

        let creds = match (
            std::env::var("UPSTREAM_AWS_ACCESS_KEY_ID").ok(),
            std::env::var("UPSTREAM_AWS_SECRET_ACCESS_KEY").ok(),
        ) {
            (Some(ak), Some(sk)) if !ak.is_empty() && !sk.is_empty() => Some(AwsCreds {
                access_key: ak,
                secret_key: sk,
                session_token: std::env::var("UPSTREAM_AWS_SESSION_TOKEN").ok().filter(|s| !s.is_empty()),
                region: std::env::var("UPSTREAM_AWS_REGION").unwrap_or_else(|_| "us-east-1".into()),
                service: "s3".into(),
            }),
            _ => None,
        };
        Ok(Self { client, creds })
    }

    fn build_headers(&self, method: &str, url: &str, range_val: Option<&str>, payload_sha256: &str) -> Result<HeaderMap, String> {
        let mut hdrs = HeaderMap::new();
        if let Some(rv) = range_val {
            hdrs.insert(RANGE, HeaderValue::from_str(rv).map_err(|e| e.to_string())?);
        }
        if let Some(ref creds) = self.creds {
            let parsed = reqwest::Url::parse(url).map_err(|e| e.to_string())?;
            let host = match parsed.port() {
                Some(p) => format!("{}:{}", parsed.host_str().unwrap_or(""), p),
                None => parsed.host_str().unwrap_or("").to_string(),
            };
            for (k, v) in sigv4::sign_s3_request_with_hash(creds, method, &host, parsed.path(), parsed.query().unwrap_or(""), range_val, payload_sha256, sha256_bytes) {
                if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v)) {
                    hdrs.insert(hn, hv);
                }
            }
        }
        Ok(hdrs)
    }

    pub async fn get_range_stream(&self, url: &str, start: usize, end_excl: usize) -> Result<reqwest::Response, String> {
        let expected = (end_excl - start) as u64;
        let range_val = format!("bytes={}-{}", start, end_excl - 1);
        let hdrs = self.build_headers("GET", url, Some(&range_val), EMPTY_SHA256)?;
        let resp = self.client.get(url).headers(hdrs).send().await.map_err(|e| format!("HTTP/2 upstream error: {}", e))?;
        if !resp.status().is_success() { return Err(format!("Upstream HTTP {}", resp.status())); }
        if let Some(cl) = resp.content_length() {
            if cl != expected { return Err(format!("Upstream Content-Length mismatch: {} vs {}", cl, expected)); }
        }
        Ok(resp)
    }

    pub async fn fetch_range(&self, url: &str, start: usize, end_excl: usize) -> Result<Vec<u8>, String> {
        let expected = end_excl - start;
        let resp = self.get_range_stream(url, start, end_excl).await?;
        let bytes = resp.bytes().await.map_err(|e| format!("Upstream body error: {}", e))?;
        if bytes.len() != expected { return Err(format!("Remote byte mismatch: {} vs {}", bytes.len(), expected)); }
        Ok(bytes.to_vec())
    }

    pub async fn fetch_full(&self, url: &str) -> Result<Vec<u8>, String> {
        let hdrs = self.build_headers("GET", url, None, EMPTY_SHA256)?;
        let resp = self.client.get(url).headers(hdrs).send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() { return Err(format!("Upstream HTTP {}", resp.status())); }
        resp.bytes().await.map(|b| b.to_vec()).map_err(|e| e.to_string())
    }

    pub async fn put_object(&self, url: &str, body: Vec<u8>) -> Result<(), String> {
        let payload_hex = to_hex(&sha256_bytes(&body));
        let hdrs = self.build_headers("PUT", url, None, &payload_hex)?;
        let resp = self.client.put(url).headers(hdrs).body(body).send().await.map_err(|e| format!("Upstream PUT error: {}", e))?;
        if !resp.status().is_success() { return Err(format!("Upstream PUT HTTP {}", resp.status())); }
        Ok(())
    }
}
