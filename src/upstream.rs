use std::time::Duration;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, RANGE};
use crate::sigv4::{self, AwsCreds};

pub struct UpstreamClient {
    rt: tokio::runtime::Runtime,
    client: reqwest::Client,
    creds: Option<AwsCreds>,
}

impl UpstreamClient {
    pub fn new_from_env() -> Result<Self, String> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("tokio runtime error: {}", e))?;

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

        Ok(Self { rt, client, creds })
    }

    pub fn fetch_range(
        &self,
        url: &str,
        start: usize,
        end_excl: usize,
        sha256_fn: fn(&[u8]) -> [u8; 32],
    ) -> Result<Vec<u8>, String> {
        let expected = end_excl - start;
        let range_val = format!("bytes={}-{}", start, end_excl - 1);

        let mut hdrs = HeaderMap::new();
        hdrs.insert(RANGE, HeaderValue::from_str(&range_val).map_err(|e| e.to_string())?);

        if let Some(ref creds) = self.creds {
            let parsed = reqwest::Url::parse(url).map_err(|e| e.to_string())?;
            let host = match parsed.port() {
                Some(p) => format!("{}:{}", parsed.host_str().unwrap_or(""), p),
                None => parsed.host_str().unwrap_or("").to_string(),
            };
            let uri = parsed.path();
            let query = parsed.query().unwrap_or("");
            for (k, v) in sigv4::sign_s3_request(creds, "GET", &host, uri, query, Some(&range_val), sha256_fn) {
                if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v)) {
                    hdrs.insert(hn, hv);
                }
            }
        }

        self.rt.block_on(async {
            let resp = self.client.get(url).headers(hdrs).send().await
                .map_err(|e| format!("HTTP/2 upstream error: {}", e))?;
            if !resp.status().is_success() {
                return Err(format!("Upstream HTTP {}", resp.status()));
            }
            let bytes = resp.bytes().await.map_err(|e| format!("Upstream body error: {}", e))?;
            if bytes.len() != expected {
                return Err(format!("Remote byte mismatch: {} vs {}", bytes.len(), expected));
            }
            Ok(bytes.to_vec())
        })
    }

    pub fn fetch_full(
        &self,
        url: &str,
        sha256_fn: fn(&[u8]) -> [u8; 32],
    ) -> Result<Vec<u8>, String> {
        let mut hdrs = HeaderMap::new();
        if let Some(ref creds) = self.creds {
            let parsed = reqwest::Url::parse(url).map_err(|e| e.to_string())?;
            let host = match parsed.port() {
                Some(p) => format!("{}:{}", parsed.host_str().unwrap_or(""), p),
                None => parsed.host_str().unwrap_or("").to_string(),
            };
            for (k, v) in sigv4::sign_s3_request(creds, "GET", &host, parsed.path(), parsed.query().unwrap_or(""), None, sha256_fn) {
                if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&v)) {
                    hdrs.insert(hn, hv);
                }
            }
        }
        self.rt.block_on(async {
            let resp = self.client.get(url).headers(hdrs).send().await.map_err(|e| e.to_string())?;
            if !resp.status().is_success() { return Err(format!("Upstream HTTP {}", resp.status())); }
            resp.bytes().await.map(|b| b.to_vec()).map_err(|e| e.to_string())
        })
    }
}
