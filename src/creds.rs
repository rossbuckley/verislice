//! AWS credentials that renew themselves before they expire.
//!
//! Two kinds: fixed keys from the environment, and the standard AWS chain (environment, web identity, shared
//! file, container endpoint, instance metadata). Requests use the current set while a single task fetches
//! the next one, so a renewal neither delays traffic nor turns into a stampede.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use crate::s3::walk_xml;
use crate::sigv4::{uri_encode, AwsCreds};
use crate::token::now_secs;

/// Start renewing this long before expiry. AWS hands out the next set at least five minutes ahead.
const RENEW_AHEAD: u64 = 300;
/// Below this, credentials might expire while a request is on its way.
const MIN_LEFT: u64 = 30;
/// Pause between attempts, so that neither an outage nor storage crying "expired" causes a flood of them.
const RETRY_PAUSE: Duration = Duration::from_secs(5);
/// How long to trust a shared credentials file, which carries no expiry, before reading it again.
const FILE_TTL: u64 = RENEW_AHEAD + 60;

enum Source {
    Fixed,
    AwsChain,
}

#[derive(Default)]
struct State {
    creds: Option<Arc<AwsCreds>>,
    last_try: Option<Instant>,
    last_error: Option<String>,
}

pub struct CredentialProvider {
    source: Source,
    region: String,
    client: reqwest::Client,
    /// For link-local endpoints that hand out keys. Never goes through a proxy.
    direct: reqwest::Client,
    state: RwLock<State>,
    renewing: Arc<Mutex<()>>,
}

pub fn var(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|s| !s.is_empty())
}

pub fn aws_region() -> String {
    var("AWS_REGION").or_else(|| var("AWS_DEFAULT_REGION")).unwrap_or_else(|| "us-east-1".into())
}

/// Regional AWS endpoint, or the standard `AWS_ENDPOINT_URL_<SERVICE>` override.
pub fn endpoint(service: &str, region: &str) -> String {
    let suffix = if region.starts_with("cn-") { ".cn" } else { "" };
    var(&format!("AWS_ENDPOINT_URL_{}", service.to_uppercase()))
        .map_or_else(|| format!("https://{}.{}.amazonaws.com{}", service, region, suffix), |u| u.trim_end_matches('/').to_string())
}

impl CredentialProvider {
    pub fn fixed(creds: AwsCreds) -> Arc<Self> {
        Arc::new(Self {
            source: Source::Fixed,
            region: String::new(),
            client: reqwest::Client::new(),
            direct: reqwest::Client::new(),
            state: RwLock::new(State { creds: Some(Arc::new(creds)), ..Default::default() }),
            renewing: Arc::default(),
        })
    }

    pub fn aws_chain(region: &str) -> Result<Arc<Self>, String> {
        let http = || reqwest::Client::builder().timeout(Duration::from_secs(5)).redirect(reqwest::redirect::Policy::none());
        let (client, direct) = (http().build().map_err(|e| e.to_string())?, http().no_proxy().build().map_err(|e| e.to_string())?);
        Ok(Arc::new(Self { source: Source::AwsChain, region: region.into(), client, direct, state: RwLock::default(), renewing: Arc::default() }))
    }

    pub async fn get(self: &Arc<Self>) -> Result<Arc<AwsCreds>, String> {
        let left = |c: &AwsCreds| c.expires.map_or(u64::MAX, |e| e.saturating_sub(now_secs()));
        let (current, tried_recently) = {
            let s = self.state.read().unwrap();
            (s.creds.clone(), s.last_try.is_some_and(|t| t.elapsed() < RETRY_PAUSE))
        };
        if let Some(c) = current.filter(|c| left(c) > MIN_LEFT) {
            if left(&c) <= RENEW_AHEAD && !tried_recently {
                if let Ok(turn) = Arc::clone(&self.renewing).try_lock_owned() {
                    let me = Arc::clone(self);
                    tokio::spawn(async move {
                        let _turn = turn;
                        let _ = me.renew().await;
                    });
                }
            }
            return Ok(c);
        }
        let _turn = self.renewing.lock().await;
        {
            // Whoever held the lock before us may have settled it already, one way or the other.
            let s = self.state.read().unwrap();
            if let Some(c) = s.creds.as_ref().filter(|c| left(c) > MIN_LEFT) { return Ok(Arc::clone(c)); }
            if let (Some(e), true) = (&s.last_error, s.last_try.is_some_and(|t| t.elapsed() < RETRY_PAUSE)) { return Err(e.clone()); }
        }
        self.renew().await
    }

    /// Drop credentials that the service called expired, unless that would mean renewing again right away.
    pub fn reject(&self, used: &Arc<AwsCreds>) -> bool {
        if matches!(self.source, Source::Fixed) { return false; }
        let mut s = self.state.write().unwrap();
        let ours = s.creds.as_ref().is_some_and(|c| Arc::ptr_eq(c, used));
        if ours && s.last_try.is_none_or(|t| t.elapsed() >= RETRY_PAUSE) { s.creds = None; }
        true
    }

    pub fn expires(&self) -> Option<u64> {
        self.state.read().unwrap().creds.as_ref()?.expires
    }

    async fn renew(&self) -> Result<Arc<AwsCreds>, String> {
        let res = self.fetch().await.map(Arc::new);
        let mut s = self.state.write().unwrap();
        s.last_try = Some(Instant::now());
        match res {
            Ok(c) => {
                (s.creds, s.last_error) = (Some(Arc::clone(&c)), None);
                Ok(c)
            }
            Err(e) => {
                let e = format!("AWS credentials: {}", e);
                eprintln!("{{\"level\":\"error\",\"event\":\"credential_renewal_failed\",\"detail\":{}}}", crate::audit::json_str(&e));
                s.last_error = Some(e.clone());
                Err(e)
            }
        }
    }

    /// The first source that is configured decides. Falling through to another one could pick up the wrong role.
    async fn fetch(&self) -> Result<AwsCreds, String> {
        if let (Some(access_key), Some(secret_key)) = (var("AWS_ACCESS_KEY_ID"), var("AWS_SECRET_ACCESS_KEY")) {
            return Ok(AwsCreds { access_key, secret_key, session_token: var("AWS_SESSION_TOKEN"), expires: None });
        }
        if let (Some(file), Some(role)) = (var("AWS_WEB_IDENTITY_TOKEN_FILE"), var("AWS_ROLE_ARN")) {
            return self.web_identity(&file, &role).await.map_err(|e| format!("web identity: {}", e));
        }
        let file = var("AWS_SHARED_CREDENTIALS_FILE").map(PathBuf::from).or_else(|| Some(Path::new(&var("HOME")?).join(".aws/credentials")).filter(|p| p.exists()));
        if let Some(file) = file {
            let profile = var("AWS_PROFILE").unwrap_or_else(|| "default".into());
            let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {}", file.display(), e))?;
            return parse_shared_file(&text, &profile).ok_or_else(|| format!("{}: no keys for profile {}", file.display(), profile));
        }
        let uri = var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI").map(|u| format!("http://169.254.170.2{}", u)).or_else(|| var("AWS_CONTAINER_CREDENTIALS_FULL_URI"));
        if let Some(uri) = uri {
            let auth = match var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") {
                Some(f) => Some(std::fs::read_to_string(&f).map_err(|e| format!("{}: {}", f, e))?.trim().to_string()),
                None => var("AWS_CONTAINER_AUTHORIZATION_TOKEN"),
            };
            let mut req = self.direct.get(uri);
            if let Some(a) = auth { req = req.header("Authorization", a); }
            return parse_json(&text(req).await.map_err(|e| format!("container endpoint: {}", e))?);
        }
        self.instance_metadata().await.map_err(|e| format!("instance metadata: {}", e))
    }

    async fn web_identity(&self, file: &str, role: &str) -> Result<AwsCreds, String> {
        let token = std::fs::read_to_string(file).map_err(|e| format!("{}: {}", file, e))?;
        let session = var("AWS_ROLE_SESSION_NAME").unwrap_or_else(|| format!("verislice-{}", std::process::id()));
        let form = |s: &str| uri_encode(s.trim().as_bytes(), false);
        let body = format!(
            "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&RoleSessionName={}&WebIdentityToken={}", form(role), form(&session), form(&token)
        );
        let req = self.client.post(format!("{}/", endpoint("sts", &self.region))).header("Content-Type", "application/x-www-form-urlencoded").body(body);
        let (mut key, mut secret, mut session, mut exp) = Default::default();
        walk_xml(&text(req).await?, |path, val| match path {
            [.., b"Credentials", b"AccessKeyId"] => key = val,
            [.., b"Credentials", b"SecretAccessKey"] => secret = val,
            [.., b"Credentials", b"SessionToken"] => session = val,
            [.., b"Credentials", b"Expiration"] => exp = val,
            _ => {}
        })?;
        checked(key, secret, session, &exp)
    }

    async fn instance_metadata(&self) -> Result<AwsCreds, String> {
        if var("AWS_EC2_METADATA_DISABLED").is_some_and(|v| v.eq_ignore_ascii_case("true")) { return Err("disabled, and no other source is configured".into()); }
        let base = var("AWS_EC2_METADATA_SERVICE_ENDPOINT").unwrap_or_else(|| "http://169.254.169.254".into());
        let base = base.trim_end_matches('/');
        // IMDSv2 only: v1 can be reached through server-side request forgery.
        let tok = text(self.direct.put(format!("{}/latest/api/token", base)).header("X-aws-ec2-metadata-token-ttl-seconds", "300")).await?;
        let get = |path: String| self.direct.get(format!("{}/latest/meta-data/iam/security-credentials/{}", base, path)).header("X-aws-ec2-metadata-token", &tok);
        let role = text(get(String::new())).await?;
        let role = role.lines().next().map(str::trim).filter(|r| !r.is_empty()).ok_or("the instance has no role")?;
        parse_json(&text(get(role.to_string())).await?)
    }
}

/// Body of a successful response. Errors carry the status only, because bodies may hold secrets.
async fn text(req: reqwest::RequestBuilder) -> Result<String, String> {
    let resp = req.send().await.map_err(|e| e.without_url().to_string())?;
    if !resp.status().is_success() { return Err(format!("HTTP {}", resp.status().as_u16())); }
    resp.text().await.map_err(|e| e.without_url().to_string())
}

fn checked(access_key: String, secret_key: String, token: String, expiry: &str) -> Result<AwsCreds, String> {
    if access_key.is_empty() || secret_key.is_empty() { return Err("the response holds no keys".into()); }
    let expires = Some(parse_iso8601(expiry).ok_or("the response holds no valid expiry")?);
    Ok(AwsCreds { access_key, secret_key, session_token: Some(token).filter(|t| !t.is_empty()), expires })
}

fn parse_json(s: &str) -> Result<AwsCreds, String> {
    let v: serde_json::Value = serde_json::from_str(s).map_err(|_| "the response is not JSON")?;
    let f = |k: &str| v[k].as_str().unwrap_or("").to_string();
    checked(f("AccessKeyId"), f("SecretAccessKey"), f("Token"), &f("Expiration"))
}

fn parse_shared_file(text: &str, profile: &str) -> Option<AwsCreds> {
    let (mut here, mut key, mut secret, mut token) = (false, None, None, None);
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            here = name.trim() == profile;
        } else if let (true, Some((k, v))) = (here, line.split_once('=')) {
            let v = Some(v.trim().to_string());
            match k.trim() {
                "aws_access_key_id" => key = v,
                "aws_secret_access_key" => secret = v,
                "aws_session_token" => token = v,
                _ => {}
            }
        }
    }
    Some(AwsCreds { access_key: key?, secret_key: secret?, session_token: token, expires: Some(now_secs() + FILE_TTL) })
}

/// Unix seconds of a `2026-12-31T23:59:59Z` timestamp, with or without fractional seconds.
fn parse_iso8601(s: &str) -> Option<u64> {
    let s = s.trim().strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let nums = |s: &str, sep| s.split(sep).map(|p| p.parse::<i64>().ok()).collect::<Option<Vec<_>>>();
    let (d, t) = (nums(date, '-')?, nums(time.split('.').next()?, ':')?);
    let ([y, m, d], [hh, mm, ss]) = (d[..].try_into().ok()?, t[..].try_into().ok()?);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) { return None; }
    let y = if m <= 2 { y - 1 } else { y };
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let yoe = y.rem_euclid(400);
    let days = y.div_euclid(400) * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    u64::try_from(days * 86_400 + hh * 3600 + mm * 60 + ss).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_round_trip() {
        for t in [0u64, 951_782_400, 1_709_164_800, 1_798_761_599, 4_102_444_800] {
            assert_eq!(parse_iso8601(&crate::sigv4::iso8601(t)), Some(t));
        }
        assert_eq!(parse_iso8601("2026-12-31T23:59:59Z"), Some(1_798_761_599));
        for bad in ["", "2026-12-31", "2026-13-01T00:00:00Z", "2026-12-31T23:59:59+01:00", "a-b-cT0:0:0Z"] { assert_eq!(parse_iso8601(bad), None, "{bad}"); }
    }

    #[test]
    fn shared_file_profiles() {
        let f = "[default]\naws_access_key_id = A\naws_secret_access_key=S=\n\n[ prod ]\naws_access_key_id=P\naws_secret_access_key=Q\naws_session_token=T\n[half]\naws_access_key_id=x";
        let c = parse_shared_file(f, "default").unwrap();
        assert_eq!((c.access_key.as_str(), c.secret_key.as_str(), c.session_token.is_none()), ("A", "S=", true));
        assert_eq!(parse_shared_file(f, "prod").unwrap().session_token.as_deref(), Some("T"));
        assert!(parse_shared_file(f, "half").is_none() && parse_shared_file(f, "none").is_none());
    }
}
