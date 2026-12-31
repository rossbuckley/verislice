//! Where the owner's signing key lives: in a file, in AWS KMS, or behind an external program (HSM, Vault, ...).
//!
//! With the last two, this process can ask for signatures but never holds the key. All three produce plain
//! Ed25519 signatures, so sidecars, tokens and verifiers do not know the difference.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;
use crate::creds::{aws_region, endpoint, CredentialProvider};
use crate::crypto::{ed25519, from_hex, load_seed_file, parse_public_key, sha256_bytes, to_hex};
use crate::sigv4;

/// DER prefix of an Ed25519 SubjectPublicKeyInfo. The 32 key bytes follow.
const SPKI_ED25519: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
const KMS_MAX_MESSAGE: usize = 4096;
const EXEC_TIMEOUT: Duration = Duration::from_secs(30);
/// Processes at once. HSMs allow few sessions.
const EXEC_PARALLEL: usize = 8;

enum Backend {
    Local(Box<ed25519::Signer>),
    Kms(Kms),
    Exec(PathBuf, Semaphore),
}

pub struct OwnerSigner {
    backend: Backend,
    pk: [u8; 32],
}

impl OwnerSigner {
    /// `path/to/seed`, `awskms:<key id, ARN or alias>` or `exec:<program>`.
    pub async fn open(spec: &str) -> Result<Self, String> {
        let (backend, pk) = if let Some(id) = spec.strip_prefix("awskms:") {
            let kms = Kms::new(id)?;
            let pk = kms.public_key().await.map_err(|e| format!("AWS KMS: {}", e))?;
            (Backend::Kms(kms), pk)
        } else if let Some(prog) = spec.strip_prefix("exec:") {
            let pk = parse_public_key(&run(Path::new(prog), "pubkey", "").await?)?;
            (Backend::Exec(prog.into(), Semaphore::new(EXEC_PARALLEL)), pk)
        } else {
            return Ok(Self::local(&load_seed_file(Path::new(spec))?));
        };
        Ok(Self { backend, pk })
    }

    pub fn local(seed: &[u8; 32]) -> Self {
        let s = ed25519::Signer::new(seed);
        Self { pk: s.public_key(), backend: Backend::Local(Box::new(s)) }
    }

    pub fn public_key(&self) -> [u8; 32] { self.pk }

    /// Whether the private key is in this process's memory.
    pub fn holds_key(&self) -> bool { matches!(self.backend, Backend::Local(_)) }

    pub async fn sign(&self, msg: &[u8]) -> Result<[u8; 64], String> {
        let sig = match &self.backend {
            Backend::Local(s) => return Ok(s.sign(msg)),
            Backend::Kms(k) => k.sign(msg).await.map_err(|e| format!("AWS KMS: {}", e))?,
            Backend::Exec(p, slots) => {
                let _slot = slots.acquire().await.expect("never closed");
                from_hex(run(p, "sign", &to_hex(msg)).await?.trim())?
            }
        };
        let sig: [u8; 64] = sig.try_into().map_err(|_| "the signer returned something other than a 64-byte signature")?;
        // Finding out here costs microseconds. Finding out from readers means an unreadable object.
        if !ed25519::verify(&self.pk, msg, &sig) { return Err("the signer returned a signature that does not match its public key".into()); }
        Ok(sig)
    }
}

/// Run `prog <action>`, with `input` on stdin, and return what it prints.
async fn run(prog: &Path, action: &str, input: &str) -> Result<String, String> {
    let at = |e: String| format!("signer {} {}: {}", prog.display(), action, e);
    let mut child = tokio::process::Command::new(prog)
        .arg(action)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| at(e.to_string()))?;
    let work = async {
        let mut stdin = child.stdin.take().expect("piped");
        // A program that does not read its input closes the pipe, which is its own business.
        let _ = stdin.write_all(input.as_bytes()).await;
        drop(stdin);
        child.wait_with_output().await
    };
    let out = tokio::time::timeout(EXEC_TIMEOUT, work).await.map_err(|_| at("timed out".into()))?.map_err(|e| at(e.to_string()))?;
    if !out.status.success() { return Err(at(out.status.to_string())); }
    String::from_utf8(out.stdout).map_err(|_| at("printed something other than text".into()))
}

struct Kms {
    key_id: String,
    region: String,
    url: String,
    creds: Arc<CredentialProvider>,
    client: reqwest::Client,
}

impl Kms {
    fn new(key_id: &str) -> Result<Self, String> {
        // arn:aws:kms:<region>:<account>:key/<id>
        let region = key_id.strip_prefix("arn:").and_then(|a| a.split(':').nth(2)).filter(|r| !r.is_empty()).map_or_else(aws_region, String::from);
        Ok(Self {
            key_id: key_id.into(),
            url: endpoint("kms", &region),
            creds: CredentialProvider::aws_chain(&region)?,
            region,
            client: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| e.to_string())?,
        })
    }

    async fn public_key(&self) -> Result<[u8; 32], String> {
        let v = self.call("GetPublicKey", &json!({ "KeyId": self.key_id })).await?;
        let der = B64.decode(v["PublicKey"].as_str().unwrap_or("")).map_err(|_| "unreadable public key")?;
        der.strip_prefix(&SPKI_ED25519).and_then(|k| k.try_into().ok()).ok_or_else(|| {
            format!("key spec is {}, but it must be ECC_NIST_EDWARDS25519 with usage SIGN_VERIFY", v["KeySpec"].as_str().unwrap_or("unknown"))
        })
    }

    async fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        if msg.len() > KMS_MAX_MESSAGE { return Err(format!("cannot sign more than {} bytes; list fewer columns in the token", KMS_MAX_MESSAGE)); }
        let req = json!({ "KeyId": self.key_id, "Message": B64.encode(msg), "MessageType": "RAW", "SigningAlgorithm": "ED25519_SHA_512" });
        let v = self.call("Sign", &req).await?;
        B64.decode(v["Signature"].as_str().unwrap_or("")).map_err(|_| "unreadable signature".into())
    }

    async fn call(&self, action: &str, body: &Value) -> Result<Value, String> {
        let body = body.to_string();
        let url = reqwest::Url::parse(&self.url).map_err(|e| e.to_string())?;
        let target = format!("TrentService.{}", action);
        let sha = to_hex(&sha256_bytes(body.as_bytes()));
        let mut wait = Duration::from_millis(100);
        for attempt in 1.. {
            let creds = self.creds.get().await?;
            let req = sigv4::Request {
                method: "POST", host: &sigv4::host_of(&url), path: "/", query: "", region: &self.region, service: "kms", payload_sha256: &sha,
                extra: &[("content-type", "application/x-amz-json-1.1"), ("x-amz-target", &target)],
            };
            let mut http = self.client.post(url.clone()).body(body.clone());
            for (k, v) in sigv4::sign(&creds, &req) { http = http.header(k, v); }
            let (err, again) = match http.send().await {
                Err(e) => (e.without_url().to_string(), true),
                Ok(r) => {
                    let status = r.status();
                    let v: Value = r.bytes().await.ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
                    if status.is_success() { return Ok(v); }
                    let kind = v["__type"].as_str().unwrap_or("").rsplit('#').next().unwrap_or("").to_string();
                    let msg = v["message"].as_str().or(v["Message"].as_str()).unwrap_or("");
                    let expired = kind == "ExpiredTokenException" && self.creds.reject(&creds);
                    (format!("{} failed: HTTP {} {} {}", action, status.as_u16(), kind, msg), expired || status.is_server_error() || kind.contains("Throttling") || kind.contains("LimitExceeded"))
                }
            };
            if !again || attempt == 4 { return Err(err); }
            tokio::time::sleep(wait).await;
            wait *= 3;
        }
        unreachable!("the loop returns")
    }
}
