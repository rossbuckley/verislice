//! Hardware-accelerated SHA-256 (SHA-NI / ARMv8 Crypto), SIMD BLAKE3, Merkle roots, and Ed25519.

use std::hint::black_box;
use std::time::Instant;
use ring::digest::{Context, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use crate::parquet::LeafMeta;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlgo {
    Sha256,
    Blake3,
}

impl HashAlgo {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "sha256" => Ok(Self::Sha256),
            "blake3" => Ok(Self::Blake3),
            other => Err(format!("Unsupported hash algorithm: {}", other)),
        }
    }
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Context::new(&SHA256);
    h.update(data);
    h.finish().as_ref().try_into().unwrap()
}

/// Hash of one leaf, fed piece by piece. Covers the leaf's place and label as well as its bytes.
#[allow(clippy::large_enum_variant)] // short-lived, one at a time, and the default algorithm should not allocate
pub enum LeafHasher {
    Sha256(Context),
    Blake3(Box<blake3::Hasher>),
}

impl LeafHasher {
    pub fn new(algo: HashAlgo, m: &LeafMeta) -> Self {
        let mut h = match algo {
            HashAlgo::Sha256 => Self::Sha256(Context::new(&SHA256)),
            HashAlgo::Blake3 => Self::Blake3(Box::default()),
        };
        h.update(&[0x00]);
        h.update(&(m.abs_start as u64).to_le_bytes());
        h.update(&(m.abs_end as u64).to_le_bytes());
        h.update(&m.rg.to_le_bytes());
        h.update(&m.sub_idx.to_le_bytes());
        h.update(m.column.as_bytes());
        h.update(&[0x00]);
        h
    }
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Blake3(h) => { h.update(data); }
        }
    }
    pub fn finish(self) -> [u8; 32] {
        match self {
            Self::Sha256(h) => h.finish().as_ref().try_into().unwrap(),
            Self::Blake3(h) => *h.finalize().as_bytes(),
        }
    }
}

pub fn hash_subleaf(algo: HashAlgo, m: &LeafMeta, raw: &[u8]) -> [u8; 32] {
    let mut h = LeafHasher::new(algo, m);
    h.update(raw);
    h.finish()
}

pub fn hash_node(algo: HashAlgo, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    match algo {
        HashAlgo::Sha256 => {
            let mut h = Context::new(&SHA256);
            h.update(&[0x01]);
            h.update(left);
            h.update(right);
            h.finish().as_ref().try_into().unwrap()
        }
        HashAlgo::Blake3 => {
            let mut h = blake3::Hasher::new();
            h.update(&[0x01]);
            h.update(left);
            h.update(right);
            *h.finalize().as_bytes()
        }
    }
}

/// Root of the domain-separated Merkle tree. An odd node is promoted unchanged.
pub fn merkle_root(algo: HashAlgo, leaves: &[[u8; 32]]) -> Option<[u8; 32]> {
    let mut cur = leaves.to_vec();
    while cur.len() > 1 {
        cur = cur
            .chunks(2)
            .map(|p| if p.len() == 2 { hash_node(algo, &p[0], &p[1]) } else { p[0] })
            .collect();
    }
    cur.first().copied()
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err("Odd hex".into());
    }
    let val = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err("Bad hex".to_string()),
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    for i in (0..b.len()).step_by(2) {
        out.push((val(b[i])? << 4) | val(b[i + 1])?);
    }
    Ok(out)
}

pub fn bench_hash(mb: usize) {
    let total_bytes = mb * 1024 * 1024;
    let buf = vec![0xA5u8; total_bytes];
    let dummy = LeafMeta {
        rg: 0,
        sub_idx: 0,
        column: "weights".into(),
        phys_type: 0,
        abs_start: 0,
        abs_end: 0,
    };

    for &(label, chunk_sz) in &[("64 KiB (Parquet)", 65_536usize), ("1 MiB (SafeTensors)", 1_048_576usize)] {
        for algo in [HashAlgo::Sha256, HashAlgo::Blake3] {
            let t0 = Instant::now();
            let mut acc = [0u8; 32];
            for chunk in buf.chunks(chunk_sz) {
                acc = hash_subleaf(algo, &dummy, black_box(chunk));
            }
            black_box(acc);
            let secs = t0.elapsed().as_secs_f64();
            let gbps = (total_bytes as f64 / 1e9) / secs;
            println!(
                "BENCH {:<20} | {:<6} | {} MB in {:>6.1} ms | {:.2} GB/s (single core)",
                label, algo.as_str(), mb, secs * 1000.0, gbps
            );
        }
    }
}

/// Ed25519 (RFC 8032), delegated to `ring`.
pub mod ed25519 {
    use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};

    /// A signing key with its public half precomputed. Build once, sign many times.
    pub struct Signer(Ed25519KeyPair);

    impl Signer {
        pub fn new(seed: &[u8; 32]) -> Self {
            Self(Ed25519KeyPair::from_seed_unchecked(seed).expect("a 32-byte seed is always valid"))
        }
        pub fn public_key(&self) -> [u8; 32] {
            self.0.public_key().as_ref().try_into().expect("Ed25519 public keys are 32 bytes")
        }
        pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
            self.0.sign(msg).as_ref().try_into().expect("Ed25519 signatures are 64 bytes")
        }
    }

    pub fn pubkey(seed: &[u8; 32]) -> [u8; 32] {
        Signer::new(seed).public_key()
    }
    pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        Signer::new(seed).sign(msg)
    }
    pub fn verify(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
        UnparsedPublicKey::new(&ED25519, pk).verify(msg, sig).is_ok()
    }
}

pub fn generate_ed25519_seed() -> Result<[u8; 32], String> {
    let rng = SystemRandom::new();
    let mut seed = [0u8; 32];
    rng.fill(&mut seed).map_err(|_| "CSPRNG failure".to_string())?;
    Ok(seed)
}

pub fn load_seed_file(path: &std::path::Path) -> Result<[u8; 32], String> {
    let hex = std::fs::read_to_string(path).map_err(|e| format!("read key file: {}", e))?;
    from_hex(hex.trim())?.try_into().map_err(|_| "Key file must contain 32-byte hex seed".to_string())
}

/// Write a new key file readable only by its owner. Refuses to overwrite: losing an owner key is unrecoverable.
pub fn write_seed_file(path: &std::path::Path, seed: &[u8; 32]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("create key file {}: {}", path.display(), e))?;
    writeln!(f, "{}", to_hex(seed)).and_then(|_| f.sync_all()).map_err(|e| format!("write key file: {}", e))
}

pub fn parse_public_key(hex: &str) -> Result<[u8; 32], String> {
    from_hex(hex.trim())?.try_into().map_err(|_| "A public key must be 32 bytes of hex".to_string())
}

/// Known-answer test (RFC 8032 section 7.1, tests 1 and 2) run by `verislice selftest` and `cargo test`.
pub fn self_test() -> Result<(), String> {
    let vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
    ];
    for (seed, pk, msg, sig) in vectors {
        let seed: [u8; 32] = from_hex(seed)?.try_into().map_err(|_| "bad vector")?;
        let msg = from_hex(msg)?;
        let got = ed25519::sign(&seed, &msg);
        if to_hex(&ed25519::pubkey(&seed)) != pk || to_hex(&got) != sig {
            return Err("RFC 8032 known-answer mismatch".into());
        }
        let mut bad = got;
        bad[10] ^= 1;
        let pk = ed25519::pubkey(&seed);
        if !ed25519::verify(&pk, &msg, &got) || ed25519::verify(&pk, &msg, &bad) {
            return Err("RFC 8032 verification mismatch".into());
        }
    }
    if to_hex(&sha256_bytes(b"abc")) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
        return Err("SHA-256 known-answer mismatch".into());
    }
    if to_hex(blake3::hash(b"").as_bytes()) != "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" {
        return Err("BLAKE3 known-answer mismatch".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers() {
        self_test().unwrap();
    }

    #[test]
    fn hex_round_trip_and_rejects() {
        assert_eq!(from_hex(&to_hex(&[0, 1, 254, 255])).unwrap(), vec![0, 1, 254, 255]);
        assert!(from_hex("abc").is_err());
        assert!(from_hex("zz").is_err());
    }

    #[test]
    fn key_files_are_private_and_never_overwritten() {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("verislice-key-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        write_seed_file(&p, &[7; 32]).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(write_seed_file(&p, &[8; 32]).is_err());
        assert_eq!(load_seed_file(&p).unwrap(), [7; 32]);
        std::fs::remove_file(&p).unwrap();
    }
}
