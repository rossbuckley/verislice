//! Hardware-accelerated SHA-256 (SHA-NI / ARMv8 Crypto), SIMD BLAKE3, Merkle trees, and RFC 8032 Ed25519.

use std::hint::black_box;
use std::time::Instant;
use ring::digest::{Context, SHA256, SHA512};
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

    pub fn from_str(s: &str) -> Result<Self, String> {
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

pub fn hash_subleaf(algo: HashAlgo, m: &LeafMeta, raw: &[u8]) -> [u8; 32] {
    let s_b = (m.abs_start as u64).to_le_bytes();
    let e_b = (m.abs_end as u64).to_le_bytes();
    let rg_b = m.rg.to_le_bytes();
    let sub_b = m.sub_idx.to_le_bytes();
    match algo {
        HashAlgo::Sha256 => {
            let mut h = Context::new(&SHA256);
            h.update(&[0x00]);
            h.update(&s_b);
            h.update(&e_b);
            h.update(&rg_b);
            h.update(&sub_b);
            h.update(m.column.as_bytes());
            h.update(&[0x00]);
            h.update(raw);
            h.finish().as_ref().try_into().unwrap()
        }
        HashAlgo::Blake3 => {
            let mut h = blake3::Hasher::new();
            h.update(&[0x00]);
            h.update(&s_b);
            h.update(&e_b);
            h.update(&rg_b);
            h.update(&sub_b);
            h.update(m.column.as_bytes());
            h.update(&[0x00]);
            h.update(raw);
            *h.finalize().as_bytes()
        }
    }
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

pub fn build_merkle(algo: HashAlgo, leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let cur = levels.last().unwrap();
        let mut nxt = Vec::with_capacity((cur.len() + 1) / 2);
        let mut i = 0;
        while i < cur.len() {
            if i + 1 < cur.len() {
                nxt.push(hash_node(algo, &cur[i], &cur[i + 1]));
            } else {
                nxt.push(cur[i]);
            }
            i += 2;
        }
        levels.push(nxt);
    }
    levels
}

pub fn get_proof(levels: &[Vec<[u8; 32]>], mut idx: usize) -> Vec<(u8, [u8; 32])> {
    let mut proof = Vec::new();
    for level in &levels[..levels.len() - 1] {
        if idx % 2 == 0 {
            if idx + 1 < level.len() {
                proof.push((b'R', level[idx + 1]));
            }
        } else {
            proof.push((b'L', level[idx - 1]));
        }
        idx /= 2;
    }
    proof
}

pub fn verify_proof(algo: HashAlgo, leaf: [u8; 32], proof: &[(u8, [u8; 32])], root: &[u8; 32]) -> bool {
    let mut cur = leaf;
    for &(side, ref sib) in proof {
        cur = if side == b'R' {
            hash_node(algo, &cur, sib)
        } else if side == b'L' {
            hash_node(algo, sib, &cur)
        } else {
            return false;
        };
    }
    &cur == root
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
    if b.len() % 2 != 0 {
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
        leaf_idx: 0,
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

pub mod ed25519 {
    use super::{Context, SHA512};

    fn sha512_parts(parts: &[&[u8]]) -> [u8; 64] {
        let mut h = Context::new(&SHA512);
        for p in parts {
            h.update(p);
        }
        h.finish().as_ref().try_into().unwrap()
    }

    type Gf = [i64; 16];
    type Pt = [Gf; 4];
    const GF0: Gf = [0; 16];
    const GF1: Gf = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const D: Gf = [0x78a3,0x1359,0x4dca,0x75eb,0xd8ab,0x4141,0x0a4d,0x0070,0xe898,0x7779,0x4079,0x8cc7,0xfe73,0x2b6f,0x6cee,0x5203];
    const D2: Gf = [0xf159,0x26b2,0x9b94,0xebd6,0xb156,0x8283,0x149a,0x00e0,0xd130,0xeef3,0x80f2,0x198e,0xfce7,0x56df,0xd9dc,0x2406];
    const X_B: Gf = [0xd51a,0x8f25,0x2d60,0xc956,0xa7b2,0x9525,0xc760,0x692c,0xdc5c,0xfdd6,0xe231,0xc0a4,0x53fe,0xcd6e,0x36d3,0x2169];
    const Y_B: Gf = [0x6658,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666];
    const I_SQRT: Gf = [0xa0b0,0x4a0e,0x1b27,0xc4ee,0xe478,0xad2f,0x1806,0x2f43,0xd7a7,0x3dfb,0x0099,0x2b4d,0xdf0b,0x4fc1,0x2480,0x2b83];
    const L: [i64; 32] = [
        0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10,
    ];

    fn car25519(o: &mut Gf) {
        for i in 0..16 {
            o[i] += 1i64 << 16;
            let c = o[i] >> 16;
            if i < 15 { o[i + 1] += c - 1; } else { o[0] += 38 * (c - 1); }
            o[i] -= c << 16;
        }
    }
    fn sel25519(p: &mut Gf, q: &mut Gf, b: i64) {
        let c = !(b.wrapping_sub(1));
        for i in 0..16 { let t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
    }
    fn pack25519(n: &Gf) -> [u8; 32] {
        let mut t = *n; car25519(&mut t); car25519(&mut t); car25519(&mut t);
        let mut m = [0i64; 16];
        for _ in 0..2 {
            m[0] = t[0] - 0xffed;
            for i in 1..15 { m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1); m[i - 1] &= 0xffff; }
            m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
            let b = (m[15] >> 16) & 1; m[14] &= 0xffff;
            sel25519(&mut t, &mut m, 1 - b);
        }
        let mut o = [0u8; 32];
        for i in 0..16 { o[2*i] = (t[i] & 0xff) as u8; o[2*i+1] = ((t[i] >> 8) & 0xff) as u8; }
        o
    }
    fn unpack25519(n: &[u8; 32]) -> Gf {
        let mut o = [0i64; 16];
        for i in 0..16 { o[i] = (n[2*i] as i64) + ((n[2*i+1] as i64) << 8); }
        o[15] &= 0x7fff; o
    }
    fn add_gf(a: &Gf, b: &Gf) -> Gf { let mut o = [0i64; 16]; for i in 0..16 { o[i] = a[i] + b[i]; } o }
    fn sub_gf(a: &Gf, b: &Gf) -> Gf { let mut o = [0i64; 16]; for i in 0..16 { o[i] = a[i] - b[i]; } o }
    fn mul_gf(a: &Gf, b: &Gf) -> Gf {
        let mut t = [0i64; 31];
        for i in 0..16 { for j in 0..16 { t[i+j] += a[i] * b[j]; } }
        for i in 0..15 { t[i] += 38 * t[i+16]; }
        let mut o = [0i64; 16]; o.copy_from_slice(&t[..16]); car25519(&mut o); car25519(&mut o); o
    }
    fn sq_gf(a: &Gf) -> Gf { mul_gf(a, a) }
    fn inv25519(i: &Gf) -> Gf {
        let mut c = *i;
        for a in (0..=253).rev() { c = sq_gf(&c); if a != 2 && a != 4 { c = mul_gf(&c, i); } }
        c
    }
    fn pow2523(i: &Gf) -> Gf {
        let mut c = *i;
        for a in (0..=250).rev() { c = sq_gf(&c); if a != 1 { c = mul_gf(&c, i); } }
        c
    }
    fn neq25519(a: &Gf, b: &Gf) -> bool { pack25519(a) != pack25519(b) }
    fn par25519(a: &Gf) -> i64 { (pack25519(a)[0] & 1) as i64 }
    fn pt_add(p: &Pt, q: &Pt) -> Pt {
        let a = mul_gf(&sub_gf(&p[1], &p[0]), &sub_gf(&q[1], &q[0]));
        let b = mul_gf(&add_gf(&p[1], &p[0]), &add_gf(&q[1], &q[0]));
        let c = mul_gf(&mul_gf(&p[3], &q[3]), &D2);
        let d = mul_gf(&p[2], &q[2]); let d = add_gf(&d, &d);
        let e = sub_gf(&b, &a); let f = sub_gf(&d, &c);
        let g = add_gf(&d, &c); let h = add_gf(&b, &a);
        [mul_gf(&e, &f), mul_gf(&h, &g), mul_gf(&g, &f), mul_gf(&e, &h)]
    }
    fn cswap(p: &mut Pt, q: &mut Pt, b: i64) { for i in 0..4 { sel25519(&mut p[i], &mut q[i], b); } }
    fn scalarmult(q_in: &Pt, s: &[u8; 32]) -> Pt {
        let mut p = [GF0, GF1, GF1, GF0]; let mut q = *q_in;
        for i in (0..=255).rev() {
            let b = ((s[i / 8] >> (i & 7)) & 1) as i64;
            cswap(&mut p, &mut q, b); q = pt_add(&q, &p); p = pt_add(&p, &p); cswap(&mut p, &mut q, b);
        }
        p
    }
    fn scalarbase(s: &[u8; 32]) -> Pt { scalarmult(&[X_B, Y_B, GF1, mul_gf(&X_B, &Y_B)], s) }
    fn pack_pt(p: &Pt) -> [u8; 32] {
        let zi = inv25519(&p[2]);
        let tx = mul_gf(&p[0], &zi); let ty = mul_gf(&p[1], &zi);
        let mut r = pack25519(&ty); r[31] ^= (par25519(&tx) as u8) << 7; r
    }
    fn unpackneg(p: &[u8; 32]) -> Option<Pt> {
        let y = unpack25519(p); let y2 = sq_gf(&y);
        let num = sub_gf(&y2, &GF1); let den = add_gf(&mul_gf(&y2, &D), &GF1);
        let den2 = sq_gf(&den); let den4 = sq_gf(&den2); let den6 = mul_gf(&den4, &den2);
        let mut t = mul_gf(&mul_gf(&den6, &num), &den); t = pow2523(&t);
        t = mul_gf(&mul_gf(&mul_gf(&mul_gf(&t, &num), &den), &den), &den);
        let mut x = t;
        if neq25519(&mul_gf(&sq_gf(&x), &den), &num) { x = mul_gf(&x, &I_SQRT); }
        if neq25519(&mul_gf(&sq_gf(&x), &den), &num) { return None; }
        if par25519(&x) == ((p[31] >> 7) as i64) { x = sub_gf(&GF0, &x); }
        Some([x, y, GF1, mul_gf(&x, &y)])
    }
    fn mod_l(x: &mut [i64; 64]) -> [u8; 32] {
        for i in (32..64).rev() {
            let mut carry = 0i64;
            for j in (i - 32)..(i - 12) {
                x[j] += carry - 16 * x[i] * L[j - (i - 32)];
                carry = (x[j] + 128) >> 8; x[j] -= carry * 256;
            }
            x[i - 12] += carry; x[i] = 0;
        }
        let mut carry = 0i64;
        for j in 0..32 { x[j] += carry - (x[31] >> 4) * L[j]; carry = x[j] >> 8; x[j] &= 255; }
        for j in 0..32 { x[j] -= carry * L[j]; }
        let mut r = [0u8; 32];
        for i in 0..32 { x[i + 1] += x[i] >> 8; r[i] = (x[i] & 255) as u8; }
        r
    }
    fn reduce64(h: &[u8; 64]) -> [u8; 32] {
        let mut x = [0i64; 64]; for i in 0..64 { x[i] = h[i] as i64; } mod_l(&mut x)
    }
    fn canonical_s(s: &[u8; 32]) -> bool {
        for i in (0..32).rev() {
            if (s[i] as i64) < L[i] { return true; }
            if (s[i] as i64) > L[i] { return false; }
        }
        false
    }
    pub fn pubkey(seed: &[u8; 32]) -> [u8; 32] {
        let mut d = sha512_parts(&[seed]); d[0] &= 248; d[31] &= 127; d[31] |= 64;
        pack_pt(&scalarbase(&d[..32].try_into().unwrap()))
    }
    pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        let mut d = sha512_parts(&[seed]); d[0] &= 248; d[31] &= 127; d[31] |= 64;
        let a: [u8; 32] = d[..32].try_into().unwrap();
        let pk = pack_pt(&scalarbase(&a));
        let r = reduce64(&sha512_parts(&[&d[32..], msg]));
        let r_pt = pack_pt(&scalarbase(&r));
        let h = reduce64(&sha512_parts(&[&r_pt, &pk, msg]));
        let mut acc = [0i64; 64];
        for i in 0..32 { acc[i] = r[i] as i64; }
        for i in 0..32 { for j in 0..32 { acc[i + j] += (h[i] as i64) * (a[j] as i64); } }
        let s = mod_l(&mut acc);
        let mut sig = [0u8; 64]; sig[..32].copy_from_slice(&r_pt); sig[32..].copy_from_slice(&s); sig
    }
    pub fn verify(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
        let r_b: [u8; 32] = sig[..32].try_into().unwrap();
        let s_b: [u8; 32] = sig[32..].try_into().unwrap();
        if !canonical_s(&s_b) { return false; }
        let Some(q) = unpackneg(pk) else { return false; };
        let h = reduce64(&sha512_parts(&[&r_b, pk, msg]));
        pack_pt(&pt_add(&scalarmult(&q, &h), &scalarbase(&s_b))) == r_b
    }
    pub fn self_test_rfc8032() {
        let seed1: [u8; 32] = [
            0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
            0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60,
        ];
        let pk1 = pubkey(&seed1);
        let sig1 = sign(&seed1, b"");
        assert_eq!(pk1[0], 0xd7);
        assert_eq!(pk1[31], 0x1a);
        assert_eq!(sig1[0], 0xe5);
        assert_eq!(sig1[63], 0x0b);
        assert!(verify(&pk1, b"", &sig1));
        let mut bad = sig1; bad[10] ^= 1;
        assert!(!verify(&pk1, b"", &bad));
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
