//! verislice - Zero-Dependency Remote Sidecar-Only Verifiable Sub-Object Proxy
//!   - `selftest` : verifies built-in RFC 8032 Ed25519 implementation
//!   - `seal <in.parquet> <out.vslice>` : creates Ed25519-signed 64 KiB Parquet sidecar
//!   - `seal-safetensors <in.safetensors> <out.vslice> [chunk_kb]` : creates SafeTensors sidecar
//!   - `serve-remote <in.vslice> <https_url> [port]` : ZERO local master file;
//!       streams verified HTTPS Range slices live from remote origin
//!   - `verify-log <verislice_audit.jsonl> <proxy_pk_hex>` : verifies hash chain + Ed25519 sigs

use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
mod sigv4;
mod upstream;
use upstream::UpstreamClient;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SUB_CHUNK_SIZE: usize = 65_536;

// ---------------------------------------------------------------------------
// SHA-256 (macOS CommonCrypto HW / Linux Pure-Rust Fallback)
// ---------------------------------------------------------------------------
#[cfg(target_os = "macos")]
mod sha256 {
    use std::ffi::c_void;
    #[repr(C)]
    struct CcSha256Ctx { count: [u32; 2], hash: [u32; 8], wbuf: [u32; 16] }
    extern "C" {
        fn CC_SHA256_Init(c: *mut CcSha256Ctx) -> i32;
        fn CC_SHA256_Update(c: *mut CcSha256Ctx, data: *const c_void, len: u32) -> i32;
        fn CC_SHA256_Final(md: *mut u8, c: *mut CcSha256Ctx) -> i32;
    }
    pub struct Hasher(CcSha256Ctx);
    impl Hasher {
        pub fn new() -> Self {
            let mut ctx = CcSha256Ctx { count: [0; 2], hash: [0; 8], wbuf: [0; 16] };
            unsafe { CC_SHA256_Init(&mut ctx); }
            Self(ctx)
        }
        pub fn update(&mut self, data: &[u8]) {
            for c in data.chunks(0x7FFF_FFFF) {
                unsafe { CC_SHA256_Update(&mut self.0, c.as_ptr() as *const c_void, c.len() as u32); }
            }
        }
        pub fn finalize(mut self) -> [u8; 32] {
            let mut out = [0u8; 32];
            unsafe { CC_SHA256_Final(out.as_mut_ptr(), &mut self.0); }
            out
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    pub struct Hasher { h: [u32; 8], buf: [u8; 64], buf_len: usize, total_bits: u64 }
    impl Hasher {
        pub fn new() -> Self {
            Self {
                h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
                buf: [0; 64], buf_len: 0, total_bits: 0,
            }
        }
        fn compress(&mut self, block: &[u8; 64]) {
            let mut w = [0u32; 64];
            for i in 0..16 { w[i] = u32::from_be_bytes([block[4*i], block[4*i+1], block[4*i+2], block[4*i+3]]); }
            for i in 16..64 {
                let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
                let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
                w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                h = g; g = f; f = e; e = d.wrapping_add(t1);
                d = c; c = b; b = a; a = t1.wrapping_add(t2);
            }
            for (slot, val) in self.h.iter_mut().zip([a, b, c, d, e, f, g, h]) { *slot = slot.wrapping_add(val); }
        }
        pub fn update(&mut self, mut data: &[u8]) {
            self.total_bits += (data.len() as u64) * 8;
            if self.buf_len > 0 {
                let take = (64 - self.buf_len).min(data.len());
                self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
                self.buf_len += take; data = &data[take..];
                if self.buf_len == 64 { let b = self.buf; self.compress(&b); self.buf_len = 0; }
            }
            while data.len() >= 64 {
                let mut b = [0u8; 64]; b.copy_from_slice(&data[..64]); self.compress(&b); data = &data[64..];
            }
            if !data.is_empty() { self.buf[..data.len()].copy_from_slice(data); self.buf_len = data.len(); }
        }
        pub fn finalize(mut self) -> [u8; 32] {
            let bits = self.total_bits;
            self.buf[self.buf_len] = 0x80; self.buf_len += 1;
            if self.buf_len > 56 {
                for b in &mut self.buf[self.buf_len..64] { *b = 0; }
                let b = self.buf; self.compress(&b); self.buf_len = 0;
            }
            for b in &mut self.buf[self.buf_len..56] { *b = 0; }
            self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
            let b = self.buf; self.compress(&b);
            let mut out = [0u8; 32];
            for (i, w) in self.h.iter().enumerate() { out[4*i..4*i+4].copy_from_slice(&w.to_be_bytes()); }
            out
        }
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = sha256::Hasher::new();
    h.update(data);
    h.finalize()
}

// ---------------------------------------------------------------------------
// Pure-Rust SHA-512 + RFC 8032 Ed25519
// ---------------------------------------------------------------------------
mod sha512 {
    const H0: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    const K: [u64; 80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ];
    pub fn hash(parts: &[&[u8]]) -> [u8; 64] {
        let mut msg = Vec::new();
        for p in parts { msg.extend_from_slice(p); }
        let bit_len = (msg.len() as u128) * 8;
        msg.push(0x80);
        while (msg.len() % 128) != 112 { msg.push(0); }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        let mut h = H0;
        for blk in msg.chunks_exact(128) {
            let mut w = [0u64; 80];
            for i in 0..16 { w[i] = u64::from_be_bytes(blk[8*i..8*i+8].try_into().unwrap()); }
            for i in 16..80 {
                let s0 = w[i-15].rotate_right(1) ^ w[i-15].rotate_right(8) ^ (w[i-15] >> 7);
                let s1 = w[i-2].rotate_right(19) ^ w[i-2].rotate_right(61) ^ (w[i-2] >> 6);
                w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..80 {
                let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
                let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g; g = f; f = e; e = d.wrapping_add(t1);
                d = c; c = b; b = a; a = t1.wrapping_add(t2);
            }
            for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) { *slot = slot.wrapping_add(val); }
        }
        let mut out = [0u8; 64];
        for (i, w) in h.iter().enumerate() { out[8*i..8*i+8].copy_from_slice(&w.to_be_bytes()); }
        out
    }
}

mod ed25519 {
    use super::sha512;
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
        let mut d = sha512::hash(&[seed]); d[0] &= 248; d[31] &= 127; d[31] |= 64;
        pack_pt(&scalarbase(&d[..32].try_into().unwrap()))
    }
    pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        let mut d = sha512::hash(&[seed]); d[0] &= 248; d[31] &= 127; d[31] |= 64;
        let a: [u8; 32] = d[..32].try_into().unwrap();
        let pk = pack_pt(&scalarbase(&a));
        let r = reduce64(&sha512::hash(&[&d[32..], msg]));
        let r_pt = pack_pt(&scalarbase(&r));
        let h = reduce64(&sha512::hash(&[&r_pt, &pk, msg]));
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
        let h = reduce64(&sha512::hash(&[&r_b, pk, msg]));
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

// ---------------------------------------------------------------------------
// Zero-Copy mmap FFI (used ONLY in `seal` subcommands on Owner Vault)
// ---------------------------------------------------------------------------
const PROT_READ: i32 = 1;
const MAP_PRIVATE: i32 = 2;
extern "C" {
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
}
struct Mmap { ptr: *mut c_void, len: usize }
impl Mmap {
    fn from_file(file: &File) -> io::Result<Self> {
        let len = file.metadata()?.len() as usize;
        let ptr = unsafe { mmap(std::ptr::null_mut(), len, PROT_READ, MAP_PRIVATE, file.as_raw_fd(), 0) };
        if ptr == (!0usize as *mut c_void) { return Err(io::Error::last_os_error()); }
        Ok(Self { ptr, len })
    }
    fn as_slice(&self) -> &[u8] { unsafe { std::slice::from_raw_parts(self.ptr as *const u8, self.len) } }
}
impl Drop for Mmap { fn drop(&mut self) { unsafe { munmap(self.ptr, self.len); } } }

// ---------------------------------------------------------------------------
// Thrift Compact Protocol Reader + Hardened Footer Statistics Scrubber
// ---------------------------------------------------------------------------
#[derive(Clone, Debug)]
struct LeafMeta {
    leaf_idx: usize,
    rg: i32,
    sub_idx: u32,
    column: String,
    phys_type: i32,
    abs_start: usize,
    abs_end: usize,
}

struct ThriftReader<'a> { buf: &'a [u8], pos: usize }
impl<'a> ThriftReader<'a> {
    fn new(buf: &'a [u8]) -> Self { Self { buf, pos: 0 } }
    fn read_u8(&mut self) -> Result<u8, String> {
        if self.pos >= self.buf.len() { return Err("EOF in Thrift".into()); }
        let b = self.buf[self.pos]; self.pos += 1; Ok(b)
    }
    fn read_uvarint(&mut self) -> Result<u64, String> {
        let (mut res, mut shift) = (0u64, 0u32);
        loop {
            let b = self.read_u8()?;
            res |= ((b & 0x7F) as u64) << shift;
            if (b & 0x80) == 0 { return Ok(res); }
            shift += 7;
        }
    }
    fn read_zigzag(&mut self) -> Result<i64, String> {
        let n = self.read_uvarint()?;
        Ok(((n >> 1) as i64) ^ -((n & 1) as i64))
    }
    fn read_binary(&mut self) -> Result<&'a [u8], String> {
        let len = self.read_uvarint()? as usize;
        if self.pos + len > self.buf.len() { return Err("Thrift overflow".into()); }
        let s = &self.buf[self.pos..self.pos + len]; self.pos += len; Ok(s)
    }
    fn read_list_header(&mut self) -> Result<(usize, u8), String> {
        let hdr = self.read_u8()?;
        let mut size = ((hdr >> 4) & 0x0F) as usize;
        let etype = hdr & 0x0F;
        if size == 15 { size = self.read_uvarint()? as usize; }
        Ok((size, etype))
    }
    fn skip_field(&mut self, ft: u8) -> Result<(), String> {
        if ft == 1 || ft == 2 { Ok(()) } else { self.skip_elem(ft) }
    }
    fn skip_elem(&mut self, ft: u8) -> Result<(), String> {
        match ft {
            1 | 2 | 3 => { self.pos += 1; Ok(()) }
            4 | 5 | 6 => { let _ = self.read_uvarint()?; Ok(()) }
            7 => { self.pos += 8; Ok(()) }
            8 => { let _ = self.read_binary()?; Ok(()) }
            9 | 10 => {
                let (sz, et) = self.read_list_header()?;
                for _ in 0..sz { self.skip_elem(et)?; }
                Ok(())
            }
            11 => {
                let sz = self.read_uvarint()? as usize;
                if sz > 0 {
                    let kv = self.read_u8()?;
                    for _ in 0..sz { self.skip_elem((kv >> 4) & 0x0F)?; self.skip_elem(kv & 0x0F)?; }
                }
                Ok(())
            }
            12 => {
                let mut last = 0i16;
                loop {
                    let b = self.read_u8()?;
                    if b == 0 { return Ok(()); }
                    let d = (b >> 4) & 0x0F;
                    last = if d == 0 { self.read_zigzag()? as i16 } else { last + d as i16 };
                    self.skip_field(b & 0x0F)?;
                }
            }
            13 => { self.pos += 16; Ok(()) }
            other => Err(format!("Bad wire type {}", other)),
        }
    }
    fn parse_column_metadata(&mut self, rg: i32) -> Result<LeafMeta, String> {
        let (mut last, mut phys_type, mut comp_sz, mut data_off) = (0i16, -1i32, 0usize, 0usize);
        let (mut dict_off, mut path_parts) = (None, Vec::new());
        loop {
            let b = self.read_u8()?;
            if b == 0 { break; }
            let d = (b >> 4) & 0x0F; let ft = b & 0x0F;
            let fid = if d == 0 { self.read_zigzag()? as i16 } else { last + d as i16 };
            last = fid;
            match fid {
                1 => phys_type = self.read_zigzag()? as i32,
                3 => {
                    let (n, _) = self.read_list_header()?;
                    for _ in 0..n { path_parts.push(std::str::from_utf8(self.read_binary()?).map_err(|e| e.to_string())?.to_string()); }
                }
                7 => comp_sz = self.read_zigzag()? as usize,
                9 => data_off = self.read_zigzag()? as usize,
                11 => dict_off = Some(self.read_zigzag()? as usize),
                _ => self.skip_field(ft)?,
            }
        }
        let start = match dict_off { Some(d) if d > 0 && d < data_off => d, _ => data_off };
        Ok(LeafMeta { leaf_idx: 0, rg, sub_idx: 0, column: path_parts.join("."), phys_type, abs_start: start, abs_end: start + comp_sz })
    }
    fn parse_column_chunk(&mut self, rg: i32) -> Result<Option<LeafMeta>, String> {
        let (mut last, mut out) = (0i16, None);
        loop {
            let b = self.read_u8()?;
            if b == 0 { break; }
            let d = (b >> 4) & 0x0F; let ft = b & 0x0F;
            let fid = if d == 0 { self.read_zigzag()? as i16 } else { last + d as i16 };
            last = fid;
            if fid == 3 && ft == 12 { out = Some(self.parse_column_metadata(rg)?); } else { self.skip_field(ft)?; }
        }
        Ok(out)
    }
    fn parse_row_group(&mut self, rg: i32) -> Result<Vec<LeafMeta>, String> {
        let (mut last, mut cols) = (0i16, Vec::new());
        loop {
            let b = self.read_u8()?;
            if b == 0 { break; }
            let d = (b >> 4) & 0x0F; let ft = b & 0x0F;
            let fid = if d == 0 { self.read_zigzag()? as i16 } else { last + d as i16 };
            last = fid;
            if fid == 1 && ft == 9 {
                let (n, _) = self.read_list_header()?;
                for _ in 0..n { if let Some(c) = self.parse_column_chunk(rg)? { cols.push(c); } }
            } else { self.skip_field(ft)?; }
        }
        Ok(cols)
    }
    fn parse_file_metadata(&mut self) -> Result<Vec<LeafMeta>, String> {
        let (mut last, mut chunks) = (0i16, Vec::new());
        loop {
            let b = self.read_u8()?;
            if b == 0 { break; }
            let d = (b >> 4) & 0x0F; let ft = b & 0x0F;
            let fid = if d == 0 { self.read_zigzag()? as i16 } else { last + d as i16 };
            last = fid;
            if fid == 4 && ft == 9 {
                let (n, _) = self.read_list_header()?;
                for rg in 0..n { chunks.extend(self.parse_row_group(rg as i32)?); }
            } else { self.skip_field(ft)?; }
        }
        Ok(chunks)
    }
}

fn enc_uvarint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let b = (n & 0x7F) as u8;
        n >>= 7;
        if n != 0 { out.push(b | 0x80); } else { out.push(b); break; }
    }
}

fn enc_zigzag(n: i64, out: &mut Vec<u8>) {
    let z = ((n << 1) ^ (n >> 63)) as u64;
    enc_uvarint(z, out);
}

fn enc_field_hdr(last_fid: i16, fid: i16, ft: u8, out: &mut Vec<u8>) {
    let d = fid - last_fid;
    if d >= 1 && d <= 15 {
        out.push(((d as u8) << 4) | ft);
    } else {
        out.push(ft);
        enc_zigzag(fid as i64, out);
    }
}

fn enc_list_hdr(etype: u8, count: usize, out: &mut Vec<u8>) {
    if count < 15 {
        out.push(((count as u8) << 4) | etype);
    } else {
        out.push((15u8 << 4) | etype);
        enc_uvarint(count as u64, out);
    }
}

fn extract_col_name_from_chunk(chunk_bytes: &[u8]) -> Result<String, String> {
    let mut r = ThriftReader::new(chunk_bytes);
    let mut last = 0i16;
    loop {
        let b = r.read_u8()?;
        if b == 0 { return Ok(String::new()); }
        let d = (b >> 4) & 0x0F; let ft = b & 0x0F;
        let fid = if d == 0 { r.read_zigzag()? as i16 } else { last + d as i16 };
        last = fid;
        if fid == 3 && ft == 12 {
            let mut mlast = 0i16;
            loop {
                let mb = r.read_u8()?;
                if mb == 0 { return Ok(String::new()); }
                let md = (mb >> 4) & 0x0F; let mft = mb & 0x0F;
                let mfid = if md == 0 { r.read_zigzag()? as i16 } else { mlast + md as i16 };
                mlast = mfid;
                if mfid == 3 && mft == 9 {
                    let (n, _) = r.read_list_header()?;
                    let mut parts = Vec::with_capacity(n);
                    for _ in 0..n {
                        parts.push(std::str::from_utf8(r.read_binary()?).map_err(|e| e.to_string())?.to_string());
                    }
                    return Ok(parts.join("."));
                } else {
                    r.skip_field(mft)?;
                }
            }
        } else {
            r.skip_field(ft)?;
        }
    }
}

fn filter_struct_fields<F>(buf: &[u8], drop_fids: &[i16], mut transform: F) -> Result<Vec<u8>, String>
where
    F: FnMut(i16, u8, &[u8]) -> Result<Vec<u8>, String>,
{
    let mut r = ThriftReader::new(buf);
    let mut out = Vec::with_capacity(buf.len());
    let (mut last_in, mut last_out) = (0i16, 0i16);
    loop {
        let b = r.read_u8()?;
        if b == 0 { out.push(0); return Ok(out); }
        let d = (b >> 4) & 0x0F; let ft = b & 0x0F;
        let fid = if d == 0 { r.read_zigzag()? as i16 } else { last_in + d as i16 };
        last_in = fid;
        let v_start = r.pos;
        r.skip_field(ft)?;
        let val_slice = &buf[v_start..r.pos];
        if drop_fids.contains(&fid) { continue; }
        let new_val = transform(fid, ft, val_slice)?;
        enc_field_hdr(last_out, fid, ft, &mut out);
        out.extend_from_slice(&new_val);
        last_out = fid;
    }
}

fn col_is_allowed(leaf_col: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|a| {
        a == "*"
            || leaf_col == a
            || (leaf_col.len() > a.len() && leaf_col.starts_with(a) && leaf_col.as_bytes()[a.len()] == b'.')
    })
}

fn scrub_parquet_footer_leaf(raw_footer_leaf: &[u8], allowed: &[String]) -> Result<(Vec<u8>, usize), String> {
    if allowed.iter().any(|a| a == "*") || raw_footer_leaf.len() < 8 {
        return Ok((raw_footer_leaf.to_vec(), 0));
    }
    let total = raw_footer_leaf.len();
    if &raw_footer_leaf[total - 4..] != b"PAR1" {
        return Err("Footer leaf missing PAR1 trailer".into());
    }
    let old_flen = u32::from_le_bytes(raw_footer_leaf[total - 8..total - 4].try_into().unwrap()) as usize;
    if old_flen + 8 != total { return Err("Footer leaf length mismatch".into()); }
    let fm_slice = &raw_footer_leaf[..old_flen];

    let scrubbed_fm = filter_struct_fields(fm_slice, &[], |fid, ft, val| {
        if fid != 4 || ft != 9 { return Ok(val.to_vec()); }
        let mut r = ThriftReader::new(val);
        let (n_rg, et) = r.read_list_header()?;
        let mut out = Vec::with_capacity(val.len());
        enc_list_hdr(et, n_rg, &mut out);
        for _ in 0..n_rg {
            let s = r.pos; r.skip_elem(et)?; let rg_b = &val[s..r.pos];
            let new_rg = filter_struct_fields(rg_b, &[], |rfid, rft, rval| {
                if rfid != 1 || rft != 9 { return Ok(rval.to_vec()); }
                let mut r2 = ThriftReader::new(rval);
                let (n_c, cet) = r2.read_list_header()?;
                let mut cout = Vec::with_capacity(rval.len());
                enc_list_hdr(cet, n_c, &mut cout);
                for _ in 0..n_c {
                    let cs = r2.pos; r2.skip_elem(cet)?; let cc_b = &rval[cs..r2.pos];
                    let cname = extract_col_name_from_chunk(cc_b)?;
                    if col_is_allowed(&cname, allowed) {
                        cout.extend_from_slice(cc_b);
                    } else {
                        let new_cc = filter_struct_fields(cc_b, &[6, 7], |cfid, cft, cval| {
                            if cfid == 3 && cft == 12 {
                                filter_struct_fields(cval, &[8, 12, 14, 15, 16, 17], |_, _, v| Ok(v.to_vec()))
                            } else {
                                Ok(cval.to_vec())
                            }
                        })?;
                        cout.extend_from_slice(&new_cc);
                    }
                }
                Ok(cout)
            })?;
            out.extend_from_slice(&new_rg);
        }
        Ok(out)
    })?;

    if scrubbed_fm.len() > old_flen { return Err("Scrubbed footer grew".into()); }
    let excised = old_flen - scrubbed_fm.len();
    let mut out = Vec::with_capacity(total);
    out.resize(excised, 0u8);
    out.extend_from_slice(&scrubbed_fm);
    out.extend_from_slice(&(scrubbed_fm.len() as u32).to_le_bytes());
    out.extend_from_slice(b"PAR1");
    Ok((out, excised))
}

// ---------------------------------------------------------------------------
// Sub-Chunked Merkle Tree & Signed Sidecar I/O (Parquet + SafeTensors)
// ---------------------------------------------------------------------------
fn hash_subleaf(m: &LeafMeta, raw: &[u8]) -> [u8; 32] {
    let mut h = sha256::Hasher::new();
    h.update(&[0x00]);
    h.update(&(m.abs_start as u64).to_le_bytes());
    h.update(&(m.abs_end as u64).to_le_bytes());
    h.update(&m.rg.to_le_bytes());
    h.update(&m.sub_idx.to_le_bytes());
    h.update(m.column.as_bytes());
    h.update(&[0x00]);
    h.update(raw);
    h.finalize()
}

fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = sha256::Hasher::new();
    h.update(&[0x01]); h.update(left); h.update(right); h.finalize()
}

fn build_merkle(leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let cur = levels.last().unwrap();
        let mut nxt = Vec::with_capacity((cur.len() + 1) / 2);
        let mut i = 0;
        while i < cur.len() {
            if i + 1 < cur.len() { nxt.push(hash_node(&cur[i], &cur[i + 1])); } else { nxt.push(cur[i]); }
            i += 2;
        }
        levels.push(nxt);
    }
    levels
}

fn get_proof(levels: &[Vec<[u8; 32]>], mut idx: usize) -> Vec<(u8, [u8; 32])> {
    let mut proof = Vec::new();
    for level in &levels[..levels.len() - 1] {
        if idx % 2 == 0 {
            if idx + 1 < level.len() { proof.push((b'R', level[idx + 1])); }
        } else {
            proof.push((b'L', level[idx - 1]));
        }
        idx /= 2;
    }
    proof
}

fn verify_proof(leaf: [u8; 32], proof: &[(u8, [u8; 32])], root: &[u8; 32]) -> bool {
    let mut cur = leaf;
    for &(side, ref sib) in proof {
        cur = if side == b'R' { hash_node(&cur, sib) } else if side == b'L' { hash_node(sib, &cur) } else { return false; };
    }
    &cur == root
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes { s.push(HEX[(b >> 4) as usize] as char); s.push(HEX[(b & 0x0F) as usize] as char); }
    s
}

fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 { return Err("Odd hex".into()); }
    let val = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'), b'a'..=b'f' => Ok(c - b'a' + 10), b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err("Bad hex".to_string()),
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    for i in (0..b.len()).step_by(2) { out.push((val(b[i])? << 4) | val(b[i + 1])?); }
    Ok(out)
}

struct SidecarVault {
    file_size: usize,
    leaves_meta: Vec<LeafMeta>,
    levels: Vec<Vec<[u8; 32]>>,
    root: [u8; 32],
    owner_pk: [u8; 32],
    root_sig: [u8; 64],
}

fn push_subchunked(leaves: &mut Vec<LeafMeta>, rg: i32, col: &str, ptype: i32, start: usize, end: usize, chunk_sz: usize) {
    let (mut pos, mut sub_idx) = (start, 0u32);
    while pos < end {
        let next = (pos + chunk_sz).min(end);
        let idx = leaves.len();
        leaves.push(LeafMeta { leaf_idx: idx, rg, sub_idx, column: col.to_string(), phys_type: ptype, abs_start: pos, abs_end: next });
        pos = next;
        sub_idx += 1;
    }
}

fn seal_to_sidecar(pq_path: &Path, sidecar_path: &Path, owner_seed: &[u8; 32]) -> Result<(), String> {
    let file = File::open(pq_path).map_err(|e| e.to_string())?;
    let mmap = Mmap::from_file(&file).map_err(|e| e.to_string())?;
    let data = mmap.as_slice();
    let file_size = data.len();
    if file_size < 12 || &data[..4] != b"PAR1" || &data[file_size - 4..] != b"PAR1" {
        return Err("Not a valid Parquet file".into());
    }
    let footer_len = u32::from_le_bytes(data[file_size - 8..file_size - 4].try_into().unwrap()) as usize;
    let footer_start = file_size - 8 - footer_len;

    let mut reader = ThriftReader::new(&data[footer_start..file_size - 8]);
    let mut raw_chunks = reader.parse_file_metadata()?;
    raw_chunks.sort_by_key(|c| (c.abs_start, c.abs_end));

    let mut leaves_meta = Vec::new();
    push_subchunked(&mut leaves_meta, -1, "__PARQUET_MAGIC__", -1, 0, 4, SUB_CHUNK_SIZE);
    let mut cur = 4usize;
    for c in raw_chunks {
        if c.abs_end <= cur { continue; }
        if c.abs_start > cur {
            let g_end = c.abs_start.min(footer_start);
            push_subchunked(&mut leaves_meta, -1, &format!("__PARQUET_GAP_{}__", cur), -1, cur, g_end, SUB_CHUNK_SIZE);
            cur = g_end;
        }
        let s = c.abs_start.max(cur); let e = c.abs_end.min(footer_start);
        if e > s { push_subchunked(&mut leaves_meta, c.rg, &c.column, c.phys_type, s, e, SUB_CHUNK_SIZE); cur = e; }
    }
    if footer_start > cur {
        push_subchunked(&mut leaves_meta, -1, "__PARQUET_PAGE_INDEX__", -1, cur, footer_start, SUB_CHUNK_SIZE);
        cur = footer_start;
    }
    if file_size > cur {
        push_subchunked(&mut leaves_meta, -1, "__PARQUET_FOOTER__", -1, cur, file_size, file_size - cur);
    }

    let t0 = Instant::now();
    let n_threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(leaves_meta.len().max(1));
    let batch = (leaves_meta.len() + n_threads - 1) / n_threads;
    let leaf_hashes: Vec<[u8; 32]> = thread::scope(|s| {
        let mut hs = Vec::with_capacity(n_threads);
        for slice in leaves_meta.chunks(batch) {
            hs.push(s.spawn(move || {
                slice.iter().map(|m| hash_subleaf(m, &data[m.abs_start..m.abs_end])).collect::<Vec<_>>()
            }));
        }
        let mut all = Vec::with_capacity(leaves_meta.len());
        for h in hs { all.extend(h.join().unwrap()); }
        all
    });
    let levels = build_merkle(leaf_hashes.clone());
    let root = levels.last().unwrap()[0];
    let owner_pk = ed25519::pubkey(owner_seed);
    let root_hex = to_hex(&root);
    let root_sig = ed25519::sign(owner_seed, format!("verislice.root.v1|{}|{}", file_size, root_hex).as_bytes());
    let seal_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut f = File::create(sidecar_path).map_err(|e| e.to_string())?;
    writeln!(f, "v=1").map_err(|e| e.to_string())?;
    writeln!(f, "file_size={}", file_size).map_err(|e| e.to_string())?;
    writeln!(f, "root={}", root_hex).map_err(|e| e.to_string())?;
    writeln!(f, "owner_pk={}", to_hex(&owner_pk)).map_err(|e| e.to_string())?;
    writeln!(f, "root_sig={}", to_hex(&root_sig)).map_err(|e| e.to_string())?;
    for (m, h) in leaves_meta.iter().zip(leaf_hashes.iter()) {
        writeln!(f, "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            m.leaf_idx, m.rg, m.sub_idx, m.phys_type, m.column, m.abs_start, m.abs_end, to_hex(h)
        ).map_err(|e| e.to_string())?;
    }
    let sc_sz = fs::metadata(sidecar_path).map_err(|e| e.to_string())?.len();
    println!(
        "SEALED SIDECAR: {} ({} B, {:.2}% of {:.2} MB source) | {} 64-KiB leaves in {:.1} ms | root={}",
        sidecar_path.display(), sc_sz, sc_sz as f64 / file_size as f64 * 100.0,
        file_size as f64 / 1e6, leaves_meta.len(), seal_ms, root_hex
    );
    Ok(())
}

fn parse_safetensors_entries(hdr: &str, data_start: usize) -> Result<Vec<(usize, usize, String)>, String> {
    let b = hdr.as_bytes();
    let (mut i, mut depth, mut out) = (0usize, 0i32, Vec::new());
    while i < b.len() {
        match b[i] {
            b'{' => { depth += 1; i += 1; }
            b'}' => { depth -= 1; i += 1; }
            b'"' if depth == 1 => {
                i += 1;
                let k_start = i;
                while i < b.len() && b[i] != b'"' { if b[i] == b'\\' { i += 2; } else { i += 1; } }
                let key = &hdr[k_start..i];
                i += 1;
                while i < b.len() && b[i] != b'{' { i += 1; }
                if i >= b.len() { break; }
                let obj_start = i;
                let (mut od, mut in_str) = (0i32, false);
                while i < b.len() {
                    if in_str {
                        if b[i] == b'\\' { i += 2; continue; }
                        if b[i] == b'"' { in_str = false; }
                    } else {
                        match b[i] {
                            b'"' => in_str = true,
                            b'{' => od += 1,
                            b'}' => { od -= 1; if od == 0 { i += 1; break; } }
                            _ => {}
                        }
                    }
                    i += 1;
                }
                if key != "__metadata__" {
                    let obj = &hdr[obj_start..i];
                    if let Some(pos) = obj.find("\"data_offsets\"") {
                        let rest = &obj[pos..];
                        if let (Some(lb), Some(rb)) = (rest.find('['), rest.find(']')) {
                            let nums: Vec<&str> = rest[lb + 1..rb].split(',').collect();
                            if nums.len() == 2 {
                                let s: usize = nums[0].trim().parse().map_err(|_| "bad offset start")?;
                                let e: usize = nums[1].trim().parse().map_err(|_| "bad offset end")?;
                                out.push((data_start + s, data_start + e, key.to_string()));
                            }
                        }
                    }
                }
            }
            _ => { i += 1; }
        }
    }
    out.sort_by_key(|x| (x.0, x.1));
    Ok(out)
}

fn seal_safetensors_to_sidecar(st_path: &Path, sidecar_path: &Path, owner_seed: &[u8; 32], chunk_sz: usize) -> Result<(), String> {
    let file = File::open(st_path).map_err(|e| e.to_string())?;
    let mmap = Mmap::from_file(&file).map_err(|e| e.to_string())?;
    let data = mmap.as_slice();
    let file_size = data.len();
    if file_size < 16 { return Err("File too small for SafeTensors".into()); }
    let header_len = u64::from_le_bytes(data[0..8].try_into().unwrap()) as usize;
    let data_start = 8 + header_len;
    if data_start > file_size { return Err("Corrupt SafeTensors header_len".into()); }
    let hdr_str = std::str::from_utf8(&data[8..data_start]).map_err(|e| e.to_string())?;
    let tensors = parse_safetensors_entries(hdr_str, data_start)?;

    let mut leaves_meta = Vec::new();
    push_subchunked(&mut leaves_meta, -1, "__SAFETENSORS_HEADER__", -1, 0, data_start, data_start);
    let mut cur = data_start;
    for (s, e, name) in tensors {
        if e <= cur { continue; }
        if s > cur { push_subchunked(&mut leaves_meta, -1, "__SAFETENSORS_GAP__", -1, cur, s, chunk_sz); cur = s; }
        let (ss, ee) = (s.max(cur), e.min(file_size));
        if ee > ss { push_subchunked(&mut leaves_meta, 0, &name, 0, ss, ee, chunk_sz); cur = ee; }
    }
    if file_size > cur { push_subchunked(&mut leaves_meta, -1, "__SAFETENSORS_TAIL__", -1, cur, file_size, chunk_sz); }

    let t0 = Instant::now();
    let n_threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(leaves_meta.len().max(1));
    let batch = (leaves_meta.len() + n_threads - 1) / n_threads;
    let leaf_hashes: Vec<[u8; 32]> = thread::scope(|s| {
        let mut hs = Vec::with_capacity(n_threads);
        for slice in leaves_meta.chunks(batch) {
            hs.push(s.spawn(move || {
                slice.iter().map(|m| hash_subleaf(m, &data[m.abs_start..m.abs_end])).collect::<Vec<_>>()
            }));
        }
        let mut all = Vec::with_capacity(leaves_meta.len());
        for h in hs { all.extend(h.join().unwrap()); }
        all
    });
    let levels = build_merkle(leaf_hashes.clone());
    let root = levels.last().unwrap()[0];
    let owner_pk = ed25519::pubkey(owner_seed);
    let root_hex = to_hex(&root);
    let root_sig = ed25519::sign(owner_seed, format!("verislice.root.v1|{}|{}", file_size, root_hex).as_bytes());
    let seal_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut f = File::create(sidecar_path).map_err(|e| e.to_string())?;
    writeln!(f, "v=1").map_err(|e| e.to_string())?;
    writeln!(f, "file_size={}", file_size).map_err(|e| e.to_string())?;
    writeln!(f, "root={}", root_hex).map_err(|e| e.to_string())?;
    writeln!(f, "owner_pk={}", to_hex(&owner_pk)).map_err(|e| e.to_string())?;
    writeln!(f, "root_sig={}", to_hex(&root_sig)).map_err(|e| e.to_string())?;
    for (m, h) in leaves_meta.iter().zip(leaf_hashes.iter()) {
        writeln!(f, "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            m.leaf_idx, m.rg, m.sub_idx, m.phys_type, m.column, m.abs_start, m.abs_end, to_hex(h)
        ).map_err(|e| e.to_string())?;
    }
    let sc_sz = fs::metadata(sidecar_path).map_err(|e| e.to_string())?.len();
    println!(
        "SEALED SAFETENSORS ({} KiB leaves): {} ({} B, {:.4}% of {:.2} GB) | {} leaves in {:.1} ms ({:.2} GB/s) | root={}",
        chunk_sz / 1024, sidecar_path.display(), sc_sz, sc_sz as f64 / file_size as f64 * 100.0,
        file_size as f64 / 1e9, leaves_meta.len(), seal_ms, (file_size as f64 / 1e9) / (seal_ms / 1000.0), root_hex
    );
    Ok(())
}

fn load_and_verify_sidecar(sidecar_path: &Path) -> Result<SidecarVault, String> {
    let text = fs::read_to_string(sidecar_path).map_err(|e| e.to_string())?;
    parse_sidecar_str(&text)
}

fn parse_sidecar_str(text: &str) -> Result<SidecarVault, String> {
    let (mut file_size, mut root_hex, mut owner_pk_hex, mut root_sig_hex) = (0usize, String::new(), String::new(), String::new());
    let (mut leaves_meta, mut leaf_hashes) = (Vec::new(), Vec::new());

    for line in text.lines() {
        if line.trim().is_empty() { continue; }
        if let Some(v) = line.strip_prefix("v=") { if v != "1" { return Err("Unsupported sidecar version".into()); } }
        else if let Some(v) = line.strip_prefix("file_size=") { file_size = v.parse().map_err(|_| "Bad file_size")?; }
        else if let Some(v) = line.strip_prefix("root=") { root_hex = v.to_string(); }
        else if let Some(v) = line.strip_prefix("owner_pk=") { owner_pk_hex = v.to_string(); }
        else if let Some(v) = line.strip_prefix("root_sig=") { root_sig_hex = v.to_string(); }
        else {
            let p: Vec<&str> = line.split('\t').collect();
            if p.len() != 8 { return Err("Corrupt sidecar leaf row".into()); }
            leaves_meta.push(LeafMeta {
                leaf_idx: p[0].parse().map_err(|_| "Bad leaf_idx")?,
                rg: p[1].parse().map_err(|_| "Bad rg")?,
                sub_idx: p[2].parse().map_err(|_| "Bad sub_idx")?,
                phys_type: p[3].parse().map_err(|_| "Bad phys_type")?,
                column: p[4].to_string(),
                abs_start: p[5].parse().map_err(|_| "Bad abs_start")?,
                abs_end: p[6].parse().map_err(|_| "Bad abs_end")?,
            });
            leaf_hashes.push(from_hex(p[7])?.try_into().map_err(|_| "Bad leaf hash len")?);
        }
    }

    let root: [u8; 32] = from_hex(&root_hex)?.try_into().map_err(|_| "Bad root len")?;
    let owner_pk: [u8; 32] = from_hex(&owner_pk_hex)?.try_into().map_err(|_| "Bad pk len")?;
    let root_sig: [u8; 64] = from_hex(&root_sig_hex)?.try_into().map_err(|_| "Bad sig len")?;

    if !ed25519::verify(&owner_pk, format!("verislice.root.v1|{}|{}", file_size, root_hex).as_bytes(), &root_sig) {
        return Err("SIDECAR REJECTED: Invalid Ed25519 root signature!".into());
    }
    let levels = build_merkle(leaf_hashes);
    if levels.last().unwrap()[0] != root {
        return Err("SIDECAR REJECTED: Rebuilt Merkle root does not match signed root!".into());
    }
    Ok(SidecarVault { file_size, leaves_meta, levels, root, owner_pk, root_sig })
}

fn fetch_remote_range(client: &UpstreamClient, url: &str, start: usize, end_excl: usize) -> Result<Vec<u8>, String> {
    client.fetch_range(url, start, end_excl, sha256_bytes)
}

// ---------------------------------------------------------------------------
// Capability Tokens & Signed Hash-Chained Audit Ledger
// ---------------------------------------------------------------------------
struct ParsedToken { token_id: String, allowed_cols: Vec<String> }

fn now_secs() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() }

fn mint_capability_token(owner_seed: &[u8; 32], tok_id: &str, exp: u64, root_hex: &str, cols_csv: &str) -> String {
    let body = format!("{}~{}~{}~{}", tok_id, exp, root_hex, cols_csv);
    let sig = ed25519::sign(owner_seed, format!("verislice.cap.v1|{}", body).as_bytes());
    format!("{}~{}", body, to_hex(&sig))
}

fn verify_capability_token(token: &str, owner_pk: &[u8; 32], expected_root_hex: &str, revoked: &HashSet<String>) -> Result<ParsedToken, &'static str> {
    let p: Vec<&str> = token.split('~').collect();
    if p.len() != 5 { return Err("MALFORMED_TOKEN"); }
    let Ok(sv) = from_hex(p[4]) else { return Err("INVALID_TOKEN_SIG"); };
    if sv.len() != 64 { return Err("INVALID_TOKEN_SIG"); }
    let sig: [u8; 64] = sv.try_into().unwrap();
    if !ed25519::verify(owner_pk, format!("verislice.cap.v1|{}~{}~{}~{}", p[0], p[1], p[2], p[3]).as_bytes(), &sig) { return Err("INVALID_TOKEN_SIG"); }
    if p[2] != expected_root_hex { return Err("TOKEN_ROOT_MISMATCH"); }
    let Ok(exp) = p[1].parse::<u64>() else { return Err("MALFORMED_TOKEN"); };
    if now_secs() > exp { return Err("TOKEN_EXPIRED"); }
    if revoked.contains(p[0]) { return Err("TOKEN_REVOKED"); }
    Ok(ParsedToken {
        token_id: p[0].to_string(),
        allowed_cols: p[3].split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
    })
}

struct SignedAuditLedger { path: PathBuf, seq: u64, prev_hash: [u8; 32], proxy_seed: [u8; 32] }
impl SignedAuditLedger {
    fn new_fresh(path: PathBuf, proxy_seed: [u8; 32]) -> Self {
        let _ = fs::remove_file(&path);
        Self { path, seq: 0, prev_hash: [0u8; 32], proxy_seed }
    }
    fn append(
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
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.path) { let _ = f.write_all(line.as_bytes()); }
        self.seq += 1;
        self.prev_hash = rh;
    }
}

fn verify_signed_audit_log(path: &Path, proxy_pk: &[u8; 32]) -> Result<(usize, String), String> {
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

// ---------------------------------------------------------------------------
// HTTP/1.1 Keep-Alive Proxy
// ---------------------------------------------------------------------------
fn read_http_buffered(stream: &mut TcpStream, carry: &mut Vec<u8>) -> io::Result<Option<(String, HashMap<String, String>)>> {
    let mut tmp = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = carry.windows(4).position(|w| w == b"\r\n\r\n") { break pos; }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            if carry.is_empty() { return Ok(None); }
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF mid-headers"));
        }
        carry.extend_from_slice(&tmp[..n]);
    };
    let head_str = String::from_utf8_lossy(&carry[..header_end]).into_owned();
    let mut lines = head_str.split("\r\n");
    let first_line = lines.next().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let clen: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    let total_end = header_end + 4 + clen;
    while carry.len() < total_end {
        let n = stream.read(&mut tmp)?;
        if n == 0 { return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF mid-body")); }
        carry.extend_from_slice(&tmp[..n]);
    }
    carry.drain(..total_end);
    Ok(Some((first_line, headers)))
}

fn parse_range_header(val: &str, file_size: usize) -> Option<(usize, usize)> {
    let (s_str, e_str) = val.strip_prefix("bytes=")?.split(',').next()?.trim().split_once('-')?;
    if s_str.is_empty() {
        let suf: usize = e_str.parse().ok()?;
        return if suf == 0 { None } else { Some((file_size.saturating_sub(suf), file_size)) };
    }
    let start: usize = s_str.parse().ok()?;
    let end = if e_str.is_empty() { file_size } else { (e_str.parse::<usize>().ok()? + 1).min(file_size) };
    if start >= file_size || start >= end { None } else { Some((start, end)) }
}

fn percent_decode(raw: &str) -> String {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i+1..i+3]).ok().and_then(|h| from_hex(h).ok()) {
                out.push(v[0]); i += 3; continue;
            }
        }
        out.push(b[i]); i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct ProxyStats {
    requests: AtomicU64,
    remote_https_calls: AtomicU64,
    remote_bytes_fetched: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_redacted: AtomicU64,
    footer_stats_scrubbed: AtomicU64,
    scope_denials: AtomicU64,
    tamper_blocks: AtomicU64,
    columns_verified: Mutex<BTreeSet<String>>,
    columns_redacted: Mutex<BTreeSet<String>>,
}
impl ProxyStats {
    fn new() -> Self {
        Self {
            requests: AtomicU64::new(0), remote_https_calls: AtomicU64::new(0),
            remote_bytes_fetched: AtomicU64::new(0), bytes_sent: AtomicU64::new(0),
            bytes_redacted: AtomicU64::new(0), footer_stats_scrubbed: AtomicU64::new(0),
            scope_denials: AtomicU64::new(0), tamper_blocks: AtomicU64::new(0),
            columns_verified: Mutex::new(BTreeSet::new()), columns_redacted: Mutex::new(BTreeSet::new()),
        }
    }
    fn reset(&self) {
        self.requests.store(0, Ordering::Relaxed);
        self.remote_https_calls.store(0, Ordering::Relaxed);
        self.remote_bytes_fetched.store(0, Ordering::Relaxed);
        self.bytes_sent.store(0, Ordering::Relaxed);
        self.bytes_redacted.store(0, Ordering::Relaxed);
        self.footer_stats_scrubbed.store(0, Ordering::Relaxed);
        self.scope_denials.store(0, Ordering::Relaxed);
        self.tamper_blocks.store(0, Ordering::Relaxed);
        self.columns_verified.lock().unwrap().clear();
        self.columns_redacted.lock().unwrap().clear();
    }
}

fn send_json(stream: &mut TcpStream, status: &str, body: &str, conn_hdr: &str) -> bool {
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n{}",
        status, body.len(), conn_hdr, body
    );
    stream.write_all(resp.as_bytes()).is_ok()
}

fn main() {
    ed25519::self_test_rfc8032();

    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage:\n  ./verislice selftest\n  ./verislice seal <in.parquet> <out.vslice>\n  ./verislice seal-safetensors <in.safetensors> <out.vslice> [chunk_kb]\n  ./verislice serve-remote <in.vslice> <https_url> [port]\n  ./verislice verify-log <verislice_audit.jsonl> <proxy_pk_hex>");
        std::process::exit(1);
    }

    let owner_seed = sha256_bytes(b"verislice.v1.demo.data_owner_vault_key");
    let proxy_seed = sha256_bytes(b"verislice.v1.demo.verifying_proxy_key");

    match args[1].as_str() {
        "selftest" => {
            println!("verislice RFC 8032 Ed25519 self-test: PASS");
        }
        "seal" => {
            if let Err(e) = seal_to_sidecar(Path::new(&args[2]), Path::new(&args[3]), &owner_seed) {
                eprintln!("SEAL FAILED: {}", e); std::process::exit(1);
            }
        }
        "seal-safetensors" => {
            let chunk_kb: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(1024);
            if let Err(e) = seal_safetensors_to_sidecar(Path::new(&args[2]), Path::new(&args[3]), &owner_seed, chunk_kb * 1024) {
                eprintln!("SEAL FAILED: {}", e); std::process::exit(1);
            }
        }
        "verify-log" => {
            let pk: [u8; 32] = from_hex(&args[3]).expect("hex pk").try_into().expect("32B pk");
            match verify_signed_audit_log(Path::new(&args[2]), &pk) {
                Ok((n, head)) => println!("SIGNED AUDIT CHAIN VALID: {} receipts (SHA-256 + Ed25519 OK) | head={}", n, head),
                Err(e) => { eprintln!("AUDIT FAILED: {}", e); std::process::exit(2); }
            }
        }
        "serve-s3" => {
            let upstream_base = Arc::new(args[2].trim_end_matches('/').to_string());
            let port: u16 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(8789);
            let sidecar_dir = env::var("VERISLICE_SIDECAR_DIR").ok().map(PathBuf::from);
            let upstream = Arc::new(UpstreamClient::new_from_env().expect("init HTTP/2 upstream"));
            let cache: Arc<RwLock<HashMap<String, Arc<SidecarVault>>>> = Arc::new(RwLock::new(HashMap::new()));
            let revoked = Arc::new(Mutex::new(HashSet::<String>::new()));
            let audit = Arc::new(Mutex::new(SignedAuditLedger::new_fresh(PathBuf::from("verislice_audit.jsonl"), proxy_seed)));

            let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).expect("bind S3 gateway");
            println!("VERISLICE S3 GATEWAY READY http://127.0.0.1:{} | upstream={} | sidecar_dir={:?}", port, upstream_base, sidecar_dir);
            let _ = io::stdout().flush();

            for stream in listener.incoming().flatten() {
                let upstream_base = Arc::clone(&upstream_base);
                let upstream = Arc::clone(&upstream);
                let cache = Arc::clone(&cache);
                let revoked = Arc::clone(&revoked);
                let audit = Arc::clone(&audit);
                let sidecar_dir = sidecar_dir.clone();

                thread::spawn(move || {
                    let mut client = stream;
                    let _ = client.set_read_timeout(Some(Duration::from_secs(60)));
                    let mut carry = Vec::with_capacity(4096);
                    loop {
                        let (req_line, headers) = match read_http_buffered(&mut client, &mut carry) {
                            Ok(Some(v)) => v,
                            _ => break,
                        };
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let raw_path = parts.next().unwrap_or("/");
                        let (path_only, _) = raw_path.split_once('?').unwrap_or((raw_path, ""));
                        let want_close = headers.get("connection").map(|v| v.eq_ignore_ascii_case("close")).unwrap_or(false);
                        let conn_hdr = if want_close { "close" } else { "keep-alive" };

                        let obj_key = path_only.trim_start_matches('/');
                        if obj_key.is_empty() {
                            let _ = client.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            break;
                        }

                        // Auto-discover & cache <key>.vslice
                        let vault = {
                            let guard = cache.read().unwrap();
                            guard.get(obj_key).cloned()
                        };
                        let vault = match vault {
                            Some(v) => v,
                            None => {
                                let loaded = if let Some(ref dir) = sidecar_dir {
                                    let local_sc = dir.join(format!("{}.vslice", obj_key));
                                    load_and_verify_sidecar(&local_sc)
                                } else {
                                    let sc_url = format!("{}/{}.vslice", upstream_base, obj_key);
                                    upstream.fetch_full(&sc_url, sha256_bytes)
                                        .and_then(|b| String::from_utf8(b).map_err(|e| e.to_string()))
                                        .and_then(|s| parse_sidecar_str(&s))
                                };
                                match loaded {
                                    Ok(v) => {
                                        let arc_v = Arc::new(v);
                                        cache.write().unwrap().insert(obj_key.to_string(), Arc::clone(&arc_v));
                                        arc_v
                                    }
                                    Err(_) => {
                                        let _ = client.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nX-Verislice-Verdict: SIDECAR_NOT_FOUND\r\nConnection: close\r\n\r\n");
                                        break;
                                    }
                                }
                            }
                        };

                        let root_hex = to_hex(&vault.root);
                        let raw_tok = headers.get("x-amz-security-token").map(|s| s.as_str()).unwrap_or("");
                        let cap = {
                            let rg = revoked.lock().unwrap();
                            match verify_capability_token(&percent_decode(raw_tok), &vault.owner_pk, &root_hex, &rg) {
                                Ok(c) => c,
                                Err(reason) => {
                                    let code = if reason == "TOKEN_REVOKED" { "403 Forbidden" } else { "401 Unauthorized" };
                                    let resp = format!("HTTP/1.1 {}\r\nContent-Length: 0\r\nX-Verislice-Verdict: {}\r\nConnection: close\r\n\r\n", code, reason);
                                    let _ = client.write_all(resp.as_bytes());
                                    break;
                                }
                            }
                        };

                        if method == "HEAD" {
                            let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nETag: \"{}\"\r\nConnection: {}\r\n\r\n", vault.file_size, root_hex, conn_hdr);
                            if client.write_all(resp.as_bytes()).is_err() || want_close { break; }
                            continue;
                        }

                        let (req_s, req_e, is_partial) = match headers.get("range") {
                            Some(r) => match parse_range_header(r, vault.file_size) {
                                Some((s, e)) => (s, e, true),
                                None => { let _ = client.write_all(b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); break; }
                            },
                            None => (0, vault.file_size, false),
                        };

                        let covering: Vec<&LeafMeta> = vault.leaves_meta.iter().filter(|m| m.abs_end > req_s && m.abs_start < req_e).collect();
                        if !covering.iter().any(|l| l.rg < 0 || col_is_allowed(&l.column, &cap.allowed_cols)) {
                            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nX-Verislice-Verdict: DENIED_SCOPE\r\nConnection: close\r\n\r\n");
                            break;
                        }

                        let obj_url = format!("{}/{}", upstream_base, obj_key);
                        let mut out_bytes = Vec::with_capacity(req_e - req_s);
                        let mut failed = false;
                        let mut idx = 0;
                        while idx < covering.len() {
                            let l = covering[idx];
                            if l.rg >= 0 && !col_is_allowed(&l.column, &cap.allowed_cols) {
                                let sl_s = req_s.max(l.abs_start) - l.abs_start;
                                let sl_e = req_e.min(l.abs_end) - l.abs_start;
                                out_bytes.resize(out_bytes.len() + (sl_e - sl_s), 0u8);
                                idx += 1;
                                continue;
                            }
                            let run_start = idx;
                            while idx < covering.len() && (covering[idx].rg < 0 || col_is_allowed(&covering[idx].column, &cap.allowed_cols)) { idx += 1; }
                            let run = &covering[run_start..idx];
                            let (fetch_s, fetch_e) = (run.first().unwrap().abs_start, run.last().unwrap().abs_end);
                            let fetched = match fetch_remote_range(&upstream, &obj_url, fetch_s, fetch_e) { Ok(b) => b, Err(_) => { failed = true; break; } };
                            for leaf in run {
                                let leaf_buf = &fetched[leaf.abs_start - fetch_s..leaf.abs_end - fetch_s];
                                if !verify_proof(hash_subleaf(leaf, leaf_buf), &get_proof(&vault.levels, leaf.leaf_idx), &vault.root) { failed = true; break; }
                                let final_leaf = if leaf.column == "__PARQUET_FOOTER__" {
                                    match scrub_parquet_footer_leaf(leaf_buf, &cap.allowed_cols) { Ok((sc, _)) => sc, Err(_) => { failed = true; break; } }
                                } else { leaf_buf.to_vec() };
                                let sl_s = req_s.max(leaf.abs_start) - leaf.abs_start;
                                let sl_e = req_e.min(leaf.abs_end) - leaf.abs_start;
                                out_bytes.extend_from_slice(&final_leaf[sl_s..sl_e]);
                            }
                            if failed { break; }
                        }

                        if failed {
                            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nX-Verislice-Verdict: REJECTED_TAMPER\r\nConnection: close\r\n\r\n");
                            break;
                        }
                        audit.lock().unwrap().append("VERIFIED", &cap.token_id, &[], &[], req_s, req_e, out_bytes.len(), out_bytes.len(), 0, 0.0, &vault.root);
                        let head = if is_partial {
                            format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nETag: \"{}\"\r\nX-Verislice-Verdict: VERIFIED\r\nConnection: {}\r\n\r\n", req_s, req_e - 1, vault.file_size, out_bytes.len(), root_hex, conn_hdr)
                        } else {
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nETag: \"{}\"\r\nX-Verislice-Verdict: VERIFIED\r\nConnection: {}\r\n\r\n", out_bytes.len(), root_hex, conn_hdr)
                        };
                        if client.write_all(head.as_bytes()).is_err() || client.write_all(&out_bytes).is_err() || want_close { break; }
                    }
                });
            }
        }
        "serve-remote" => {
            let sidecar_path = PathBuf::from(&args[2]);
            let remote_url = Arc::new(args[3].clone());
            let port: u16 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(8789);

            let vault = Arc::new(load_and_verify_sidecar(&sidecar_path).expect("verify sidecar"));
            let upstream = Arc::new(UpstreamClient::new_from_env().expect("init HTTP/2 upstream"));
            let proxy_pk = ed25519::pubkey(&proxy_seed);
            let root_hex = to_hex(&vault.root);

            let attack_mode = Arc::new(AtomicU8::new(0));
            let revoked = Arc::new(Mutex::new(HashSet::<String>::new()));
            let token_counter = Arc::new(AtomicU64::new(1));
            let audit = Arc::new(Mutex::new(SignedAuditLedger::new_fresh(PathBuf::from("verislice_audit.jsonl"), proxy_seed)));
            let stats = Arc::new(ProxyStats::new());

            let listener = TcpListener::bind(format!("127.0.0.1:{}", port)).expect("bind proxy");
            let actual_port = listener.local_addr().unwrap().port();
            println!(
                "VERISLICE REMOTE PROXY READY http://127.0.0.1:{} | sidecar={} | remote={} | leaves={} | root={}",
                actual_port, sidecar_path.display(), remote_url, vault.leaves_meta.len(), root_hex
            );
            let _ = io::stdout().flush();

            for stream in listener.incoming().flatten() {
                let vault = Arc::clone(&vault);
                let remote_url = Arc::clone(&remote_url);
                let upstream = Arc::clone(&upstream);
                let attack_mode = Arc::clone(&attack_mode);
                let revoked = Arc::clone(&revoked);
                let token_counter = Arc::clone(&token_counter);
                let audit = Arc::clone(&audit);
                let stats = Arc::clone(&stats);
                let root_hex = root_hex.clone();
                let owner_pk_hex = to_hex(&vault.owner_pk);
                let proxy_pk_hex = to_hex(&proxy_pk);
                let root_sig_hex = to_hex(&vault.root_sig);

                thread::spawn(move || {
                    let mut client = stream;
                    let _ = client.set_read_timeout(Some(Duration::from_secs(60)));
                    let mut carry = Vec::with_capacity(4096);

                    loop {
                        let (req_line, headers) = match read_http_buffered(&mut client, &mut carry) {
                            Ok(Some(v)) => v,
                            _ => break,
                        };
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let raw_path = parts.next().unwrap_or("/");
                        let (path_only, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));
                        let want_close = headers.get("connection").map(|v| v.eq_ignore_ascii_case("close")).unwrap_or(false);
                        let conn_hdr = if want_close { "close" } else { "keep-alive" };

                        if path_only == "/__info" {
                            let body = format!(
                                "{{\"file_size\":{},\"leaves\":{},\"remote_url\":\"{}\",\"root\":\"{}\",\"root_sig\":\"{}\",\"owner_pk\":\"{}\",\"proxy_pk\":\"{}\"}}\n",
                                vault.file_size, vault.leaves_meta.len(), remote_url, root_hex, root_sig_hex, owner_pk_hex, proxy_pk_hex
                            );
                            if !send_json(&mut client, "200 OK", &body, conn_hdr) || want_close { break; }
                            continue;
                        }
                        if path_only == "/__mint" {
                            let (mut cols, mut ttl) = ("timestamp,episode_index".to_string(), 600u64);
                            for kv in query.split('&') {
                                if let Some((k, v)) = kv.split_once('=') {
                                    if k == "cols" { cols = v.to_string(); }
                                    if k == "ttl" { ttl = v.parse().unwrap_or(600); }
                                }
                            }
                            let seq = token_counter.fetch_add(1, Ordering::Relaxed);
                            let tid = format!("cap_{:04}", seq);
                            let exp = now_secs() + ttl;
                            let tok = mint_capability_token(&owner_seed, &tid, exp, &root_hex, &cols);
                            let body = format!("{{\"token_id\":\"{}\",\"exp\":{},\"cols\":\"{}\",\"token\":\"{}\"}}\n", tid, exp, cols, tok);
                            if !send_json(&mut client, "200 OK", &body, conn_hdr) || want_close { break; }
                            continue;
                        }
                        if let Some(tid) = path_only.strip_prefix("/__revoke/") {
                            revoked.lock().unwrap().insert(tid.to_string());
                            if !send_json(&mut client, "200 OK", &format!("{{\"revoked\":\"{}\"}}\n", tid), conn_hdr) || want_close { break; }
                            continue;
                        }
                        if let Some(mode_name) = path_only.strip_prefix("/__attack/") {
                            let code = match mode_name { "bitflip" => 1, "colswap" => 2, _ => 0 };
                            attack_mode.store(code, Ordering::Relaxed);
                            if !send_json(&mut client, "200 OK", &format!("{{\"attack_mode\":\"{}\"}}\n", mode_name), conn_hdr) || want_close { break; }
                            continue;
                        }
                        if path_only == "/__reset_stats" {
                            stats.reset();
                            if !send_json(&mut client, "200 OK", "{\"reset\":true}\n", conn_hdr) || want_close { break; }
                            continue;
                        }
                        if path_only == "/__stats" {
                            let sent = stats.bytes_sent.load(Ordering::Relaxed);
                            let rem = stats.remote_bytes_fetched.load(Ordering::Relaxed);
                            let untouched = (1.0 - (rem as f64 / vault.file_size as f64).min(1.0)) * 100.0;
                            let cv: Vec<String> = stats.columns_verified.lock().unwrap().iter().cloned().collect();
                            let cr: Vec<String> = stats.columns_redacted.lock().unwrap().iter().cloned().collect();
                            let fmt = |xs: &[String]| xs.iter().map(|s| format!("\"{}\"", s)).collect::<Vec<_>>().join(",");
                            let body = format!(
                                "{{\"requests\":{},\"remote_https_calls\":{},\"file_size\":{},\"remote_bytes_fetched\":{},\"bytes_sent_to_client\":{},\"bytes_redacted_zero_leak\":{},\"footer_stats_scrubbed_bytes\":{},\"remote_untouched_pct\":{:.3},\"scope_denials\":{},\"tamper_blocks\":{},\"columns_verified\":[{}],\"columns_redacted\":[{}]}}\n",
                                stats.requests.load(Ordering::Relaxed),
                                stats.remote_https_calls.load(Ordering::Relaxed),
                                vault.file_size, rem, sent,
                                stats.bytes_redacted.load(Ordering::Relaxed),
                                stats.footer_stats_scrubbed.load(Ordering::Relaxed),
                                untouched,
                                stats.scope_denials.load(Ordering::Relaxed),
                                stats.tamper_blocks.load(Ordering::Relaxed),
                                fmt(&cv), fmt(&cr)
                            );
                            if !send_json(&mut client, "200 OK", &body, conn_hdr) || want_close { break; }
                            continue;
                        }

                        let raw_tok = path_only
                            .strip_prefix("/tok/")
                            .and_then(|r| r.split('/').next())
                            .or_else(|| headers.get("x-amz-security-token").map(|s| s.as_str()))
                            .unwrap_or("");
                        let decoded_tok = percent_decode(raw_tok);
                        let cap = {
                            let rg = revoked.lock().unwrap();
                            match verify_capability_token(&decoded_tok, &vault.owner_pk, &root_hex, &rg) {
                                Ok(c) => c,
                                Err(reason) => {
                                    let tid_hint = decoded_tok.split('~').next().unwrap_or("unknown");
                                    audit.lock().unwrap().append(reason, tid_hint, &[], &[], 0, 0, 0, 0, 0, 0.0, &vault.root);
                                    let code = if reason == "TOKEN_REVOKED" { "403 Forbidden" } else { "401 Unauthorized" };
                                    let resp = format!("HTTP/1.1 {}\r\nContent-Length: 0\r\nX-Verislice-Verdict: {}\r\nConnection: close\r\n\r\n", code, reason);
                                    let _ = client.write_all(resp.as_bytes());
                                    break;
                                }
                            }
                        };

                        if method == "HEAD" {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nContent-Type: application/octet-stream\r\nETag: \"{}\"\r\nX-Verislice-Token: {}\r\nConnection: {}\r\n\r\n",
                                vault.file_size, root_hex, cap.token_id, conn_hdr
                            );
                            if client.write_all(resp.as_bytes()).is_err() || want_close { break; }
                            continue;
                        }
                        if method != "GET" {
                            let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                            break;
                        }

                        let (req_s, req_e, is_partial) = match headers.get("range") {
                            Some(r) => match parse_range_header(r, vault.file_size) {
                                Some((s, e)) => (s, e, true),
                                None => {
                                    let _ = client.write_all(b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                                    break;
                                }
                            },
                            None => (0, vault.file_size, false),
                        };

                        let covering: Vec<&LeafMeta> = vault.leaves_meta.iter()
                            .filter(|m| m.abs_end > req_s && m.abs_start < req_e)
                            .collect();

                        let mut has_permitted = false;
                        let mut forbidden_cols = Vec::new();
                        for l in &covering {
                            if l.rg < 0 || col_is_allowed(&l.column, &cap.allowed_cols) {
                                has_permitted = true;
                            } else {
                                let t = format!("rg{}:{}", l.rg, l.column);
                                if !forbidden_cols.contains(&t) { forbidden_cols.push(t); }
                            }
                        }

                        if !has_permitted {
                            stats.scope_denials.fetch_add(1, Ordering::Relaxed);
                            audit.lock().unwrap().append("DENIED_SCOPE", &cap.token_id, &[], &forbidden_cols, req_s, req_e, 0, 0, 0, 0.0, &vault.root);
                            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nX-Verislice-Verdict: DENIED_SCOPE\r\nConnection: close\r\n\r\n");
                            break;
                        }

                        let mut out_bytes = Vec::with_capacity(req_e - req_s);
                        let mut total_v_us = 0.0f64;
                        let mut total_remote_bytes = 0usize;
                        let mut total_redacted_bytes = 0usize;
                        let mut total_footer_scrubbed = 0usize;
                        let mut verified_cols = Vec::new();
                        let mut redacted_cols = Vec::new();
                        let mut failed = false;

                        let mode = attack_mode.load(Ordering::Relaxed);
                        let mut idx = 0;
                        while idx < covering.len() {
                            let l = covering[idx];
                            if l.rg >= 0 && !col_is_allowed(&l.column, &cap.allowed_cols) {
                                let sl_s = req_s.max(l.abs_start) - l.abs_start;
                                let sl_e = req_e.min(l.abs_end) - l.abs_start;
                                out_bytes.resize(out_bytes.len() + (sl_e - sl_s), 0u8);
                                total_redacted_bytes += sl_e - sl_s;
                                let tag = format!("rg{}:{}", l.rg, l.column);
                                if !redacted_cols.contains(&tag) { redacted_cols.push(tag); }
                                idx += 1;
                                continue;
                            }

                            let run_start = idx;
                            while idx < covering.len() && (covering[idx].rg < 0 || col_is_allowed(&covering[idx].column, &cap.allowed_cols)) {
                                idx += 1;
                            }
                            let run = &covering[run_start..idx];
                            let fetch_s = run.first().unwrap().abs_start;
                            let fetch_e = run.last().unwrap().abs_end;

                            stats.remote_https_calls.fetch_add(1, Ordering::Relaxed);
                            let fetched = match fetch_remote_range(&upstream, &remote_url, fetch_s, fetch_e) {
                                Ok(b) => b,
                                Err(_) => { failed = true; break; }
                            };
                            total_remote_bytes += fetched.len();

                            for leaf in run {
                                let off_s = leaf.abs_start - fetch_s;
                                let off_e = leaf.abs_end - fetch_s;
                                let mut leaf_buf = fetched[off_s..off_e].to_vec();

                                if leaf.rg >= 0 && mode == 1 && !leaf_buf.is_empty() {
                                    let mid = leaf_buf.len() / 2;
                                    leaf_buf[mid] ^= 0x01;
                                } else if leaf.rg >= 0 && mode == 2 {
                                    if let Some(swap_m) = vault.leaves_meta.iter().find(|m| m.rg >= 0 && m.column != leaf.column) {
                                        if let Ok(swapped) = fetch_remote_range(&upstream, &remote_url, swap_m.abs_start, swap_m.abs_end) {
                                            leaf_buf = swapped;
                                        }
                                    }
                                }

                                let tv0 = Instant::now();
                                let computed = hash_subleaf(leaf, &leaf_buf);
                                let proof = get_proof(&vault.levels, leaf.leaf_idx);
                                let ok = verify_proof(computed, &proof, &vault.root);
                                total_v_us += tv0.elapsed().as_secs_f64() * 1_000_000.0;

                                let tag = if leaf.rg >= 0 { format!("rg{}:{}", leaf.rg, leaf.column) } else { leaf.column.clone() };
                                if !verified_cols.contains(&tag) { verified_cols.push(tag); }

                                if !ok { failed = true; break; }

                                let final_leaf = if leaf.column == "__PARQUET_FOOTER__" {
                                    match scrub_parquet_footer_leaf(&leaf_buf, &cap.allowed_cols) {
                                        Ok((scrubbed, excised)) => { total_footer_scrubbed += excised; scrubbed }
                                        Err(_) => { failed = true; break; }
                                    }
                                } else {
                                    leaf_buf
                                };

                                let sl_s = req_s.max(leaf.abs_start) - leaf.abs_start;
                                let sl_e = req_e.min(leaf.abs_end) - leaf.abs_start;
                                out_bytes.extend_from_slice(&final_leaf[sl_s..sl_e]);
                            }
                            if failed { break; }
                        }

                        stats.requests.fetch_add(1, Ordering::Relaxed);
                        if failed {
                            stats.tamper_blocks.fetch_add(1, Ordering::Relaxed);
                            audit.lock().unwrap().append(
                                "REJECTED_TAMPER", &cap.token_id, &verified_cols, &redacted_cols,
                                req_s, req_e, 0, total_remote_bytes, 0, total_v_us, &vault.root
                            );
                            let resp = format!(
                                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nX-Verislice-Verdict: REJECTED_TAMPER\r\nX-Verislice-Verify-Us: {:.1}\r\nConnection: close\r\n\r\n",
                                total_v_us
                            );
                            let _ = client.write_all(resp.as_bytes());
                            break;
                        }

                        stats.bytes_sent.fetch_add(out_bytes.len() as u64, Ordering::Relaxed);
                        stats.remote_bytes_fetched.fetch_add(total_remote_bytes as u64, Ordering::Relaxed);
                        stats.bytes_redacted.fetch_add(total_redacted_bytes as u64, Ordering::Relaxed);
                        stats.footer_stats_scrubbed.fetch_add(total_footer_scrubbed as u64, Ordering::Relaxed);
                        {
                            let mut cv = stats.columns_verified.lock().unwrap();
                            for c in &verified_cols { cv.insert(c.clone()); }
                            let mut cr = stats.columns_redacted.lock().unwrap();
                            for c in &redacted_cols { cr.insert(c.clone()); }
                        }
                        audit.lock().unwrap().append(
                            "VERIFIED", &cap.token_id, &verified_cols, &redacted_cols,
                            req_s, req_e, out_bytes.len(), total_remote_bytes, total_footer_scrubbed, total_v_us, &vault.root
                        );

                        let head = if is_partial {
                            format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nETag: \"{}\"\r\nX-Verislice-Verdict: VERIFIED\r\nConnection: {}\r\n\r\n",
                                req_s, req_e - 1, vault.file_size, out_bytes.len(), root_hex, conn_hdr
                            )
                        } else {
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nETag: \"{}\"\r\nX-Verislice-Verdict: VERIFIED\r\nConnection: {}\r\n\r\n",
                                out_bytes.len(), root_hex, conn_hdr
                            )
                        };
                        if client.write_all(head.as_bytes()).is_err() || client.write_all(&out_bytes).is_err() || want_close {
                            break;
                        }
                    }
                });
            }
        }
        other => { eprintln!("Unknown command: {}", other); std::process::exit(1); }
    }
}
