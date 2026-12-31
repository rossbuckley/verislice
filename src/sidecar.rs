use std::ffi::c_void;
use std::fmt::Write as FmtWrite;
use std::fs::{self, File};
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::thread;
use std::time::Instant;
use crate::crypto::{build_merkle, ed25519, from_hex, hash_subleaf, to_hex, HashAlgo};
use crate::parquet::{parse_safetensors_entries, LeafMeta, ThriftReader};

pub const SUB_CHUNK_SIZE: usize = 65_536;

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

pub struct SidecarVault {
    pub file_size: usize,
    pub hash_algo: HashAlgo,
    pub leaves_meta: Vec<LeafMeta>,
    pub levels: Vec<Vec<[u8; 32]>>,
    pub root: [u8; 32],
    pub owner_pk: [u8; 32],
    pub root_sig: [u8; 64],
}

impl SidecarVault {
    pub fn approx_bytes(&self) -> usize {
        let leaves_b: usize = self.leaves_meta.iter().map(|m| std::mem::size_of::<LeafMeta>() + m.column.capacity()).sum();
        let levels_b: usize = self.levels.iter().map(|lvl| std::mem::size_of::<Vec<[u8; 32]>>() + lvl.capacity() * 32).sum();
        std::mem::size_of::<Self>() + leaves_b + levels_b
    }

    pub fn covering_leaves(&self, req_s: usize, req_e: usize) -> Vec<LeafMeta> {
        let first = self.leaves_meta.partition_point(|m| m.abs_end <= req_s);
        self.leaves_meta[first..].iter().take_while(|m| m.abs_start < req_e).cloned().collect()
    }
}

fn root_sign_msg(algo: HashAlgo, file_size: usize, root_hex: &str) -> String {
    match algo {
        HashAlgo::Sha256 => format!("verislice.root.v1|{}|{}", file_size, root_hex),
        HashAlgo::Blake3 => format!("verislice.root.v2|blake3|{}|{}", file_size, root_hex),
    }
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

fn format_sidecar_str(
    algo: HashAlgo, file_size: usize, leaves_meta: &[LeafMeta], leaf_hashes: &[[u8; 32]],
    root: &[u8; 32], owner_pk: &[u8; 32], root_sig: &[u8; 64],
) -> String {
    let mut out = String::with_capacity(leaves_meta.len() * 110 + 384);
    match algo {
        HashAlgo::Sha256 => { let _ = writeln!(out, "v=1"); }
        HashAlgo::Blake3 => { let _ = writeln!(out, "v=2"); let _ = writeln!(out, "hash=blake3"); }
    }
    let _ = writeln!(out, "file_size={}", file_size);
    let _ = writeln!(out, "root={}", to_hex(root));
    let _ = writeln!(out, "owner_pk={}", to_hex(owner_pk));
    let _ = writeln!(out, "root_sig={}", to_hex(root_sig));
    for (m, h) in leaves_meta.iter().zip(leaf_hashes.iter()) {
        let _ = writeln!(out, "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", m.leaf_idx, m.rg, m.sub_idx, m.phys_type, m.column, m.abs_start, m.abs_end, to_hex(h));
    }
    out
}

fn parallel_hash_leaves(algo: HashAlgo, data: &[u8], leaves_meta: &[LeafMeta]) -> Vec<[u8; 32]> {
    let n_threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(leaves_meta.len().max(1));
    let batch = (leaves_meta.len() + n_threads - 1) / n_threads;
    thread::scope(|s| {
        let mut hs = Vec::with_capacity(n_threads);
        for slice in leaves_meta.chunks(batch) {
            hs.push(s.spawn(move || slice.iter().map(|m| hash_subleaf(algo, m, &data[m.abs_start..m.abs_end])).collect::<Vec<_>>()));
        }
        let mut all = Vec::with_capacity(leaves_meta.len());
        for h in hs { all.extend(h.join().unwrap()); }
        all
    })
}

pub fn seal_parquet_bytes(data: &[u8], owner_seed: &[u8; 32], algo: HashAlgo) -> Result<(String, SidecarVault, f64), String> {
    let file_size = data.len();
    if file_size < 12 || &data[..4] != b"PAR1" || &data[file_size - 4..] != b"PAR1" {
        return Err("Not a valid Parquet file".into());
    }
    let footer_len = u32::from_le_bytes(data[file_size - 8..file_size - 4].try_into().unwrap()) as usize;
    if footer_len + 12 > file_size { return Err("Corrupt Parquet footer_len".into()); }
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
        let (s, e) = (c.abs_start.max(cur), c.abs_end.min(footer_start));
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
    let leaf_hashes = parallel_hash_leaves(algo, data, &leaves_meta);
    let levels = build_merkle(algo, leaf_hashes.clone());
    let root = levels.last().unwrap()[0];
    let owner_pk = ed25519::pubkey(owner_seed);
    let root_hex = to_hex(&root);
    let root_sig = ed25519::sign(owner_seed, root_sign_msg(algo, file_size, &root_hex).as_bytes());
    let seal_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let text = format_sidecar_str(algo, file_size, &leaves_meta, &leaf_hashes, &root, &owner_pk, &root_sig);
    Ok((text, SidecarVault { file_size, hash_algo: algo, leaves_meta, levels, root, owner_pk, root_sig }, seal_ms))
}

pub fn seal_safetensors_bytes(data: &[u8], owner_seed: &[u8; 32], chunk_sz: usize, algo: HashAlgo) -> Result<(String, SidecarVault, f64), String> {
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
    let leaf_hashes = parallel_hash_leaves(algo, data, &leaves_meta);
    let levels = build_merkle(algo, leaf_hashes.clone());
    let root = levels.last().unwrap()[0];
    let owner_pk = ed25519::pubkey(owner_seed);
    let root_hex = to_hex(&root);
    let root_sig = ed25519::sign(owner_seed, root_sign_msg(algo, file_size, &root_hex).as_bytes());
    let seal_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let text = format_sidecar_str(algo, file_size, &leaves_meta, &leaf_hashes, &root, &owner_pk, &root_sig);
    Ok((text, SidecarVault { file_size, hash_algo: algo, leaves_meta, levels, root, owner_pk, root_sig }, seal_ms))
}

pub fn seal_auto_bytes(data: &[u8], owner_seed: &[u8; 32], algo: HashAlgo) -> Result<(String, SidecarVault, f64), String> {
    if data.len() >= 12 && &data[..4] == b"PAR1" && &data[data.len() - 4..] == b"PAR1" {
        seal_parquet_bytes(data, owner_seed, algo)
    } else {
        seal_safetensors_bytes(data, owner_seed, 1024 * 1024, algo)
    }
}

pub fn seal_to_sidecar(pq_path: &Path, sidecar_path: &Path, owner_seed: &[u8; 32], algo: HashAlgo) -> Result<(), String> {
    let file = File::open(pq_path).map_err(|e| e.to_string())?;
    let mmap = Mmap::from_file(&file).map_err(|e| e.to_string())?;
    let (text, vault, seal_ms) = seal_parquet_bytes(mmap.as_slice(), owner_seed, algo)?;
    fs::write(sidecar_path, text.as_bytes()).map_err(|e| e.to_string())?;
    println!(
        "SEALED SIDECAR ({}): {} ({} B, {:.2}% of {:.2} MB source) | {} 64-KiB leaves in {:.1} ms ({:.2} GB/s) | root={}",
        algo.as_str(), sidecar_path.display(), text.len(), text.len() as f64 / vault.file_size as f64 * 100.0,
        vault.file_size as f64 / 1e6, vault.leaves_meta.len(), seal_ms, (vault.file_size as f64 / 1e9) / (seal_ms / 1000.0), to_hex(&vault.root)
    );
    Ok(())
}

pub fn seal_safetensors_to_sidecar(st_path: &Path, sidecar_path: &Path, owner_seed: &[u8; 32], chunk_sz: usize, algo: HashAlgo) -> Result<(), String> {
    let file = File::open(st_path).map_err(|e| e.to_string())?;
    let mmap = Mmap::from_file(&file).map_err(|e| e.to_string())?;
    let (text, vault, seal_ms) = seal_safetensors_bytes(mmap.as_slice(), owner_seed, chunk_sz, algo)?;
    fs::write(sidecar_path, text.as_bytes()).map_err(|e| e.to_string())?;
    println!(
        "SEALED SAFETENSORS ({}, {} KiB leaves): {} ({} B, {:.4}% of {:.2} GB) | {} leaves in {:.1} ms ({:.2} GB/s) | root={}",
        algo.as_str(), chunk_sz / 1024, sidecar_path.display(), text.len(), text.len() as f64 / vault.file_size as f64 * 100.0,
        vault.file_size as f64 / 1e9, vault.leaves_meta.len(), seal_ms, (vault.file_size as f64 / 1e9) / (seal_ms / 1000.0), to_hex(&vault.root)
    );
    Ok(())
}

pub fn load_and_verify_sidecar_pinned(sidecar_path: &Path, pinned_owner_pk: Option<&[u8; 32]>) -> Result<SidecarVault, String> {
    let text = fs::read_to_string(sidecar_path).map_err(|e| e.to_string())?;
    parse_sidecar_str_pinned(&text, pinned_owner_pk)
}

pub fn parse_sidecar_str_pinned(text: &str, pinned_owner_pk: Option<&[u8; 32]>) -> Result<SidecarVault, String> {
    let (mut file_size, mut root_hex, mut owner_pk_hex, mut root_sig_hex) = (0usize, String::new(), String::new(), String::new());
    let mut hash_algo = HashAlgo::Sha256;
    let (mut leaves_meta, mut leaf_hashes) = (Vec::new(), Vec::new());

    for line in text.lines() {
        if line.trim().is_empty() { continue; }
        if let Some(v) = line.strip_prefix("v=") { if v != "1" && v != "2" { return Err(format!("Unsupported sidecar version {}", v)); } }
        else if let Some(v) = line.strip_prefix("hash=") { hash_algo = HashAlgo::from_str(v)?; }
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

    if leaf_hashes.is_empty() { return Err("Sidecar contains zero leaves".into()); }
    let root: [u8; 32] = from_hex(&root_hex)?.try_into().map_err(|_| "Bad root len")?;
    let owner_pk: [u8; 32] = from_hex(&owner_pk_hex)?.try_into().map_err(|_| "Bad pk len")?;
    let root_sig: [u8; 64] = from_hex(&root_sig_hex)?.try_into().map_err(|_| "Bad sig len")?;

    if let Some(expected_pk) = pinned_owner_pk {
        if &owner_pk != expected_pk {
            return Err("UNTRUSTED_OWNER_PK: Sidecar signer does not match pinned --owner-pk".into());
        }
    }
    if !ed25519::verify(&owner_pk, root_sign_msg(hash_algo, file_size, &root_hex).as_bytes(), &root_sig) {
        return Err("SIDECAR REJECTED: Invalid Ed25519 root signature!".into());
    }
    let levels = build_merkle(hash_algo, leaf_hashes);
    if levels.last().unwrap()[0] != root {
        return Err("SIDECAR REJECTED: Rebuilt Merkle root does not match signed root!".into());
    }
    Ok(SidecarVault { file_size, hash_algo, leaves_meta, levels, root, owner_pk, root_sig })
}

pub fn quick_sidecar_header(path: &Path) -> Result<(usize, String, [u8; 32]), String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let (mut sz, mut root, mut pk) = (0usize, String::new(), String::new());
    for line in text.lines().take(8) {
        if let Some(v) = line.strip_prefix("file_size=") { sz = v.parse().map_err(|_| "bad sz")?; }
        else if let Some(v) = line.strip_prefix("root=") { root = v.to_string(); }
        else if let Some(v) = line.strip_prefix("owner_pk=") { pk = v.to_string(); }
    }
    let pk_arr: [u8; 32] = from_hex(&pk)?.try_into().map_err(|_| "bad pk")?;
    Ok((sz, root, pk_arr))
}
