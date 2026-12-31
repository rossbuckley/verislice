//! Sealing files into signed `.vslice` sidecars, and loading them back.

use std::collections::HashMap;
use std::ffi::c_void;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write as _};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;
use bytes::Bytes;
use crate::crypto::{ed25519, from_hex, hash_subleaf, merkle_root, sha256_bytes, to_hex, HashAlgo, LeafHasher};
use crate::parquet::{parse_safetensors_entries, LeafMeta, ThriftReader, FOOTER_LABEL, MAGIC_LABEL, ST_HEADER_LABEL};
use crate::signer::OwnerSigner;
use crate::token::now_secs;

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
    pub leaf_hashes: Vec<[u8; 32]>,
    pub root: [u8; 32],
    pub owner_pk: [u8; 32],
    pub root_sig: [u8; 64],
    /// `bucket/key` this seal is valid for, if the owner named one.
    pub object: Option<String>,
    /// Which stored version of the object this seal describes, if the bucket keeps versions. Not signed: it
    /// only says where to look, and bytes found in the wrong place do not match the hashes.
    pub version_id: Option<String>,
    pub sealed_at: u64,
    /// True when the owner's signature covers every leaf's label and boundaries (format v3).
    ///
    /// Formats v1 and v2 sign only the hashes. A label there is proven only by hashing the leaf's bytes, so
    /// such leaves must be fetched and checked even when they are about to be redacted. Otherwise a hostile
    /// host could relabel a permitted leaf as forbidden and have it blanked without anyone noticing.
    pub labels_signed: bool,
}

impl SidecarVault {
    pub fn approx_bytes(&self) -> usize {
        // Labels are shared Arcs; charging each leaf for its own over-counts, which is the safe direction.
        let leaves: usize = self.leaves_meta.iter().map(|m| std::mem::size_of::<LeafMeta>() + 32 + m.column.len()).sum();
        std::mem::size_of::<Self>() + leaves
    }

    /// Indices of the leaves overlapping `[req_s, req_e)`.
    pub fn covering(&self, req_s: usize, req_e: usize) -> std::ops::Range<usize> {
        let first = self.leaves_meta.partition_point(|m| m.abs_end <= req_s);
        let last = self.leaves_meta.partition_point(|m| m.abs_start < req_e);
        first..last.max(first)
    }

    pub fn leaf_matches(&self, idx: usize, raw: &[u8]) -> bool {
        let m = &self.leaves_meta[idx];
        raw.len() == m.abs_end - m.abs_start && hash_subleaf(self.hash_algo, m, raw) == self.leaf_hashes[idx]
    }

    fn sign_msg(&self) -> String {
        let root = to_hex(&self.root);
        if !self.labels_signed {
            return match self.hash_algo {
                HashAlgo::Sha256 => format!("verislice.root.v1|{}|{}", self.file_size, root),
                HashAlgo::Blake3 => format!("verislice.root.v2|blake3|{}|{}", self.file_size, root),
            };
        }
        // `object` goes last because it is the only free-form field.
        format!(
            "verislice.root.v3|{}|{}|{}|{}|{}|{}|{}",
            self.hash_algo.as_str(), self.file_size, self.leaves_meta.len(), root,
            to_hex(&meta_digest(&self.leaves_meta)), self.sealed_at, self.object.as_deref().unwrap_or(""),
        )
    }

    pub async fn sign(&mut self, owner: &OwnerSigner) -> Result<(), String> {
        self.owner_pk = owner.public_key();
        self.root_sig = owner.sign(self.sign_msg().as_bytes()).await?;
        Ok(())
    }

    /// Serialise in the current format, v3. Older formats are read but never written.
    pub fn to_text(&self) -> String {
        let mut out = String::with_capacity(self.leaves_meta.len() * 120 + 512);
        let _ = writeln!(out, "v=3\nhash={}\nfile_size={}\nsealed_at={}", self.hash_algo.as_str(), self.file_size, self.sealed_at);
        if let Some(o) = &self.object { let _ = writeln!(out, "object={}", escape(o)); }
        if let Some(v) = &self.version_id { let _ = writeln!(out, "version_id={}", escape(v)); }
        let _ = writeln!(out, "root={}\nowner_pk={}\nroot_sig={}", to_hex(&self.root), to_hex(&self.owner_pk), to_hex(&self.root_sig));
        for (i, (m, h)) in self.leaves_meta.iter().zip(&self.leaf_hashes).enumerate() {
            let _ = writeln!(out, "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", i, m.rg, m.sub_idx, m.phys_type, escape(&m.column), m.abs_start, m.abs_end, to_hex(h));
        }
        out
    }
}

/// Digest of everything about the leaves except their bytes. Lengths are explicit, so no two layouts collide.
fn meta_digest(leaves: &[LeafMeta]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(leaves.len() * 48 + 32);
    buf.extend_from_slice(b"verislice.meta.v3\0");
    for m in leaves {
        buf.extend_from_slice(&m.rg.to_le_bytes());
        buf.extend_from_slice(&m.sub_idx.to_le_bytes());
        buf.extend_from_slice(&m.phys_type.to_le_bytes());
        buf.extend_from_slice(&(m.abs_start as u64).to_le_bytes());
        buf.extend_from_slice(&(m.abs_end as u64).to_le_bytes());
        buf.extend_from_slice(&(m.column.len() as u64).to_le_bytes());
        buf.extend_from_slice(m.column.as_bytes());
    }
    sha256_bytes(&buf)
}

/// Column names come from the data file, so a tab or newline in one must not be able to forge sidecar rows.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '%' || c.is_ascii_control() { let _ = write!(out, "%{:02X}", c as u32); } else { out.push(c); }
    }
    out
}

fn unescape(s: &str) -> Result<String, String> {
    let mut parts = s.split('%');
    let mut out = parts.next().unwrap_or("").to_string();
    for p in parts {
        let code = p.get(..2).and_then(|h| u8::from_str_radix(h, 16).ok()).filter(u8::is_ascii).ok_or("Bad escape in sidecar")?;
        out.push(code as char);
        out.push_str(&p[2..]);
    }
    Ok(out)
}

fn push_subchunked(leaves: &mut Vec<LeafMeta>, rg: i32, col: &str, ptype: i32, start: usize, end: usize, chunk_sz: usize) {
    let column: Arc<str> = col.into();
    let (mut pos, mut sub_idx) = (start, 0u32);
    while pos < end {
        let next = pos.saturating_add(chunk_sz).min(end);
        leaves.push(LeafMeta { rg, sub_idx, column: Arc::clone(&column), phys_type: ptype, abs_start: pos, abs_end: next });
        pos = next;
        sub_idx += 1;
    }
}

fn parallel_hash_leaves(algo: HashAlgo, data: &[u8], leaves_meta: &[LeafMeta]) -> Vec<[u8; 32]> {
    let n_threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(leaves_meta.len().max(1));
    let batch = leaves_meta.len().div_ceil(n_threads).max(1);
    thread::scope(|s| {
        let hs: Vec<_> = leaves_meta
            .chunks(batch)
            .map(|slice| s.spawn(move || slice.iter().map(|m| hash_subleaf(algo, m, &data[m.abs_start..m.abs_end])).collect::<Vec<_>>()))
            .collect();
        hs.into_iter().flat_map(|h| h.join().expect("hash worker")).collect()
    })
}

/// What has to be known about a file before it can be cut into leaves.
#[derive(Debug, PartialEq, Eq)]
pub enum Shape {
    /// Needs the bytes from this offset to the end of the file.
    Parquet { footer_start: usize },
    /// Needs the first this many bytes.
    SafeTensors { header_end: usize },
}

impl Shape {
    /// Decide from the first and last bytes, at least 12 of each unless the file is shorter.
    pub fn detect(size: usize, head: &[u8], tail: &[u8]) -> Result<Self, String> {
        if size >= 12 && head.starts_with(b"PAR1") && tail.len() >= 8 && tail.ends_with(b"PAR1") {
            let len = u32::from_le_bytes(tail[tail.len() - 8..tail.len() - 4].try_into().unwrap()) as usize;
            if len + 12 > size { return Err("Corrupt Parquet footer length".into()); }
            return Ok(Self::Parquet { footer_start: size - 8 - len });
        }
        let not_ours = "Not a Parquet or SafeTensors file";
        if size < 10 { return Err(not_ours.into()); }
        let header_len = u64::from_le_bytes(head.get(..8).ok_or(not_ours)?.try_into().unwrap());
        let header_end = usize::try_from(header_len).ok().and_then(|n| n.checked_add(8)).filter(|&n| n <= size).ok_or(not_ours)?;
        Ok(Self::SafeTensors { header_end })
    }

    /// Cut the file into leaves. `meta` is the part of the file that this shape asks for.
    pub fn leaves(&self, size: usize, meta: &[u8], st_chunk: usize) -> Result<Vec<LeafMeta>, String> {
        match *self {
            Self::Parquet { footer_start } => parquet_leaves(size, footer_start, meta),
            Self::SafeTensors { header_end } => safetensors_leaves(size, header_end, meta, st_chunk),
        }
    }

    pub fn meta_range(&self, size: usize) -> std::ops::Range<usize> {
        match *self {
            Self::Parquet { footer_start } => footer_start..size,
            Self::SafeTensors { header_end } => 0..header_end,
        }
    }
}

fn parquet_leaves(file_size: usize, footer_start: usize, footer: &[u8]) -> Result<Vec<LeafMeta>, String> {
    let mut chunks = ThriftReader::new(&footer[..footer.len() - 8]).parse_file_metadata()?;
    chunks.sort_by_key(|c| (c.abs_start, c.abs_end));

    let mut leaves = Vec::new();
    push_subchunked(&mut leaves, -1, MAGIC_LABEL, -1, 0, 4, SUB_CHUNK_SIZE);
    let mut cur = 4usize;
    for c in chunks {
        if c.abs_end == c.abs_start { continue; }
        // Overlapping chunks would file one column's bytes under another column's name.
        if c.abs_start < cur || c.abs_end > footer_start {
            return Err(format!("Column chunk rg{}:{} overlaps another chunk or the footer", c.rg, c.column));
        }
        push_subchunked(&mut leaves, -1, &format!("__PARQUET_GAP_{}__", cur), -1, cur, c.abs_start, SUB_CHUNK_SIZE);
        push_subchunked(&mut leaves, c.rg, &c.column, c.phys_type, c.abs_start, c.abs_end, SUB_CHUNK_SIZE);
        cur = c.abs_end;
    }
    push_subchunked(&mut leaves, -1, "__PARQUET_PAGE_INDEX__", -1, cur, footer_start, SUB_CHUNK_SIZE);
    push_subchunked(&mut leaves, -1, FOOTER_LABEL, -1, footer_start, file_size, usize::MAX);
    Ok(leaves)
}

fn safetensors_leaves(file_size: usize, data_start: usize, header: &[u8], chunk_sz: usize) -> Result<Vec<LeafMeta>, String> {
    let mut leaves = Vec::new();
    push_subchunked(&mut leaves, -1, ST_HEADER_LABEL, -1, 0, data_start, usize::MAX);
    let mut cur = data_start;
    for (s, e, name) in parse_safetensors_entries(&header[8..], data_start, file_size)? {
        if s == e { continue; }
        if s < cur { return Err(format!("Tensor {:?} overlaps another tensor", name)); }
        push_subchunked(&mut leaves, -1, "__SAFETENSORS_GAP__", -1, cur, s, chunk_sz);
        push_subchunked(&mut leaves, 0, &name, 0, s, e, chunk_sz);
        cur = e;
    }
    push_subchunked(&mut leaves, -1, "__SAFETENSORS_TAIL__", -1, cur, file_size, chunk_sz);
    Ok(leaves)
}

/// Everything about a new seal but the signature. `object` binds it to one `bucket/key`.
pub fn assemble(file_size: usize, algo: HashAlgo, leaves_meta: Vec<LeafMeta>, leaf_hashes: Vec<[u8; 32]>, object: Option<String>) -> Result<SidecarVault, String> {
    Ok(SidecarVault {
        file_size,
        hash_algo: algo,
        root: merkle_root(algo, &leaf_hashes).ok_or("Nothing to seal")?,
        leaves_meta,
        leaf_hashes,
        owner_pk: [0; 32],
        root_sig: [0; 64],
        object,
        version_id: None,
        sealed_at: now_secs(),
        labels_signed: true,
    })
}

/// Hash Parquet or SafeTensors bytes that are at hand as a whole.
pub fn hash_bytes(data: &[u8], st_chunk: usize, algo: HashAlgo, object: Option<String>) -> Result<SidecarVault, String> {
    let shape = Shape::detect(data.len(), data, data)?;
    let leaves = shape.leaves(data.len(), &data[shape.meta_range(data.len())], st_chunk)?;
    let hashes = parallel_hash_leaves(algo, data, &leaves);
    assemble(data.len(), algo, leaves, hashes, object)
}

#[cfg(test)]
pub fn seal_bytes(data: &[u8], owner_seed: &[u8; 32], st_chunk: usize, algo: HashAlgo, object: Option<String>) -> Result<SidecarVault, String> {
    let mut v = hash_bytes(data, st_chunk, algo, object)?;
    v.owner_pk = ed25519::pubkey(owner_seed);
    v.root_sig = ed25519::sign(owner_seed, v.sign_msg().as_bytes());
    Ok(v)
}

/// Hashes the leaves of a file whose bytes arrive in order, in pieces of any size.
pub struct LeafStream {
    algo: HashAlgo,
    pub leaves: Vec<LeafMeta>,
    pub hashes: Vec<[u8; 32]>,
    current: Option<LeafHasher>,
    pos: usize,
}

impl LeafStream {
    pub fn new(algo: HashAlgo, leaves: Vec<LeafMeta>) -> Self {
        Self { algo, hashes: Vec::with_capacity(leaves.len()), leaves, current: None, pos: 0 }
    }

    pub fn feed(&mut self, mut data: &[u8]) {
        while let (false, Some(m)) = (data.is_empty(), self.leaves.get(self.hashes.len())) {
            let h = self.current.get_or_insert_with(|| LeafHasher::new(self.algo, m));
            let (now, later) = data.split_at(data.len().min(m.abs_end - self.pos));
            h.update(now);
            self.pos += now.len();
            data = later;
            if self.pos == m.abs_end { self.hashes.push(self.current.take().expect("set above").finish()); }
        }
    }
}

/// Write through a temporary file, so readers and crashes only ever see a complete sidecar.
pub fn write_atomic(dst: &Path, text: &[u8]) -> Result<(), String> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let name = dst.file_name().and_then(|n| n.to_str()).ok_or("Bad output path")?;
    let tmp = dst.with_file_name(format!(".{}.{}.{}.tmp", name, std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let run = || -> io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(text)?;
        f.sync_all()?;
        fs::rename(&tmp, dst)
    };
    run().map_err(|e| { let _ = fs::remove_file(&tmp); format!("write {}: {}", dst.display(), e) })
}

pub async fn seal_file(src: &Path, sidecar_path: &Path, owner: &OwnerSigner, st_chunk: usize, algo: HashAlgo, object: Option<String>) -> Result<(), String> {
    let file = File::open(src).map_err(|e| format!("open {}: {}", src.display(), e))?;
    let mmap = Mmap::from_file(&file).map_err(|e| format!("map {}: {}", src.display(), e))?;
    let t0 = Instant::now();
    let mut vault = hash_bytes(mmap.as_slice(), st_chunk, algo, object)?;
    let secs = t0.elapsed().as_secs_f64();
    vault.sign(owner).await?;
    let text = vault.to_text();
    write_atomic(sidecar_path, text.as_bytes())?;
    println!(
        "SEALED ({}): {} ({} B, {:.3}% of {:.2} MB source) | {} leaves in {:.1} ms ({:.2} GB/s) | object={} | root={}",
        algo.as_str(), sidecar_path.display(), text.len(), text.len() as f64 / vault.file_size as f64 * 100.0,
        vault.file_size as f64 / 1e6, vault.leaves_meta.len(), secs * 1000.0, vault.file_size as f64 / 1e9 / secs,
        vault.object.as_deref().unwrap_or("(unbound)"), to_hex(&vault.root)
    );
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SidecarError {
    NotFound,
    /// Storage could not be reached. Says nothing about integrity.
    Unavailable(String),
    UntrustedOwner,
    /// Validly signed, but for a different object.
    WrongObject,
    Rejected(String),
}

impl From<&str> for SidecarError { fn from(s: &str) -> Self { Self::Rejected(s.into()) } }
impl From<String> for SidecarError { fn from(s: String) -> Self { Self::Rejected(s) } }

impl std::fmt::Display for SidecarError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("sidecar not found"),
            Self::Unavailable(e) => write!(f, "sidecar unavailable: {}", e),
            Self::UntrustedOwner => f.write_str("sidecar is not signed by a trusted owner key"),
            Self::WrongObject => f.write_str("sidecar was sealed for a different object"),
            Self::Rejected(e) => write!(f, "sidecar rejected: {}", e),
        }
    }
}

/// Contents and a change marker of a local sidecar, or None if it still carries the marker `seen`.
#[allow(clippy::type_complexity)]
pub fn read_sidecar(path: &Path, seen: Option<&str>) -> Result<Option<(Bytes, Option<String>)>, SidecarError> {
    use std::os::unix::fs::MetadataExt;
    let run = || -> io::Result<_> {
        let mut f = File::open(path)?;
        let m = f.metadata()?;
        // Sidecars are replaced by renaming, so a new one also has a new inode.
        let mark = format!("{}-{}-{}.{}", m.ino(), m.len(), m.mtime(), m.mtime_nsec());
        if seen == Some(mark.as_str()) { return Ok(None); }
        let mut raw = Vec::with_capacity(m.len() as usize);
        f.read_to_end(&mut raw)?;
        Ok(Some((raw.into(), Some(mark))))
    };
    run().map_err(|e| if e.kind() == io::ErrorKind::NotFound { SidecarError::NotFound } else { SidecarError::Unavailable(e.to_string()) })
}

pub fn load_sidecar(path: &Path, owners: &[[u8; 32]]) -> Result<SidecarVault, SidecarError> {
    match fs::read_to_string(path) {
        Ok(text) => parse_sidecar(&text, owners),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(SidecarError::NotFound),
        Err(e) => Err(SidecarError::Unavailable(e.to_string())),
    }
}

fn arr<const N: usize>(hex: Option<&str>, what: &str) -> Result<[u8; N], String> {
    from_hex(hex.ok_or_else(|| format!("missing {}", what))?)?.try_into().map_err(|_| format!("bad {} length", what))
}

fn num<T: std::str::FromStr>(s: Option<&str>, what: &str) -> Result<T, String> {
    s.and_then(|v| v.parse().ok()).ok_or_else(|| format!("bad or missing {}", what))
}

/// Parse a sidecar and accept it only if a key in `owners` signed exactly this layout.
pub fn parse_sidecar(text: &str, owners: &[[u8; 32]]) -> Result<SidecarVault, SidecarError> {
    let mut hdr: HashMap<&str, &str> = HashMap::new();
    let mut leaves_meta: Vec<LeafMeta> = Vec::new();
    let mut leaf_hashes: Vec<[u8; 32]> = Vec::new();

    for line in text.lines().filter(|l| !l.is_empty()) {
        if !line.contains('\t') {
            let (k, v) = line.split_once('=').ok_or("corrupt header line")?;
            if !leaves_meta.is_empty() || hdr.insert(k, v).is_some() { return Err("misplaced or repeated header line".into()); }
            continue;
        }
        let p: Vec<&str> = line.split('\t').collect();
        if p.len() != 8 { return Err("corrupt leaf row".into()); }
        let escaped = hdr.get("v") == Some(&"3");
        let label = if escaped { unescape(p[4])? } else { p[4].to_string() };
        let column = match leaves_meta.last() {
            Some(prev) if *prev.column == *label => Arc::clone(&prev.column),
            _ => label.into(),
        };
        let m = LeafMeta {
            rg: num(Some(p[1]), "rg")?, sub_idx: num(Some(p[2]), "sub_idx")?, phys_type: num(Some(p[3]), "phys_type")?,
            column, abs_start: num(Some(p[5]), "abs_start")?, abs_end: num(Some(p[6]), "abs_end")?,
        };
        // Leaves must tile the file in order. Every lookup downstream relies on it.
        let expect = leaves_meta.last().map_or(0, |l| l.abs_end);
        if num::<usize>(Some(p[0]), "leaf_idx")? != leaves_meta.len() || m.abs_start != expect || m.abs_end <= m.abs_start {
            return Err("leaves do not tile the file".into());
        }
        leaves_meta.push(m);
        leaf_hashes.push(arr(Some(p[7]), "leaf hash")?);
    }

    let get = |k: &str| hdr.get(k).copied();
    let labels_signed = match get("v") {
        Some("1") | Some("2") => false,
        Some("3") => true,
        other => return Err(format!("unsupported version {:?}", other).into()),
    };
    let hash_algo = HashAlgo::parse(get("hash").unwrap_or("sha256"))?;
    let root = arr(get("root"), "root")?;
    let vault = SidecarVault {
        file_size: num(get("file_size"), "file_size")?,
        hash_algo,
        root,
        owner_pk: arr(get("owner_pk"), "owner_pk")?,
        root_sig: arr(get("root_sig"), "root_sig")?,
        object: if labels_signed { get("object").map(unescape).transpose()? } else { None },
        version_id: if labels_signed { get("version_id").map(unescape).transpose()? } else { None },
        sealed_at: if labels_signed { num(get("sealed_at"), "sealed_at")? } else { 0 },
        labels_signed,
        leaves_meta,
        leaf_hashes,
    };
    if !owners.contains(&vault.owner_pk) { return Err(SidecarError::UntrustedOwner); }
    if vault.leaves_meta.last().map(|l| l.abs_end) != Some(vault.file_size) { return Err("leaves do not cover the whole file".into()); }
    if !ed25519::verify(&vault.owner_pk, vault.sign_msg().as_bytes(), &vault.root_sig) { return Err("invalid owner signature".into()); }
    if merkle_root(hash_algo, &vault.leaf_hashes) != Some(root) { return Err("leaf hashes do not match the signed root".into()); }
    Ok(vault)
}

/// Size, root and owner key from the top of a sidecar, without reading its (possibly huge) leaf table.
pub fn quick_sidecar_header(path: &Path) -> Result<(usize, String, [u8; 32]), String> {
    let mut head = Vec::with_capacity(8192);
    File::open(path).and_then(|f| f.take(8192).read_to_end(&mut head)).map_err(|e| e.to_string())?;
    let head = String::from_utf8_lossy(&head);
    let hdr: HashMap<&str, &str> = head.lines().take_while(|l| !l.contains('\t')).filter_map(|l| l.split_once('=')).collect();
    let root: [u8; 32] = arr(hdr.get("root").copied(), "root")?;
    Ok((num(hdr.get("file_size").copied(), "file_size")?, to_hex(&root), arr(hdr.get("owner_pk").copied(), "owner_pk")?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [3; 32];

    fn tensors() -> Vec<u8> {
        let hdr = br#"{"a\tb":{"data_offsets":[0,100]},"c":{"data_offsets":[120,200]}}"#;
        let mut f = (hdr.len() as u64).to_le_bytes().to_vec();
        f.extend_from_slice(hdr);
        f.extend((0..210).map(|i| i as u8));
        f
    }
    fn sealed(object: Option<&str>) -> SidecarVault {
        seal_bytes(&tensors(), &SEED, 64, HashAlgo::Sha256, object.map(String::from)).unwrap()
    }
    fn pk() -> [[u8; 32]; 1] { [ed25519::pubkey(&SEED)] }

    #[test]
    fn round_trips_and_verifies_bytes() {
        let v = sealed(Some("b/k 100%"));
        let p = parse_sidecar(&v.to_text(), &pk()).unwrap();
        assert_eq!((&p.leaves_meta, &p.leaf_hashes, &p.object), (&v.leaves_meta, &v.leaf_hashes, &v.object));
        let data = tensors();
        for (i, m) in p.leaves_meta.iter().enumerate() {
            assert!(p.leaf_matches(i, &data[m.abs_start..m.abs_end]));
            let mut bad = data[m.abs_start..m.abs_end].to_vec();
            bad[0] ^= 1;
            assert!(!p.leaf_matches(i, &bad));
        }
    }

    #[test]
    fn any_edit_breaks_the_signature() {
        let text = sealed(Some("b/k")).to_text();
        for (from, to) in [("\tc\t", "\td\t"), ("object=b/k", "object=b/j"), ("sealed_at=", "sealed_at=1"), ("\t0\t1\t0\t", "\t0\t2\t0\t"), ("v=3", "v=1")] {
            assert!(text.contains(from), "{from:?}");
            assert!(matches!(parse_sidecar(&text.replacen(from, to, 1), &pk()), Err(SidecarError::Rejected(_))), "{from:?}");
        }
        assert_eq!(parse_sidecar(&text, &[[9; 32]]).err(), Some(SidecarError::UntrustedOwner));
        let cut = text.trim_end().rsplit_once('\n').unwrap().0;
        assert!(parse_sidecar(cut, &pk()).is_err());
    }

    #[test]
    fn v1_sidecars_still_load_but_labels_are_not_trusted() {
        let v = parse_sidecar(include_str!("../demos/berkeley.vslice"), &[crate::demo_owner_pk()]).unwrap();
        assert_eq!((v.file_size, v.labels_signed, v.object.is_none()), (22_228_467, false, true));
    }

    #[test]
    fn streamed_hashes_match_whatever_the_piece_size() {
        let data = tensors();
        for algo in [HashAlgo::Sha256, HashAlgo::Blake3] {
            let v = hash_bytes(&data, 64, algo, None).unwrap();
            for n in [1, 7, 64, 100, 1000] {
                let mut s = LeafStream::new(algo, v.leaves_meta.clone());
                data.chunks(n).for_each(|c| s.feed(c));
                assert_eq!(s.hashes, v.leaf_hashes, "{n}");
            }
        }
    }

    #[test]
    fn version_ids_are_a_hint_outside_the_signature() {
        let mut v = sealed(Some("b/k"));
        v.version_id = Some("a\tb%/=".into());
        let p = parse_sidecar(&v.to_text(), &pk()).unwrap();
        assert_eq!(p.version_id, v.version_id);
    }

    #[test]
    fn covering_ranges() {
        let v = sealed(None);
        assert_eq!(v.covering(0, v.file_size), 0..v.leaves_meta.len());
        let m = &v.leaves_meta[2];
        assert_eq!(v.covering(m.abs_start, m.abs_end), 2..3);
        assert_eq!(v.covering(m.abs_end - 1, m.abs_end + 1), 2..4);
    }

    #[test]
    fn overlapping_tensors_are_refused() {
        let hdr = br#"{"public":{"data_offsets":[0,60]},"secret":{"data_offsets":[50,100]}}"#;
        let mut f = (hdr.len() as u64).to_le_bytes().to_vec();
        f.extend_from_slice(hdr);
        f.extend([0u8; 100]);
        assert!(seal_bytes(&f, &SEED, 64, HashAlgo::Blake3, None).is_err());
    }
}
