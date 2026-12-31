//! Thrift Compact Protocol reader, Parquet footer statistics scrubber, and SafeTensors header parser.

use std::sync::Arc;

pub const FOOTER_LABEL: &str = "__PARQUET_FOOTER__";
pub const MAGIC_LABEL: &str = "__PARQUET_MAGIC__";
pub const ST_HEADER_LABEL: &str = "__SAFETENSORS_HEADER__";

/// Thrift nesting in a real Parquet footer is under 10 levels. The cap keeps hostile input off the stack.
const MAX_THRIFT_DEPTH: u32 = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafMeta {
    /// Row group for column data, or -1 for bytes that belong to no single column.
    pub rg: i32,
    pub sub_idx: u32,
    /// Shared, because one column usually spans many leaves.
    pub column: Arc<str>,
    pub phys_type: i32,
    pub abs_start: usize,
    pub abs_end: usize,
}

impl LeafMeta {
    pub fn is_footer(&self) -> bool {
        self.rg < 0 && &*self.column == FOOTER_LABEL
    }

    /// Whether a token limited to `allowed` columns may see this leaf.
    ///
    /// Bytes that belong to no column fail closed: gaps and page indexes hold per-page min/max values,
    /// Bloom filters and stray dictionary pages for *every* column, so only a `*` token may read them.
    pub fn visible_to(&self, allowed: &[String]) -> bool {
        if self.rg >= 0 {
            col_is_allowed(&self.column, allowed)
        } else {
            matches!(&*self.column, FOOTER_LABEL | MAGIC_LABEL | ST_HEADER_LABEL) || allowed.iter().any(|a| a == "*")
        }
    }
}

pub struct ThriftReader<'a> {
    buf: &'a [u8],
    pos: usize,
    depth: u32,
}

impl<'a> ThriftReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self { Self { buf, pos: 0, depth: 0 } }
    fn read_u8(&mut self) -> Result<u8, String> {
        if self.pos >= self.buf.len() { return Err("EOF in Thrift".into()); }
        let b = self.buf[self.pos]; self.pos += 1; Ok(b)
    }
    fn read_uvarint(&mut self) -> Result<u64, String> {
        let (mut res, mut shift) = (0u64, 0u32);
        loop {
            let b = self.read_u8()?;
            if shift > 63 { return Err("Thrift varint too long".into()); }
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
        if len > self.remaining() { return Err("Thrift overflow".into()); }
        let s = &self.buf[self.pos..self.pos + len]; self.pos += len; Ok(s)
    }
    fn remaining(&self) -> usize { self.buf.len() - self.pos }
    fn advance(&mut self, n: usize) -> Result<(), String> {
        if n > self.remaining() { return Err("EOF in Thrift".into()); }
        self.pos += n; Ok(())
    }
    /// Offsets and sizes: a negative value would wrap to a huge usize.
    fn read_len(&mut self) -> Result<usize, String> {
        usize::try_from(self.read_zigzag()?).map_err(|_| "Negative offset or size in Parquet footer".to_string())
    }
    fn read_list_header(&mut self) -> Result<(usize, u8), String> {
        let hdr = self.read_u8()?;
        let mut size = ((hdr >> 4) & 0x0F) as usize;
        let etype = hdr & 0x0F;
        if size == 15 { size = self.read_uvarint()? as usize; }
        // Every element takes at least one byte, so a larger count is a lie meant to burn CPU or memory.
        if size > self.remaining() { return Err("Thrift list longer than its buffer".into()); }
        Ok((size, etype))
    }
    /// Next `(field id, wire type)` of the current struct, or None at its end.
    fn next_field(&mut self, last: &mut i16) -> Result<Option<(i16, u8)>, String> {
        let b = self.read_u8()?;
        if b == 0 { return Ok(None); }
        let d = (b >> 4) as i16;
        let fid = if d == 0 {
            i16::try_from(self.read_zigzag()?).map_err(|_| "Bad Thrift field id")?
        } else {
            last.checked_add(d).ok_or("Bad Thrift field id")?
        };
        *last = fid;
        Ok(Some((fid, b & 0x0F)))
    }
    fn skip_field(&mut self, ft: u8) -> Result<(), String> {
        if ft == 1 || ft == 2 { Ok(()) } else { self.skip_elem(ft) }
    }
    fn skip_elem(&mut self, ft: u8) -> Result<(), String> {
        if self.depth >= MAX_THRIFT_DEPTH { return Err("Thrift nested too deeply".into()); }
        self.depth += 1;
        let r = self.skip_elem_inner(ft);
        self.depth -= 1;
        r
    }
    fn skip_elem_inner(&mut self, ft: u8) -> Result<(), String> {
        match ft {
            1..=3 => self.advance(1),
            4..=6 => { let _ = self.read_uvarint()?; Ok(()) }
            7 => self.advance(8),
            8 => { let _ = self.read_binary()?; Ok(()) }
            9 | 10 => {
                let (sz, et) = self.read_list_header()?;
                for _ in 0..sz { self.skip_elem(et)?; }
                Ok(())
            }
            11 => {
                let sz = self.read_uvarint()? as usize;
                if sz > self.remaining() { return Err("Thrift map longer than its buffer".into()); }
                if sz > 0 {
                    let kv = self.read_u8()?;
                    for _ in 0..sz { self.skip_elem((kv >> 4) & 0x0F)?; self.skip_elem(kv & 0x0F)?; }
                }
                Ok(())
            }
            12 => {
                let mut last = 0i16;
                while let Some((_, f)) = self.next_field(&mut last)? { self.skip_field(f)?; }
                Ok(())
            }
            13 => self.advance(16),
            other => Err(format!("Bad wire type {}", other)),
        }
    }
    fn parse_column_metadata(&mut self, rg: i32) -> Result<LeafMeta, String> {
        let (mut last, mut phys_type, mut comp_sz, mut data_off) = (0i16, -1i32, 0usize, 0usize);
        let (mut dict_off, mut path_parts) = (None, Vec::new());
        while let Some((fid, ft)) = self.next_field(&mut last)? {
            match (fid, ft) {
                (1, 5) => phys_type = self.read_zigzag()? as i32,
                (3, 9) => {
                    let (n, _) = self.read_list_header()?;
                    for _ in 0..n { path_parts.push(std::str::from_utf8(self.read_binary()?).map_err(|e| e.to_string())?.to_string()); }
                }
                (7, 6) => comp_sz = self.read_len()?,
                (9, 6) => data_off = self.read_len()?,
                (11, 6) => dict_off = Some(self.read_len()?),
                _ => self.skip_field(ft)?,
            }
        }
        let start = match dict_off { Some(d) if d > 0 && d < data_off => d, _ => data_off };
        let end = start.checked_add(comp_sz).ok_or("Column chunk extends past the end of the file")?;
        Ok(LeafMeta { rg, sub_idx: 0, column: path_parts.join(".").into(), phys_type, abs_start: start, abs_end: end })
    }
    fn parse_column_chunk(&mut self, rg: i32) -> Result<Option<LeafMeta>, String> {
        let (mut last, mut out) = (0i16, None);
        while let Some((fid, ft)) = self.next_field(&mut last)? {
            if fid == 3 && ft == 12 { out = Some(self.parse_column_metadata(rg)?); } else { self.skip_field(ft)?; }
        }
        Ok(out)
    }
    fn parse_row_group(&mut self, rg: i32) -> Result<Vec<LeafMeta>, String> {
        let (mut last, mut cols) = (0i16, Vec::new());
        while let Some((fid, ft)) = self.next_field(&mut last)? {
            if fid == 1 && ft == 9 {
                let (n, _) = self.read_list_header()?;
                for _ in 0..n { if let Some(c) = self.parse_column_chunk(rg)? { cols.push(c); } }
            } else { self.skip_field(ft)?; }
        }
        Ok(cols)
    }
    pub fn parse_file_metadata(&mut self) -> Result<Vec<LeafMeta>, String> {
        let (mut last, mut chunks) = (0i16, Vec::new());
        while let Some((fid, ft)) = self.next_field(&mut last)? {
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
fn enc_zigzag(n: i64, out: &mut Vec<u8>) { enc_uvarint(((n << 1) ^ (n >> 63)) as u64, out); }
fn enc_field_hdr(last_fid: i16, fid: i16, ft: u8, out: &mut Vec<u8>) {
    let d = fid as i32 - last_fid as i32;
    if (1..=15).contains(&d) { out.push(((d as u8) << 4) | ft); } else { out.push(ft); enc_zigzag(fid as i64, out); }
}
fn enc_list_hdr(etype: u8, count: usize, out: &mut Vec<u8>) {
    if count < 15 { out.push(((count as u8) << 4) | etype); } else { out.push((15u8 << 4) | etype); enc_uvarint(count as u64, out); }
}

fn extract_col_name_from_chunk(chunk_bytes: &[u8]) -> Result<String, String> {
    let mut r = ThriftReader::new(chunk_bytes);
    let mut last = 0i16;
    while let Some((fid, ft)) = r.next_field(&mut last)? {
        if fid != 3 || ft != 12 { r.skip_field(ft)?; continue; }
        return Ok(r.parse_column_metadata(0)?.column.to_string());
    }
    Ok(String::new())
}

fn filter_struct_fields<F>(buf: &[u8], drop_fids: &[i16], mut transform: F) -> Result<Vec<u8>, String>
where
    F: FnMut(i16, u8, &[u8]) -> Result<Vec<u8>, String>,
{
    let mut r = ThriftReader::new(buf);
    let mut out = Vec::with_capacity(buf.len());
    let (mut last_in, mut last_out) = (0i16, 0i16);
    while let Some((fid, ft)) = r.next_field(&mut last_in)? {
        let v_start = r.pos;
        r.skip_field(ft)?;
        let val_slice = &buf[v_start..r.pos];
        if drop_fids.contains(&fid) { continue; }
        let new_val = transform(fid, ft, val_slice)?;
        enc_field_hdr(last_out, fid, ft, &mut out);
        out.extend_from_slice(&new_val);
        last_out = fid;
    }
    out.push(0);
    Ok(out)
}

pub fn col_is_allowed(leaf_col: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|a| {
        a == "*"
            || leaf_col == a
            || (leaf_col.len() > a.len() && leaf_col.starts_with(a) && leaf_col.as_bytes()[a.len()] == b'.')
    })
}

/// ColumnMetaData fields removed from every column: Bloom filter offset and length.
const INDEX_POINTERS: [i16; 2] = [14, 15];
/// Also removed from forbidden columns: key/value metadata, statistics, size and geospatial statistics.
const COLUMN_SECRETS: [i16; 6] = [8, 12, 14, 15, 16, 17];

/// File-level keys that describe the schema and that readers need. Anything else may summarise forbidden
/// columns (GeoParquet's `geo` holds bounding boxes, for one), so restricted tokens do not get it.
fn is_schema_key(k: &[u8]) -> bool {
    matches!(k, b"ARROW:schema" | b"pandas" | b"huggingface" | b"iceberg.schema" | b"parquet.avro.schema" | b"writer.model.name")
        || k.starts_with(b"org.apache.spark.")
}

fn keep_schema_metadata(list: &[u8]) -> Result<Vec<u8>, String> {
    let mut r = ThriftReader::new(list);
    let (n, et) = r.read_list_header()?;
    let mut kept: Vec<&[u8]> = Vec::new();
    for _ in 0..n {
        let s = r.pos; r.skip_elem(et)?;
        let kv = &list[s..r.pos];
        let (mut k, mut last) = (ThriftReader::new(kv), 0i16);
        while let Some((fid, ft)) = k.next_field(&mut last)? {
            if fid == 1 && ft == 8 {
                if is_schema_key(k.read_binary()?) { kept.push(kv); }
                break;
            }
            k.skip_field(ft)?;
        }
    }
    let mut out = Vec::with_capacity(list.len());
    enc_list_hdr(et, kept.len(), &mut out);
    for kv in kept { out.extend_from_slice(kv); }
    Ok(out)
}

pub fn scrub_parquet_footer_leaf(raw_footer_leaf: &[u8], allowed: &[String]) -> Result<(Vec<u8>, usize), String> {
    if allowed.iter().any(|a| a == "*") {
        return Ok((raw_footer_leaf.to_vec(), 0));
    }
    if raw_footer_leaf.len() < 8 { return Err("Footer leaf too short".into()); }
    let total = raw_footer_leaf.len();
    if &raw_footer_leaf[total - 4..] != b"PAR1" {
        return Err("Footer leaf missing PAR1 trailer".into());
    }
    let old_flen = u32::from_le_bytes(raw_footer_leaf[total - 8..total - 4].try_into().unwrap()) as usize;
    if old_flen + 8 != total { return Err("Footer leaf length mismatch".into()); }
    let fm_slice = &raw_footer_leaf[..old_flen];

    let scrubbed_fm = filter_struct_fields(fm_slice, &[], |fid, ft, val| {
        if fid == 5 && ft == 9 { return keep_schema_metadata(val); }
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
                    let meta_drop: &[i16] = if col_is_allowed(&cname, allowed) { &INDEX_POINTERS } else { &COLUMN_SECRETS };
                    // 4..=7 point into the page index, which restricted tokens never see (LeafMeta::visible_to).
                    let new_cc = filter_struct_fields(cc_b, &[4, 5, 6, 7], |cfid, cft, cval| {
                        if cfid == 3 && cft == 12 {
                            filter_struct_fields(cval, meta_drop, |_, _, v| Ok(v.to_vec()))
                        } else { Ok(cval.to_vec()) }
                    })?;
                    cout.extend_from_slice(&new_cc);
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
    // Pad at the front so the footer still ends where the file does and no offset moves.
    out.resize(excised, 0u8);
    out.extend_from_slice(&scrubbed_fm);
    out.extend_from_slice(&(scrubbed_fm.len() as u32).to_le_bytes());
    out.extend_from_slice(b"PAR1");
    Ok((out, excised))
}

/// Tensor extents as `(abs_start, abs_end, name)`, sorted by position and checked against the file size.
pub fn parse_safetensors_entries(hdr: &[u8], data_start: usize, file_size: usize) -> Result<Vec<(usize, usize, String)>, String> {
    let parsed: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(hdr).map_err(|e| format!("Bad SafeTensors header: {}", e))?;
    let mut out = Vec::with_capacity(parsed.len());
    for (name, v) in parsed {
        if name == "__metadata__" { continue; }
        let bad = || format!("Bad data_offsets for tensor {:?}", name);
        let offs = v.get("data_offsets").and_then(|o| o.as_array()).filter(|a| a.len() == 2).ok_or_else(bad)?;
        let abs = |i: usize| offs[i].as_u64().and_then(|n| usize::try_from(n).ok()).and_then(|n| n.checked_add(data_start));
        let (s, e) = (abs(0).ok_or_else(bad)?, abs(1).ok_or_else(bad)?);
        if s > e || e > file_size { return Err(bad()); }
        out.push((s, e, name));
    }
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(b: &[u8]) -> Result<Vec<LeafMeta>, String> { ThriftReader::new(b).parse_file_metadata() }

    #[test]
    fn hostile_thrift_is_an_error_not_a_crash() {
        assert!(parse(&vec![0x1c; 3_000_000]).is_err()); // unbounded struct nesting
        assert!(parse(&vec![0x19; 3_000_000]).is_err()); // unbounded list nesting
        assert!(parse(&[0x19, 0xf1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).is_err()); // 2^63 elements
        assert!(parse(&[0x18, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).is_err()); // 2^64-byte string
        assert!(parse(&[0x16, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).is_err()); // endless varint
        assert!(parse(&[0x17, 0x00]).is_err()); // truncated double
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..20_000 {
            let buf: Vec<u8> = (0..64).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect();
            let _ = parse(&buf);
            let mut footer = buf.clone();
            footer.extend_from_slice(&64u32.to_le_bytes());
            footer.extend_from_slice(b"PAR1");
            let _ = scrub_parquet_footer_leaf(&footer, &["a".into()]);
        }
    }

    #[test]
    fn column_scope_matches_whole_path_segments() {
        let a = vec!["layers.1".to_string()];
        assert!(col_is_allowed("layers.1", &a) && col_is_allowed("layers.1.weight", &a));
        assert!(!col_is_allowed("layers.10", &a) && !col_is_allowed("layers", &a));
        assert!(!col_is_allowed("x", &[]));
    }

    #[test]
    fn bytes_outside_any_column_need_a_star_token() {
        let leaf = |rg, c: &str| LeafMeta { rg, sub_idx: 0, column: c.into(), phys_type: -1, abs_start: 0, abs_end: 1 };
        let some = vec!["ts".to_string()];
        let star = vec!["*".to_string()];
        for l in ["__PARQUET_PAGE_INDEX__", "__PARQUET_GAP_4__", "__SAFETENSORS_GAP__", "__SAFETENSORS_TAIL__"] {
            assert!(!leaf(-1, l).visible_to(&some), "{l}");
            assert!(leaf(-1, l).visible_to(&star), "{l}");
        }
        assert!(leaf(-1, FOOTER_LABEL).visible_to(&some));
        // A real column that borrows a structural name is still just a column.
        assert!(!leaf(0, FOOTER_LABEL).visible_to(&some) && !leaf(0, FOOTER_LABEL).is_footer());
    }

    #[test]
    fn safetensors_offsets_are_checked() {
        let ok = br#"{"__metadata__":{"a":"b"},"q\"uote":{"dtype":"U8","shape":[2],"data_offsets":[0,2]}}"#;
        assert_eq!(parse_safetensors_entries(ok, 10, 12).unwrap(), vec![(10, 12, "q\"uote".to_string())]);
        assert!(parse_safetensors_entries(ok, 10, 11).is_err());
        assert!(parse_safetensors_entries(br#"{"w":{"data_offsets":[5,1]}}"#, 0, 99).is_err());
        assert!(parse_safetensors_entries(br#"{"w":{"data_offsets":[0,18446744073709551615]}}"#, 9, 99).is_err());
        assert!(parse_safetensors_entries(br#"{"w":{}}"#, 0, 99).is_err());
    }
}
