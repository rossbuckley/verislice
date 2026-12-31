//! Thrift Compact Protocol reader, Parquet footer statistics scrubber, and SafeTensors header parser.

#[derive(Clone, Debug)]
pub struct LeafMeta {
    pub leaf_idx: usize,
    pub rg: i32,
    pub sub_idx: u32,
    pub column: String,
    pub phys_type: i32,
    pub abs_start: usize,
    pub abs_end: usize,
}

pub struct ThriftReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ThriftReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self { Self { buf, pos: 0 } }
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
    pub fn parse_file_metadata(&mut self) -> Result<Vec<LeafMeta>, String> {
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
fn enc_zigzag(n: i64, out: &mut Vec<u8>) { enc_uvarint(((n << 1) ^ (n >> 63)) as u64, out); }
fn enc_field_hdr(last_fid: i16, fid: i16, ft: u8, out: &mut Vec<u8>) {
    let d = fid - last_fid;
    if (1..=15).contains(&d) { out.push(((d as u8) << 4) | ft); } else { out.push(ft); enc_zigzag(fid as i64, out); }
}
fn enc_list_hdr(etype: u8, count: usize, out: &mut Vec<u8>) {
    if count < 15 { out.push(((count as u8) << 4) | etype); } else { out.push((15u8 << 4) | etype); enc_uvarint(count as u64, out); }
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
                } else { r.skip_field(mft)?; }
            }
        } else { r.skip_field(ft)?; }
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

pub fn col_is_allowed(leaf_col: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|a| {
        a == "*"
            || leaf_col == a
            || (leaf_col.len() > a.len() && leaf_col.starts_with(a) && leaf_col.as_bytes()[a.len()] == b'.')
    })
}

pub fn scrub_parquet_footer_leaf(raw_footer_leaf: &[u8], allowed: &[String]) -> Result<(Vec<u8>, usize), String> {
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
                            } else { Ok(cval.to_vec()) }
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

pub fn parse_safetensors_entries(hdr: &str, data_start: usize) -> Result<Vec<(usize, usize, String)>, String> {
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
