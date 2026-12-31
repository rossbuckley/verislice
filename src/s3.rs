//! The parts of the S3 HTTP protocol the gateway speaks: keys, ranges, uploads and ListObjectsV2.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;
use bytes::{Buf, Bytes, BytesMut};
use crate::crypto::{from_hex, to_hex};
use crate::sidecar::quick_sidecar_header;
use crate::sigv4::uri_encode;
use crate::token::Token;

pub fn percent_decode_bytes(raw: &str) -> Vec<u8> {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

pub fn percent_decode(raw: &str) -> String {
    String::from_utf8_lossy(&percent_decode_bytes(raw)).into_owned()
}

pub fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').filter_map(|kv| kv.split_once('=')).find(|(k, _)| *k == key).map(|(_, v)| percent_decode(&v.replace('+', " ")))
}

/// Decode a request path into an object key, or None if it is not a plain `segment/segment/...` path.
///
/// Scope checks, local files and upstream URLs all use the returned string, so there is only one reading of
/// a key. Dot segments are refused because URL parsers and filesystems would resolve them *after* the scope
/// check, turning `pub/../secret/x` into a way out of `prefix:pub/`.
pub fn object_key(path: &str) -> Option<String> {
    let key = String::from_utf8(percent_decode_bytes(path.strip_prefix('/').unwrap_or(path))).ok()?;
    let ok = key.len() <= 1024 && key.split('/').all(|s| !matches!(s, "" | "." | "..")) && !key.contains(|c: char| c.is_control() || c == '\\');
    ok.then_some(key)
}

/// Path part of the upstream URL for a key that came out of [`object_key`].
pub fn encode_key(key: &str) -> String {
    uri_encode(key.as_bytes(), true)
}

/// Upstream URL of an object.
pub fn encode_url(base: &str, key: &str) -> String {
    format!("{}/{}", base, encode_key(key))
}

#[derive(Debug, PartialEq, Eq)]
pub enum ByteRange {
    /// No usable Range header. RFC 9110 says to ignore malformed and unsupported ones and send everything.
    Full,
    Part(usize, usize),
    Unsatisfiable,
}

pub fn parse_range(header: Option<&str>, size: usize) -> ByteRange {
    let Some((a, b)) = header.and_then(|h| h.strip_prefix("bytes=")).and_then(|r| r.trim().split_once('-')) else { return ByteRange::Full };
    if a.is_empty() {
        return match b.parse::<usize>() {
            Ok(0) => ByteRange::Unsatisfiable,
            Ok(n) => ByteRange::Part(size.saturating_sub(n), size),
            Err(_) => ByteRange::Full,
        };
    }
    let Ok(start) = a.parse::<usize>() else { return ByteRange::Full };
    let end = if b.is_empty() {
        size
    } else {
        match b.parse::<usize>() {
            Ok(e) if e >= start => e.saturating_add(1).min(size),
            _ => return ByteRange::Full,
        }
    };
    if start >= size { ByteRange::Unsatisfiable } else { ByteRange::Part(start, end) }
}

/// Undo the `aws-chunked` framing that AWS SDKs put around uploads (`size[;ext]\r\n data \r\n ... 0\r\n trailers`).
/// Sealing the framed bytes would sign a corrupt object.
pub fn decode_aws_chunked(mut body: Bytes, decoded_len: Option<usize>) -> Result<Bytes, &'static str> {
    let mut out = BytesMut::with_capacity(decoded_len.unwrap_or(0).min(body.len()));
    loop {
        let eol = body.windows(2).take(8192).position(|w| w == b"\r\n").ok_or("chunk header not terminated")?;
        let head = std::str::from_utf8(&body[..eol]).map_err(|_| "bad chunk header")?;
        let n = usize::from_str_radix(head.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "bad chunk size")?;
        body.advance(eol + 2);
        if n == 0 { break; }
        if body.len() < 2 || n > body.len() - 2 || &body[n..n + 2] != b"\r\n" { return Err("truncated chunk"); }
        out.extend_from_slice(&body[..n]);
        body.advance(n + 2);
    }
    if decoded_len.is_some_and(|n| n != out.len()) { return Err("decoded length mismatch"); }
    Ok(out.freeze())
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c if c.is_control() => out.push_str(&format!("&#{};", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn error_xml(code: &str, message: &str) -> String {
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{}</Code><Message>{}</Message></Error>", xml_escape(code), xml_escape(message))
}

/// Call `on_end` for every element as it closes, with the local names from the root down to it and its text.
pub fn walk_xml(xml: &str, mut on_end: impl FnMut(&[&[u8]], String)) -> Result<(), String> {
    use quick_xml::events::Event;
    let mut r = quick_xml::Reader::from_str(xml);
    let (mut path, mut text): (Vec<Vec<u8>>, String) = Default::default();
    loop {
        match r.read_event().map_err(|e| e.to_string())? {
            Event::Start(e) => {
                path.push(e.local_name().as_ref().to_vec());
                if path.len() > 16 { return Err("XML nested too deeply".into()); }
                text.clear();
            }
            Event::Text(t) => text.push_str(&t.decode().map_err(|e| e.to_string())?),
            Event::CData(t) => text.push_str(&String::from_utf8_lossy(&t)),
            Event::GeneralRef(g) => {
                if let Some(c) = g.resolve_char_ref().map_err(|e| e.to_string())? {
                    text.push(c);
                } else {
                    let name = g.decode().map_err(|e| e.to_string())?;
                    text.push_str(quick_xml::escape::resolve_predefined_entity(&name).ok_or("unknown XML entity")?);
                }
            }
            Event::End(_) => {
                let names: Vec<&[u8]> = path.iter().map(Vec::as_slice).collect();
                on_end(&names, std::mem::take(&mut text));
                path.pop();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if path.is_empty() { Ok(()) } else { Err("XML is truncated".into()) }
}

/// Text of the first `<root><name>` element.
pub fn xml_field(xml: &str, name: &str) -> Option<String> {
    let mut found = None;
    walk_xml(xml, |path, val| if path.len() == 2 && path[1] == name.as_bytes() && found.is_none() { found = Some(val) }).ok()?;
    found
}

/// One part of a multipart upload.
///
/// The gateway keeps no state between the requests of an upload, which may reach different replicas. Instead
/// the ETag it returns for a part carries what it needs to know, and S3 clients send all ETags back at the end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub number: u32,
    pub sha256: [u8; 32],
    pub size: usize,
    /// What storage called the part.
    pub upstream_etag: String,
}

impl Part {
    pub fn etag(&self) -> String {
        format!("{}-{}-{}", to_hex(&self.sha256), self.size, self.upstream_etag)
    }

    fn from_etag(number: u32, etag: &str) -> Option<Self> {
        let mut f = etag.trim().trim_matches('"').splitn(3, '-');
        let sha256 = from_hex(f.next()?).ok()?.try_into().ok()?;
        let size = f.next()?.parse().ok()?;
        let upstream_etag = f.next().filter(|e| usable_etag(e))?.to_string();
        Some(Self { number, sha256, size, upstream_etag })
    }
}

/// Whether an ETag from storage can be embedded in ours.
pub fn usable_etag(e: &str) -> bool {
    !e.is_empty() && e.len() <= 256 && e.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_=+/.:".contains(&b))
}

/// Parse a CompleteMultipartUpload body. The error is an S3 error code.
pub fn parse_complete(xml: &str) -> Result<Vec<Part>, &'static str> {
    let (mut parts, mut number, mut etag) = (Vec::new(), None, String::new());
    walk_xml(xml, |path, val| match path {
        [_, b"Part", b"PartNumber"] => number = val.trim().parse::<u32>().ok(),
        [_, b"Part", b"ETag"] => etag = val,
        [_, b"Part"] => parts.push(number.take().map(|n| (n, std::mem::take(&mut etag)))),
        _ => {}
    })
    .map_err(|_| "MalformedXML")?;
    let parts: Vec<(u32, String)> = parts.into_iter().collect::<Option<_>>().ok_or("MalformedXML")?;
    if parts.is_empty() || parts.len() > 10_000 { return Err("MalformedXML"); }
    if !parts.is_sorted_by(|a, b| a.0 < b.0) { return Err("InvalidPartOrder"); }
    parts.into_iter().map(|(n, e)| Part::from_etag(n, &e)).collect::<Option<_>>().ok_or("InvalidPart")
}

/// The body to complete the upload with at the storage end.
pub fn render_complete(parts: &[Part]) -> String {
    let mut x = String::from("<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">");
    for p in parts { x.push_str(&format!("<Part><PartNumber>{}</PartNumber><ETag>&quot;{}&quot;</ETag></Part>", p.number, xml_escape(&p.upstream_etag))); }
    x + "</CompleteMultipartUpload>"
}

/// `<root><Bucket/><Key/>...` as S3 answers when an upload is created or completed.
pub fn upload_xml(root: &str, key: &str, extra: &[(&str, &str)]) -> String {
    let (bucket, name) = key.split_once('/').unwrap_or((key, ""));
    let mut x = format!("<{} xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>{}</Bucket><Key>{}</Key>", root, xml_escape(bucket), xml_escape(name));
    for (k, v) in extra { x.push_str(&format!("<{}>{}</{}>", k, xml_escape(v), k)); }
    x + &format!("</{}>", root)
}

#[derive(Default)]
struct Entry {
    key: String,
    size: String,
    modified: String,
    etag: Option<String>,
    class: String,
}

/// A ListObjectsV2 result. Always re-serialised from parsed fields, never patched as text.
#[derive(Default)]
struct Listing {
    entries: Vec<Entry>,
    prefixes: Vec<String>,
    next: Option<String>,
}

pub struct ListParams {
    pub bucket: String,
    pub prefix: String,
    delimiter: Option<String>,
    start_after: Option<String>,
    continuation: Option<String>,
    max_keys: usize,
    url_encoding: bool,
}

impl ListParams {
    /// None if the bucket or prefix is not something a real key could start with.
    pub fn parse(path: &str, query: &str) -> Option<Self> {
        let bucket = object_key(path.trim_end_matches('/')).filter(|b| !b.contains('/'))?;
        let prefix = query_param(query, "prefix").unwrap_or_default();
        let dir = prefix.rsplit_once('/').map(|(d, _)| d);
        if dir.is_some_and(|d| object_key(&uri_encode(d.as_bytes(), true)).is_none()) { return None; }
        Some(Self {
            bucket,
            prefix,
            delimiter: query_param(query, "delimiter").filter(|d| !d.is_empty()),
            start_after: query_param(query, "start-after"),
            continuation: query_param(query, "continuation-token"),
            max_keys: query_param(query, "max-keys").and_then(|v| v.parse().ok()).unwrap_or(1000).min(1000),
            url_encoding: query_param(query, "encoding-type").as_deref() == Some("url"),
        })
    }

    pub fn scope_prefix(&self) -> String {
        format!("{}/{}", self.bucket, self.prefix)
    }

    /// Query string for the upstream listing: only parameters the gateway understands, freshly encoded.
    pub fn upstream_query(&self) -> String {
        let mut q = format!("encoding-type=url&list-type=2&max-keys={}", self.max_keys);
        for (k, v) in [("prefix", Some(&self.prefix)), ("delimiter", self.delimiter.as_ref()), ("start-after", self.start_after.as_ref()), ("continuation-token", self.continuation.as_ref())] {
            if let Some(v) = v { q.push_str(&format!("&{}={}", k, uri_encode(v.as_bytes(), false))); }
        }
        q
    }

    fn render(&self, l: &Listing) -> String {
        let name = |s: &str| if self.url_encoding { uri_encode(s.as_bytes(), true) } else { xml_escape(s) };
        let mut x = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>{}</MaxKeys><IsTruncated>{}</IsTruncated>",
            xml_escape(&self.bucket), name(&self.prefix), l.entries.len() + l.prefixes.len(), self.max_keys, l.next.is_some()
        );
        if self.url_encoding { x.push_str("<EncodingType>url</EncodingType>"); }
        if let Some(d) = &self.delimiter { x.push_str(&format!("<Delimiter>{}</Delimiter>", name(d))); }
        if let Some(n) = &l.next { x.push_str(&format!("<NextContinuationToken>{}</NextContinuationToken>", xml_escape(n))); }
        for e in &l.entries {
            x.push_str(&format!("<Contents><Key>{}</Key><LastModified>{}</LastModified>", name(&e.key), xml_escape(&e.modified)));
            if let Some(t) = &e.etag { x.push_str(&format!("<ETag>{}</ETag>", xml_escape(t))); }
            x.push_str(&format!("<Size>{}</Size><StorageClass>{}</StorageClass></Contents>", xml_escape(&e.size), xml_escape(&e.class)));
        }
        for p in &l.prefixes { x.push_str(&format!("<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>", name(p))); }
        x.push_str("</ListBucketResult>");
        x
    }
}

/// Reduce an upstream listing to what the token may see.
///
/// Upstream ETags are dropped: they describe raw bytes, while the gateway's own ETags depend on the scope.
pub fn filter_listing(xml: &str, p: &ListParams, tok: &Token) -> Result<String, String> {
    let (mut out, mut cur, mut encoded, mut truncated) = (Listing::default(), Entry::default(), false, false);
    let mut raw_prefixes = Vec::new();
    walk_xml(xml, |path, val| match path {
        [_, b"Contents", b"Key"] => cur.key = val,
        [_, b"Contents", b"Size"] => cur.size = val,
        [_, b"Contents", b"LastModified"] => cur.modified = val,
        [_, b"Contents", b"StorageClass"] => cur.class = val,
        [_, b"Contents"] => out.entries.push(std::mem::take(&mut cur)),
        [_, b"CommonPrefixes", b"Prefix"] => raw_prefixes.push(val),
        [_, b"EncodingType"] => encoded = val == "url",
        [_, b"IsTruncated"] => truncated = val == "true",
        [_, b"NextContinuationToken"] => out.next = Some(val),
        _ => {}
    })?;
    // Decide on decoded names. Doing it on the encoded form would judge a different key than the one served.
    // S3 writes a space as `+` here, and a plus sign as `%2B`.
    let dec = |s: String| if encoded { percent_decode(&s.replace('+', " ")) } else { s };
    out.entries = out.entries.into_iter().map(|e| Entry { key: dec(e.key), ..e }).collect();
    out.entries.retain(|e| !e.key.is_empty() && !e.key.ends_with(".vslice") && in_scope(tok, &p.bucket, &e.key));
    out.prefixes = raw_prefixes.into_iter().map(dec).filter(|c| tok.overlaps_prefix(&format!("{}/{}", p.bucket, c))).collect();
    if !truncated { out.next = None; }
    Ok(p.render(&out))
}

/// Root-scoped tokens cannot be matched against a plain listing, which carries no roots, so they see nothing.
fn in_scope(tok: &Token, bucket: &str, key: &str) -> bool {
    tok.allows_object(&format!("{}/{}", bucket, key), Some(""))
}

/// ListObjectsV2 over a local sidecar directory, in key order and with real pagination.
pub fn list_local(sidecar_dir: &Path, p: &ListParams, tok: &Token, owners: &[[u8; 32]]) -> String {
    let bucket_dir = sidecar_dir.join(&p.bucket);
    let start = match p.prefix.rsplit_once('/') {
        Some((d, _)) => bucket_dir.join(d),
        None => bucket_dir.clone(),
    };
    let mut keys = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let path = ent.path();
            let Some(rel) = path.strip_prefix(&bucket_dir).ok().and_then(Path::to_str) else { continue };
            // DirEntry::file_type does not follow symlinks, so a link cannot loop or lead out of the tree.
            match ent.file_type() {
                Ok(t) if t.is_dir() => {
                    if rel.starts_with(&p.prefix) || p.prefix.starts_with(rel) { stack.push(path); }
                }
                Ok(t) if t.is_file() => {
                    if let Some(k) = rel.strip_suffix(".vslice").filter(|k| k.starts_with(&p.prefix)) { keys.insert(k.to_string()); }
                }
                _ => {}
            }
        }
    }

    let after = match &p.continuation {
        Some(c) => from_hex(c).ok().and_then(|b| String::from_utf8(b).ok()),
        None => p.start_after.clone(),
    }.unwrap_or_default();
    let (mut out, mut last) = (Listing::default(), String::new());
    for k in &keys {
        let group = p.delimiter.as_ref().and_then(|d| k[p.prefix.len()..].find(d.as_str()).map(|i| k[..p.prefix.len() + i + d.len()].to_string()));
        // `after` may name a whole group, which then skips everything inside it.
        if !after.is_empty() && (*k <= after || group.as_ref().is_some_and(|g| *g <= after)) { continue; }
        if group.is_some() && group == out.prefixes.last().cloned() { continue; }

        let path = bucket_dir.join(format!("{}.vslice", k));
        let Ok((size, root, pk)) = quick_sidecar_header(&path) else { continue };
        if !owners.contains(&pk) || !tok.allows_object(&format!("{}/{}", p.bucket, k), Some(&root)) { continue; }
        if out.entries.len() + out.prefixes.len() >= p.max_keys {
            // With max-keys=0 there is nothing to resume from, and S3 reports such a page as complete.
            if !last.is_empty() { out.next = Some(to_hex(last.as_bytes())); }
            break;
        }
        match group {
            Some(g) => { last = g.clone(); out.prefixes.push(g); }
            None => {
                last = k.clone();
                let mtime = fs::metadata(&path).ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs());
                let root: [u8; 32] = from_hex(&root).ok().and_then(|r| r.try_into().ok()).unwrap_or_default();
                out.entries.push(Entry { key: k.clone(), size: size.to_string(), modified: crate::sigv4::iso8601(mtime), etag: Some(tok.etag(&root)), class: "STANDARD".into() });
            }
        }
    }
    p.render(&out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{ed25519, HashAlgo};
    use crate::token::TokenScope;

    fn tok(prefix: &str) -> Token {
        Token { id: "t".into(), exp: 0, scope: TokenScope::Prefix(prefix.into()), read: true, write: false, cols: vec!["*".into()] }
    }
    fn keys(xml: &str) -> Vec<&str> {
        xml.split("<Key>").skip(1).map(|s| s.split("</Key>").next().unwrap()).collect()
    }
    fn groups(xml: &str) -> Vec<&str> {
        xml.split("<CommonPrefixes><Prefix>").skip(1).map(|s| s.split("</Prefix>").next().unwrap()).collect()
    }

    #[test]
    fn keys_that_could_leave_their_prefix_are_refused() {
        for bad in ["/", "", "/a/../b", "/a/%2e%2e/b", "/a/%2E./b", "/a/./b", "/a//b", "/a%2F..%2Fb", "/a/..", "/a\\..\\b", "/a/%5c", "/a%00b", "/a%0ab", "/a/", "/%ff"] {
            assert_eq!(object_key(bad), None, "{bad}");
        }
        assert_eq!(object_key("/b/date%3D2024/x y..z").as_deref(), Some("b/date=2024/x y..z"));
        assert_eq!(encode_key("b/date=2024/x y+"), "b/date%3D2024/x%20y%2B");
    }

    #[test]
    fn ranges() {
        use ByteRange::*;
        for (h, want) in [
            ("bytes=0-9", Part(0, 10)), ("bytes=90-", Part(90, 100)), ("bytes=-10", Part(90, 100)), ("bytes=-500", Part(0, 100)),
            ("bytes=50-18446744073709551615", Part(50, 100)), ("bytes=100-", Unsatisfiable), ("bytes=-0", Unsatisfiable),
            ("bytes=9-3", Full), ("bytes=0-1,5-6", Full), ("items=0-1", Full), ("bytes=x-1", Full),
        ] {
            assert_eq!(parse_range(Some(h), 100), want, "{h}");
        }
        assert_eq!(parse_range(None, 100), Full);
    }

    #[test]
    fn aws_chunked_bodies() {
        let body = Bytes::from_static(b"5;chunk-signature=ab\r\nhello\r\n3\r\n \r\n\r\n0\r\nx-amz-checksum-crc32:AAAA\r\n\r\n");
        assert_eq!(decode_aws_chunked(body.clone(), Some(8)).unwrap(), Bytes::from_static(b"hello \r\n"));
        assert!(decode_aws_chunked(body, Some(9)).is_err());
        for bad in [&b"5\r\nhel"[..], b"zz\r\n", b"ffffffffffffffff\r\nx\r\n", b"", b"5\r\nhelloXX0\r\n"] {
            assert!(decode_aws_chunked(Bytes::from_static(bad), None).is_err());
        }
    }

    #[test]
    fn part_etags_survive_the_round_trip_through_a_client() {
        let p = |number| Part { number, sha256: [number as u8; 32], size: 5 << 20, upstream_etag: "d41d8-1=".into() };
        let xml = |ps: &[Part]| ps.iter().fold(String::from("<C xmlns='x'>"), |x, p| {
            x + &format!("<Part><ETag>&#34;{}&quot;</ETag><ChecksumCRC32>AA==</ChecksumCRC32><PartNumber>{}</PartNumber></Part>", p.etag(), p.number)
        }) + "</C>";
        assert_eq!(parse_complete(&xml(&[p(1), p(7)])).unwrap(), [p(1), p(7)]);
        assert_eq!(parse_complete(&xml(&[p(2), p(1)])), Err("InvalidPartOrder"));
        assert_eq!(parse_complete(&xml(&[p(1), p(1)])), Err("InvalidPartOrder"));
        for bad in ["<C></C>", "<C><Part></Part></C>", "<C><Part>", "x"] { assert_eq!(parse_complete(bad), Err("MalformedXML"), "{bad}"); }
        for etag in ["", "abc", "ab-1-x", &format!("{}-1-", "00".repeat(32)), &format!("{}-1-a&lt;b", "00".repeat(32)), &format!("{}-x-a", "00".repeat(32))] {
            assert_eq!(parse_complete(&format!("<C><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></C>")), Err("InvalidPart"), "{etag}");
        }
        assert_eq!(xml_field(&upload_xml("R", "b/a&b", &[("UploadId", "<1>")]), "UploadId").as_deref(), Some("<1>"));
    }

    #[test]
    fn upstream_listing_shows_only_what_is_in_scope() {
        let xml = "<ListBucketResult><EncodingType>url</EncodingType><IsTruncated>true</IsTruncated><NextContinuationToken>n&amp;1</NextContinuationToken>\
            <Contents><Key>pub/a%26b+c%2Bd</Key><ETag>x</ETag><Size>1</Size></Contents><Contents><Key>pub/a%26b+c%2Bd.vslice</Key></Contents>\
            <Contents><Key>secret/k</Key></Contents><CommonPrefixes><Prefix>pub/d/</Prefix></CommonPrefixes>\
            <CommonPrefixes><Prefix>secret/</Prefix></CommonPrefixes></ListBucketResult>";
        let p = ListParams::parse("/b/", "list-type=2&delimiter=%2F").unwrap();
        let out = filter_listing(xml, &p, &tok("b/pub/")).unwrap();
        assert_eq!((keys(&out), groups(&out)), (vec!["pub/a&amp;b c+d"], vec!["pub/d/"]));
        assert!(!out.contains("secret") && !out.contains("ETag") && out.contains("<KeyCount>2<") && out.contains("n&amp;1"));
        assert!(filter_listing("<ListBucketResult><Contents>", &p, &tok("*")).is_err());
        assert!(ListParams::parse("/b", "list-type=2&prefix=../x/").is_none());
        assert!(ListParams::parse("/b/c", "list-type=2").is_none());
    }

    #[test]
    fn local_listing_paginates_groups_and_filters() {
        let dir = std::env::temp_dir().join(format!("verislice-list-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut file = 2u64.to_le_bytes().to_vec();
        file.extend_from_slice(b"{}");
        for (k, seed) in [("a/1", 1), ("a/2", 1), ("a/x/3", 1), ("a/x/4", 1), ("b/5", 1), ("a/rogue", 2)] {
            let d = dir.join("bk").join(format!("{}.vslice", k));
            fs::create_dir_all(d.parent().unwrap()).unwrap();
            fs::write(d, crate::sidecar::seal_bytes(&file, &[seed; 32], 1, HashAlgo::Sha256, None).unwrap().to_text()).unwrap();
        }
        let owners = [ed25519::pubkey(&[1; 32])];
        let list = |q: &str, t: &Token| list_local(&dir, &ListParams::parse("/bk", q).unwrap(), t, &owners);
        assert_eq!(keys(&list("", &tok("*"))), ["a/1", "a/2", "a/x/3", "a/x/4", "b/5"]);
        assert_eq!(keys(&list("", &tok("bk/a/x/"))), ["a/x/3", "a/x/4"]);
        let d = list("prefix=a/&delimiter=/", &tok("*"));
        assert_eq!((keys(&d), groups(&d)), (vec!["a/1", "a/2"], vec!["a/x/"]));

        for q in ["max-keys=2", "max-keys=1&delimiter=/&prefix=a/", "max-keys=2&delimiter=/"] {
            let (mut seen, mut cont) = (Vec::new(), String::new());
            for _ in 0..10 {
                let x = list(&format!("{q}{cont}"), &tok("*"));
                seen.extend(keys(&x).into_iter().chain(groups(&x)).map(String::from));
                match x.split("<NextContinuationToken>").nth(1) {
                    Some(n) => cont = format!("&continuation-token={}", n.split('<').next().unwrap()),
                    None => break,
                }
            }
            let whole = list(q.trim_start_matches(|c| c != '&'), &tok("*"));
            let want: BTreeSet<_> = keys(&whole).into_iter().chain(groups(&whole)).map(String::from).collect();
            assert_eq!(seen.len(), want.len(), "{q}: {seen:?}");
            assert_eq!(seen.into_iter().collect::<BTreeSet<_>>(), want, "{q}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
