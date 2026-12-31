"""Fixtures: hostile-on-demand S3 storage, and gateway processes built from this checkout."""
import hashlib, http.client, json, os, re, signal, socket, subprocess, threading, time, urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from xml.sax.saxutils import escape

import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

BIN = os.environ.get("VERISLICE_BIN", str(Path(__file__).parent.parent / "target/release/verislice"))
ADMIN = {"Authorization": "Bearer s3cret-admin"}
SECRET_BASE = 0x5EC2E7_0000_0000  # recognisable in raw bytes
ROWS = 200_000


def cli(*args, ok=True):
    r = subprocess.run([BIN, *map(str, args)], capture_output=True, text=True, timeout=30)
    if ok:
        assert r.returncode == 0, r.stderr
    return r


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Storage:
    """In-memory S3 whose operator can misbehave. Set `versions` to a dict to turn versioning on."""

    def __init__(self):
        self.objects, self.log, self.fail_next, self.chunk_delay = {}, [], 0, 0
        self.versions, self.uploads, self.on_complete = None, {}, lambda data: data
        store = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_): pass

            def reply(self, code, body=b"", **headers):
                self.send_response(code)
                for k, v in headers.items(): self.send_header(k.replace("_", "-"), v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    for i in range(0, len(body), 1 << 20):
                        self.wfile.write(body[i:i + (1 << 20)])
                        if store.chunk_delay: time.sleep(store.chunk_delay)
                except OSError:
                    self.close_connection = True

            def target(self):
                u = urllib.parse.urlsplit(self.path)
                store.log.append((self.command, self.path, self.headers.get("Range")))
                return urllib.parse.unquote(u.path).lstrip("/"), urllib.parse.parse_qs(u.query)

            def body(self):
                return self.rfile.read(int(self.headers["Content-Length"] or 0))

            def do_PUT(self):
                body = self.body()
                key, q = self.target()
                if "uploadId" not in q: return self.reply(200, **store.save(key, body))
                up = store.uploads.get(q["uploadId"][0])
                if not up or up["key"] != key: return self.reply(404)
                etag = hashlib.md5(body).hexdigest()
                up["parts"][int(q["partNumber"][0])] = (etag, body)
                self.reply(200, ETag=f'"{etag}"')

            def do_POST(self):
                body = self.body().decode()
                u = urllib.parse.urlsplit(self.path)
                key, q = self.target()
                if u.query.startswith("uploads"):
                    uid = uuid.uuid4().hex + "/+="
                    store.uploads[uid] = {"key": key, "parts": {}}
                    return self.reply(200, f"<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>".encode())
                up = store.uploads.get(q["uploadId"][0])
                if not up or up["key"] != key: return self.reply(404, b"<Error><Code>NoSuchUpload</Code></Error>")
                want = re.findall(r"<PartNumber>(\d+)</PartNumber><ETag>&quot;(\w+)&quot;</ETag>", body)
                if any(up["parts"].get(int(n), ("",))[0] != e for n, e in want):
                    return self.reply(400, b"<Error><Code>InvalidPart</Code></Error>")
                del store.uploads[q["uploadId"][0]]
                extra = store.save(key, store.on_complete(b"".join(up["parts"][int(n)][1] for n, _ in want)))
                self.reply(200, b"<CompleteMultipartUploadResult/>", **extra)

            def do_DELETE(self):
                key, q = self.target()
                self.reply(204 if store.uploads.pop(q["uploadId"][0], None) else 404)

            def do_GET(self):
                key, q = self.target()
                if store.fail_next > 0 and not key.endswith(".vslice"):
                    store.fail_next -= 1
                    return self.reply(503)
                if "list-type" in q: return self.reply(200, store.listing(key.strip("/"), q))
                data, rng = store.objects.get(key), self.headers.get("Range")
                if "versionId" in q: data = (store.versions or {}).get((key, q["versionId"][0]))
                if data is None: return self.reply(404)
                etag = f'"{hashlib.md5(data).hexdigest()}"'
                if self.headers.get("If-None-Match") == etag: return self.reply(304)
                if not rng: return self.reply(200, data, ETag=etag)
                a, b = map(int, rng[6:].split("-"))
                if a >= len(data): return self.reply(416)
                part = data[a:b + 1]
                self.reply(206, part, Content_Range=f"bytes {a}-{a + len(part) - 1}/{len(data)}")

            def do_HEAD(self):
                key, _ = self.target()
                self.send_response(200 if key in store.objects else 404)
                self.end_headers()

        class Server(ThreadingHTTPServer):
            daemon_threads, request_queue_size = True, 256

        self.server = Server(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def save(self, key, data):
        self.objects[key] = data
        if self.versions is None: return {}
        vid = f"v{len(self.versions)}/+"
        self.versions[key, vid] = data
        return {"x_amz_version_id": vid}

    def listing(self, bucket, q):
        prefix, delim = q.get("prefix", [""])[0], q.get("delimiter", [""])[0]
        enc = (lambda s: urllib.parse.quote(s, safe="/")) if q.get("encoding-type") == ["url"] else escape
        keys = sorted(k[len(bucket) + 1:] for k in self.objects if k.startswith(f"{bucket}/{prefix}"))
        groups = sorted({k[:k.index(delim, len(prefix)) + 1] for k in keys if delim and delim in k[len(prefix):]})
        plain = [k for k in keys if not any(k.startswith(g) for g in groups)]
        x = "<ListBucketResult><EncodingType>url</EncodingType><IsTruncated>false</IsTruncated>"
        x += "".join(f"<Contents><Key>{enc(k)}</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>&quot;raw&quot;</ETag>"
                     f"<Size>{len(self.objects[f'{bucket}/{k}'])}</Size><StorageClass>STANDARD</StorageClass></Contents>" for k in plain)
        x += "".join(f"<CommonPrefixes><Prefix>{enc(g)}</Prefix></CommonPrefixes>" for g in groups)
        return (x + "</ListBucketResult>").encode()


class Gateway:
    def __init__(self, cwd, upstream, *args, env=None):
        self.cwd, self.args, self.env, self.port = Path(cwd), args, env or {}, free_port()
        self.upstream = upstream
        self.start()

    def start(self):
        env = {**os.environ, "VERISLICE_ADMIN_TOKEN": "s3cret-admin", **self.env}
        self.err = open(self.cwd / f"stderr-{self.port}.log", "a+")
        self.proc = subprocess.Popen([BIN, "serve-s3", self.upstream, str(self.port), *map(str, self.args)], cwd=self.cwd, env=env,
                                     stdout=subprocess.DEVNULL, stderr=self.err)
        for _ in range(200):
            try:
                return self.req("GET", "/__healthz")
            except OSError:
                assert self.proc.poll() is None, Path(self.err.name).read_text()
                time.sleep(0.02)
        raise RuntimeError("gateway did not start")

    def stop(self, sig=signal.SIGTERM):
        if self.proc.poll() is None: self.proc.send_signal(sig)
        return self.proc.wait(timeout=30)

    def restart(self):
        self.stop()
        self.start()

    def req(self, method, path, token=None, body=None, rng=None, **headers):
        """One request with the path sent exactly as given: no client-side normalisation."""
        h = {k.replace("_", "-"): v for k, v in headers.items()}
        if token: h["x-amz-security-token"] = token
        if rng: h["Range"] = f"bytes={rng[0]}-{rng[1] - 1}"
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            c.request(method, path, body, h)
            r = c.getresponse()
            return Reply(r.status, {k.lower(): v for k, v in r.getheaders()}, r.read())
        finally:
            c.close()

    def admin(self, path):
        return self.req("POST", path, **ADMIN)

    def receipts(self):
        """Stop the gateway, prove the audit chain and return its entries."""
        self.stop()
        log, key = self.cwd / "verislice_audit.jsonl", self.cwd / "verislice_audit.jsonl.key"
        cli("verify-log", log, cli("pubkey", key).stdout.strip())
        return [json.loads(l) for l in log.read_text().splitlines()]


class Reply:
    def __init__(self, status, headers, body): self.status, self.headers, self.body = status, headers, body
    @property
    def verdict(self): return self.headers.get("x-verislice-verdict")
    def __repr__(self): return f"<{self.status} {self.verdict} {len(self.body)}B>"


class Owner:
    def __init__(self, d, name="owner"):
        self.dir, self.key = Path(d), Path(d) / f"{name}.key"
        self.pk = json.loads(cli("keygen", self.key).stdout)["owner_pk"]

    def token(self, scope, cols="*", perms="r", **kw):
        extra = [x for k, v in kw.items() for x in (f"--{k}", v)]
        return json.loads(cli("mint", "--key-file", self.key, "--scope", scope, "--cols", cols, "--perms", perms, *extra).stdout)["token"]

    def seal(self, data, *args):
        src, dst = self.dir / "in.bin", self.dir / "out.vslice"
        src.write_bytes(data)
        cli("seal", src, dst, "--key-file", self.key, *args)
        return dst.read_bytes()


@pytest.fixture(scope="session")
def parquet(tmp_path_factory):
    """`ts` is public and `salary` is not. Its values also show up in statistics, the page index and file metadata."""
    p = tmp_path_factory.mktemp("data") / "t.parquet"
    t = pa.table({"ts": pa.array(np.arange(ROWS)), "salary": pa.array(SECRET_BASE + np.arange(ROWS)), "note": pa.array(["x"] * ROWS)})
    t = t.replace_schema_metadata({"max_salary": hex(SECRET_BASE + ROWS)})
    pq.write_table(t, p, row_group_size=ROWS // 2, write_page_index=True, compression="none", use_dictionary=["note"], data_page_size=65536)
    return p.read_bytes()


@pytest.fixture
def storage():
    s = Storage()
    yield s
    s.server.shutdown()
    s.server.server_close()


@pytest.fixture
def owner(tmp_path): return Owner(tmp_path)


@pytest.fixture
def gateway(tmp_path, storage, owner):
    """Start gateways with `gateway(*flags)`. All are stopped at the end of the test."""
    started = []

    def make(*args, cwd=None, env=None):
        d = Path(cwd or tmp_path / f"gw{len(started)}")
        d.mkdir(exist_ok=True)
        started.append(Gateway(d, storage.url, "--owner-pk", owner.pk, *args, env=env))
        return started[-1]

    yield make
    for g in started:
        if g.proc.poll() is None: g.proc.kill()
        g.proc.wait()


@pytest.fixture
def sealed(storage, owner, parquet):
    """b/pub/t.parquet and b/secret/t.parquet, sealed and bound to their names."""
    for k in ("b/pub/t.parquet", "b/secret/t.parquet"):
        storage.objects[k], storage.objects[k + ".vslice"] = parquet, owner.seal(parquet, "--object", k)
    return storage
