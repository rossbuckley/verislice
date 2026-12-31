#!/usr/bin/env python3
"""v0.4 Enterprise Truth Test: Zero-Secrets Read Gateway, Inline PUT Sealing, Rogue Sidecar Block, and Multi-Shard S3 Globbing."""
import http.server, json, os, socketserver, subprocess, tempfile, threading, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path
import duckdb

BIN = "./target/release/verislice"
HF_URL = "https://huggingface.co/datasets/lerobot/berkeley_gnm_recon/resolve/e2c7e12605d586ebceb85b363cb04e4a742372ca/data/chunk-000/file-000.parquet"
SAMPLE_PQ = Path("/tmp/berkeley_v04_sample.parquet")

if not SAMPLE_PQ.exists():
    print("Fetching 22.23 MB sample Parquet shard once for PUT write-through test...")
    urllib.request.urlretrieve(HF_URL, SAMPLE_PQ)
RAW_PQ = SAMPLE_PQ.read_bytes()

def start_mock_s3(root_dir: Path, port: int):
    class S3Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args): pass

        def do_PUT(self):
            rel = urllib.parse.urlsplit(self.path).path.lstrip("/")
            length = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(length)
            dst = root_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(u.query)
            if qs.get("list-type") == ["2"]:
                bucket = u.path.strip("/")
                prefix = qs.get("prefix", [""])[0]
                bdir = root_dir / bucket
                items = []
                if bdir.exists():
                    for p in sorted(bdir.rglob("*")):
                        if p.is_file():
                            key = p.relative_to(bdir).as_posix()
                            if key.startswith(prefix):
                                items.append((key, p.stat().st_size))
                xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    f'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                    f'<Name>{bucket}</Name><Prefix>{prefix}</Prefix>'
                    f'<KeyCount>{len(items)}</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>'
                )
                for k, sz in items:
                    xml += (
                        f'<Contents><Key>{k}</Key><LastModified>2026-12-31T00:00:00.000Z</LastModified>'
                        f'<ETag>"mock"</ETag><Size>{sz}</Size><StorageClass>STANDARD</StorageClass></Contents>'
                    )
                xml += "</ListBucketResult>"
                body = xml.encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            p = root_dir / u.path.lstrip("/")
            if not p.is_file():
                self.send_response(404); self.end_headers(); return
            data = p.read_bytes()
            rng = self.headers.get("Range")
            if rng and rng.startswith("bytes="):
                s_str, e_str = rng[6:].split("-", 1)
                s, e = int(s_str), int(e_str)
                chunk = data[s : e + 1]
                self.send_response(206)
                self.send_header("Content-Range", f"bytes {s}-{e}/{len(data)}")
                self.send_header("Content-Length", str(len(chunk)))
                self.end_headers()
                self.wfile.write(chunk)
            else:
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

    class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    srv = ThreadingServer(("127.0.0.1", port), S3Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv

def wait_ready(port: int):
    for _ in range(50):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/__info", timeout=5) as r:
                return json.loads(r.read().decode())
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"Port {port} did not start")

with tempfile.TemporaryDirectory() as tmp:
    tmp_p = Path(tmp)
    s3_root = tmp_p / "mock_s3"
    s3_root.mkdir()
    owner_key = tmp_p / "owner.key"
    rogue_key = tmp_p / "rogue.key"

    owner_info = json.loads(subprocess.check_output([BIN, "keygen", str(owner_key)], text=True))
    owner_pk = owner_info["owner_pk"]
    subprocess.check_output([BIN, "keygen", str(rogue_key)], text=True)

    s3_srv = start_mock_s3(s3_root, 8799)
    def gateway(name, port, *flags):
        # Each process owns its audit log and signing key; revocations are shared.
        return subprocess.Popen([
            BIN, "serve-s3", "http://127.0.0.1:8799", port, "--owner-pk", owner_pk, "--admin-token", "demo-admin",
            "--audit-log", str(tmp_p / f"{name}.jsonl"), "--revocation-file", str(tmp_p / "revoked.txt"), *flags,
        ])

    def mint(*flags):
        out = subprocess.check_output([BIN, "mint", "--key-file", str(owner_key), "--scope", "prefix:robotics/chunk-000/", *flags], text=True)
        return json.loads(out)["token"]

    ingest = gateway("ingest", "8795", "--sealer-key", str(owner_key))
    reader = gateway("reader", "8794")
    write_tok = mint("--perms", "w")

    try:
        r_info = wait_ready(8794)
        wait_ready(8795)
        assert r_info["zero_secrets"] is True and r_info["write_sealing"] is False

        for method, path, expected_verdict in [("GET", "/__mint", "CONTROL_PLANE_DISABLED"), ("PUT", "/robotics/chunk-000/x.parquet", "WRITE_SEALING_DISABLED")]:
            req = urllib.request.Request(f"http://127.0.0.1:8794{path}", method=method, data=(b"x" if method == "PUT" else None), headers={"x-amz-security-token": write_tok})
            try:
                urllib.request.urlopen(req, timeout=10)
                raise RuntimeError(f"{method} {path} should have returned 403!")
            except urllib.error.HTTPError as e:
                assert e.code == 403 and e.headers.get("X-Verislice-Verdict") == expected_verdict
        print("GATE 1 PASS: Zero-secrets read gateway locked /__mint (403) and PUT (403)")

        for name in ["shard-001.parquet", "shard-002.parquet"]:
            t0 = time.perf_counter()
            req = urllib.request.Request(f"http://127.0.0.1:8795/robotics/chunk-000/{name}", data=RAW_PQ, method="PUT", headers={"x-amz-security-token": write_tok})
            with urllib.request.urlopen(req, timeout=30) as resp:
                assert resp.status == 200 and resp.headers.get("X-Verislice-Sealed") == "true"
                root_hex = resp.headers.get("X-Verislice-Root")
            print(f"GATE 2 PASS: Inline PUT sealed robotics/chunk-000/{name} in {(time.perf_counter()-t0)*1000:.1f} ms | root={root_hex[:16]}...")

        assert (s3_root / "robotics/chunk-000/shard-001.parquet.vslice").is_file()
        assert (s3_root / "robotics/chunk-000/shard-002.parquet.vslice").is_file()

        tok = mint("--cols", "timestamp,episode_index", "--ttl", "600")

        con = duckdb.connect()
        con.execute("INSTALL httpfs; LOAD httpfs;")
        con.execute(f"""
            SET s3_endpoint='127.0.0.1:8794';
            SET s3_use_ssl=false;
            SET s3_url_style='path';
            SET s3_region='us-east-1';
            SET s3_access_key_id='verislice';
            SET s3_secret_access_key='verislice';
            SET s3_session_token='{tok}';
        """)
        t0 = time.perf_counter()
        res = con.execute("""
            SELECT COUNT(*) AS total_frames, COUNT(DISTINCT episode_index) AS episodes, ROUND(MAX(timestamp), 3) AS max_ts
            FROM read_parquet('s3://robotics/chunk-000/*.parquet')
        """).fetchall()
        assert res[0][0] == 1221814 and res[0][1] == 11834
        print(f"GATE 3 PASS: Multi-shard DuckDB s3://*.parquet glob via ListObjectsV2 ({time.perf_counter()-t0:.2f}s): {res}")

        try:
            con.execute("SELECT MIN(frame_index) FROM read_parquet('s3://robotics/chunk-000/*.parquet')").fetchall()
            raise RuntimeError("Forbidden column should have been blocked across glob!")
        except Exception as e:
            print("GATE 4 PASS: Forbidden column blocked across glob:", str(e).splitlines()[0])

        rogue_sc = s3_root / "robotics/chunk-000/rogue.parquet.vslice"
        (s3_root / "robotics/chunk-000/rogue.parquet").write_bytes(RAW_PQ)
        subprocess.run([BIN, "seal", str(SAMPLE_PQ), str(rogue_sc), "--key-file", str(rogue_key)], check=True, stdout=subprocess.DEVNULL)
        req = urllib.request.Request(
            "http://127.0.0.1:8794/robotics/chunk-000/rogue.parquet",
            headers={"x-amz-security-token": tok, "Range": "bytes=0-1023"},
        )
        try:
            urllib.request.urlopen(req, timeout=10)
            raise RuntimeError("Rogue-signed sidecar should have been rejected!")
        except urllib.error.HTTPError as e:
            assert e.code == 403 and e.headers.get("X-Verislice-Verdict") == "UNTRUSTED_OWNER_PK"
        print("GATE 5 PASS: Rogue-signed sidecar killed at wire (HTTP 403 UNTRUSTED_OWNER_PK)")

        stats_req = urllib.request.Request("http://127.0.0.1:8794/__stats", headers={"Authorization": "Bearer demo-admin"})
        with urllib.request.urlopen(stats_req) as r:
            st = json.loads(r.read().decode())
        print(f"READ GATEWAY STATS: list_v2_calls={st['list_v2_calls']} | untrusted_owner_blocks={st['untrusted_owner_blocks']} | cache_entries={st['cache_entries']}")
    finally:
        ingest.terminate(); reader.terminate()
        ingest.wait(timeout=30); reader.wait(timeout=30)
        s3_srv.shutdown()
