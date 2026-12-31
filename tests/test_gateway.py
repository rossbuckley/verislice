"""End-to-end tests. Each attack holds valid credentials for *something*, so it gets past the front door."""
import concurrent.futures, http.client, importlib.util, io, json, os, struct, subprocess, time
from pathlib import Path
from urllib.parse import quote

import boto3
import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq
import pytest
from botocore.config import Config
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from conftest import ADMIN, BIN, ROWS, SECRET_BASE, Storage, cli

T = "/b/pub/t.parquet"


def secrets_in(blob):
    """How many salary values appear, at any alignment."""
    return blob.count(struct.pack("<q", SECRET_BASE)[3:]) + blob.count(hex(SECRET_BASE + ROWS).encode())


def layout(data):
    md = pq.ParquetFile(io.BytesIO(data)).metadata
    flen = int.from_bytes(data[-8:-4], "little")
    cols = {}
    for rg in range(md.num_row_groups):
        for i in range(md.num_columns):
            c = md.row_group(rg).column(i)
            start = min(o for o in (c.dictionary_page_offset, c.data_page_offset) if o)
            cols[rg, c.path_in_schema] = (start, start + c.total_compressed_size)
    return cols, max(e for _, e in cols.values()), len(data) - 8 - flen


def tensors(mb=9):
    a = np.random.default_rng(0).integers(0, 256, mb << 20, dtype=np.uint8).tobytes()
    hdr = json.dumps({"w": {"dtype": "U8", "shape": [len(a)], "data_offsets": [0, len(a)]}}).encode()
    return struct.pack("<Q", len(hdr)) + hdr + a


# ------------------------------------------------------------------------------------------------- reading

def test_full_and_partial_reads(gateway, sealed, owner, parquet):
    g, tok = gateway(), owner.token("prefix:b/pub/")
    r = g.req("GET", T, tok)
    assert r.status == 200 and r.body == parquet
    for a, b in [(0, 4), (65530, 65550), (len(parquet) - 9, len(parquet)), (1, 1_500_000), (3, len(parquet))]:
        for _ in range(2):  # the second time from cache
            r = g.req("GET", T, tok, rng=(a, b))
            assert r.status == 206 and r.body == parquet[a:b] and r.headers["content-range"] == f"bytes {a}-{b - 1}/{len(parquet)}"
    head = g.req("HEAD", T, tok)
    assert head.status == 200 and int(head.headers["content-length"]) == len(parquet) and head.headers["etag"] == r.headers["etag"]
    assert g.req("GET", T, tok, If_Match='"other"').status == 412
    assert g.req("GET", T, tok, Range="bytes=999999999-").status == 416
    assert g.req("GET", "/b/pub/none.parquet", tok).status == 404


def test_scoped_token_never_sees_forbidden_values(gateway, sealed, owner, parquet):
    """Pages, footer statistics, page index, Bloom filters and key/value metadata all repeat column values."""
    cols, index_start, footer_start = layout(parquet)
    assert footer_start > index_start and secrets_in(parquet[index_start:footer_start]) and secrets_in(parquet[footer_start:])
    g, tok = gateway(), owner.token("prefix:b/pub/", "ts")
    r = g.req("GET", T, tok)
    assert r.status == 200 and len(r.body) == len(parquet) and secrets_in(r.body) == 0
    assert int(r.headers["x-verislice-redacted-bytes"]) > 0

    f = pq.ParquetFile(io.BytesIO(r.body))
    assert f.read(["ts"])["ts"].to_pylist() == list(range(ROWS))
    assert f.metadata.row_group(0).column(0).statistics.max == ROWS // 2 - 1
    assert f.metadata.row_group(0).column(1).statistics is None
    with pytest.raises(Exception):
        f.read(["salary"])

    for a, b in [cols[0, "salary"], (index_start, footer_start)]:
        r = g.req("GET", T, tok, rng=(a, b))
        assert (r.status, r.verdict) == (403, "DENIED_SCOPE")


def test_footer_cache_is_per_scope(gateway, sealed, owner, parquet):
    g, tail = gateway(), (layout(parquet)[2], len(parquet))
    full = g.req("GET", T, owner.token("prefix:b/pub/"), rng=tail)
    part = g.req("GET", T, owner.token("prefix:b/pub/", "ts"), rng=tail)
    assert secrets_in(full.body) and not secrets_in(part.body)
    assert full.headers["etag"] != part.headers["etag"]
    assert g.req("GET", T, owner.token("prefix:b/pub/", "ts"), rng=tail).body == part.body


def test_safetensors_scoping(gateway, storage, owner):
    from safetensors.numpy import load, save
    data = save({"layers.1.w": np.arange(1000), "layers.10.w": np.arange(1000) * 7})
    storage.objects |= {"b/m.safetensors": data, "b/m.safetensors.vslice": owner.seal(data)}
    got = load(gateway().req("GET", "/b/m.safetensors", owner.token("prefix:b/", "layers.1")).body)
    assert (got["layers.1.w"] == np.arange(1000)).all() and not got["layers.10.w"].any()


# ---------------------------------------------------------------------------------------- tokens and paths

def test_prefix_scope_cannot_be_escaped(gateway, sealed, owner):
    g, tok = gateway(), owner.token("prefix:b/pub/")
    assert g.req("GET", "/b/secret/t.parquet", tok).verdict == "TOKEN_SCOPE_MISMATCH"
    for p in ["/b/pub/../secret/t.parquet", "/b/pub/%2e%2e/secret/t.parquet", "/b/pub/.%2E/secret/t.parquet", "/b/pub/..%2fsecret/t.parquet",
              "/b/pub/..\\secret/t.parquet", "/b/pub//../secret/t.parquet"]:
        assert g.req("GET", p, tok).status == 400, p
        assert g.req("GET", f"/tok/{quote(tok, safe='')}{p}").status == 400, p
    assert g.req("GET", f"/tok/{quote(tok, safe='')}{T}", rng=(0, 9)).status == 206
    assert not any("secret" in path for _, path, _ in sealed.log)


def test_bad_tokens_cause_no_upstream_work(gateway, sealed, owner):
    g = gateway()
    good = owner.token("prefix:b/pub/", "ts")
    for tok, status in [(None, 401), ("junk", 401), (good.replace("~ts~", "~ts,salary~"), 401), (owner.token("prefix:b/pub/", ttl=0), 401)]:
        time.sleep(1.1 if status == 401 and tok and tok.startswith("v2") else 0)
        assert g.req("GET", T, tok).status == status
    assert g.req("GET", T, owner.token("prefix:b/pub/", "*", "w")).verdict == "DENIED_READ"
    assert sealed.log == []


def test_revocation_survives_restart_and_reaches_replicas(gateway, sealed, owner, tmp_path):
    shared = tmp_path / "revoked.txt"
    a, b = gateway("--revocation-file", shared), gateway("--revocation-file", shared)
    tok = owner.token("prefix:b/pub/", id="leaked")
    assert a.req("GET", T, tok, rng=(0, 9)).status == b.req("GET", T, tok, rng=(0, 9)).status == 206
    assert a.req("POST", "/__revoke/leaked").status == 403
    assert a.admin("/__revoke/leaked").status == 200
    assert a.req("GET", T, tok, rng=(0, 9)).verdict == "TOKEN_REVOKED"
    a.restart()
    assert a.req("GET", T, tok, rng=(0, 9)).verdict == "TOKEN_REVOKED"
    time.sleep(2.5)
    assert b.req("GET", T, tok, rng=(0, 9)).verdict == "TOKEN_REVOKED"


def test_control_endpoints_are_closed(gateway, sealed):
    g = gateway()
    for p in ["/__mint", "/__attack/bitflip"]:
        assert g.admin(p).status == 403
    for p in ["/__stats", "/__metrics", "/__reset_stats", "/__revoke/x"]:
        assert g.req("GET", p).status == 403 and g.req("GET", p, Authorization="Bearer nope").status == 403
        assert g.req("GET", p, **ADMIN).status == 200
    assert "127.0.0.1" not in g.req("GET", "/__info").body.decode()
    assert "verislice_requests_total" in g.req("GET", "/__metrics", **ADMIN).body.decode()


def test_unsafe_startup_is_refused(tmp_path, owner, storage):
    for args, why in [((), "missing --owner-pk"), (("--demo", "--bind", "0.0.0.0"), "loopback"), (("--demo", "--owner-pk", owner.pk), "cannot be combined"),
                      (("--owner-pkk", owner.pk), "unknown option")]:
        r = subprocess.run([BIN, "serve-s3", storage.url, "0", *args], cwd=tmp_path, capture_output=True, text=True, timeout=10)
        assert r.returncode == 1 and why in r.stderr


# ----------------------------------------------------------------------------------------- hostile storage

def test_flipped_bit_is_blocked(gateway, sealed, owner, parquet):
    bad = bytearray(parquet)
    bad[100_000] ^= 1
    sealed.objects["b/pub/t.parquet"] = bytes(bad)
    g, tok = gateway(), owner.token("prefix:b/pub/")
    r = g.req("GET", T, tok, rng=(90_000, 110_000))
    assert (r.status, r.verdict) == (502, "REJECTED_TAMPER") and bytes(bad[99_990:100_010]) not in r.body
    assert g.req("GET", T, tok, rng=(200_000, 200_100)).status == 206
    assert [x["verdict"] for x in g.receipts()] == ["REJECTED_TAMPER", "VERIFIED"]


def test_tampering_deep_in_a_stream_breaks_the_connection(gateway, storage, owner):
    data = tensors()
    bad = bytearray(data)
    bad[-100] ^= 1
    storage.objects |= {"b/m": bytes(bad), "b/m.vslice": owner.seal(data)}
    g = gateway()
    c = http.client.HTTPConnection("127.0.0.1", g.port, timeout=20)
    c.request("GET", "/b/m", headers={"x-amz-security-token": owner.token("prefix:b/")})
    r = c.getresponse()
    with pytest.raises(http.client.IncompleteRead) as e: r.read()
    assert data.startswith(e.value.partial)
    last = g.receipts()[-1]
    assert last["verdict"] == "REJECTED_TAMPER" and last["bytes_forwarded"] < len(data)


def test_object_swap_is_blocked(gateway, sealed, owner):
    """Both objects are authentic and validly sealed; the host just answers for one with the other."""
    for ext in ("", ".vslice"): sealed.objects["b/pub/x" + ext] = sealed.objects["b/secret/t.parquet" + ext]
    assert gateway().req("GET", "/b/pub/x", owner.token("prefix:b/pub/")).verdict == "OBJECT_BINDING_MISMATCH"


def test_require_binding(gateway, storage, owner, parquet):
    storage.objects |= {"b/u": parquet, "b/u.vslice": owner.seal(parquet)}
    tok = owner.token("prefix:b/")
    assert gateway().req("GET", "/b/u", tok, rng=(0, 9)).status == 206
    assert gateway("--require-binding").req("GET", "/b/u", tok, rng=(0, 9)).verdict == "OBJECT_BINDING_MISMATCH"


def test_foreign_sidecar_is_blocked(gateway, sealed, owner, parquet, tmp_path):
    from conftest import Owner
    sealed.objects["b/pub/t.parquet.vslice"] = Owner(tmp_path, "rogue").seal(parquet)
    assert gateway().req("GET", T, owner.token("prefix:b/pub/")).verdict == "UNTRUSTED_OWNER_PK"


def legacy(sidecar, key, relabel=None):
    """The same seal in format v1, whose signature does not cover leaf labels."""
    lines = sidecar.decode().splitlines()
    h = dict(l.split("=", 1) for l in lines if "\t" not in l)
    rows = [l.split("\t") for l in lines if "\t" in l]
    if relabel:
        next(r for r in rows if r[4] == relabel[0] and r[2] == "1")[4] = relabel[1]
    sig = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key.read_text())).sign(f"verislice.root.v1|{h['file_size']}|{h['root']}".encode())
    head = ["v=1", f"file_size={h['file_size']}", f"root={h['root']}", f"owner_pk={h['owner_pk']}", f"root_sig={sig.hex()}"]
    return "\n".join(head + ["\t".join(r) for r in rows]).encode()


def test_v1_relabelling_cannot_blank_out_data(gateway, sealed, owner, parquet):
    """Relabelling a permitted leaf as forbidden used to turn it into zeros marked VERIFIED."""
    sc = sealed.objects["b/pub/t.parquet.vslice"]
    sealed.objects |= {"b/pub/old": parquet, "b/pub/old.vslice": legacy(sc, owner.key),
                       "b/pub/evil": parquet, "b/pub/evil.vslice": legacy(sc, owner.key, ("ts", "salary"))}
    g, tok = gateway(), owner.token("prefix:b/pub/", "ts")
    r = g.req("GET", "/b/pub/old", tok)
    assert r.status == 200 and not secrets_in(r.body) and r.body[:200_000] == parquet[:200_000]
    assert g.req("GET", "/b/pub/evil", tok, rng=(0, 200_000)).verdict == "REJECTED_TAMPER"


# --------------------------------------------------------------------------------------- unreliable storage

def test_transient_errors_are_retried_and_never_called_tampering(gateway, sealed, owner):
    g, tok = gateway("--block-cache-mb", 0), owner.token("prefix:b/pub/")
    sealed.fail_next = 2
    assert g.req("GET", T, tok, rng=(0, 99)).status == 206
    sealed.fail_next = 99
    r = g.req("GET", T, tok, rng=(0, 99))
    assert (r.status, r.verdict) == (503, "UPSTREAM_UNAVAILABLE") and b"SlowDown" in r.body and r.headers["retry-after"]
    sealed.fail_next = 0
    sealed.objects["b/pub/t.parquet"] = sealed.objects["b/pub/t.parquet"][:1000]
    assert g.req("GET", T, tok, rng=(500, 70_000)).verdict == "OBJECT_CHANGED"


def test_reseal_through_another_replica_is_picked_up(gateway, sealed, owner, parquet):
    g, tok = gateway("--sidecar-ttl", 3600), owner.token("prefix:b/pub/")
    assert g.req("GET", T, tok).body == parquet
    new = io.BytesIO()
    pq.write_table(pa.table({"ts": [1, 2, 3]}), new)
    new = new.getvalue()
    sealed.objects |= {"b/pub/t.parquet": new, "b/pub/t.parquet.vslice": owner.seal(new, "--object", "b/pub/t.parquet")}
    assert g.req("GET", T, tok).body == new


# ------------------------------------------------------------------------------------------------- writing

def test_put_needs_write_permission_in_scope(gateway, sealed, owner, parquet):
    g = gateway("--sealer-key", owner.key)
    before = dict(sealed.objects)
    assert g.req("PUT", "/b/pub/n", None, parquet).status == 401
    assert g.req("PUT", "/b/pub/n", owner.token("prefix:b/pub/"), parquet).verdict == "DENIED_WRITE"
    w = owner.token("prefix:b/pub/", "*", "rw")
    assert g.req("PUT", "/b/secret/n", w, parquet).verdict == "DENIED_WRITE"
    assert g.req("PUT", "/b/pub/../secret/n", w, parquet).status == 400
    assert g.req("PUT", "/b/pub/n?acl", w, parquet).status == 501 and g.req("GET", T + "?versionId=1", w).status == 501
    assert g.req("PUT", "/b/pub/n", w, parquet, x_amz_content_sha256="0" * 64).verdict == "CONTENT_SHA256_MISMATCH"
    assert g.req("PUT", "/b/pub/n", w, b"neither format").verdict == "SEAL_FAILED"
    assert sealed.objects == before
    assert g.req("PUT", "/b/pub/n", w, parquet).status == 200
    assert b"object=b/pub/n\n" in sealed.objects["b/pub/n.vslice"] and g.req("GET", "/b/pub/n", w).body == parquet


def test_hostile_uploads_do_not_crash_the_gateway(gateway, storage, owner):
    g, w = gateway("--sealer-key", owner.key, "--max-put-mb", 5), owner.token("prefix:b/", "*", "rw")
    for fill in (b"\x1c", b"\x19", b"\xff"):
        body = b"PAR1" + fill * 3_000_000 + struct.pack("<I", 3_000_000) + b"PAR1"
        assert g.req("PUT", "/b/bomb", w, body).verdict == "SEAL_FAILED"
    assert g.req("PUT", "/b/big", w, bytes(6 << 20)).status == 413
    assert g.req("GET", "/__healthz").status == 200 and storage.objects == {}


def test_sidecar_dir_cannot_be_escaped(gateway, storage, owner, parquet, tmp_path):
    d = tmp_path / "sidecars"
    d.mkdir()
    g, w = gateway("--sealer-key", owner.key, "--sidecar-dir", d), owner.token("prefix:*", "*", "rw")
    assert g.req("PUT", "/b/../../escaped", w, parquet).status == 400
    assert g.req("PUT", "/b/date=2024/x", w, parquet).status == 200
    assert (d / "b/date=2024/x.vslice").is_file() and not list(tmp_path.glob("escaped*")) and not list(d.rglob("*.tmp"))
    assert g.req("GET", "/b/date%3D2024/x", w).body == parquet


def test_concurrent_writers_leave_a_readable_object(gateway, storage, owner):
    g, w = gateway("--sealer-key", owner.key), owner.token("prefix:b/", "*", "rw")
    bodies = [tensors(1)[:-8] + struct.pack("<Q", i) for i in range(12)]
    with concurrent.futures.ThreadPoolExecutor(12) as ex:
        assert {r.status for r in ex.map(lambda b: g.req("PUT", "/b/k", w, b), bodies)} == {200}
    g.restart()
    r = g.req("GET", "/b/k", w)
    assert r.status == 200 and r.body in bodies


# ----------------------------------------------------------------------------------------------- operations

def test_audit_log_survives_hostile_ids_and_restarts(gateway, sealed, owner):
    g = gateway()
    g.req("GET", T, "x%0Ay\"~b")
    g.req("GET", T, owner.token("prefix:b/pub/", id="alice"), rng=(0, 9))
    g.restart()
    g.req("GET", "/b/secret/t.parquet", owner.token("prefix:b/pub/", id="bob"))
    r = g.receipts()
    assert [(x["seq"], x["verdict"], x["token_id"]) for x in r] == [(0, "MALFORMED_TOKEN", 'x\ny"'), (1, "VERIFIED", "alice"), (2, "TOKEN_SCOPE_MISMATCH", "bob")]
    assert r[1]["object"] == "b/pub/t.parquet" and r[1]["bytes_forwarded"] == 9


def test_two_gateways_cannot_share_an_audit_log(gateway, storage, owner):
    g = gateway()
    r = subprocess.run([BIN, "serve-s3", storage.url, "0", "--owner-pk", owner.pk], cwd=g.cwd, capture_output=True, text=True, timeout=10)
    assert r.returncode == 1 and "in use by another process" in r.stderr


def test_disconnecting_early_still_leaves_a_receipt(gateway, storage, owner):
    data = tensors(64)
    storage.objects |= {"b/m": data, "b/m.vslice": owner.seal(data)}
    g = gateway()
    c = http.client.HTTPConnection("127.0.0.1", g.port, timeout=20)
    c.request("GET", "/b/m", headers={"x-amz-security-token": owner.token("prefix:b/")})
    r = c.getresponse()
    r.read(100_000)
    r.close(); c.close()
    time.sleep(0.5)
    last = g.receipts()[-1]
    assert last["verdict"] == "CLIENT_ABORTED" and 100_000 <= last["bytes_forwarded"] < len(data)


def test_shutdown_lets_running_downloads_finish(gateway, storage, owner):
    data = tensors(20)
    storage.objects |= {"b/m": data, "b/m.vslice": owner.seal(data)}
    storage.chunk_delay = 0.1
    g = gateway()
    with concurrent.futures.ThreadPoolExecutor() as ex:
        f = ex.submit(g.req, "GET", "/b/m", owner.token("prefix:b/"))
        time.sleep(0.4)
        g.proc.terminate()
        assert not f.done() and f.result().body == data
    assert g.stop() == 0 and g.receipts()[-1]["verdict"] == "VERIFIED"


def test_memory_budget_smaller_than_a_segment_still_serves(gateway, storage, owner):
    data = tensors(12)
    storage.objects |= {"b/m": data, "b/m.vslice": owner.seal(data)}
    g, tok = gateway("--memory-mb", 2), owner.token("prefix:b/")
    with concurrent.futures.ThreadPoolExecutor(6) as ex:
        assert all(r.body == data for r in ex.map(lambda _: g.req("GET", "/b/m", tok), range(6)))


# --------------------------------------------------------------------------------------------- real clients

def s3_client(g, token):
    return boto3.client("s3", endpoint_url=f"http://127.0.0.1:{g.port}", aws_access_key_id="any", aws_secret_access_key="any", aws_session_token=token,
                        region_name="us-east-1", config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}))


def test_boto3_round_trip_and_listing(gateway, sealed, owner, parquet):
    c = s3_client(gateway("--sealer-key", owner.key), owner.token("prefix:b/pub/", "*", "rw"))
    c.put_object(Bucket="b", Key="pub/date=1/a b&c.parquet", Body=io.BytesIO(parquet))
    assert sealed.objects["b/pub/date=1/a b&c.parquet"] == parquet, "stored without aws-chunked framing"
    assert c.get_object(Bucket="b", Key="pub/date=1/a b&c.parquet")["Body"].read() == parquet
    top = c.list_objects_v2(Bucket="b", Delimiter="/")
    assert [p["Prefix"] for p in top["CommonPrefixes"]] == ["pub/"] and "Contents" not in top
    assert [o["Key"] for o in c.list_objects_v2(Bucket="b")["Contents"]] == ["pub/date=1/a b&c.parquet", "pub/t.parquet"]
    with pytest.raises(c.exceptions.ClientError, match="AccessDenied"):
        c.list_objects_v2(Bucket="b", Prefix="secret/")


def test_boto3_paginates_a_local_sidecar_dir(gateway, storage, owner, parquet, tmp_path):
    d = tmp_path / "sidecars"
    d.mkdir()
    c = s3_client(gateway("--sealer-key", owner.key, "--sidecar-dir", d), owner.token("prefix:b/", "*", "rw"))
    for i in range(7): c.put_object(Bucket="b", Key=f"k{i}", Body=parquet)
    pages = list(c.get_paginator("list_objects_v2").paginate(Bucket="b", PaginationConfig={"PageSize": 3}))
    assert [len(p["Contents"]) for p in pages] == [3, 3, 1]
    assert [o["Key"] for p in pages for o in p["Contents"]] == [f"k{i}" for i in range(7)]


def test_signed_upstream_requests_match_botocore(gateway, sealed, owner):
    """A gateway that signs with real credentials in front of one that lets us read the signature."""
    from botocore.auth import S3SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    import botocore.auth, datetime
    seen = {}
    handler = sealed.server.RequestHandlerClass
    real = handler.do_GET
    def spy(self):
        seen[self.path] = dict(self.headers)
        real(self)
    handler.do_GET = spy
    data = sealed.objects["b/pub/t.parquet"]
    sealed.objects |= {"b/pub/d=1/x y": data, "b/pub/d=1/x y.vslice": owner.seal(data)}
    g = gateway(env={"UPSTREAM_AWS_ACCESS_KEY_ID": "AK", "UPSTREAM_AWS_SECRET_ACCESS_KEY": "SK", "UPSTREAM_AWS_SESSION_TOKEN": "ST"})
    tok = owner.token("prefix:b/pub/")
    assert g.req("GET", "/b/pub/d=1/x%20y", tok, rng=(0, 9)).status == 206
    assert g.req("GET", "/b?list-type=2&prefix=pub/d%3D1/", tok).status == 200
    assert len(seen) == 3
    for path, h in seen.items():
        h = {k.lower(): v for k, v in h.items()}
        want = AWSRequest("GET", sealed.url + path, headers={"x-amz-content-sha256": h["x-amz-content-sha256"], **({"range": h["range"]} if "range" in h else {})})
        auth = S3SigV4Auth(Credentials("AK", "SK", "ST"), "s3", "us-east-1")
        want.context["timestamp"] = h["x-amz-date"]
        want.headers["X-Amz-Date"], want.headers["X-Amz-Security-Token"] = h["x-amz-date"], "ST"
        sig = auth.signature(auth.string_to_sign(want, auth.canonical_request(want)), want)
        assert h["authorization"].endswith("Signature=" + sig), path


def duck(g, token):
    import duckdb
    con = duckdb.connect()
    try:
        con.execute("INSTALL httpfs; LOAD httpfs")
    except duckdb.Error:
        # Offline: the same signed extension, from the `duckdb-extension-httpfs` wheel if someone installed it.
        spec = importlib.util.find_spec("duckdb_extension_httpfs")
        files = list(Path(spec.origin).parent.glob(f"extensions/v{duckdb.__version__}/httpfs.duckdb_extension")) if spec else []
        if not files:
            assert not os.environ.get("CI"), "the DuckDB test must not be skipped in CI"
            pytest.skip("DuckDB's httpfs extension is unavailable")
        con.execute(f"LOAD '{files[0]}'")
    con.execute(f"CREATE SECRET (TYPE s3, KEY_ID 'any', SECRET 'any', SESSION_TOKEN '{token}', REGION 'us-east-1', ENDPOINT '127.0.0.1:{g.port}', USE_SSL false, URL_STYLE 'path')")
    return con


def test_duckdb_glob_with_a_scoped_token(gateway, sealed, owner):
    for ext in ("", ".vslice"): sealed.objects["b/pub/sub/u.parquet" + ext] = sealed.objects["b/pub/t.parquet" + ext]
    data = sealed.objects["b/pub/t.parquet"]
    sealed.objects["b/pub/sub/u.parquet.vslice"] = owner.seal(data)
    con = duck(gateway(), owner.token("prefix:b/pub/", "ts"))
    assert con.execute("SELECT count(*), max(ts), sum(ts) FROM 's3://b/pub/**/*.parquet'").fetchone() == (2 * ROWS, ROWS - 1, ROWS * (ROWS - 1))
    assert con.execute("SELECT count(*) FROM 's3://b/pub/t.parquet' WHERE ts > 199990").fetchone() == (9,)
    for q in ("SELECT min(salary) FROM 's3://b/pub/t.parquet'", "SELECT max(ts) FROM 's3://b/secret/t.parquet'"):
        with pytest.raises(Exception, match="403|HTTP|Forbidden"):
            con.execute(q).fetchall()
