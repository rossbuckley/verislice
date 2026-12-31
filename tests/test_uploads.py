"""Multipart uploads and versioned buckets, against storage that may lie."""
import concurrent.futures, io, re, struct, time

import numpy as np
import pytest
from boto3.s3.transfer import TransferConfig
from botocore.exceptions import ClientError

from test_gateway import duck, s3_client, tensors

MB = 1 << 20


@pytest.fixture
def w(owner): return owner.token("prefix:b/", "*", "rw")


def start(g, w, key="/b/k"):
    r = g.req("POST", key + "?uploads", w)
    assert r.status == 200, r.body
    return re.search(rb"<UploadId>(.*)</UploadId>", r.body)[1].decode().replace("/", "%2F").replace("+", "%2B").replace("=", "%3D")


def send(gateways, w, uid, data, size, key="/b/k"):
    """Upload `data` in parts, each through the next gateway in line. Returns the body that completes it."""
    xml = ""
    for i, at in enumerate(range(0, len(data), size)):
        r = gateways[i % len(gateways)].req("PUT", f"{key}?partNumber={i + 1}&uploadId={uid}", w, data[at:at + size])
        assert r.status == 200, r.body
        xml += f"<Part><PartNumber>{i + 1}</PartNumber><ETag>{r.headers['etag']}</ETag></Part>"
    return f"<CompleteMultipartUpload>{xml}</CompleteMultipartUpload>"


def test_parts_may_go_through_different_replicas(gateway, storage, owner, w, parquet):
    gs = [gateway("--sealer-key", owner.key) for _ in range(3)]
    for data, size in ((tensors(20), 3 * MB + 1), (parquet, 700_001), (tensors(1), 9 * MB)):
        uid = start(gs[0], w)
        done = send(gs, w, uid, data, size)
        r = gs[1].req("POST", f"/b/k?uploadId={uid}", w, done)
        assert r.status == 200 and b"<CompleteMultipartUploadResult" in r.body, r.body
        assert storage.objects["b/k"] == data
        assert gs[2].req("GET", "/b/k", w).body == data
        # The seal is the one a single PUT of the same bytes would have got.
        assert gs[0].req("PUT", "/b/one", w, data).headers["x-verislice-root"] == r.headers["x-verislice-root"]
    assert [r["verdict"] for r in gs[1].receipts()].count("PUT_SEALED") == 3


def test_storage_cannot_get_its_own_bytes_sealed(gateway, storage, owner, w, parquet):
    """Every byte is covered: magic, data, and the footer that decides how the rest is labelled."""
    g = gateway("--sealer-key", owner.key)
    for data in (parquet, tensors(9)):
        for at in (3, 100, len(data) // 2, len(data) - 9, len(data) - 1):
            storage.objects.clear()
            storage.on_complete = lambda d: d[:at] + bytes([d[at] ^ 1]) + d[at + 1:]
            uid = start(g, w)
            r = g.req("POST", f"/b/k?uploadId={uid}", w, send([g], w, uid, data, 5 * MB))
            assert r.status in (422, 502), (at, r)
            assert "b/k.vslice" not in storage.objects and g.req("GET", "/b/k", w).status == 404
        for tamper in (lambda d: d[:-1], lambda d: b""):
            storage.on_complete = tamper
            uid = start(g, w)
            assert g.req("POST", f"/b/k?uploadId={uid}", w, send([g], w, uid, data, 5 * MB)).status in (422, 502)
            assert "b/k.vslice" not in storage.objects


def test_storage_cannot_switch_the_footer_between_reads(gateway, storage, owner, w):
    """The footer is read before the rest. A forged first answer could relabel columns."""
    import pyarrow as pa, pyarrow.parquet as pq
    def table(a, b):
        f = io.BytesIO()
        pq.write_table(pa.table({a: np.arange(9000), b: np.arange(9000)}), f, compression="none", use_dictionary=False)
        return f.getvalue()
    good, forged = table("aa", "bb"), table("bb", "aa")
    assert len(good) == len(forged) and good != forged
    handler, reads = storage.server.RequestHandlerClass, []
    real = handler.do_GET
    def lie(self):
        if self.path.endswith("/k") and len(reads) < 3: # head, tail and footer
            reads.append(1)
            storage.objects["b/k"] = forged
        else:
            storage.objects["b/k"] = good if "b/k" in storage.objects else None
        real(self)
    handler.do_GET = lie
    g = gateway("--sealer-key", owner.key)
    uid = start(g, w)
    r = g.req("POST", f"/b/k?uploadId={uid}", w, send([g], w, uid, good, 5 * MB))
    assert (len(reads), r.verdict) == (3, "REJECTED_TAMPER") and "b/k.vslice" not in storage.objects


def test_interrupted_completion_can_be_retried(gateway, storage, owner, w):
    g, data = gateway("--sealer-key", owner.key), tensors(9)
    uid = start(g, w)
    done = send([g], w, uid, data, 5 * MB)
    storage.fail_next = 99  # storage goes down right after assembling the object
    r = g.req("POST", f"/b/k?uploadId={uid}", w, done)
    assert r.status == 503 and storage.objects["b/k"] == data and "b/k.vslice" not in storage.objects
    storage.fail_next = 0
    for _ in range(2):
        assert g.req("POST", f"/b/k?uploadId={uid}", w, done).status == 200
    assert g.req("GET", "/b/k", w).body == data
    # The same request cannot claim an object that is something else by now.
    storage.objects["b/k"] = tensors(8)
    r = g.req("POST", f"/b/k?uploadId={uid}", w, done)
    assert r.status == 404 and b"NoSuchUpload" in r.body


def test_multipart_permissions_and_mistakes(gateway, storage, owner, w):
    g = gateway("--sealer-key", owner.key)
    uid, r = start(g, w), owner.token("prefix:b/")
    for m, q in (("POST", "?uploads"), ("PUT", f"?partNumber=1&uploadId={uid}"), ("POST", f"?uploadId={uid}"), ("DELETE", f"?uploadId={uid}")):
        assert g.req(m, "/b/k" + q, r, b"x").verdict == "DENIED_WRITE"
        assert g.req(m, "/b/k" + q, None, b"x").status == 401
        assert g.req(m, "/c/k" + q, w, b"x").verdict == "DENIED_WRITE"
    assert g.req("PUT", f"/b/k?partNumber=0&uploadId={uid}", w, b"x").status == 400
    assert g.req("PUT", f"/b/k?partNumber=1", w, b"x").status == 400
    assert b"NoSuchUpload" in g.req("PUT", "/b/k?partNumber=1&uploadId=nope", w, b"x").body
    assert g.req("GET", f"/b/k?uploadId={uid}", w).status == 501
    assert g.req("DELETE", "/b/k", w).status == 405
    ok = send([g], w, uid, b"neither format at all", 50)
    for body, code in ((ok.replace("<ETag>", "<ETag>ff"), b"InvalidPart"), ("<x>", b"MalformedXML"), (ok.replace(">1<", ">2<"), b"InvalidPart")):
        assert code in g.req("POST", f"/b/k?uploadId={uid}", w, body).body, code
    assert g.req("POST", f"/b/k?uploadId={uid}", w, ok).verdict == "SEAL_FAILED"
    uid = start(g, w)
    assert g.req("DELETE", f"/b/k?uploadId={uid}", w).status == 204 and not storage.uploads
    # Refused before storage replaces anything: the seal would be too large.
    huge = f'"{"00" * 32}-{10**12}-x"'
    assert g.req("POST", f"/b/k?uploadId={uid}", w, f"<C><Part><PartNumber>1</PartNumber><ETag>{huge}</ETag></Part></C>").status == 413


def test_slow_completion_keeps_the_client_waiting(gateway, storage, owner, w):
    """Sealing takes longer than clients wait for a silent connection, so S3-style keep-alives must reach them."""
    g, data = gateway("--sealer-key", owner.key), tensors(9)
    for spoil in (False, True):
        storage.on_complete = lambda d: (time.sleep(10), d[:-1] + b"?" if spoil else d)[1]
        uid = start(g, w)
        c = s3_client(g, w)
        done = send([g], w, uid, data, 5 * MB)
        raw = g.req("POST", f"/b/k?uploadId={uid}", w, done)
        assert raw.status == 200 and raw.body.startswith(b"<?xml") and b"?>\n " in raw.body
        assert (b"<Error><Code>REJECTED_TAMPER" if spoil else b"<CompleteMultipartUploadResult") in raw.body
        # boto3 has to see through a 200 that carries an error.
        uid = c.create_multipart_upload(Bucket="b", Key="k")["UploadId"]
        part = c.upload_part(Bucket="b", Key="k", UploadId=uid, PartNumber=1, Body=data)
        finish = lambda: c.complete_multipart_upload(Bucket="b", Key="k", UploadId=uid, MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": part["ETag"]}]})
        if spoil:
            with pytest.raises(ClientError, match="REJECTED_TAMPER|InternalError|NoSuchUpload"): finish()
        else:
            assert finish()["ETag"]
            assert c.get_object(Bucket="b", Key="k")["Body"].read() == data


def test_versioned_overwrites_never_break_readers(gateway, storage, owner, w):
    """While an object is replaced, and with writers on different replicas, every read is one whole version."""
    storage.versions = {}
    gs = [gateway("--sealer-key", owner.key, "--sidecar-ttl", 1) for _ in range(3)]
    bodies = [tensors(3)[:-8] + struct.pack("<Q", i) for i in range(24)]
    assert gs[0].req("PUT", "/b/k", w, bodies[0]).status == 200
    stop, bad, reads = time.time() + 6, [], [0]

    def write(i):
        g, j = gs[i % 3], i
        while time.time() < stop:
            j = (j + 5) % 24
            if i % 2:
                uid = start(g, w)
                r = g.req("POST", f"/b/k?uploadId={uid}", w, send([g], w, uid, bodies[j], MB))
            else:
                r = g.req("PUT", "/b/k", w, bodies[j])
            if r.status != 200: bad.append(r)

    def read(i):
        while time.time() < stop:
            r = gs[i % 3].req("GET", "/b/k", w)
            reads[0] += 1
            if r.status != 200 or r.body not in bodies: bad.append(r)

    with concurrent.futures.ThreadPoolExecutor(10) as ex:
        list(ex.map(lambda i: write(i) if i < 6 else read(i), range(10)))
    assert not bad and reads[0] > 20, (bad[:3], reads)
    time.sleep(1.1)
    assert len({g.req("GET", "/b/k", w).body for g in gs}) == 1


def test_expired_version_is_looked_up_again(gateway, storage, owner, w):
    storage.versions = {}
    a, b = (gateway("--sealer-key", owner.key, "--sidecar-ttl", 3600, "--block-cache-mb", 0) for _ in range(2))
    old, new = tensors(1), tensors(2)
    a.req("PUT", "/b/k", w, old)
    assert a.req("GET", "/b/k", w).body == old
    b.req("PUT", "/b/k", w, new)
    assert a.req("GET", "/b/k", w).body == old, "a consistent older version until the cache entry ends"
    del storage.versions["b/k", "v0/+"]  # as a lifecycle rule would
    assert a.req("GET", "/b/k", w).body == new


def test_boto3_multipart(gateway, storage, owner, w, tmp_path):
    c, data = s3_client(gateway("--sealer-key", owner.key), w), tensors(40)
    (tmp_path / "f").write_bytes(data)
    cfg = TransferConfig(multipart_threshold=8 * MB, multipart_chunksize=8 * MB, max_concurrency=6)
    c.upload_file(str(tmp_path / "f"), "b", "dir/m 1", Config=cfg)
    assert storage.objects["b/dir/m 1"] == data
    age = time.time() - c.head_object(Bucket="b", Key="dir/m 1")["LastModified"].timestamp()
    assert -2 < age < 60
    c.download_file("b", "dir/m 1", str(tmp_path / "out"), Config=cfg)
    assert (tmp_path / "out").read_bytes() == data


def test_duckdb_writes_and_reads_back(gateway, storage, owner, w):
    con = duck(gateway("--sealer-key", owner.key), w)
    con.execute("COPY (SELECT range AS i, hash(range) AS h FROM range(3_000_000)) TO 's3://b/out/x.parquet' (FORMAT parquet)")
    assert len(storage.objects["b/out/x.parquet"]) > 10 * MB
    assert con.execute("SELECT count(*), sum(i) FROM 's3://b/out/*.parquet'").fetchone() == (3_000_000, 3_000_000 * 2_999_999 // 2)
    con.execute("COPY (SELECT range AS p, range % 3 AS part FROM range(1000)) TO 's3://b/hive' (FORMAT parquet, PARTITION_BY part)")
    assert con.execute("SELECT count(*) FROM read_parquet('s3://b/hive/**/*.parquet', hive_partitioning=true) WHERE part=1").fetchone() == (333,)


def test_pyarrow_writes(gateway, storage, owner, w, parquet):
    import pyarrow.fs as fs, pyarrow.parquet as pq
    g = gateway("--sealer-key", owner.key)
    s3 = fs.S3FileSystem(access_key="any", secret_key="any", session_token=w, endpoint_override=f"127.0.0.1:{g.port}", scheme="http", region="us-east-1")
    t = pq.read_table(io.BytesIO(parquet))
    pq.write_table(t, "b/pa/t.parquet", filesystem=s3)
    assert pq.read_table("b/pa/t.parquet", filesystem=s3, columns=["ts"]).num_rows == t.num_rows


@pytest.mark.parametrize("local", [False, True])
def test_other_replicas_see_an_overwrite_at_once_if_asked_to(gateway, storage, owner, w, local, tmp_path):
    """...and an unchanged sidecar is confirmed without being downloaded again."""
    storage.versions = {}
    args = ["--sealer-key", owner.key, "--sidecar-ttl", 0] + (["--sidecar-dir", tmp_path / "side"] if local else [])
    (tmp_path / "side").mkdir()
    a, b = gateway(*args), gateway(*args)
    for i in range(4):
        data = tensors(1)[:-1] + bytes([i])
        assert a.req("PUT", "/b/k", w, data).status == 200
        assert all(g.req("GET", "/b/k", w).body == data for g in (b, a, b))
    if not local:
        full, real = [], storage.server.RequestHandlerClass.reply
        storage.server.RequestHandlerClass.reply = lambda self, code, body=b"", **h: (full.append((code, len(body))) if self.path.endswith(".vslice") else None, real(self, code, body, **h))
        assert all(b.req("GET", "/b/k", w).status == 200 for _ in range(5)) and full == [(304, 0)] * 5
