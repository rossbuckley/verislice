"""The gateway in front of a real S3 server, which checks every signature and enforces S3's own rules.

Set VERISLICE_TEST_S3 to `http://access:secret@host:port` of a server you can fill with test buckets.
"""
import concurrent.futures, os, urllib.parse, uuid

import boto3
import pytest
from boto3.s3.transfer import TransferConfig
from botocore.config import Config
from botocore.exceptions import ClientError

from test_gateway import duck, s3_client, tensors

URL = os.environ.get("VERISLICE_TEST_S3")
pytestmark = pytest.mark.skipif(not URL, reason="VERISLICE_TEST_S3 is not set")
MB = 1 << 20


@pytest.fixture(params=["versioned", "unversioned"])
def real(request, storage, gateway, owner):
    """(client of the real server, bucket, two replicas, write token)"""
    u = urllib.parse.urlsplit(URL)
    storage.url = f"{u.scheme}://{u.hostname}:{u.port}"
    env = {"UPSTREAM_AWS_ACCESS_KEY_ID": u.username, "UPSTREAM_AWS_SECRET_ACCESS_KEY": u.password}
    s3 = boto3.client("s3", endpoint_url=storage.url, aws_access_key_id=u.username, aws_secret_access_key=u.password, region_name="us-east-1",
                      config=Config(s3={"addressing_style": "path"}))
    b = f"t{uuid.uuid4().hex[:12]}"
    s3.create_bucket(Bucket=b)
    if request.param == "versioned": s3.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Enabled"})
    gs = [gateway("--sealer-key", owner.key, "--sidecar-ttl", 0, "--require-binding", env=env) for _ in range(2)]
    return s3, b, gs, owner.token(f"prefix:{b}/", "*", "rw"), request.param == "versioned"


def test_round_trips(real, parquet, tmp_path):
    s3, b, gs, w, versioned = real
    c, d = (s3_client(g, w) for g in gs)
    key = "date=2026-01-01/a b+c&(é).parquet"
    c.put_object(Bucket=b, Key=key, Body=parquet)
    assert s3.get_object(Bucket=b, Key=key)["Body"].read() == d.get_object(Bucket=b, Key=key)["Body"].read() == parquet
    data = tensors(40)
    (tmp_path / "f").write_bytes(data)
    c.upload_file(str(tmp_path / "f"), b, key, Config=TransferConfig(multipart_threshold=MB, multipart_chunksize=8 * MB))
    assert d.get_object(Bucket=b, Key=key, Range="bytes=1-20000000")["Body"].read() == data[1:20000001]
    assert (b"\nversion_id=" in s3.get_object(Bucket=b, Key=key + ".vslice")["Body"].read()[:2000]) == versioned
    assert [o["Key"] for o in d.list_objects_v2(Bucket=b, Prefix="date=")["Contents"]] == [key]


def test_multipart_rules_and_cleanup(real):
    s3, b, gs, w, _ = real
    c, d = (s3_client(g, w) for g in gs)
    up = c.create_multipart_upload(Bucket=b, Key="k")["UploadId"]
    parts = [{"PartNumber": n, "ETag": x.upload_part(Bucket=b, Key="k", UploadId=up, PartNumber=n, Body=bytes(MB))["ETag"]} for n, x in ((1, c), (2, d))]
    with pytest.raises(ClientError, match="EntityTooSmall"): c.complete_multipart_upload(Bucket=b, Key="k", UploadId=up, MultipartUpload={"Parts": parts})
    d.abort_multipart_upload(Bucket=b, Key="k", UploadId=up)
    assert not s3.list_multipart_uploads(Bucket=b).get("Uploads")
    with pytest.raises(ClientError, match="NoSuchUpload"): c.upload_part(Bucket=b, Key="k", UploadId=up, PartNumber=1, Body=b"x")


def test_overwrites_from_two_replicas(real):
    s3, b, gs, w, versioned = real
    if not versioned: pytest.skip("needs versions")
    bodies = [tensors(2)[:-1] + bytes([i]) for i in range(10)]
    assert gs[0].req("PUT", f"/{b}/k", w, bodies[0]).status == 200
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        puts = [ex.submit(gs[i % 2].req, "PUT", f"/{b}/k", w, bodies[i % 10]) for i in range(60)]
        gets = [ex.submit(gs[i % 2].req, "GET", f"/{b}/k", w) for i in range(200)]
        assert {f.result().status for f in puts} == {200}
        assert all(f.result().status == 200 and f.result().body in bodies for f in gets)


def test_duckdb_writes_and_reads_back(real):
    _, b, gs, w, _ = real
    con = duck(gs[0], w)
    con.execute(f"COPY (SELECT range AS i, hash(range) AS h FROM range(3_000_000)) TO 's3://{b}/x.parquet' (FORMAT parquet)")
    assert con.execute(f"SELECT count(*), max(i) FROM 's3://{b}/*.parquet'").fetchone() == (3_000_000, 2_999_999)
