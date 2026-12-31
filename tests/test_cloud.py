"""AWS credentials, signing keys the gateway does not hold, and per-customer limits."""
import base64, concurrent.futures, datetime, json, os, stat, subprocess, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from conftest import ADMIN, BIN, cli
from test_gateway import T, tensors


class Aws:
    """STS, KMS, and the container and instance credential endpoints. Checks what it is sent."""

    def __init__(self):
        self.key, self.issued, self.lifetime, self.down, self.kms_errors, self.log = Ed25519PrivateKey.generate(), 0, 3600, False, [], []
        aws = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_): pass

            def reply(self, code, body):
                body = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                aws.log.append(self.path)
                if aws.down: return self.reply(500, "")
                if self.path == "/pod":
                    return self.reply(200, aws.creds("Token")) if self.headers["Authorization"] == "pod-secret" else self.reply(401, "")
                if self.headers["X-aws-ec2-metadata-token"] != "imds-token": return self.reply(401, "")
                role = self.path.removeprefix("/latest/meta-data/iam/security-credentials/")
                self.reply(200, aws.creds("Token") if role == "my-role" else "my-role\n")

            def do_PUT(self):
                ok = self.path == "/latest/api/token" and self.headers["X-aws-ec2-metadata-token-ttl-seconds"]
                self.reply(200 if ok and not aws.down else 403, "imds-token")

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                aws.log.append(self.headers.get("X-Amz-Target") or self.path)
                if aws.down: return self.reply(500, "")
                if self.headers.get("X-Amz-Target"): return self.kms(json.loads(raw), raw)
                q = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode()).items()}
                if (q["Action"], q["WebIdentityToken"], q["RoleArn"]) != ("AssumeRoleWithWebIdentity", "jwt+/=", "arn:aws:iam::1:role/r"): return self.reply(403, "")
                c = aws.creds("SessionToken")
                self.reply(200, "<R xmlns='x'><AssumeRoleWithWebIdentityResult><Credentials>" + "".join(f"<{k}>{v}</{k}>" for k, v in c.items()) + "</Credentials></AssumeRoleWithWebIdentityResult></R>")

            def kms(self, q, raw):
                assert self.signature_ok(raw), "bad signature on a KMS request"
                if aws.kms_errors: return self.reply(400, {"__type": aws.kms_errors.pop()})
                if q["KeyId"] != "alias/owner": return self.reply(400, {"__type": "NotFoundException", "message": "no such key"})
                if self.headers["X-Amz-Target"] == "TrentService.GetPublicKey":
                    der = aws.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
                    return self.reply(200, {"PublicKey": base64.b64encode(der).decode(), "KeySpec": "ECC_NIST_EDWARDS25519"})
                assert (q["MessageType"], q["SigningAlgorithm"]) == ("RAW", "ED25519_SHA_512")
                self.reply(200, {"Signature": base64.b64encode(aws.key.sign(base64.b64decode(q["Message"]))).decode()})

            def signature_ok(self, raw):
                from botocore.auth import SigV4Auth
                from botocore.awsrequest import AWSRequest
                from botocore.credentials import Credentials
                h = {k.lower(): v for k, v in self.headers.items()}
                names = h["authorization"].split("SignedHeaders=")[1].split(",")[0].split(";")
                assert "x-amz-target" in names and "host" in names
                r = AWSRequest("POST", aws.url + "/", data=raw, headers={n: h[n] for n in names})
                r.context["timestamp"] = h["x-amz-date"]
                ak = h["authorization"].split("Credential=")[1].split("/")[0]
                auth = SigV4Auth(Credentials(ak, "SK", None), "kms", "eu-west-1")
                return h["authorization"].endswith(auth.signature(auth.string_to_sign(r, auth.canonical_request(r)), r))

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def creds(self, token_name):
        self.issued += 1
        exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=self.lifetime)
        return {"AccessKeyId": f"AK{self.issued}", "SecretAccessKey": "SK", token_name: f"ST{self.issued}", "Expiration": exp.strftime("%Y-%m-%dT%H:%M:%SZ")}


@pytest.fixture
def aws():
    a = Aws()
    yield a
    a.server.shutdown()
    a.server.server_close()


@pytest.fixture
def key_ids(sealed):
    """Access keys storage sees, in order. Add to `expired` to have it reject one."""
    seen, handler, real = [], sealed.server.RequestHandlerClass, sealed.server.RequestHandlerClass.do_GET
    def spy(self):
        ak = (self.headers["Authorization"] or "Credential=none/").split("Credential=")[1].split("/")[0]
        seen.append(ak)
        if ak in expired: return self.reply(400, b"<Error><Code>ExpiredToken</Code></Error>")
        real(self)
    handler.do_GET, expired = spy, set()
    return type("Seen", (), {"ids": seen, "expired": expired})


NO_AWS = {k: "" for k in os.environ if k.startswith("AWS_")} | {"HOME": "/nonexistent", "no_proxy": "*"}


def sources(aws, tmp_path):
    (tmp_path / "jwt").write_text("jwt+/=\n")
    (tmp_path / "ini").write_text("[default]\naws_access_key_id = AKfile\naws_secret_access_key = SK\n")
    (tmp_path / "auth").write_text("pod-secret\n")
    return {
        "env": {"AWS_ACCESS_KEY_ID": "AKenv", "AWS_SECRET_ACCESS_KEY": "SK"},
        "web identity": {"AWS_WEB_IDENTITY_TOKEN_FILE": tmp_path / "jwt", "AWS_ROLE_ARN": "arn:aws:iam::1:role/r", "AWS_ENDPOINT_URL_STS": aws.url},
        "file": {"AWS_SHARED_CREDENTIALS_FILE": tmp_path / "ini"},
        "container": {"AWS_CONTAINER_CREDENTIALS_FULL_URI": aws.url + "/pod", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": tmp_path / "auth"},
        "instance": {"AWS_EC2_METADATA_SERVICE_ENDPOINT": aws.url},
    }


@pytest.mark.parametrize("name", ["env", "web identity", "file", "container", "instance"])
def test_every_credential_source(gateway, sealed, owner, aws, key_ids, tmp_path, name):
    env = NO_AWS | {k: str(v) for k, v in sources(aws, tmp_path)[name].items()}
    g = gateway("--upstream-auth", "aws", env=env)
    assert g.req("GET", T, owner.token("prefix:b/pub/")).status == 200
    assert set(key_ids.ids) == {{"env": "AKenv", "file": "AKfile"}.get(name, "AK1")} and aws.issued <= 1


def test_credentials_renew_without_disturbing_traffic(gateway, sealed, owner, aws, key_ids, tmp_path):
    aws.lifetime = 38  # inside the renewal window from the start, and unusable after 8 s
    env = NO_AWS | {k: str(v) for k, v in sources(aws, tmp_path)["instance"].items()}
    g, tok = gateway("--upstream-auth", "aws", "--block-cache-mb", 0, env=env), owner.token("prefix:b/pub/")
    get = lambda *_: g.req("GET", T, tok, rng=(0, 99)).status
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        stop, codes = time.time() + 13, []
        while time.time() < stop:
            codes += ex.map(get, range(8))
            time.sleep(0.05)
        assert set(codes) == {206}
        assert 2 <= aws.issued <= 4 and len(set(key_ids.ids)) >= 2, "renewed, but not on every request"

        # With the source down, the last set is used for as long as it lasts, then requests fail as retryable.
        aws.down = True
        assert set(ex.map(get, range(8))) == {206}
        time.sleep(9)
        before = len(aws.log)
        assert set(ex.map(get, range(24))) == {503}
        assert len(aws.log) - before <= 2, "an outage must not cause a flood"
        aws.down = False
        time.sleep(5)
        assert get() == 206


def test_early_expiry_is_recovered_from(gateway, sealed, owner, aws, key_ids, tmp_path):
    env = NO_AWS | {k: str(v) for k, v in sources(aws, tmp_path)["container"].items()}
    g, tok = gateway("--upstream-auth", "aws", "--block-cache-mb", 0, env=env), owner.token("prefix:b/pub/")
    assert g.req("GET", T, tok).status == 200
    time.sleep(5.1)
    key_ids.expired.add("AK1")
    assert g.req("GET", T, tok, rng=(0, 9)).status == 206 and key_ids.ids[-1] == "AK2"


def test_gateway_without_credentials_does_not_start(tmp_path, owner, aws):
    env = {**os.environ, **NO_AWS, "AWS_EC2_METADATA_DISABLED": "true"}
    r = subprocess.run([BIN, "serve-s3", "http://127.0.0.1:1", "0", "--owner-pk", owner.pk, "--upstream-auth", "aws"], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=20)
    assert r.returncode == 1 and "AWS credentials" in r.stderr


# ------------------------------------------------------------------------------------------------ signing keys

def kms_env(aws, monkeypatch):
    env = NO_AWS | {"AWS_ENDPOINT_URL_KMS": aws.url, "AWS_REGION": "eu-west-1", "AWS_ACCESS_KEY_ID": "AK", "AWS_SECRET_ACCESS_KEY": "SK"}
    for k, v in env.items(): monkeypatch.setenv(k, v)


def test_kms_seals_mints_and_survives_throttling(gateway, storage, owner, aws, monkeypatch, tmp_path):
    kms_env(aws, monkeypatch)
    owner.key, owner.pk = "awskms:alias/owner", cli("pubkey", "awskms:alias/owner").stdout.strip()
    g, data, w = gateway("--sealer-key", owner.key), tensors(1), owner.token("prefix:b/", "*", "rw")
    aws.kms_errors = ["ThrottlingException"] * 2
    assert g.req("PUT", "/b/k", w, data).status == 200 and g.req("GET", "/b/k", w).body == data
    assert json.loads(g.req("GET", "/__info").body)["zero_secrets"] is True
    storage.objects |= {"b/cli": data, "b/cli.vslice": owner.seal(data, "--object", "b/cli")}
    assert g.req("GET", "/b/cli", w).body == data

    before = dict(storage.objects)
    aws.key = Ed25519PrivateKey.generate()  # signatures that nobody could verify
    assert g.req("PUT", "/b/k", w, tensors(2)).verdict == "SIGNER_UNAVAILABLE"
    aws.down = True
    assert g.req("PUT", "/b/k", w, tensors(2)).status == 503
    assert storage.objects == before, "nothing is stored that cannot be sealed"


def test_kms_errors_are_explained(aws, monkeypatch):
    kms_env(aws, monkeypatch)
    assert "NotFoundException" in cli("pubkey", "awskms:nope", ok=False).stderr
    assert "fewer columns" in cli("mint", "--key-file", "awskms:alias/owner", "--scope", "prefix:b/", "--cols", "c" * 5000, ok=False).stderr


def test_external_signer(gateway, storage, owner, tmp_path):
    prog = tmp_path / "signer"
    prog.write_text(f"""#!{sys.executable}
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
k = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
print(k.public_key().public_bytes_raw().hex() if sys.argv[1] == "pubkey" else k.sign(bytes.fromhex(sys.stdin.read())).hex())
""")
    prog.chmod(prog.stat().st_mode | stat.S_IXUSR)
    owner.key, owner.pk = f"exec:{prog}", cli("pubkey", f"exec:{prog}").stdout.strip()
    g, w = gateway("--sealer-key", owner.key), owner.token("prefix:b/", "*", "rw")
    assert g.req("PUT", "/b/k", w, tensors(1)).status == 200 and g.req("GET", "/b/k", w).body == tensors(1)
    prog.write_text("#!/bin/sh\nexit 3\n")
    assert g.req("PUT", "/b/k2", w, tensors(1)).verdict == "SIGNER_UNAVAILABLE"


# ------------------------------------------------------------------------------------------------------ limits

def test_request_rate_is_per_customer(gateway, sealed, owner):
    g = gateway("--limit-rps", 20)
    a1, a2, b = (owner.token("prefix:b/pub/", id=i) for i in ("acme:1", "acme:2", "bob"))
    codes = [g.req("GET", T, t, rng=(0, 9)).status for _ in range(60) for t in (a1, a2)]
    assert codes.count(206) < 45 and codes.count(503) > 60
    r = g.req("GET", T, a1, rng=(0, 9))
    assert (r.verdict, r.headers["retry-after"]) == ("RATE_LIMITED", "1") and b"SlowDown" in r.body
    assert [g.req("GET", T, b, rng=(0, 9)).status for _ in range(10)] == [206] * 10
    time.sleep(1.1)
    assert g.req("GET", T, a2, rng=(0, 9)).status == 206
    assert b'RATE_LIMITED' in g.req("GET", "/__metrics", **ADMIN).body


def test_bandwidth_is_paced_and_does_not_slow_others(gateway, storage, owner):
    data = tensors(30)
    storage.objects |= {"b/k": data, "b/k.vslice": owner.seal(data)}
    g = gateway("--limit-mb-per-sec", 10, "--memory-mb", 24)
    slow, free = owner.token("prefix:b/", id="slow:1"), owner.token("prefix:b/", id="other")
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        t0 = time.time()
        big = [ex.submit(g.req, "GET", "/b/k", slow) for _ in range(2)]
        time.sleep(0.5)
        t1 = time.time()
        assert g.req("GET", "/b/k", free, rng=(0, 1 << 20)).status == 206 and time.time() - t1 < 1
        assert all(f.result().body == data for f in big)
    assert 4 < time.time() - t0 < 9  # 63 MB at 10 MB/s, less the burst and what was already in flight


def test_concurrency_limit_and_live_overrides(gateway, storage, owner, tmp_path):
    data, limits = tensors(30), tmp_path / "limits.json"
    storage.objects |= {"b/k": data, "b/k.vslice": owner.seal(data)}
    limits.write_text('{"vip": {"concurrency": 0}}')
    storage.chunk_delay = 0.2
    g = gateway("--limit-concurrency", 2, "--limits-file", limits, "--block-cache-mb", 0)
    burst = lambda who: sorted(ex.map(lambda i: g.req("GET", "/b/k", owner.token("prefix:b/", id=f"{who}:{i}")).status, range(5)))
    with concurrent.futures.ThreadPoolExecutor(5) as ex:
        assert burst("acme") == [200, 200, 503, 503, 503]
        assert burst("vip") == [200] * 5
        assert burst("acme") == [200, 200, 503, 503, 503], "places are given back when a download ends"
        limits.write_text('{"acme": {"concurrency": 5}}')
        time.sleep(2.5)
        assert burst("acme") == [200] * 5
        limits.write_text("{broken")  # keeps what was in force
        time.sleep(2.5)
        assert burst("acme") == [200] * 5
    bad = tmp_path / "bad.json"
    bad.write_text('{"a": {"rsp": 1}}')
    assert "unknown limit rsp" in cli("serve-s3", "http://127.0.0.1:1", "0", "--owner-pk", owner.pk, "--limits-file", bad, "--audit-log", tmp_path / "x", ok=False).stderr
