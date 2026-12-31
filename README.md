# verislice

[![CI](https://github.com/rossbuckley/verislice/actions/workflows/ci.yml/badge.svg)](https://github.com/rossbuckley/verislice/actions/workflows/ci.yml)

**Verified, column-scoped, audited reads of Parquet and SafeTensors from storage you do not trust.**

Stream one tensor or SQL column from remote HTTPS/S3 into **unmodified DuckDB, boto3 or PyTorch**, without downloading the whole file, trusting the storage host, or leaking forbidden columns.

This repository holds two programs:

| | Use it for | Build |
| :--- | :--- | :--- |
| **Gateway** (`src/`) | Real data. Async S3 gateway with pinned keys, persistent revocation, durable audit log, metrics | `cargo build --release` |
| **Standalone demo** (`verislice.rs`) | Reading and reproducing the idea. One file, no crates, **public demo keys** | `rustc -O verislice.rs` |

---

## Why?

Verifying integrity over remote AI and analytics data today forces a **copy tax**: flat SHA-256 checksums and S3 ETags require downloading the entire file before you can trust a single byte.

On a real **3.76 GB `Qwen2.5-72B-Instruct` shard** (`model-00001-of-00037.safetensors`):
* **`hf download` (Xet):** Pulled 3.23 GB over 1m 41s and crashed (`No space left on device`).
* **`verislice` (463 KB `.vslice` sidecar, 0 local shard):** Streamed and verified `model.layers.0.self_attn.k_proj.weight` (16.78 MB `BF16`) directly from live Hugging Face HTTPS to `cuda:0` in **0.72s** (**99.55% of the shard never downloaded**).

---

## How It Works

1. **Seal once (`verislice seal`):** Parses the Parquet Thrift footer (or SafeTensors JSON header), partitions the file into contiguous **64 KiB** (Parquet) or **1 MiB** (SafeTensors) coordinate-bound Merkle leaves, and writes a tiny Ed25519-signed `.vslice` sidecar (~0.01%–0.18% of source size).
2. **Proxy without the master file (`verislice serve-remote`):** Loads only the `.vslice` sidecar and verifies its Ed25519 root signature. Unmodified DuckDB or PyTorch connects to the local proxy with a signed, column-scoped capability token in the URL.
3. **Verify & scrub on the wire:** For each HTTP `Range` request, `verislice` fetches only the permitted sub-leaves from remote HTTPS/S3, verifies every leaf against the signed Merkle root, scrubs unauthorized column statistics (`min`/`max`/`null_count`/`column_index`) from the Parquet Thrift footer in RAM, and appends an Ed25519-signed receipt to `verislice_audit.jsonl`.

---

## Running the gateway

```bash
cargo build --release && alias verislice=$PWD/target/release/verislice

verislice keygen owner.key                      # prints owner_pk; keep owner.key offline
verislice seal t.parquet t.parquet.vslice --key-file owner.key --object bucket/data/t.parquet
# upload both files next to each other, then:
verislice serve-s3 https://s3.us-east-1.amazonaws.com 8789 --owner-pk <owner_pk> --bind 0.0.0.0

verislice mint --key-file owner.key --scope prefix:bucket/data/ --cols ts,price --ttl 3600
```

Clients use any S3 SDK with path-style addressing and pass the token as the **session token**. The access key and secret can be anything. Clients that cannot set headers can use `http://host/tok/<url-encoded token>/bucket/key`.

Run `verislice --help` for every option. Each one can also be set as `VERISLICE_<NAME>`.

* **Upstream credentials:** on AWS, use `--upstream-auth aws`. It takes the usual sources in the usual order (`AWS_*` keys, IRSA, shared credentials file, ECS or EKS Pod Identity, EC2 instance role) and renews temporary credentials in the background before they expire. SSO and `credential_process` profiles are not supported. For fixed keys, set `UPSTREAM_AWS_ACCESS_KEY_ID`, `UPSTREAM_AWS_SECRET_ACCESS_KEY` and optionally `UPSTREAM_AWS_SESSION_TOKEN`. The region is `UPSTREAM_AWS_REGION` in both cases.
* **Uploads:** start with `--sealer-key <KEY>` and mint a token with `--perms w` or `rw`. The gateway seals each upload and binds it to its key. See [Uploads](#uploads).
* **Keys the gateway never holds:** wherever a key file is expected, `awskms:<key id, ARN or alias>` uses an Ed25519 key in AWS KMS (key spec `ECC_NIST_EDWARDS25519`), and `exec:<program>` asks a program of yours, for example one that talks to a PKCS#11 HSM or to Vault. This covers `seal`, `mint`, `pubkey` and `--sealer-key`. The audit log is still signed with a key file, because it signs thousands of receipts per second.
* **Limits per customer:** `--limit-rps`, `--limit-mb-per-sec` and `--limit-concurrency`, with exceptions in `--limits-file`, which is re-read when it changes. A customer is the part of a token id before the first `:`, so mint with `--customer acme`. Requests over the limit get `503 SlowDown`, which S3 clients retry, and bandwidth is paced. Each replica counts for itself.
* **Key rotation:** `--owner-pk` takes a comma-separated list.
* **Health and metrics:** `/__healthz` and `/__readyz` are open. `/__metrics` (Prometheus), `/__stats` and `/__revoke/<token id>` need `Authorization: Bearer <VERISLICE_ADMIN_TOKEN>`.
* **TLS:** terminate it in front of the gateway. Tokens are bearer credentials, so never send them over plain HTTP across a network.

### Uploads

Single PUTs and multipart uploads both work, so `aws s3 cp`, boto3, DuckDB's `COPY ... TO 's3://...'` and PyArrow can write through the gateway. Only Parquet and SafeTensors files are accepted.

A multipart upload is sealed when it completes. The gateway reads the object back from storage, checks it against the SHA-256 of every part as the client sent it, and only then signs. The part hashes travel in the ETags that clients hand back at the end, so the parts of one upload can go through different replicas. Sealing ran at 1.2 GB/s on 4 cores with memory use independent of object size. Until it is done, a new object is not visible.

* **Turn on bucket versioning.** Seals then name the exact version they belong to, so overwrites are atomic for readers and any number of replicas can write the same key. The gateway needs `s3:GetObjectVersion`. Add a lifecycle rule that expires old versions.
* Without versioning, an object and its sidecar are two separate writes. Readers can get a 502 while an object is being overwritten, which for a large multipart upload lasts as long as sealing does, and all writes for one key have to go through one replica.
* Add a lifecycle rule that aborts incomplete multipart uploads, as for any S3 bucket.
* Not supported: `UploadPartCopy`, `CopyObject`, `ListParts`, `DeleteObject`, reading by `versionId`, user metadata, and multipart objects over about 100 GB.

### Running several replicas

Replicas share nothing they need to coordinate on, so put any number behind a load balancer.

* Give each one its own `--audit-log`. A second process on the same log refuses to start.
* Point them all at one shared `--revocation-file`. A revocation reaches the others within about 2 seconds.
* An overwrite through one replica reaches the others within `--sidecar-ttl` (5 seconds). Until then they may serve the previous version. With `--sidecar-ttl 0` they check on every request, which costs one small conditional GET.
* Record the metric `verislice_audit_receipts_total` off the machine. If `verify-log` over all log files finds fewer receipts than that, some were cut off.

### Gateway throughput

v0.4 against v0.5 on one 4-core VM that also ran the load generator (wrk) and the storage (nginx on loopback). Treat these as a comparison, not as capacity figures.

| | v0.4 | v0.5, leaf cache off | v0.5 defaults |
| :--- | ---: | ---: | ---: |
| 4 KB ranges, 64 connections | 799 req/s | 28,927 req/s | 46,712 req/s |
| 4 KB ranges, 512 connections | 693 req/s | 26,149 req/s | 42,261 req/s |
| p99 latency at 512 connections | 1,400 ms | 49 ms | 15 ms |
| One 256 MB stream, storage limited to 90 MB/s per connection | 0.09 GB/s | | 0.34 GB/s |
| Four 256 MB streams, storage not limited (CPU-bound) | 2.6 GB/s | | 2.6 GB/s |

---

## Standalone Demo Benchmarks

| Workload | Incumbent / Baseline | `verislice` (Zero-Crate Rust) | Bandwidth Skipped |
| :--- | :--- | :--- | :--- |
| **Qwen2.5-72B (3.76 GB SafeTensors)** -> `cuda:0` | 22.1s full download (Colab) / `ENOSPC` (laptop) | **0.72s** (1 HTTPS call, 463 KB sidecar, 0 disk bytes) | **99.55%** |
| **UC Berkeley Robotics (22.23 MB Parquet)** -> Unmodified DuckDB SQL | Full-file download + SHA-256 | **0.78s** (2 HTTPS calls, 40.8 KB sidecar, 0 local file) | **98.91%** |
| **Tesla T4 GPU Parity (`all-MiniLM-L6-v2`)** | 183.204 ms (full table SHA-256 + H2D) | **4.903 ms** (Ed25519 + all 256 leaves batch-verified) | **99.16%** |

---

## 10-Second Demo (Zero Local Dataset Required)

`demos/berkeley.vslice` (40.8 KB) is included in this repo—no need to download the 22.23 MB Parquet shard.

```bash
rustc --edition=2021 -O -C strip=symbols verislice.rs -o verislice
./verislice selftest

./verislice serve-remote demos/berkeley.vslice \
  "https://huggingface.co/datasets/lerobot/berkeley_gnm_recon/resolve/e2c7e12605d586ebceb85b363cb04e4a742372ca/data/chunk-000/file-000.parquet" 8789 &

TOK=$(curl -s "http://127.0.0.1:8789/__mint?cols=timestamp,episode_index" | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")
duckdb -c "INSTALL httpfs; LOAD httpfs; SELECT COUNT(*) AS frames, COUNT(DISTINCT episode_index) AS episodes, ROUND(MAX(timestamp), 3) AS max_ts FROM read_parquet('http://127.0.0.1:8789/tok/$TOK/data.parquet');"
```

### Live Terminal Proof (`python3 demos/duckdb_robotics.py`)

```text
SQL (0.78s): [(610907, 11834, 0.0, 219.333)] | 98.906% of HF file untouched
Footer side-channel blocked: HTTP Error: HTTP GET error ... (HTTP 403)
Live bitflip blocked: HTTP Error: HTTP GET error ... (HTTP 502)
Revoked token blocked: HTTP Error: HTTP GET error ... (HTTP 403)
SIGNED AUDIT CHAIN VALID: 23 receipts (SHA-256 + Ed25519 OK)
```

---

## Security & Governance Gates (Tested Live Over HTTPS)

* **Bit-flip & genuine swap defense:** A 1-bit flip or a 100% genuine cross-column/cross-tensor swap aborts at the wire (`HTTP 502`, `REJECTED_TAMPER`, 0 poisoned bytes forwarded).
* **Scoped capability tokens:** RFC 8032 Ed25519-signed URL tokens restrict unmodified DuckDB/PyTorch to specific columns or tensors (`HTTP 403` on forbidden columns; `HTTP 401` on forged scope escalation).
* **Zero-metadata-leakage Parquet footers:** Scrubs `min_value`, `max_value`, `null_count`, `bloom_filter`, column and non-schema file `key_value_metadata`, `size_statistics`, and `column_index` from the Thrift Compact footer for unauthorized columns—closing `SELECT MIN(secret_col)` side-channels while keeping offsets invariant.
* **64 KiB sub-leaf amplification fix:** Prevents DuckDB's 32 KiB speculative tail-read from forcing multi-MB adjacent-column verification (`0.90x` verification ratio on the robotics SQL test).
* **Page indexes and Bloom filters:** These repeat the values of every column, so only `*` tokens can read them. Restricted tokens lose page-level pruning but keep row-group statistics for their own columns.
* **Instant mid-session revocation:** Revoking a token ID kills the very next byte range (`HTTP 403`, `TOKEN_REVOKED`).
* **Signed audit ledger:** Every verified read, denial, and tamper block is appended to a SHA-256 hash-chained, Ed25519-signed JSONL log (`./verislice verify-log`).

---

## Adversarial Threat Model

`verislice` assumes the **storage host (S3, Hugging Face, CDN), the network, and the client's SQL/ML engine are all untrusted or compromised**.

### Attacks Killed at the Wire

| Attack Vector | How an Attacker Tries It | Why It Dies in `verislice` |
| :--- | :--- | :--- |
| **Silent Bit-Flip / Poisoning** | Compromised CDN or storage bucket flips 1 bit in a weight tensor or Parquet page | 64 KiB / 1 MiB leaf SHA-256 fails Merkle root check -> `HTTP 502` (`REJECTED_TAMPER`), **0 bytes forwarded** |
| **Genuine Coordinate Swap** | Host serves 100% authentic bytes from Column B when the client asked for Column A | Leaf hashes bind `(abs_start, abs_end, row_group, sub_idx, column_name)` -> `HTTP 502` (`REJECTED_TAMPER`) |
| **Footer Metadata Side-Channel** | Client runs `SELECT MIN(secret_col), MAX(secret_col)` to read stats without touching row bytes | Thrift Compact scrubber excises `statistics`, `column_index`, `bloom_filter`, and `kv_meta` for unauthorized columns -> forced to fetch column -> `HTTP 403` |
| **Scope Escalation / Token Forgery** | Client appends `,secret_col` to a valid capability URL | RFC 8032 Ed25519 signature check fails before any upstream request -> `HTTP 401` (`INVALID_TOKEN_SIG`) |
| **Post-Revocation Replay** | Client keeps querying after access is pulled | Revoked token IDs are rejected on the very next byte range -> `HTTP 403` (`TOKEN_REVOKED`) |
| **Scope Escape by Path** | Client asks for `pub/../secret/x` with a token for `pub/` | Keys with dot segments, empty segments or backslashes are refused before the scope check -> `HTTP 400` |
| **Sidecar Tampering** | Attacker modifies hashes, offsets or column labels inside `.vslice` | The owner's signature covers the Merkle root and every leaf's label and boundaries |
| **Whole-Object Swap** | Host answers for object A with object B and B's genuine sidecar | A sidecar sealed with `--object` (or by PUT) is valid for that key only -> `HTTP 502`. `--require-binding` refuses sidecars without one |
| **Audit Log Forgery** | Operator deletes or edits a denial/tamper line in `verislice_audit.jsonl` | Every receipt is SHA-256 hash-chained to `prev_hash` and Ed25519-signed (`verislice verify-log` catches any edit, gap or reordering) |

### Hard Physics Boundaries (What `verislice` Refuses to Fake)

* **Not DRM (Physics):** Revocation kills the *next* HTTP `Range` request. Nothing in software can un-read bytes that have already landed in a remote client's RAM.
* **Not TEE Confidentiality:** `verislice` proves **integrity, coordinate binding, and column/metadata scoping**. If you need to hide *permitted* bytes from the machine executing the compute, you still need hardware enclaves (SEV-SNP / TDX / Nitro).
* **Not GPUDirect Storage (GDS):** The Tesla T4 benchmark measures warmed host-to-device DMA via pinned memory—not bare-metal `nvidia-fs` storage-to-VRAM bypass.
* **Rollback:** Storage can serve an *older* version of an object together with that version's genuine sidecar. Nothing in a signature shows that something newer exists.
* **Audit Log Truncation:** A hash chain cannot show that receipts were cut off its *end*. Ship the log, or at least the receipt count from `/__metrics`, off the machine. Receipts are written asynchronously, so a crash can lose the last few.
* **SafeTensors Names:** Any valid token can read the header, which lists every tensor's name, shape and `__metadata__`. Only tensor data is scoped.
* **Old Sidecars (v1/v2):** Their signature does not cover column labels, so the gateway fetches and checks even the leaves it is about to redact. Re-seal to get that bandwidth back.
* **Demo Key Custody:** `verislice.rs` and `--demo` use public demo seeds so that anyone can reproduce every proof in 10 seconds. The gateway refuses to start without `--owner-pk` unless `--demo` is given. Use `awskms:` or `exec:` to keep the owner key out of the gateway altogether.

---

## Upgrading the gateway from v0.4

* `serve-*` needs `--owner-pk`, or `--demo` for the old open behaviour. `seal` needs `--key-file` or `--demo`.
* PUT needs a token with write permission. Existing v1 and v2 tokens and sidecars still work for reading. v0.4 cannot read sidecars written by v0.5.
* The audit log continues across restarts instead of being deleted, and is signed with a key generated on first start (`<audit log>.key`). Move a v0.4 log away before the first start.
* `/__stats` and `/__revoke` need the admin token.

## Tests

```bash
cargo test && cargo build --release
pip install -r tests/requirements.txt && python -m pytest tests
```

`tests/test_real_s3.py` runs against a real S3 server if you name one: `VERISLICE_TEST_S3=http://access:secret@host:port`. CI uses VersityGW. It creates and fills its own buckets and does not delete them.

---

## License
Apache-2.0
