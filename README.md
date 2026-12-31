# verislice

**Zero-copy, cryptographically verified sub-object streaming for Parquet and SafeTensors.**  
A **~690 KB, zero-dependency Rust binary** with built-in RFC 8032 Ed25519, column-scoped revocable capability tokens, and Thrift footer statistics scrubbing.

Stream a single verified tensor or SQL column directly from remote HTTPS/S3 into **unmodified DuckDB or PyTorch**—never downloading the full file, never trusting the storage host, and never leaking forbidden column metadata.

---

## Why?

Verifying integrity over remote AI and analytics data today forces a **copy tax**: flat SHA-256 checksums and S3 ETags require downloading the entire file before you can trust a single byte.

On a real **3.76 GB `Qwen2.5-72B-Instruct` shard** (`model-00001-of-00037.safetensors`):
* **`hf download` (Xet):** Pulled 3.23 GB over 1m 41s and crashed (`No space left on device`).
* **`verislice` (463 KB `.vslice` sidecar, 0 local shard):** Streamed and verified `model.layers.0.self_attn.k_proj.weight` (16.78 MB `BF16`) directly from live Hugging Face HTTPS to `cuda:0` in **0.72s** (**99.55% of the shard never downloaded**).

---

## Verified Benchmarks

| Workload | Incumbent / Baseline | `verislice` (Zero-Crate Rust) | Bandwidth Skipped |
| :--- | :--- | :--- | :--- |
| **Qwen2.5-72B (3.76 GB SafeTensors)** -> `cuda:0` | 22.1s full download (Colab) / `ENOSPC` (laptop) | **0.72s** (1 HTTPS call, 463 KB sidecar, 0 disk bytes) | **99.55%** |
| **UC Berkeley Robotics (22.23 MB Parquet)** -> Unmodified DuckDB SQL | Full-file download + SHA-256 | **0.78s** (2 HTTPS calls, 40.8 KB sidecar, 0 local file) | **98.91%** |
| **Tesla T4 GPU Parity (`all-MiniLM-L6-v2`)** | 183.204 ms (full table SHA-256 + H2D) | **4.903 ms** (Ed25519 + all 256 leaves batch-verified) | **99.16%** |

### Security & Governance Gates (Tested Live Over HTTPS)
* **Bit-flip & genuine swap defense:** A 1-bit flip or a 100% genuine cross-column/cross-tensor swap (even with a valid proof for the *wrong* coordinate) aborts at the wire (`HTTP 502`, `REJECTED_TAMPER`, 0 poisoned bytes forwarded).
* **Scoped capability tokens:** RFC 8032 Ed25519-signed URL tokens restrict unmodified DuckDB/PyTorch to specific columns or tensors (`HTTP 403` on forbidden columns; `HTTP 401` on forged scope escalation).
* **Zero-metadata-leakage Parquet footers:** Scrubs `min_value`, `max_value`, `null_count`, `bloom_filter`, `key_value_metadata`, `size_statistics`, and `column_index` from the Thrift Compact footer for unauthorized columns—closing `SELECT MIN(secret_col)` side-channels while keeping file offsets invariant.
* **64 KiB sub-leaf amplification fix:** Prevents DuckDB's 32 KiB speculative tail-read from forcing multi-MB adjacent-column verification (`0.90x` verification ratio on the robotics SQL test).
* **Instant mid-session revocation:** Revoking a token ID kills the very next byte range (`HTTP 403`, `TOKEN_REVOKED`).
* **Signed audit ledger:** Every verified read, denial, and tamper block is appended to a SHA-256 hash-chained, Ed25519-signed JSONL log (`./verislice verify-log`).

---

## 30-Second Quickstart

Zero crates. Zero `Cargo.lock`. Compiles with stock `rustc`:

```bash
rustc --edition=2021 -O -C strip=symbols verislice.rs -o verislice
./verislice selftest
```

### 1. Seal a Parquet file into a tiny signed sidecar (then delete the master file)
```bash
./verislice seal berkeley_gnm_recon.parquet berkeley.vslice
rm berkeley_gnm_recon.parquet
```

### 2. Serve verified slices directly from live remote HTTPS
```bash
./verislice serve-remote berkeley.vslice "[https://huggingface.co/datasets/lerobot/berkeley_gnm_recon/resolve/e2c7e12605d586ebceb85b363cb04e4a742372ca/data/chunk-000/file-000.parquet](https://huggingface.co/datasets/lerobot/berkeley_gnm_recon/resolve/e2c7e12605d586ebceb85b363cb04e4a742372ca/data/chunk-000/file-000.parquet)" 8789
```

### 3. Query with unmodified DuckDB SQL
```bash
TOK=$(curl -s "[http://127.0.0.1:8789/__mint?cols=timestamp,episode_index](http://127.0.0.1:8789/__mint?cols=timestamp,episode_index)" | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")
duckdb -c "INSTALL httpfs; LOAD httpfs; SELECT COUNT(*), MAX(timestamp) FROM read_parquet('[http://127.0.0.1:8789/tok/$TOK/data.parquet](http://127.0.0.1:8789/tok/$TOK/data.parquet)');"
```

### Reproducible Demos
* `python3 demos/duckdb_robotics.py` — Live remote Hugging Face Parquet, zero-metadata-leakage check, bit-flip block, revocation, and signed ledger verification.
* `python3 demos/qwen72b_cuda.py` — Live remote 3.76 GB Qwen2.5-72B SafeTensors shard streamed straight to `cuda:0` / CPU.

---

## Honest Threat Model (What `verislice` Is *Not*)

* **Not DRM:** Revocation stops the *next* byte range; it cannot recall bytes already read into a client's RAM.
* **Not TEE confidentiality:** `verislice` guarantees cryptographic integrity, coordinate binding, and column-level access/metadata scoping. Multi-party compute confidentiality still requires enclaves/TEEs.
* **Not GPUDirect Storage (GDS):** The GPU benchmark measures warmed host-to-device DMA via pinned memory, not bare-metal `nvidia-fs` storage-to-VRAM bypass.
* **Demo key custody:** `verislice.rs` uses deterministic demo seeds for zero-config reproducibility; production deployments should plug in KMS/HSM signing.

---

## License
Apache-2.0
