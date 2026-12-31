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
| **Sidecar Tampering** | Attacker modifies leaf hashes or offsets inside `.vslice` | Proxy verifies the Ed25519 root signature **and** rebuilds the full Merkle tree from leaf hashes on startup |
| **Audit Log Forgery** | Operator deletes or edits a denial/tamper line in `verislice_audit.jsonl` | Every receipt is SHA-256 hash-chained to `prev_hash` and Ed25519-signed (`./verislice verify-log` catches any gap or edit) |

### Hard Physics Boundaries (What `verislice` Refuses to Fake)

* **Not DRM (Physics):** Revocation kills the *next* HTTP `Range` request. Nothing in software can un-read bytes that have already landed in a remote client's RAM.
* **Not TEE Confidentiality:** `verislice` proves **integrity, coordinate binding, and column/metadata scoping**. If you need to hide *permitted* bytes from the machine executing the compute, you still need hardware enclaves (SEV-SNP / TDX / Nitro).
* **Not GPUDirect Storage (GDS):** The Tesla T4 benchmark measures warmed host-to-device DMA via pinned memory—not bare-metal `nvidia-fs` storage-to-VRAM bypass.
* **Demo Key Custody:** `verislice.rs` uses deterministic demo seeds so anyone can reproduce every cryptographic proof in 10 seconds with zero setup. Production deployments must inject keys from KMS/HSM.
