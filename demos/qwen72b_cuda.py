#!/usr/bin/env python3
"""Live remote 3.76 GB Qwen2.5-72B SafeTensors -> verified 16.78 MB BF16 tensor on GPU/CPU."""
import json, os, struct, subprocess, time, urllib.request
from pathlib import Path
import torch

SHARD_URL = "https://huggingface.co/Qwen/Qwen2.5-72B-Instruct/resolve/main/model-00001-of-00037.safetensors"
TARGET = "model.layers.0.self_attn.k_proj.weight"

if not Path("qwen72b_1024k.vslice").exists():
    if not Path("qwen72b_shard1.safetensors").exists():
        print("Downloading 3.76 GB shard once to seal 463 KB sidecar (requires ~4 GB free disk)...")
        subprocess.run(["curl", "-sSL", "--fail", "-o", "qwen72b_shard1.safetensors", SHARD_URL], check=True)
    subprocess.run(["./verislice", "seal-safetensors", "qwen72b_shard1.safetensors", "qwen72b_1024k.vslice", "1024"], check=True)
    os.remove("qwen72b_shard1.safetensors")

proc = subprocess.Popen(["./verislice", "serve-remote", "qwen72b_1024k.vslice", SHARD_URL, "8790"])

def api(path):
    with urllib.request.urlopen(f"http://127.0.0.1:8790{path}", timeout=60) as r:
        return json.loads(r.read().decode())

def fetch_range(url, start, end_incl):
    req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end_incl}"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.status, r.read()

for _ in range(50):
    try:
        info = api("/__info")
        break
    except Exception:
        time.sleep(0.1)

try:
    cap = api(f"/__mint?cols={TARGET}&ttl=600")
    proxy_url = f"http://127.0.0.1:8790/tok/{cap['token']}/shard.safetensors"
    _, hlen_b = fetch_range(proxy_url, 0, 7)
    hlen = struct.unpack("<Q", hlen_b)[0]
    _, hdr_b = fetch_range(proxy_url, 8, 8 + hlen - 1)
    hdr = json.loads(hdr_b.decode())
    s, e = hdr[TARGET]["data_offsets"]

    t0 = time.perf_counter()
    status, raw = fetch_range(proxy_url, 8 + hlen + s, 8 + hlen + e - 1)
    t = torch.frombuffer(bytearray(raw), dtype=torch.bfloat16).reshape(hdr[TARGET]["shape"])
    if torch.cuda.is_available():
        t = t.to("cuda")
        torch.cuda.synchronize()
    st = api("/__stats")
    print(f"HTTP {status} | {len(raw)/1e6:.2f} MB verified -> {t.device} in {time.perf_counter()-t0:.2f}s | {st['remote_untouched_pct']}% untouched")
    subprocess.run(["./verislice", "verify-log", "verislice_audit.jsonl", info["proxy_pk"]], check=True)
finally:
    proc.terminate()
    proc.wait(timeout=5)
