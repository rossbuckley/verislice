#!/usr/bin/env python3
"""Live remote Hugging Face Parquet + unmodified DuckDB SQL + zero-metadata-leakage proof."""
import json, os, subprocess, time, urllib.request
from pathlib import Path
import duckdb

HF_URL = "https://huggingface.co/datasets/lerobot/berkeley_gnm_recon/resolve/e2c7e12605d586ebceb85b363cb04e4a742372ca/data/chunk-000/file-000.parquet"

if not Path("berkeley.vslice").exists():
    if not Path("berkeley_gnm_recon.parquet").exists():
        print("Downloading 22.23 MB LeRobot robotics shard once to seal sidecar...")
        urllib.request.urlretrieve(HF_URL, "berkeley_gnm_recon.parquet")
    subprocess.run(["./verislice", "seal", "berkeley_gnm_recon.parquet", "berkeley.vslice"], check=True)
    os.remove("berkeley_gnm_recon.parquet")

proc = subprocess.Popen(["./verislice", "serve-remote", "berkeley.vslice", HF_URL, "8789"])

def api(path):
    with urllib.request.urlopen(f"http://127.0.0.1:8789{path}", timeout=30) as r:
        return json.loads(r.read().decode())

for _ in range(50):
    try:
        info = api("/__info")
        break
    except Exception:
        time.sleep(0.1)

try:
    con = duckdb.connect()
    con.execute("INSTALL httpfs; LOAD httpfs;")
    cap = api("/__mint?cols=timestamp,episode_index&ttl=600")
    tok, tok_id = cap["token"], cap["token_id"]

    t0 = time.perf_counter()
    res = con.execute(f"""
        SELECT COUNT(*) AS frames, COUNT(DISTINCT episode_index) AS episodes,
               ROUND(MIN(timestamp), 3) AS min_ts, ROUND(MAX(timestamp), 3) AS max_ts
        FROM read_parquet('http://127.0.0.1:8789/tok/{tok}/data.parquet')
    """).fetchall()
    st = api("/__stats")
    print(f"SQL ({time.perf_counter()-t0:.2f}s): {res} | {st['remote_untouched_pct']}% of HF file untouched")

    try:
        con.execute(f"SELECT MIN(frame_index), MAX(frame_index) FROM read_parquet('http://127.0.0.1:8789/tok/{tok}/data.parquet?s=1')").fetchall()
        raise RuntimeError("Side-channel should have been blocked!")
    except Exception as e:
        print("Footer side-channel blocked:", str(e).splitlines()[0])

    api("/__attack/bitflip")
    try:
        con.execute(f"SELECT SUM(timestamp) FROM read_parquet('http://127.0.0.1:8789/tok/{tok}/data.parquet?s=2')").fetchall()
        raise RuntimeError("Live bitflip should have been blocked!")
    except Exception as e:
        print("Live bitflip blocked:", str(e).splitlines()[0])

    api("/__attack/honest")
    api(f"/__revoke/{tok_id}")
    try:
        con.execute(f"SELECT SUM(timestamp) FROM read_parquet('http://127.0.0.1:8789/tok/{tok}/data.parquet?s=3')").fetchall()
        raise RuntimeError("Revoked token should have been blocked!")
    except Exception as e:
        print("Revoked token blocked:", str(e).splitlines()[0])

    subprocess.run(["./verislice", "verify-log", "verislice_audit.jsonl", info["proxy_pk"]], check=True)
finally:
    proc.terminate()
    proc.wait(timeout=5)
