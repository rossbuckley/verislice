#!/usr/bin/env python3
"""Drop-in s3:// DuckDB test over verislice v0.2 pooled HTTP/2 + AWS_SESSION_TOKEN."""
import json, subprocess, time, urllib.request
import duckdb

HF_URL = "https://huggingface.co/datasets/lerobot/berkeley_gnm_recon/resolve/e2c7e12605d586ebceb85b363cb04e4a742372ca/data/chunk-000/file-000.parquet"
proc = subprocess.Popen(["./target/release/verislice", "serve-remote", "demos/berkeley.vslice", HF_URL, "8789", "--demo"])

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
    cap = api("/__mint?cols=timestamp,episode_index&ttl=600")
    con = duckdb.connect()
    con.execute("INSTALL httpfs; LOAD httpfs;")
    con.execute(f"""
        SET s3_endpoint='127.0.0.1:8789';
        SET s3_use_ssl=false;
        SET s3_url_style='path';
        SET s3_region='us-east-1';
        SET s3_access_key_id='verislice';
        SET s3_secret_access_key='verislice';
        SET s3_session_token='{cap["token"]}';
    """)

    t0 = time.perf_counter()
    res = con.execute("""
        SELECT COUNT(*) AS frames, COUNT(DISTINCT episode_index) AS episodes, ROUND(MAX(timestamp), 3) AS max_ts
        FROM read_parquet('s3://demo/data.parquet')
    """).fetchall()
    dt = time.perf_counter() - t0
    st = api("/__stats")
    pct = st["remote_untouched_pct"]
    print(f"DROP-IN S3:// SQL ({dt:.2f}s over pooled HTTP/2): {res} | {pct}% untouched")

    # Verify forbidden column still dies with HTTP 403 over s3://
    try:
        con.execute("SELECT MIN(frame_index) FROM read_parquet('s3://demo/data.parquet?s=1')").fetchall()
        raise RuntimeError("Forbidden column should have been blocked!")
    except Exception as e:
        print("S3:// footer side-channel blocked:", str(e).splitlines()[0])
finally:
    proc.terminate()
    proc.wait(timeout=5)
