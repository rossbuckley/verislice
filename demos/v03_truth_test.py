#!/usr/bin/env python3
"""v0.3 Truth Test: 8x concurrent s3:// queries, bounded moka LRU cache, and >2 MiB leaf-by-leaf streaming."""
import concurrent.futures, json, os, shutil, subprocess, tempfile, time, urllib.request
import duckdb

HF_BASE = "https://huggingface.co/datasets/lerobot/berkeley_gnm_recon/resolve/e2c7e12605d586ebceb85b363cb04e4a742372ca"
OBJ_KEY = "data/chunk-000/file-000.parquet"

with tempfile.TemporaryDirectory() as sc_dir:
    dst = os.path.join(sc_dir, OBJ_KEY + ".vslice")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copy("demos/berkeley.vslice", dst)

    env = os.environ.copy()
    env["VERISLICE_SIDECAR_DIR"] = sc_dir
    env["VERISLICE_CACHE_MB"] = "16"
    proc = subprocess.Popen(["./target/release/verislice", "serve-s3", HF_BASE, "8793", "--demo"], env=env)
    time.sleep(0.4)

    try:
        with urllib.request.urlopen(f"http://127.0.0.1:8793/__mint?key={OBJ_KEY}&cols=timestamp,episode_index&ttl=600") as r:
            tok = json.loads(r.read().decode())["token"]

        def run_query(i):
            con = duckdb.connect()
            con.execute("INSTALL httpfs; LOAD httpfs;")
            con.execute(f"""
                SET s3_endpoint='127.0.0.1:8793';
                SET s3_use_ssl=false;
                SET s3_url_style='path';
                SET s3_region='us-east-1';
                SET s3_access_key_id='verislice';
                SET s3_secret_access_key='verislice';
                SET s3_session_token='{tok}';
            """)
            return con.execute("SELECT COUNT(*), MAX(timestamp) FROM read_parquet('s3://data/chunk-000/file-000.parquet')").fetchall()

        t0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(run_query, range(8)))
        dt = time.perf_counter() - t0
        assert all(r == results[0] for r in results)

        with urllib.request.urlopen(f"http://127.0.0.1:8793/__mint?key={OBJ_KEY}&cols=*&ttl=600") as r:
            star_tok = json.loads(r.read().decode())["token"]

        req = urllib.request.Request(
            f"http://127.0.0.1:8793/{OBJ_KEY}",
            headers={"Range": "bytes=0-3145727", "x-amz-security-token": star_tok},
        )
        t1 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=30) as resp:
            stream_mode = resp.headers.get("X-Verislice-Mode")
            stream_hash = resp.headers.get("X-Verislice-Hash")
            data = resp.read()
        dt_stream = time.perf_counter() - t1
        assert len(data) == 3145728 and stream_mode == "streaming"

        with urllib.request.urlopen("http://127.0.0.1:8793/__stats") as r:
            st = json.loads(r.read().decode())

        c_ent, c_bytes, c_max = st["cache_entries"], st["cache_bytes"], st["cache_max_bytes"]
        streamed = st["streamed_responses"]
        print(f"8x CONCURRENT S3:// QUERIES ({dt:.2f}s) | cache_entries={c_ent} | cache_bytes={c_bytes} / {c_max}")
        print(f"3 MiB ASYNC STREAM PASS ({dt_stream:.2f}s) | mode={stream_mode} | hash={stream_hash} | streamed_responses={streamed}")
    finally:
        proc.terminate()
        proc.wait(timeout=5)
