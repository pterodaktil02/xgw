#!/usr/bin/env python3
"""Measure the actual installed data without modifying it or restarting Xray."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

base=Path(sys.argv[1]) if len(sys.argv)>1 else Path("/usr/local/share/xray")
with tempfile.TemporaryDirectory(prefix="xgw-geobench-") as tmp:
    for kind,category,match in (("geoip","ru","77.88.8.8"),("geosite","cn","www.example.org")):
        path=base/(kind+".dat")
        idx=Path(tmp)/(kind+".idx")
        with path.open("rb") as f:sha=hashlib.file_digest(f,"sha256").hexdigest()
        env={**os.environ,"GOMAXPROCS":"1","GOMEMLIMIT":"64MiB"}
        binary=os.environ.get("XGW_GEODATA_BIN","xgw-geodata")
        print(f"{kind}: {path.stat().st_size/1048576:.2f} MiB",flush=True)
        started=time.monotonic()
        subprocess.run(["nice","-n","10",binary,"index",kind,str(path),str(idx)],check=True,env=env)
        print(f"index + SHA256 + atomic save: {time.monotonic()-started:.3f}s | index {idx.stat().st_size} bytes",flush=True)
        catalog=json.loads(idx.read_bytes())["categories"]
        if not any(row["code"]==category for row in catalog):category=catalog[0]["code"]
        for req in ({"action":"categories"}, {"action":"records","category":category}, {"action":"reverse","match":match}):
            started=time.monotonic()
            p=subprocess.run(["nice","-n","10",binary,"query",kind,str(path),str(idx),sha],
                input=json.dumps({**req,"offset":0,"limit":50}),text=True,capture_output=True,check=True,env=env)
            result=json.loads(p.stdout)
            print(f"{req['action']}: {time.monotonic()-started:.3f}s | {result['total']} matches",flush=True)
