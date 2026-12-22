#!/usr/bin/env python3
"""합성 테스트용 가짜 AndroidQF 1.8.4 (실제 엔진 아님). 무인 플래그를 받고 zip 하나를 남긴다(v1.8.4-rc.1 소스 기준).

FAKE_AQF_SCENARIO: normal / partial(모듈 1개 미완료, exit 1) / remove(수집 전 exit 1, zip 없음)
                   / hang(신호를 받으면 FAKE_AQF_CLEANED에 기록하고 종료) / stubborn(신호 무시)
"""
import csv
import hashlib
import io
import json
import os
import signal
import sys
import time
import zipfile
from pathlib import Path

NEEDED = ["-backup", "-download", "-intrusion-logs", "-hash-files", "-browser-history", "-magisk-modules"]
SRC = Path(__file__).parent / "dryrun-synthetic" / "acquisition"


def main():
    a = sys.argv[1:]
    if "-version" in a:
        print("AndroidQF version: 1.8.4-rc.1")
        return 0
    if "-non-interactive" not in a or any(f not in a for f in NEEDED):
        print("-non-interactive requires: ...")
        return 1
    sc = os.environ.get("FAKE_AQF_SCENARIO", "normal")
    if sc == "remove":
        return 1
    if sc in ("hang", "stubborn"):
        def stop(*_):
            if sc == "hang":
                Path(os.environ["FAKE_AQF_CLEANED"]).write_text("cleaned")
                os._exit(1)
        signal.signal(signal.SIGBREAK if sys.platform == "win32" else signal.SIGINT, stop)
        Path(os.environ["FAKE_AQF_CLEANED"] + ".ready").write_text("1")
        end = time.time() + 60
        while time.time() < end:
            time.sleep(0.1)
        return 0
    files = {p.relative_to(SRC).as_posix(): p.read_bytes() for p in sorted(SRC.rglob("*"))
             if p.is_file() and p.name != "hashes.csv"}
    info = json.loads(files["acquisition.json"])
    info["module_results"] = [{"name": "getprop", "status": "completed"}, {"name": "root", "status": "skipped"},
                              {"name": "bugreport", "status": "partial" if sc == "partial" else "completed"}]
    files["acquisition.json"] = json.dumps(info).encode()
    rows = io.StringIO()
    csv.writer(rows).writerows([n, hashlib.sha256(d).hexdigest()] for n, d in files.items())
    files["hashes.csv"] = rows.getvalue().encode()
    out = Path(a[a.index("-output") + 1])
    with zipfile.ZipFile(out / "00000000-0000-0000-0000-000000000000.zip", "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    return 1 if sc == "partial" else 0


if __name__ == "__main__":
    sys.exit(main())
