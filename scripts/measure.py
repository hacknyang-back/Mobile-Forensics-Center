#!/usr/bin/env python3
"""분석 시간, 최대 메모리, 콘솔이 켜지는 시간을 잰다. 가짜 자료만 쓴다. 두 버전을 같은 자료로 견줄 수 있다.

    uv run python scripts/measure.py                      # 지금 버전
    uv run python scripts/measure.py --src <앞 버전>/src   # 앞 버전"""
from __future__ import annotations

import argparse
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHILD = """
import json, sys, time
from pathlib import Path
from hacknyang import analyze
t = time.perf_counter(); n = analyze.analyze(Path(sys.argv[1])); s = time.perf_counter() - t
if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes as w
    class M(ctypes.Structure):
        _fields_ = [("cb", w.DWORD), ("faults", w.DWORD)] + [(k, ctypes.c_size_t) for k in "peak now a b c d page peakpage".split()]
    m = M(); m.cb = ctypes.sizeof(m)
    ctypes.windll.kernel32.GetCurrentProcess.restype = w.HANDLE
    ctypes.windll.psapi.GetProcessMemoryInfo(w.HANDLE(ctypes.windll.kernel32.GetCurrentProcess()), ctypes.byref(m), m.cb)
    peak = m.peak
else:
    import resource
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
print(json.dumps({"s": round(s, 3), "mb": round(peak / 1e6), "findings": len(n.findings)}))
"""


def make(case: Path, apps: int, dump_kb: int) -> None:
    """앱 수와 답의 크기만 다른 보통 휴대폰."""
    for d in ("adb/packages", "acquisition", "mvt", "integrity", "report"):
        (case / d).mkdir(parents=True)
    names = [f"com.example.app{i}" for i in range(apps)]
    w = lambda rel, text: (case / rel).write_text(text, "utf-8", newline="\n")  # noqa: E731
    w("adb/packages_third_party.txt", "".join(f"package:{n}  installer=com.android.vending\n" for n in names))
    w("adb/packages_system.txt", "".join(f"package:com.android.sys{i}\n" for i in range(400)))
    w("adb/device_policy.txt", "Current Device Policy Manager state:\n  Enabled Device Admins (User 0):\n")
    for n, v in {"accessibility_services": "null", "notification_listeners": "null", "adb_enabled": "1", "development_settings_enabled": "1",
                 "prop_ro.build.version.security_patch": time.strftime("%Y-%m-01"), "prop_ro.build.type": "user"}.items():
        w(f"adb/{n}.txt", v + "\n")
    pad = "      android.intent.action.VIEW: com.example/.Activity filter 1a2b3c\n" * (dump_kb * 1024 // 71)
    for i, n in enumerate(names):
        w(f"adb/packages/{i:04d}.txt", f"{pad}  Package [{n}] (1a2b):\n      runtime permissions:\n        android.permission.CAMERA: granted=true\n")
    w("adb/packages/index.tsv", "".join(f"{i:04d}\t{n}\t0\n" for i, n in enumerate(names)))
    w("mvt/info.json", "{}")
    w("mvt/alerts.json", json.dumps([{"level": "MEDIUM", "module": "dumpsys_appops", "message": f"Risky package '{n}' had 'CAMERA'"} for n in names]))
    ok = {k: {"status": "ok"} for k in ("engines", "device", "adb", "androidqf", "integrity", "mvt", "integrity_after_mvt")}
    w("summary.json", json.dumps({"case_id": case.name, "mode": "device", "overall": "completed", "stages": ok}))


def console(src: Path, root: Path) -> float:
    """명령을 내린 때부터 첫 화면이 나올 때까지(초)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    t = time.perf_counter()
    p = subprocess.Popen([sys.executable, "-m", "hacknyang.scan", "serve", "--port", str(port), "--cases-root", str(root)],
                         env={**os.environ, "PYTHONPATH": str(src), "PYTHONUTF8": "1"}, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8")
    try:
        url = p.stdout.readline().split("대시보드: ")[1].strip()
        while time.perf_counter() - t < 60:
            try:
                urllib.request.build_opener(urllib.request.HTTPCookieProcessor()).open(url, timeout=30).read()
                return time.perf_counter() - t
            except OSError:
                time.sleep(0.02)
        raise SystemExit("콘솔이 60초 안에 켜지지 않음")
    finally:
        p.kill()
        p.wait()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src", type=Path, default=ROOT / "src")
    o = ap.parse_args()
    src = o.src.resolve()
    with tempfile.TemporaryDirectory() as td:
        for apps, kb in ((60, 60), (300, 60), (1000, 60)):
            case = Path(td) / f"20260101-000000-{apps:06x}"
            make(case, apps, kb)
            runs = [json.loads(subprocess.run([sys.executable, "-c", CHILD, str(case)], env={**os.environ, "PYTHONPATH": str(src)}, check=True,
                                              capture_output=True, text=True, timeout=300).stdout) for _ in range(5)]
            print(f"앱 {apps}개: 분석 {statistics.median(r['s'] for r in runs):.2f}초, 최대 메모리 {max(r['mb'] for r in runs)}MB, 항목 {runs[0]['findings']}개")
        print(f"콘솔이 켜져 첫 화면까지: {statistics.median(console(src, Path(td) / 'empty') for _ in range(5)):.2f}초")


if __name__ == "__main__":
    main()
