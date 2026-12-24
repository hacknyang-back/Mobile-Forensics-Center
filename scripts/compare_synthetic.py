#!/usr/bin/env python3
"""합성 자료를 진짜 MVT로 분석한 결과가 기록(tests/fixtures/synthetic-result.json)과 같은지 본다.
Linux와 Windows에서 같은 기록과 비교하므로, 둘 다 통과하면 두 운영체제의 결과가 같다는 뜻이다.

    uv run python scripts/compare_synthetic.py --install .mvt-venv   # MVT를 해시를 확인하며 따로 설치하고 비교(인터넷 필요)
    uv run python scripts/compare_synthetic.py --mvt <mvt-android>   # 이미 있는 MVT로 비교
    ... --write                                                     # 기록을 새로 만든다(결과가 왜 달라졌는지 확인한 뒤에만)"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import date, timedelta
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
RECORD = ROOT / "tests" / "fixtures" / "synthetic-result.json"
FIXTURE = ROOT / "tests" / "fixtures" / "dryrun-synthetic"
WINDOWS = os.name == "nt"
PATCH = "2026-11-05"  # 합성 자료에 적힌 보안 패치 날짜


def install(env: Path) -> Path:
    """엔진 기록에 적힌 버전과 SHA-256 그대로 설치한다. Linux 목록은 engines.lock에서 만든다."""
    if WINDOWS:
        req = ROOT / "engines.windows.mvt-requirements.txt"
    else:
        pk = yaml.safe_load((ROOT / "engines.lock").read_text("utf-8"))["engines"]["mvt"]["packages"]
        req = env.with_suffix(".txt")
        req.write_text("".join(f"{n}=={p['version']} --hash=sha256:{p['wheel_sha256']}\n" for n, p in pk.items()
                               if not n.startswith("_") and p.get("wheel_sha256")), "utf-8")
    subprocess.run([sys.executable, "-m", "venv", str(env)], check=True, timeout=300)
    bin_dir = env / ("Scripts" if WINDOWS else "bin")
    subprocess.run([str(bin_dir / "python"), "-m", "pip", "install", "-q", "--require-hashes", "--only-binary", ":all:", "-r", str(req)],
                   check=True, timeout=900)
    return bin_dir / ("mvt-android.exe" if WINDOWS else "mvt-android")


RECENT = (date.today() - timedelta(days=20)).isoformat()
IOC = {"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000000", "objects": [
    {"type": "malware", "id": "malware--00000000-0000-4000-8000-000000000001", "name": "HackNyang synthetic"},
    {"type": "indicator", "id": "indicator--00000000-0000-4000-8000-000000000002", "created": "2026-01-01T00:00:00Z",
     "pattern": "[app:id='com.example.never.installed']"},
    {"type": "relationship", "id": "relationship--00000000-0000-4000-8000-000000000003", "relationship_type": "indicates",
     "source_ref": "indicator--00000000-0000-4000-8000-000000000002", "target_ref": "malware--00000000-0000-4000-8000-000000000001"}]}


def fresh_fixture(dst: Path) -> Path:
    """합성 자료의 사본. 보안 패치 날짜를 늘 '20일 전'으로 바꾼다(고정 날짜면 90일 뒤부터 결과가 저절로 달라진다)."""
    shutil.copytree(FIXTURE, dst)
    sums = dst / "acquisition" / "hashes.csv"
    text = sums.read_text("utf-8")
    for f in (dst / "acquisition" / "getprop.txt", dst / "adb" / "prop_ro.build.version.security_patch.txt"):
        old = hashlib.sha256(f.read_bytes()).hexdigest()
        f.write_text(f.read_text("utf-8").replace(PATCH, RECENT), "utf-8", newline="\n")
        text = text.replace(old, hashlib.sha256(f.read_bytes()).hexdigest())
    sums.write_text(text, "utf-8", newline="\n")
    return dst


def summarize(case: Path) -> dict:
    """운영체제나 시각에 따라 달라지는 값(케이스 ID, 시각, 버전 문자열)은 빼고 비교할 값만."""
    s = json.loads((case / "summary.json").read_text("utf-8"))
    n = json.loads((case / "report" / "normalized.json").read_text("utf-8"))
    mvt = {}
    for p in sorted((case / "mvt").glob("*.json")):
        if p.name != "info.json":
            data = json.loads(p.read_text("utf-8"))
            if p.name == "aqf_log_timestamps.json":  # 로그 파일의 수정 시각(내려받은 시각)과 이 PC의 시간대가 들어간다 → 파일 이름만
                data = sorted(row["path"].replace("\\", "/").rsplit("/", 1)[-1] for row in data)
            if isinstance(data, list):  # MVT는 폴더를 읽은 순서대로 적는데, 그 순서는 운영체제마다 다르다 → 내용만 비교
                data = sorted(data, key=lambda row: json.dumps(row, ensure_ascii=False, sort_keys=True))
            text = json.dumps(data, ensure_ascii=False, sort_keys=True).replace(RECENT, "@RECENT@")
            mvt[p.name] = hashlib.sha256(text.encode()).hexdigest()
    return {"overall": s["overall"], "stages": {k: v.get("status") for k, v in s["stages"].items() if k != "engines"},
            "alerts": s["stages"]["mvt"].get("alerts"), "counts": {k: v for k, v in n["counts"].items() if v},
            "findings": sorted([f["id"], f["status"]] for f in n["findings"]), "mvt_results": mvt}


def analyse(mvt: Path) -> dict:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        (Path(td) / "mvtdata" / "indicators").mkdir(parents=True)  # 지표가 0개면 대조가 아니므로, 맞지 않는 지표 하나를 둔다
        (Path(td) / "mvtdata" / "indicators" / "synthetic.stix2").write_text(json.dumps(IOC), "utf-8")
        fixture = fresh_fixture(Path(td) / "fixture")
        env = {**os.environ, "HACKNYANG_MVT": str(mvt), "MVT_DATA_FOLDER": str(Path(td) / "mvtdata"), "PYTHONUTF8": "1"}
        r = subprocess.run([sys.executable, "-m", "hacknyang.scan", "scan", "--dry-run", "--fixture", str(fixture), "--consent",
                            "--cases-root", str(Path(td) / "cases")], cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", timeout=600)
        if r.returncode:
            sys.exit(f"검사 실패(rc {r.returncode})\n{r.stdout[-2000:]}{r.stderr[-2000:]}")
        return summarize(next((Path(td) / "cases").glob("2*-*")))


def differences(want: dict, got: dict) -> list[str]:
    return [f"{k}: 기록 {want.get(k)} / 이번 {got.get(k)}" for k in sorted({*want, *got}) if want.get(k) != got.get(k)]


def main() -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--mvt", type=Path)
    g.add_argument("--install", type=Path)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    got = analyse(install(a.install.resolve()) if a.install else a.mvt.absolute())
    if a.write:
        RECORD.write_text(json.dumps(got, ensure_ascii=False, indent=1) + "\n", "utf-8", newline="\n")
        print(f"기록함: {RECORD.relative_to(ROOT)}")
        return 0
    bad = differences(json.loads(RECORD.read_text("utf-8")), got)
    print("\n".join(["기록과 다름:", *bad]) if bad else
          f"기록과 같음: {got['overall']}, 경고 {got['alerts']}, 항목 {len(got['findings'])}개, MVT 결과 파일 {len(got['mvt_results'])}개")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
