"""예제 검사: 휴대폰 없이 결과 화면을 보여 준다(Windows판의 '처음 시작').

자료는 scripts/make_example.py가 만든 합성 자료다. ADB와 AndroidQF는 실행하지 않고, MVT 결과는 미리 진짜 MVT로 분석해 둔 기록이다.
저장, 해시 대조, 분석, 보고서는 실제 검사와 같은 코드를 지난다. 모든 화면과 보고서에 '예제'라고 표시한다."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import time
from datetime import date, timedelta
from pathlib import Path

from . import case as casemod
from . import engines, osplat
from .scan import Run, finish, now, stage_integrity

DATA = Path(__file__).parent / "example_data"
NAMES = {"before": "고치기 전", "after": "고친 뒤"}
VERSIONS = {"adb": "실행 안 함(예제)", "androidqf": "실행 안 함(예제)", "mvt": "2026.11.30(예제 기록)"}


def _copy(case: Path, name: str) -> int:
    """합성 자료를 케이스로. @RECENT@는 오늘 기준 20일 전 날짜, hashes.csv는 AndroidQF 형식으로 여기서 만든다."""
    recent = (date.today() - timedelta(days=20)).isoformat()
    src, n, rows = DATA / name, 0, []
    for p in sorted(x for x in src.rglob("*") if x.is_file()):
        rel = p.relative_to(src)
        data = p.read_text("utf-8").replace("@RECENT@", recent).encode()
        dst = casemod.safe_join(case, *rel.parts)
        dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        casemod.write_private(dst, data)
        n += rel.parts[0] == "adb"
        if rel.parts[0] == "acquisition":
            rows.append(f"/example/{rel.as_posix()},{casemod.sha256_file(dst)}\n")
    casemod.write_private(casemod.safe_join(case, "acquisition", "hashes.csv"), "".join(rows).encode())
    return n


def _one(root: Path, name: str, quiet: bool, pause: float) -> str:
    cid, case = casemod.new_case(root)
    r, started = Run(cid, case, [], quiet), now()

    def step(msg: str) -> None:
        r.say(msg)
        time.sleep(pause)
    step(f"HackNyang MFC — 케이스 {cid}")
    files = _copy(case, name)
    r.stage("engines", "ok", versions=VERSIONS, mode="example")
    step("[엔진] 예제: 엔진 없이 저장된 자료를 씁니다")
    r.stage("device", "skipped", reason="example")
    step("[기기] 예제: 휴대폰을 연결하지 않았습니다")
    r.stage("adb", "ok", mode="example", files=files)
    step("[ADB] 예제: 설정과 앱 목록 읽기를 흉내 냅니다")
    r.stage("androidqf", "ok", mode="example", reason="example data copied")
    step("[AndroidQF] 예제: 포렌식 자료 모으기를 흉내 냅니다")
    acq = stage_integrity(r)
    time.sleep(pause)
    alerts = engines.mvt_alerts(casemod.safe_join(case, "mvt"))
    r.stage("mvt", "ok" if alerts is not None else "failed", mode="example", alerts=alerts)
    step("[MVT] 예제: 합성 자료를 진짜 MVT로 미리 분석해 둔 결과를 씁니다")
    bad = casemod.verify_manifest(acq, casemod.safe_join(case, "integrity", "acquisition.sha256")) if acq else ["?"]
    r.stage("integrity_after_mvt", "failed" if bad else "ok", mismatch=len(bad))
    finish(r, started, argparse.Namespace(dry_run=False, mode="example"))
    return cid


def create(root: Path, quiet: bool = True, pause: float = 0.0) -> list[str]:
    """예제 두 건(고치기 전, 고친 뒤). 앞서 만든 예제는 지운다. 반환: 케이스 ID(오래된 것부터)."""
    remove(root)
    first = _one(root, "before", quiet, pause)
    while time.strftime("%Y%m%d-%H%M%S", time.gmtime()) <= first[:15]:  # ID 앞부분이 시각이라 순서가 섞이지 않게
        time.sleep(0.05)
    return [first, _one(root, "after", True, 0.0)]


def is_example(case: Path) -> bool:
    """summary.json에 mode가 example로 적힌 케이스만. 읽지 못하면 예제로 보지 않는다."""
    try:
        s = json.loads(casemod.safe_join(case, "summary.json").read_text("utf-8"))
        return isinstance(s, dict) and s.get("mode") == "example"
    except (OSError, ValueError):
        return False


def delete_case(case: Path) -> None:
    """케이스 폴더 하나를 지운다. 수집물은 읽기 전용으로 잠겨 있어 풀면서 지운다."""
    def unlock(fn, path, _exc):
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        fn(path)
    shutil.rmtree(case, onexc=unlock)


def remove(root: Path) -> int:
    root = osplat.long_path(root)
    hits = [p for p in (root.iterdir() if root.is_dir() else [])
            if casemod.CASE_ID_RE.fullmatch(p.name) and p.is_dir() and not p.is_symlink() and is_example(p)]
    for p in hits:
        delete_case(p)
    return len(hits)


def main(root: Path, pause: float = 0.6) -> int:
    create(root, quiet=False, pause=pause)
    print("예제 두 건(고치기 전, 고친 뒤)을 만들었습니다. '검사 기록'에서 둘을 골라 비교해 보세요.", flush=True)
    return 0
