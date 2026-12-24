"""케이스 디렉터리와 무결성 (01 문서 6.4, 13.2, 15장 / 02 문서 8.1)."""

from __future__ import annotations

import csv
import hashlib
import io
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path

from . import osplat

CASE_ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
SUBDIRS = ("adb", "acquisition", "mvt", "integrity", "report")
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def default_root() -> Path:
    return osplat.data_root() / "cases"


def new_case(root: Path) -> tuple[str, Path]:
    """시각+무작위 ID(시리얼 미포함), 권한 700."""
    os.umask(0o077)
    root = osplat.long_path(root)
    root.mkdir(parents=True, exist_ok=True)
    case_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    case = root / case_id
    case.mkdir(mode=0o700)
    for d in SUBDIRS:
        (case / d).mkdir(mode=0o700)
    return case_id, case


def resolve_case(root: Path, case_id: str) -> Path:
    """외부에서 받은 케이스 ID → 경로. 형식과 root 하위 여부 검증(TC-SEC-17)."""
    if not CASE_ID_RE.fullmatch(case_id):
        raise ValueError("invalid case id")
    root = osplat.long_path(root)
    p = (root / case_id).resolve()
    if p.parent != root.resolve():
        raise ValueError("case path escapes root")
    return p


def safe_join(case: Path, *parts: str) -> Path:
    """쓰기 경로가 케이스 하위인지 resolve()로 확인(13.2)."""
    p = case.joinpath(*parts).resolve()
    if not p.is_relative_to(case.resolve()):
        raise ValueError("path escapes case directory")
    return p


def write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


# ---------------------------------------------------------------- 무결성

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_acquisition(acq_dir: Path) -> Path | None:
    """수집물 = 최상위 acquisition.json이 있는 폴더(ISSUE-06). 내부 bugreport.zip 오인 방지."""
    hits = [p.parent for p in acq_dir.glob("acquisition.json")] + \
           [p.parent for p in acq_dir.glob("*/acquisition.json")]
    return hits[0] if len(hits) == 1 else None


def write_manifest(acq: Path, manifest: Path) -> int:
    """폴더 전체 SHA-256 목록(sha256sum 형식)을 쓰고 파일을 읽기 전용으로."""
    files = sorted(p for p in acq.rglob("*") if p.is_file() and not p.is_symlink())
    lines = []
    for p in files:
        lines.append(f"{sha256_file(p)}  ./{p.relative_to(acq).as_posix()}\n")
        p.chmod(0o400)
    write_private(manifest, "".join(lines).encode())
    manifest.chmod(0o400)
    return len(files)


def verify_manifest(acq: Path, manifest: Path) -> list[str]:
    """불일치·누락 파일의 상대 경로 목록. 빈 목록이면 일치."""
    bad = []
    for line in manifest.read_text("utf-8").splitlines():
        digest, _, rel = line.partition("  ")
        p = acq / rel
        if not p.is_file() or sha256_file(p) != digest:
            bad.append(rel)
    return bad


def check_hashes_csv(acq: Path) -> dict:
    """AndroidQF 1.8.3 hashes.csv(헤더 없음, [경로, sha256]) 대조.
    hashes.csv 자기 행과 command.log(해시 이후에도 기록됨)는 대조에서 제외(ISSUE-09)."""
    csv_path = acq / "hashes.csv"
    if not csv_path.is_file():
        return {"present": False}
    names = {p.relative_to(acq).as_posix() for p in acq.rglob("*") if p.is_file()}
    ok = bad = unparsed = 0
    bad_names, seen = [], set()
    for row in csv.reader(io.StringIO(csv_path.read_text("utf-8", "replace"))):
        digest = next((c.strip().lower() for c in row if HEX64.match(c.strip())), None)
        path = next((c.strip().replace("\\", "/") for c in row if not HEX64.match(c.strip())), "")
        hits = [n for n in names if path == n or path.endswith("/" + n)]
        if not digest or not hits:
            unparsed += 1
            continue
        target = max(hits, key=len)
        seen.add(target)
        if target in ("hashes.csv", "command.log"):
            continue
        if sha256_file(acq / target) == digest:
            ok += 1
        else:
            bad += 1
            bad_names.append(target)
    return {"present": True, "match": ok, "mismatch": bad, "mismatch_entries": bad_names[:30],
            "unparsed_rows": unparsed,
            "not_listed": sorted(names - seen - {"hashes.csv", "acquisition.json"})[:30]}
