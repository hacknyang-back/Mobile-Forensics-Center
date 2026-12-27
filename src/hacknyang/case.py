"""케이스 디렉터리와 무결성 (01 문서 6.4, 13.2, 15장 / 02 문서 8.1)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import secrets
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from . import osplat

CASE_ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
SUBDIRS = ("adb", "acquisition", "mvt", "integrity", "report")
MAX_ACQUIRED = 256 * 1024 * 1024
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


def replace_private(path: Path, data: bytes) -> None:
    """있던 파일을 새 내용으로 바꾼다. 다 쓴 다음 한 번에 바꾸므로, 도중에 꺼지거나 자리가 모자라도 앞의 파일이 남는다."""
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(4)}.tmp")
    try:
        write_private(tmp, data)
        os.replace(tmp, path)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise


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


def _one_line(rel: Path) -> str:
    """목록에 적는 이름. 이름에 줄 바꿈이 있어도(Linux) 한 줄이다."""
    return "./" + rel.as_posix().replace("\n", "\ufffd").replace("\r", "\ufffd")


def write_manifest(acq: Path, manifest: Path) -> int:
    """폴더 전체 SHA-256 목록(sha256sum 형식)을 쓰고 파일을 읽기 전용으로."""
    files = sorted(p for p in acq.rglob("*") if p.is_file() and not p.is_symlink())
    lines = []
    for p in files:
        lines.append(f"{sha256_file(p)}  {_one_line(p.relative_to(acq))}\n")
        p.chmod(0o400)
    write_private(manifest, "".join(lines).encode())
    manifest.chmod(0o400)
    return len(files)


def verify_manifest(acq: Path, manifest: Path) -> list[str]:
    """바뀐 파일, 없어진 파일, 나중에 끼워 넣은 파일의 상대 경로 목록. 빈 목록이면 일치."""
    bad, listed = [], set()
    now = {_one_line(p.relative_to(acq)): p for p in acq.rglob("*") if p.is_symlink() or p.is_file()}
    for line in manifest.read_bytes().decode("utf-8").split("\n"):  # 파일 이름에 특이한 줄 나눔 글자가 있어도 한 줄로 읽는다
        if not line:
            continue
        digest, _, rel = line.partition("  ")
        p = now.get(rel, acq / rel)
        listed.add(rel)
        if p.is_symlink() or not p.is_file() or sha256_file(p) != digest:
            bad.append(rel)
    return bad + sorted(now.keys() - listed)


# AndroidQF가 늘 남기는 파일 가운데 침해 흔적 대조에 쓰는 것. MVT는 이 파일이 없거나 비어 있어도 말없이 넘긴다(2026.11.30에서 확인)
ACQUIRED = {"packages.json": "앱 목록과 꺼진 보안 앱", "root_binaries.json": "루팅 도구 파일", "mounts.json": "시스템 영역이 열려 있는지",
            "getprop.txt": "시스템 속성", "settings_global.txt": "보안 설정", "settings_secure.txt": "보안 설정",
            "files.json": "파일 목록", "bugreport.zip": "접근성, 앱 작업 기록, 승인한 PC"}
_NEVER_EMPTY = ("packages.json", "mounts.json")  # 어떤 휴대폰에도 하나는 있다


def _file_problem(p: Path) -> str | None:
    if not p.is_file():
        return "없음"
    size = p.stat().st_size
    if size == 0:
        return "비어 있음"
    if p.suffix == ".zip":
        return None if zipfile.is_zipfile(p) else "중간에 끊김"
    if size > MAX_ACQUIRED:
        return "너무 커서 읽지 못함"
    data = p.read_bytes().strip()
    if not data:
        return "비어 있음"
    if p.suffix == ".json":
        try:
            return "비어 있음" if not json.loads(data) and p.name in _NEVER_EMPTY else None
        except (ValueError, RecursionError):
            return "중간에 끊김"
    if p.name == "getprop.txt":
        return None if data.startswith(b"[") and data.endswith(b"]") else "중간에 끊김"
    return None if b"=" in data else "중간에 끊김"


def acquisition_gaps(acq: Path) -> dict[str, str]:
    """침해 흔적 대조에 쓰이지 못한 수집 파일: {이름: 까닭}."""
    return {n: why for n in ACQUIRED if (why := _file_problem(acq / n))}


# 원본 폴더마다의 해시 목록. adb와 mvt는 v0.3.0부터 만든다
MANIFESTS = {"acquisition": "acquisition.sha256", "acquisition-archive": "archive.sha256", "adb": "adb.sha256", "mvt": "mvt.sha256"}


def changed_originals(case: Path) -> dict[str, int]:
    """검사할 때의 기록과 달라진 원본: {폴더: 달라진 파일 수}. 기록이 없는 폴더는 넣지 않는다(확인할 수 없다)."""
    out = {}
    for name, manifest in MANIFESTS.items():
        m = safe_join(case, "integrity", manifest)
        if not m.is_file():
            continue
        base = find_acquisition(case / name) if name == "acquisition" else case / name
        bad = len(verify_manifest(base, m)) if base else sum(1 for ln in m.read_text("utf-8").split("\n") if ln)
        if bad:
            out[name] = bad
    return out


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
