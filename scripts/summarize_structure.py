#!/usr/bin/env python3
"""Phase 1 구조 요약 (01 문서 7.5). 사용자가 세션 밖에서 실행하고 출력만 에이전트에 전달한다.

값은 출력하지 않는다: 파일/엔트리 이름, 크기, JSON 키와 타입, 건수, 해시 검증 결과만.
ZIP은 디스크에 풀지 않고 zipfile로 메모리에서 읽는다(13.2).

사용: python3 summarize_structure.py acquisition <ZIP 또는 폴더>
      python3 summarize_structure.py mvt <MVT 출력 폴더>
"""
import csv
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path

MAX_JSON = 64 * 1024 * 1024
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def shape(v, depth=0):
    """값 대신 구조만. dict는 키, list는 길이와 첫 원소 구조."""
    if depth > 3:
        return "…"
    if isinstance(v, dict):
        return {k: shape(x, depth + 1) for k, x in list(v.items())[:40]}
    if isinstance(v, list):
        return [f"len={len(v)}", shape(v[0], depth + 1)] if v else ["len=0"]
    return type(v).__name__


class Src:
    """ZIP 또는 폴더를 같은 방식으로 읽는다."""

    def __init__(self, p: Path):
        self.zip = zipfile.ZipFile(p) if p.is_file() else None
        self.root = p

    def names(self):
        if self.zip:
            return [i.filename for i in self.zip.infolist() if not i.is_dir()]
        return sorted(str(f.relative_to(self.root)) for f in self.root.rglob("*") if f.is_file())

    def size(self, n):
        return self.zip.getinfo(n).file_size if self.zip else (self.root / n).stat().st_size

    def read(self, n, limit=None):
        if self.zip:
            with self.zip.open(n) as f:
                return f.read(limit) if limit else f.read()
        with open(self.root / n, "rb") as f:
            return f.read(limit) if limit else f.read()

    def sha256(self, n):
        h = hashlib.sha256()
        f = self.zip.open(n) if self.zip else open(self.root / n, "rb")
        with f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()


def json_shape(src, n):
    if src.size(n) > MAX_JSON:
        return f"<too large: {src.size(n)} bytes>"
    try:
        return shape(json.loads(src.read(n)))
    except (ValueError, UnicodeDecodeError) as e:
        return f"<parse error: {type(e).__name__}>"


def match_entry(path, names):
    """hashes.csv 경로를 엔트리 이름으로. AndroidQF 1.8.3은 `-output`을 붙인 전체 경로를 쓴다
    (acquisition.go HashFiles: csv.Write([filePath, sha256])). 가장 긴 접미사 일치를 고른다."""
    p = path.replace("\\", "/")
    hits = [n for n in names if p == n or p.endswith("/" + n)]
    return max(hits, key=len) if hits else None


def verify_hashes(src, names, csv_name):
    """hashes.csv 형식(값 없이)과 각 행의 SHA-256 일치 여부."""
    text = src.read(csv_name).decode("utf-8", "replace")
    rows = list(csv.reader(io.StringIO(text)))
    fmt = {"rows": len(rows), "column_counts": sorted({len(r) for r in rows}),
           "header_like": bool(rows) and not any(HEX64.match(c.strip()) for c in rows[0]),
           "col_roles": [("sha256" if HEX64.match(c.strip()) else
                          "abs_path" if c.startswith("/") else "rel_path_or_text") for c in rows[0]] if rows else []}
    ok = bad = unknown = 0
    seen = set()
    self_row = None
    cmdlog = None  # None=행 없음, False=사후 기록으로 달라짐(정상)
    bad_names = []
    for row in rows:
        digest = next((c.strip().lower() for c in row if HEX64.match(c.strip())), None)
        target = next((t for c in row if not HEX64.match(c.strip()) and (t := match_entry(c.strip(), names))), None)
        if not digest or not target:
            unknown += 1
            continue
        seen.add(target)
        if target == csv_name:  # hashes.csv가 쓰이는 도중 자기 자신을 해시하므로 불일치가 정상
            self_row = src.sha256(target) == digest
            continue
        same = src.sha256(target) == digest
        if target == "command.log":
            # AndroidQF는 HashFiles() 이후에도 command.log에 로그를 계속 쓴다(main.go: StoreInfo, "Acquisition completed.")
            cmdlog = same
            continue
        if same:
            ok += 1
        else:
            bad += 1
            bad_names.append(target)
    return {"format": fmt, "match": ok, "mismatch": bad, "mismatch_entries": bad_names[:30],
            "unparsed_rows": unknown, "self_row_present": self_row is not None,
            "command_log_match": cmdlog,
            "entries_not_in_csv": sorted(set(names) - seen - {csv_name})[:30]}


def acquisition(p: Path):
    src = Src(p)
    names = src.names()
    # bugreport.zip 같은 내부 ZIP을 수집물로 오인하지 않도록 최상위 acquisition.json으로 판정
    if "acquisition.json" not in names:
        return {"is_androidqf_acquisition": False,
                "reason": "top-level acquisition.json missing", "entry_count": len(names)}
    out = {"is_androidqf_acquisition": True, "type": "zip" if src.zip else "dir", "entry_count": len(names),
           "entries": {n: src.size(n) for n in names}}
    for n in names:
        if n.endswith(".json") and Path(n).name in ("acquisition.json", "packages.json", "files.json"):
            out[f"shape:{n}"] = json_shape(src, n)
    csvs = [n for n in names if Path(n).name == "hashes.csv"]
    out["hashes_csv"] = verify_hashes(src, names, csvs[0]) if csvs else "<missing>"
    out["has_command_log"] = any(Path(n).name == "command.log" for n in names)
    return out


def mvt(p: Path):
    src = Src(p)
    out = {}
    for n in src.names():
        if n.endswith(".json"):
            s = json_shape(src, n)
            out[n] = {"bytes": src.size(n), "shape": s}
        else:
            out[n] = {"bytes": src.size(n)}
    out["detected_files"] = [n for n in out if "detected" in n]
    if "alerts.json" in out:
        out["alerts_tally"] = alerts_tally(src.read("alerts.json"))
    return out


def rule_template(msg):
    """MVT 메시지에서 값을 지우고 규칙 문구만 남긴다. 따옴표·괄호 안 값, 점이 든 토큰(패키지·경로), 숫자 → <x>."""
    if not isinstance(msg, str):
        return "<none>"
    t = re.sub(r'"[^"]*"|\'[^\']*\'|\([^)]*\)', "<x>", msg)
    t = re.sub(r"\S*[./:]\S*|\d+", "<x>", t)
    return " ".join(t.split())[:100]


def alerts_tally(raw):
    """MVT alerts.json(list of {level, module, message, event, matched_indicator}) 집계.
    message·event 값은 출력하지 않는다. IOC 일치 여부만 bool로."""
    try:
        alerts = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as e:
        return f"<parse error: {type(e).__name__}>"
    if not isinstance(alerts, list):
        return f"<unexpected type: {type(alerts).__name__}>"
    tally = {}
    for a in alerts:
        if not isinstance(a, dict):
            continue
        key = (f'{a.get("module")}|{a.get("level")}|ioc={a.get("matched_indicator") is not None}'
               f'|rule={rule_template(a.get("message"))}')
        tally[key] = tally.get(key, 0) + 1
    return dict(sorted(tally.items()))


def main(argv):
    if len(argv) != 3 or argv[1] not in ("acquisition", "mvt"):
        print(__doc__)
        return 2
    p = Path(argv[2]).expanduser()
    if not p.exists():
        print(f"not found: {argv[2]}")
        return 2
    res = acquisition(p) if argv[1] == "acquisition" else mvt(p)
    print(json.dumps(res, ensure_ascii=False, indent=1))
    return 1 if res.get("is_androidqf_acquisition") is False else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
