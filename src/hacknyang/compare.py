"""두 케이스(변경 전 → 변경 후) 비교 — TC-DET-01~04. scripts/compare_cases.py와 콘솔 '검사 기록 비교'가 함께 쓴다.
ADB 원본과 HackNyang 결과를 따로 읽어 같은 변화를 보이는지 확인한다. 반환값에는 바뀐 패키지 이름·개수·참거짓만 담는다."""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import case as casemod
from .analyze import COMPONENT_RE, PACKAGE_RE, failed_queries
from .engines import reply_problem

PERMS = {"accessibility_services": "accessibility", "notification_listeners": "notification",
         "device_policy": "admin"}
QUERIES = {"third": "packages_third_party", **{k: f for f, k in PERMS.items()}}
UNKNOWN = "확인하지 못함"
MAX_TEXT = 8 * 1024 * 1024


def _text(case: Path, name: str) -> str | None:
    p = casemod.safe_join(case, "adb", f"{name}.txt")
    if not p.is_file() or p.stat().st_size > MAX_TEXT:
        return None
    return p.read_text("utf-8", "replace")


def unknown(case: Path) -> set[str]:
    """조회가 실패했거나 성공했는지 알 수 없는 항목."""
    try:
        failed = failed_queries(json.loads(casemod.safe_join(case, "summary.json").read_text("utf-8")))
    except (OSError, ValueError):
        failed = None
    if failed is None:
        return set(QUERIES)
    out = {k for k, query in QUERIES.items() if query in failed or (t := _text(case, query)) is None or reply_problem(query, t)}
    return set(QUERIES) if "third" in out else out  # 접근성 등은 '사용자 앱만' 거르므로 앱 목록이 있어야 한다


def raw(case: Path) -> dict:
    """ADB 원본 → {third: set, accessibility/notification/admin: set(사용자 앱만)}."""
    t = _text(case, "packages_third_party")
    third = {m.group(1) for ln in (t or "").splitlines()
             if (m := re.match(r"package:(\S+)", ln.strip())) and PACKAGE_RE.fullmatch(m.group(1))}
    out: dict = {"third": third if t is not None else None}
    for f, k in PERMS.items():
        s = _text(case, f)
        out[k] = None if s is None else {m.group(1) for m in COMPONENT_RE.finditer(s)} & third
    return out


def hn(case: Path) -> dict | None:
    """HackNyang normalized.json → 같은 형태. 분석 결과가 없으면 None."""
    p = casemod.safe_join(case, "report", "normalized.json")
    if not p.is_file() or p.stat().st_size > 64 * 1024 * 1024:
        return None
    n = json.loads(p.read_text("utf-8"))
    fs = {f["id"]: f for f in n["findings"]}
    lst = fs.get("APP-LIST")
    third = {e["value"].split(" ")[0] for e in lst["evidence"]
             if PACKAGE_RE.fullmatch(e["value"].split(" ")[0])} if lst else None
    out: dict = {"third": third}
    for f, k in PERMS.items():
        pre = "PERM-admin-" if k == "admin" else f"PERM-{f}-"
        out[k] = {i[len(pre):] for i in fs if i.startswith(pre)}
    iocs = [f for f in n["findings"] if f["id"].startswith("IOC-") and f["status"] == "침해 지표 일치"]
    out["ioc_test"] = sorted({e["value"] for f in iocs if f["test_ioc"] for e in f["evidence"]})
    real = sum(not f["test_ioc"] for f in iocs)
    out["ioc_real"] = real if real or "IOC-NONE" in fs else None  # 대조를 끝내지 못했으면 0건이 아니라 모른다
    out["verdict"] = (n.get("verdict") or {}).get("level")
    out["malicious_status"] = sorted(f["id"] for f in n["findings"]
                                     if f["status"] in ("의심 흔적 발견", "침해 지표 일치") and not f["test_ioc"])
    return out


def diff(a: set | None, b: set | None) -> dict:
    if a is None or b is None:
        return {"error": UNKNOWN}
    return {"added": sorted(b - a), "removed": sorted(a - b)}


def compare(before: Path, after: Path) -> dict:
    ra, rb, ha, hb = raw(before), raw(after), hn(before), hn(after)
    if ha is None or hb is None:
        return {"error": "분석 결과가 없는 케이스가 있습니다", "all_agree": False}
    ua, ub = unknown(before), unknown(after)

    def count(found: dict, lost: set) -> int | None:
        return None if "third" in lost else len(found["third"] or ())
    report: dict = {"third_party_count": {"raw": [count(ra, ua), count(rb, ub)],
                                          "hacknyang": [count(ha, ua), count(hb, ub)]},
                    "unknown": sorted(ua | ub), "disagree": False}
    for k in QUERIES:
        if k in ua | ub:
            report[k] = {"raw": {"error": UNKNOWN}, "hacknyang": {"error": UNKNOWN}, "agree": False}
            continue
        r, h = diff(ra[k], rb[k]), diff(ha[k], hb[k])
        report[k] = {"raw": r, "hacknyang": h, "agree": r == h}
        report["disagree"] = report["disagree"] or r != h
    report["after"] = {"ioc_test": hb["ioc_test"], "ioc_real": hb["ioc_real"], "verdict": hb["verdict"],
                       "malicious_status": hb["malicious_status"]}
    report["all_agree"] = all(report[k]["agree"] for k in QUERIES)
    return report
