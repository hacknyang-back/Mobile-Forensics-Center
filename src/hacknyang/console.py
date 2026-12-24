"""관리 콘솔 데이터: 기기 목록, 개요 통계, IOC·규칙, 엔진 상태, 감사 로그.
모든 외부 명령은 engines.run(인자 리스트·timeout)으로만, 기기 값은 화면에 넣기 전에 길이 제한·마스킹한다."""

from __future__ import annotations

import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import enginelock, engines, osplat
from . import trust as trustmod
from .analyze import RULES_PATH
from .models import STATUSES
from . import winsetup

TEST_IOC_PREFIX = "hacknyang-test-"
AUDIT_NAME = "audit.jsonl"
AUDIT_EVENTS = {"consent": "검사 동의", "scan_start": "검사 시작", "scan_refused": "검사 시작 거부(이미 검사 중)",
                "report_save": "보고서 저장", "analyze": "분석하기 실행", "example_start": "예제 검사 만들기",
                "example_remove": "예제 지우기"}
CASE_ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
PROPS = {"manufacturer": "ro.product.manufacturer", "model": "ro.product.model",
         "android": "ro.build.version.release", "security_patch": "ro.build.version.security_patch"}


# ---------------------------------------------------------------- 기기

def adb_devices_long(exe: Path) -> tuple[engines.Cmd, list[dict]]:
    cmd = engines.run([str(exe), "devices", "-l"], 30)
    out = []
    for line in cmd.out.decode("utf-8", "replace").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and engines.SERIAL_RE.fullmatch(parts[0]):
            out.append({"serial": parts[0], "state": parts[1][:20], "transport": engines.transport(parts[0], parts[2:])})
    return cmd, out


def devices(connect: str | None, props: bool = False) -> dict:
    """기기 목록(시리얼 마스킹). props=True면 검사 가능한 기기의 제조사·모델·버전·패치를 조회(조회 전용 allowlist)."""
    exe = engines.engine_paths()["adb"]
    if connect:
        engines.adb_connect(exe, connect)
    cmd, devs = adb_devices_long(exe)
    if not cmd.ok:
        gone = osplat.IS_WINDOWS and not osplat.is_runnable(exe)
        return {"ok": False, "text": "ADB가 없습니다" if gone else "ADB 조회 실패", "devices": [], "target": None, **_hint(gone)}
    serials = [d["serial"] for d in devs]
    for d in devs:
        if props and d["state"] == "device":
            adb = engines.Adb(exe, d["serial"])
            for k, p in PROPS.items():
                c = adb.query(f"prop_{p}", 15)
                v = c.out.decode("utf-8", "replace").strip()[:64] if c.ok else ""
                d[k] = v or "조회 실패"
        d["masked"] = engines.mask(d["serial"], serials)
        del d["serial"]  # 화면·템플릿으로 원래 시리얼을 넘기지 않는다
    ready = [d for d in devs if d["state"] == "device"]
    others = sorted({d["state"] for d in devs if d["state"] != "device"})
    if len(ready) == 1:
        text = f"기기 1대 연결됨 ({ready[0]['masked']}, {ready[0]['transport']})"
    else:
        text = (f"검사 가능한 기기 {len(ready)}대" + (f", 기타 상태: {', '.join(others)}" if others else "")
                + " — 기기 1대를 연결하고 USB 디버깅을 승인하세요")
    return {"ok": len(ready) == 1, "text": text, "devices": devs,
            "target": ready[0]["transport"] if len(ready) == 1 else None, **({} if ready else _hint())}


def _hint(adb_missing: bool = False) -> dict:
    """Windows에서 휴대폰이 안 보일 때만 붙는 도움말(다른 프로그램의 adb, 엔진 준비)."""
    text = winsetup.device_hint(adb_missing) if osplat.IS_WINDOWS else None
    return {"hint": text} if text else {}


# ---------------------------------------------------------------- 검사 기록·개요

MODE_LABEL = {"dry-run": "합성", "engine-verify": "엔진 검증", "tc-det": "탐지 실증", "example": "예제"}


def case_time(case_id: str) -> str:
    """케이스 ID 시각은 UTC → 화면은 로컬 시각."""
    return (datetime.strptime(case_id[:15], "%Y%m%d-%H%M%S").replace(tzinfo=timezone.utc).astimezone()
            .strftime("%Y-%m-%d %H:%M"))


def filter_cases(cases: list[dict], level: str | None, date_from: str | None, date_to: str | None) -> list[dict]:
    """level: green/orange/red/none(분석 없음), 날짜: YYYY-MM-DD. 검증은 호출 전에 한다."""
    out = cases
    if level:
        out = [c for c in out if (c["level"] or "none") == level]
    if date_from:
        out = [c for c in out if c["time"][:10] >= date_from]  # 로컬 날짜 기준
    if date_to:
        out = [c for c in out if c["time"][:10] <= date_to]
    return out


def trend(cases: list[dict], n: int = 20) -> dict:
    """판정 추이: 분석된 검사마다 항목 상태별 개수를 쌓은 막대(SVG 좌표). 오래된 것 → 최근 순.
    막대 높이는 가장 항목이 많은 검사 기준, 각 칸은 상태 순서(STATUSES)대로 아래에서 위로 쌓는다."""
    pts = [c for c in cases if c["level"]][:n][::-1]
    top = max((sum(c["counts"].values()) for c in pts), default=0) or 1
    bw = min(40, 560 / max(len(pts), 1) - 6)
    bars, used = [], set()
    for i, c in enumerate(pts):
        x, y, segs = 40 + i * (560 / max(len(pts), 1)), 130.0, []
        for k, st in enumerate(STATUSES):
            v = c["counts"].get(st, 0)
            if v:
                h = 110 * v / top
                y -= h
                segs.append({"y": round(y, 1), "h": round(h, 1), "status": st, "cls": f"s{k}", "n": v})
                used.add(k)
        bars.append({"x": round(x, 1), "w": round(bw, 1), "segs": segs, "level": c["level"], "id": c["id"],
                     "time": case_time(c["id"]), "total": sum(c["counts"].values())})
    return {"bars": bars, "top": top, "legend": [(f"s{k}", STATUSES[k]) for k in sorted(used)]}


# ---------------------------------------------------------------- IOC·규칙

def ioc_status(d: Path | None = None) -> dict:
    """로드되는 IOC 파일 목록(캠페인·출처 기관·날짜) + 신선도(enginelock.ioc_info, 30일 기준)."""
    d = d or enginelock.IOC_DIR
    files = []
    for p in sorted(d.glob("*.stix2")) if d.is_dir() else []:
        info = enginelock.parse_stix(p) or {}  # 손상 파일: 지표 수 '확인 불가'
        names = info.get("campaigns") or []
        files.append({"name": p.name[:200], "indicators": info.get("total"), "unique": info.get("unique"),
                      "campaign": ", ".join(names[:3]) + (f" 외 {len(names) - 3}개" if len(names) > 3 else "")
                      if names else "확인 불가", "source": info.get("source", "확인 불가"),
                      "date": info.get("date"), "date_from_name": info.get("date_from_name"),
                      "test": p.name.startswith(TEST_IOC_PREFIX),
                      "mtime": datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M")})
    files.sort(key=lambda f: (f["test"], f["date"] or ""), reverse=False)
    info = enginelock.ioc_info(d)
    return {**info, "dir": "~/" + str(d.relative_to(Path.home())) if d.is_relative_to(Path.home()) else str(d),
            "files": files, "total": info["indicators"], "stale_days": enginelock.IOC_STALE_DAYS,
            "test_in_default": [f["name"] for f in files if f["test"]]}


def rules_view() -> dict:
    text = RULES_PATH.read_text("utf-8")[:200_000]
    r = yaml.safe_load(text)
    return {"text": text, "version": r.get("version"), "mvt_rules": len(r.get("mvt_rules", [])),
            "settings": len(r.get("settings", [])), "actions": len(r.get("actions", [])),
            "test_prefix": r.get("test_ioc_file_prefix")}


# ---------------------------------------------------------------- 엔진·Trust Center

ENGINE_INFO = {
    "adb": {"name": "ADB (Android Platform-Tools)", "maker": "Google (Android 오픈소스 프로젝트)",
            "license": "Apache License 2.0 (Android SDK Platform-Tools 약관)",
            "checks": "기기 정보·보안 패치, 설치 앱과 설치 출처, 접근성·알림 접근·기기 관리자, USB 디버깅·개발자 옵션, "
                      "실행 중 프로세스. HackNyang은 정해진 조회 명령만 보냅니다.",
            "cannot": "앱 내부 데이터·메시지 내용, 루트 권한이 필요한 시스템 영역, 이미 지워진 흔적."},
    "androidqf": {"name": "AndroidQF", "maker": "MVT 프로젝트 (mvt-project)", "license": "MVT License 1.1",
                  "checks": "기기에서 임시 수집 프로그램을 잠시 실행해 앱 목록, 시스템 상태(dumpsys), 설정, 프로세스, 로그, "
                            "루트 흔적을 포렌식 자료로 모읍니다. 끝나면 수집 프로그램을 지웁니다.",
                  "cannot": "메시지·사진 같은 앱 데이터와 백업, APK 사본(기본 설정에서 수집 안 함), 권한이 없는 일부 시스템 로그."},
    "mvt": {"name": "MVT (Mobile Verification Toolkit)", "maker": "Amnesty International Security Lab (MVT 프로젝트)",
            "license": "MVT License 1.1",
            "checks": "모은 자료를 알려진 침해 지표(IOC: 스파이웨어·스토커웨어의 앱 ID·도메인·파일 해시 등)와 대조하고, "
                      "루트 흔적과 위험한 설정을 경고합니다.",
            "cannot": "IOC에 없는 새로운 악성코드, '감염되지 않음'의 증명. 검사 중 인터넷 조회(VirusTotal·업데이트 확인)는 끕니다."},
}


def engine_status() -> dict:
    """설치 엔진(실행 조회 버전 + SHA-256)을 engines.lock과 대조."""
    inst = winsetup.installed() if osplat.IS_WINDOWS else enginelock.installed()
    lock = enginelock.load_lock()
    chk = enginelock.check(inst, lock)
    rows = []
    for k in enginelock.LOCKED:
        r = chk["engines"][k]
        pk = lock["engines"][k].get("packages") or {}
        rows.append({**ENGINE_INFO[k], **r, "sha256": inst[k]["sha256"], "lock_sha256": lock["engines"][k].get("sha256"),
                     "packages": len(inst[k].get("packages") or {}),
                     "wheels": sum(1 for v in pk.values() if v.get("wheel_sha256"))})
    return {"rows": rows, "verified": chk["verified"], "unverified": chk["unverified"],
            "verified_at": chk["lock_verified_at"], "evidence": str(lock.get("evidence", "")),
            "setup": winsetup.readiness(inst, lock, enginelock.ioc_info()) if osplat.IS_WINDOWS else None}


def trust() -> dict:
    """trust.yaml(hacknyang trust verify 생성) + 손으로 고쳤는지(digest) 여부."""
    t = trustmod.load()
    t["digest_ok"] = t.get("digest") == trustmod.digest(t.get("checks", []))
    return t


# ---------------------------------------------------------------- 감사 로그 (값 없이)

def audit(root: Path, event: str, case_id: str | None = None) -> None:
    if event not in AUDIT_EVENTS:
        raise ValueError("unknown audit event")
    rec = {"time": datetime.now().astimezone().isoformat(timespec="seconds"), "event": event}
    if case_id and CASE_ID_RE.fullmatch(case_id):
        rec["case_id"] = case_id
    fd = os.open(root / AUDIT_NAME, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def local_time(iso: str) -> str:
    """ISO 8601(오프셋 포함) → 로컬 'YYYY-MM-DD HH:MM:SS'. 형식이 다르면 원문 그대로(길이 제한)."""
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return iso[:32]


def read_audit(root: Path, limit: int = 200) -> list[dict]:
    p = root / AUDIT_NAME
    if not p.is_file():
        return []
    out = []
    for ln in p.read_text("utf-8", "replace").splitlines()[-limit:][::-1]:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if isinstance(r, dict) and r.get("event") in AUDIT_EVENTS:
            out.append({"time": local_time(str(r.get("time", ""))[:40]), "event": AUDIT_EVENTS[r["event"]],
                        "case_id": r.get("case_id") if CASE_ID_RE.fullmatch(str(r.get("case_id", ""))) else ""})
    return out


class Cached:
    """느린 조회(엔진 버전·해시)를 일정 시간 재사용."""

    def __init__(self, fn, ttl: float = 600):
        self.fn, self.ttl, self.at, self.value = fn, ttl, 0.0, None
        self.lock, self.worker, self.failed = threading.Lock(), None, False

    def _stale(self) -> bool:
        return self.value is None or time.monotonic() - self.at > self.ttl

    def get(self):
        with self.lock:  # 뒤에서 조회 중이면 그 결과를 기다려 함께 쓴다
            if self._stale():
                self.value, self.at = self.fn(), time.monotonic()
            return self.value

    def soon(self, wait: float = 0.3):
        """오래 기다리지 않고 지금 있는 값. 없으면 뒤에서 조회를 시작하고 None(화면은 '확인하는 중')."""
        if self.failed:  # 실패를 '확인하는 중'으로 감추지 않는다 → 바로 조회해 오류를 드러낸다
            self.failed = False
            return self.get()
        if self._stale():
            if self.worker is None or not self.worker.is_alive():
                self.worker = threading.Thread(target=self._fill, daemon=True)
                self.worker.start()
            self.worker.join(wait)
            if self._stale():
                return None  # 오래된 값을 지금 값처럼 보여 주지 않는다
        return self.value

    def _fill(self) -> None:
        try:
            self.get()
        except Exception:  # noqa: BLE001 — 다음 soon()이 같은 오류를 다시 일으켜 보여 준다
            self.failed = True
