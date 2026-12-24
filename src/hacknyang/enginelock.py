"""엔진 버전 관리 (02 문서 11.1): engines.lock(검증된 버전+해시+검증일), 실행 시 대조, IOC 신선도,
`hacknyang engines check`(새 버전 확인, 설치하지 않음), `hacknyang engines verify`(골든 케이스 회귀 시험 후 lock 갱신)."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
import shutil
import secrets
import tempfile
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path

import zipfile

import yaml

from . import case as casemod
from . import engines, osplat, testioc

# 실행 파일과 wheel이 OS마다 달라 lock도 따로 둔다. 한쪽 검증 결과를 다른 쪽에 쓰지 않는다
LOCK_PATH = Path(__file__).resolve().parents[2] / ("engines.windows.lock" if osplat.IS_WINDOWS else "engines.lock")  # shortcut: 저장소 루트 직접 참조, 패키지 배포 시 package data로
IOC_DIR = osplat.mvt_indicators_dir()
IOC_STALE_DAYS = 30
LOCKED = ("adb", "androidqf", "mvt")
VERSION_KEY = {"adb": "adb", "androidqf": "androidqf", "mvt": "mvt"}
PATH_KEY = {"adb": "adb", "androidqf": "androidqf", "mvt": "mvt-android"}


def load_lock(path: Path | None = None) -> dict:
    return yaml.safe_load((path or LOCK_PATH).read_text("utf-8"))


def sha256(p: Path) -> str | None:
    if not p.is_file():
        return None
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _b64sha256(p: Path) -> str | None:
    """RECORD 형식(urlsafe base64, 패딩 없음) SHA-256."""
    h = sha256(p)
    return base64.urlsafe_b64encode(bytes.fromhex(h)).rstrip(b"=").decode() if h else None


def _record(text: str) -> dict[str, str]:
    """RECORD → {경로: 'sha256=…'} (해시가 없는 줄은 제외: RECORD 자신, 설치 후 생긴 파일)."""
    out = {}
    for row in csv.reader(text.splitlines()):
        if len(row) >= 2 and row[1].startswith("sha256="):
            out[row[0]] = row[1]
    return out


def interpreter_version(env: Path) -> str | None:
    cfg = env / "pyvenv.cfg"  # uv는 version_info, python -m venv는 version이라고 적는다
    m = re.search(r"^version(?:_info)?\s*=\s*(\S+)", cfg.read_text("utf-8"), re.M) if cfg.is_file() else None
    return m.group(1) if m else None


def mvt_env(mvt_exe: Path) -> dict:
    """MVT uv 도구 환경의 패키지별 버전·RECORD 해시와, RECORD에 적힌 모든 파일의 해시 대조 결과.
    sha256은 '이름==버전 RECORD해시' 줄을 정렬해 묶은 값(환경 전체 지문), 파일이 하나라도 다르면 files_bad에 패키지 이름.
    shortcut: 설치 후 생긴 __pycache__/*.pyc는 RECORD에 없어 대조하지 않음, 필요하면 pyc 삭제 후 검사로 강화."""
    found = osplat.mvt_site_packages(mvt_exe)
    if not found:
        return {"sha256": None, "packages": {}, "files_bad": ["site-packages 없음"]}
    (env, site), pkgs, bad = found, {}, []
    for di in sorted(site.glob("*.dist-info")):
        rec = di / "RECORD"
        meta = dict(ln.split(": ", 1) for ln in (di / "METADATA").read_text("utf-8", "replace").splitlines()[:40]
                    if ": " in ln and ln.split(": ", 1)[0] in ("Name", "Version"))
        name = re.sub(r"[-_.]+", "-", meta.get("Name", di.name)).lower()
        if not rec.is_file():
            bad.append(name)
            continue
        entries = _record(rec.read_text("utf-8", "replace"))
        if any(f"sha256={_b64sha256((site / p).resolve())}" != h for p, h in entries.items()):
            bad.append(name)
        pkgs[name] = {"version": meta.get("Version"), "record_sha256": sha256(rec)}
    py = osplat.venv_python(env)
    pkgs["_interpreter"] = {"version": interpreter_version(env), "record_sha256": sha256(py.resolve())}
    agg = "".join(f"{n}=={p['version']} {p['record_sha256']}\n" for n, p in sorted(pkgs.items()))
    return {"sha256": hashlib.sha256(agg.encode()).hexdigest(), "packages": pkgs, "files_bad": bad}


def installed(paths: dict[str, Path] | None = None) -> dict[str, dict]:
    """실제 설치된 엔진의 버전(실행 조회)과 해시. MVT는 uv 도구 환경 전체(패키지별 RECORD + 파일 대조)."""
    paths = paths or engines.engine_paths()
    v = engines.versions(paths)
    out = {}
    for k in LOCKED:
        if k == "mvt":
            out[k] = {"version": v["mvt"], **mvt_env(paths["mvt-android"])}
        else:
            out[k] = {"version": v[VERSION_KEY[k]], "sha256": sha256(paths[PATH_KEY[k]])}
    return out


def check(inst: dict[str, dict], lock: dict | None = None) -> dict:
    """설치 엔진 vs engines.lock. 하나라도 다르면 verified=False, unverified에 이름.
    lock에 해시가 없으면 검증된 것으로 보지 않는다('해시 없음')."""
    lock = lock if lock is not None else load_lock()
    rows, bad = {}, []
    for k in LOCKED:
        exp = (lock.get("engines") or {}).get(k) or {}
        got = inst.get(k) or {}
        ver_ok = got.get("version") is not None and str(got.get("version")) == str(exp.get("version"))
        if not exp.get("sha256"):
            h = "lock에 해시 없음"
        elif got.get("files_bad"):
            h = "파일 변조(" + ", ".join(got["files_bad"][:5]) + ")"
        elif not got.get("sha256"):
            h = "파일 없음"
        else:
            h = "일치" if got["sha256"] == exp["sha256"] else "불일치"
        ok = ver_ok and h == "일치"
        rows[k] = {"version": got.get("version"), "expected": exp.get("version"), "hash": h, "ok": ok}
        if not ok:
            bad.append(k)
    return {"verified": not bad, "unverified": bad, "lock_verified_at": str(lock.get("verified_at", "")),
            "engines": rows}


# MVT(mvt/common/indicators.py)가 받는 지표 종류. 고유 수는 MVT처럼 (파일, 컬렉션, 종류, 값)으로 중복 제거한다.
IOC_KEYS = {"domain-name:value": "domains", "ipv4-addr:value": "domains", "process:name": "processes",
            "email-addr:value": "emails", "file:name": "file_names", "file:path": "file_paths",
            "file:hashes.md5": "files_md5", "file:hashes.sha1": "files_sha1", "file:hashes.sha256": "files_sha256",
            "app:cert.md5": "app_cert", "app:cert.sha1": "app_cert", "app:cert.sha256": "app_cert",
            "app:id": "app_ids", "configuration-profile:id": "ios_profile_ids",
            "android-property:name": "android_property_names", "url:value": "urls"}
SOURCES = {"AmnestyTech": "Amnesty International Security Lab", "mvt-project": "MVT 프로젝트",
           "AssoEchap": "Échap (스토커웨어 지표)"}


def parse_stix(p: Path) -> dict | None:
    """STIX2 파일 → 전체 지표 수, MVT 기준 고유 지표 수, 캠페인(malware 이름), 출처 기관, 날짜. 손상·과대 파일은 None."""
    if not p.is_file() or p.stat().st_size > 64 * 1024 * 1024:
        return None
    try:
        objs = [o for o in json.loads(p.read_text("utf-8")).get("objects", []) if isinstance(o, dict)]
    except (ValueError, AttributeError):
        return None
    rel = {o.get("source_ref"): o.get("target_ref") for o in objs if o.get("type") == "relationship"}
    total, seen, created = 0, set(), []
    for o in objs:
        if o.get("type") != "indicator":
            continue
        total += 1
        created.append(str(o.get("created", ""))[:10])
        k, _, v = str(o.get("pattern", "")).strip("[]").partition("=")
        k = k.strip()
        for sep in ("hashes.", "cert."):
            if sep in k:
                a, _, b = k.partition(sep)
                k = a + sep + b.replace("'", "").replace("-", "").lower()
                break
        if k not in IOC_KEYS:
            continue
        v = v.replace("'", "").strip()
        if k in ("domain-name:value", "email-addr:value"):
            v = v.lower()
        seen.add((rel.get(o.get("id"), "0"), IOC_KEYS[k], v))
    names = [str(o.get("name", ""))[:80] for o in objs if o.get("type") in ("malware", "report") and o.get("name")]
    m = re.match(r"raw\.githubusercontent\.com_([A-Za-z0-9-]+)_", p.name)
    d = re.search(r"_(\d{4}-\d{2}-\d{2})_", p.name)
    return {"total": total, "unique": len(seen), "campaigns": names,
            "source": SOURCES.get(m.group(1), m.group(1)) if m else "직접 추가한 파일",
            "date": d.group(1) if d else (max(created) if created else None), "date_from_name": bool(d)}


def ioc_info(d: Path | None = None, today: date | None = None) -> dict:
    """IOC 갱신일·지표 수(전체/고유)·신선도. 갱신은 사용자가 명시적으로(mvt-android download-iocs) 한다."""
    d = d or IOC_DIR
    updated, total, unique, files = None, 0, 0, 0
    u = d.parent / "latest_indicators_update"
    try:
        updated = datetime.fromtimestamp(int(u.read_text().strip()[:20])).date() if u.is_file() else None
    except (ValueError, OSError):
        updated = None
    for p in sorted(d.glob("*.stix2")) if d.is_dir() else []:
        files += 1
        info = parse_stix(p)
        if info:
            total += info["total"]
            unique += info["unique"]
    age = ((today or date.today()) - updated).days if updated else None
    return {"updated": updated.isoformat() if updated else None, "age_days": age, "files": files,
            "indicators": total, "unique": unique, "stale": age is None or age > IOC_STALE_DAYS}


# ---------------------------------------------------------------- engines check (네트워크: 사용자가 명시 실행할 때만)

UPSTREAM = {
    "androidqf": "https://api.github.com/repos/mvt-project/androidqf/releases/latest",
    "mvt": "https://pypi.org/pypi/mvt/json",
    "adb": "https://dl.google.com/android/repository/repository2-3.xml",
}


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "hacknyang-engines-check"})
    with urllib.request.urlopen(req, timeout=20) as r:  # nosec B310: 고정 https URL만
        return r.read(64 * 1024 * 1024)  # wheel 다운로드(engines verify)까지


def _safe(fetch, url: str) -> bytes:
    try:
        return fetch(url)
    except Exception:  # 네트워크 오류는 '확인 불가'
        return b""


def latest(fetch=_fetch) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    try:
        out["androidqf"] = json.loads(fetch(UPSTREAM["androidqf"]))["tag_name"].lstrip("v")
    except Exception:  # 네트워크·형식 오류는 '확인 불가'
        out["androidqf"] = None
    try:
        out["mvt"] = json.loads(fetch(UPSTREAM["mvt"]))["info"]["version"]
    except Exception:
        out["mvt"] = None
    # 저장소 XML은 파서 대신 정규식으로 버전 숫자만 읽는다(XML 엔티티 처리 위험 회피, 의존성 추가 없음)
    m = re.search(r'<remotePackage path="platform-tools">.{0,400}?<major>(\d+)</major>\s*<minor>(\d+)</minor>'
                  r'\s*<micro>(\d+)</micro>', _safe(fetch, UPSTREAM["adb"]).decode("utf-8", "replace"), re.S)
    out["adb"] = ".".join(m.groups()) if m else None
    return out


def cmd_check(fetch=_fetch) -> int:
    lock, inst = load_lock(), installed()
    up = latest(fetch)
    print("엔진      검증(lock)            설치                  최신(공식 배포처)     상태")
    for k in LOCKED:
        lv, iv, uv = lock["engines"][k]["version"], inst[k]["version"], up[k]
        same_upstream = uv is not None and str(lv).split("-")[0] == uv
        state = ("확인 불가" if uv is None else "최신" if same_upstream else "새 버전 있음 — 설치 후 engines verify 필요")
        if iv != lv:
            state += " / 설치본이 검증 버전과 다름(미검증)"
        print(f"{k:<9} {str(lv):<21} {str(iv):<21} {str(uv):<21} {state}")
    print("이 명령은 설치·갱신을 하지 않습니다. 새 버전은 공식 배포처에서 받아 체크섬을 확인한 뒤 engines verify로 검증하세요.")
    return 0


def _wheel_tags(filename: str) -> set[str]:
    """wheel 파일 이름의 압축 태그(py-abi-plat, 각 칸은 '.'로 여러 개)를 펼친다."""
    parts = filename[:-4].split("-")
    py, abi, plat = parts[-3], parts[-2], parts[-1]
    return {f"{a}-{b}-{c}" for a in py.split(".") for b in abi.split(".") for c in plat.split(".")}


MAX_WHEEL = 64 * 1024 * 1024


def wheel_provenance(mvt_exe: Path, fetch=_fetch) -> tuple[list[str], dict[str, dict]]:
    """설치된 각 패키지의 원본 wheel을 PyPI에서 받아 (1) PyPI가 공개한 SHA-256과 같은지, (2) wheel 안 RECORD의
    모든 파일 해시가 설치본 RECORD와 같은지 확인한다. 반환: (문제 목록, {패키지: {wheel, wheel_sha256}})."""
    _, site = osplat.mvt_site_packages(mvt_exe)
    problems, out = [], {}
    for di in sorted(site.glob("*.dist-info")):
        name, ver = di.name[:-len(".dist-info")].rsplit("-", 1)
        tags = {ln[5:].strip() for ln in (di / "WHEEL").read_text("utf-8").splitlines() if ln.startswith("Tag: ")}
        try:
            files = json.loads(fetch(f"https://pypi.org/pypi/{name}/{ver}/json"))["urls"]
        except Exception:
            problems.append(f"{name} {ver}: PyPI 조회 실패")
            continue
        cand = [f for f in files if f.get("packagetype") == "bdist_wheel" and _wheel_tags(f["filename"]) == tags]
        if len(cand) != 1:
            problems.append(f"{name} {ver}: 태그 {sorted(tags)}에 맞는 wheel {len(cand)}개")
            continue
        w = cand[0]
        url = w["url"]
        if not url.startswith("https://files.pythonhosted.org/"):
            problems.append(f"{name}: 예상 밖 배포 주소")
            continue
        try:
            data = fetch(url) if w.get("size", 0) <= MAX_WHEEL else b""
        except Exception:
            data = b""
        digest = hashlib.sha256(data).hexdigest()
        if not data or digest != w["digests"]["sha256"]:
            problems.append(f"{name}: wheel 다운로드 실패 또는 PyPI SHA-256 불일치")
            continue
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            rec_name = f"{di.name}/RECORD"
            wheel_rec = _record(z.read(rec_name).decode("utf-8", "replace")) if rec_name in z.namelist() else {}
        inst_rec = _record((di / "RECORD").read_text("utf-8", "replace"))
        diff = [p for p, h in wheel_rec.items() if ".data/" not in p and inst_rec.get(p) != h]
        if not wheel_rec or diff:
            problems.append(f"{name}: 설치 파일이 wheel과 다름 {diff[:3]}")
            continue
        out[re.sub(r"[-_.]+", "-", name).lower()] = {"wheel": w["filename"], "wheel_sha256": digest}
    return problems, out


# ---------------------------------------------------------------- engines verify (골든 케이스 회귀 시험)

def regression(golden: Path, root: Path, positive: str) -> tuple[bool, list[str], str]:
    """골든 케이스 수집물에 현재 MVT + 테스트 IOC(양성·음성)를 돌려 탐지·분리·무결성을 확인한다.
    원본 골든 케이스는 건드리지 않고 복사본(새 케이스 ID)에서 실행한다."""
    from . import analyze  # 순환 import 방지
    checks: list[str] = []
    new_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)  # 케이스 ID는 UTC(case.new_case와 동일)
    case = casemod.resolve_case(root, new_id)
    shutil.copytree(golden, case, symlinks=True, ignore=shutil.ignore_patterns("mvt", "report"))
    (case / "mvt").mkdir(mode=0o700)
    (case / "report").mkdir(mode=0o700)
    s = json.loads((case / "summary.json").read_text("utf-8"))
    s["case_id"], s["mode"] = new_id, "engine-verify"
    s["note"] = f"engines verify 회귀 시험(골든 {golden.name} 복사본)"
    (case / "summary.json").write_text(json.dumps(s, ensure_ascii=False, indent=1), "utf-8")
    acq, manifest = case / "acquisition", case / "integrity" / "acquisition.sha256"
    ok = not casemod.verify_manifest(acq, manifest)
    checks.append(f"골든 수집물 무결성(실행 전): {'일치' if ok else '불일치'}")
    with tempfile.TemporaryDirectory() as td:
        pos, neg = Path(td) / f"{testioc.PREFIX}positive.stix2", Path(td) / f"{testioc.PREFIX}negative.stix2"
        pos.write_text(json.dumps(testioc.bundle(positive)))
        neg.write_text(json.dumps(testioc.bundle(testioc.NEGATIVE)))
        cmd = engines.run_mvt(engines.engine_paths()["mvt-android"], case, 1800, ["--iocs", str(pos), "--iocs", str(neg)])
    alerts = engines.mvt_alerts(case / "mvt") if cmd.ok else None
    checks.append(f"MVT 실행: {'완료' if alerts is not None else '실패'}")
    ok &= alerts is not None
    if osplat.IS_WINDOWS and (bad := engines.mvt_failed_modules(case / "mvt")):
        checks.append(f"MVT 모듈 실패: {', '.join(bad)}")
        ok = False
    raw = json.loads((case / "mvt" / "alerts.json").read_text("utf-8")) if (case / "mvt" / "alerts.json").is_file() else []
    files = [str((a.get("matched_indicator") or {}).get("stix2_file_name", "")) for a in raw if isinstance(a, dict)]
    p_hit = sum(f.endswith("positive.stix2") for f in files)
    n_hit = sum(f.endswith("negative.stix2") for f in files)
    checks.append(f"테스트 IOC 양성 일치 {p_hit}건(1건 이상이어야 함), 음성 일치 {n_hit}건(0이어야 함)")
    ok &= p_hit > 0 and n_hit == 0
    still = not casemod.verify_manifest(acq, manifest)
    checks.append(f"골든 수집물 무결성(MVT 후): {'일치' if still else '불일치'}")
    ok &= still
    n = analyze.analyze(case)
    analyze.write(case, n)
    test_iocs = [f for f in n.findings if f.test_ioc]
    real = n.counts.get("침해 지표 일치", 0)
    checks.append(f"HackNyang 분석: 테스트 IOC 분리 {len(test_iocs)}항목, 실제 IOC 집계 {real}건(0이어야 함), "
                  f"판정 {n.verdict.level if n.verdict else '없음'}(빨강이 아니어야 함)")
    ok &= bool(test_iocs) and real == 0 and n.verdict is not None and n.verdict.level != "red"
    return ok, checks, new_id


def write_lock(inst: dict[str, dict], evidence: str, path: Path | None = None,
               wheels: dict[str, dict] | None = None) -> None:
    lock = {"verified_at": date.today().isoformat(), "evidence": evidence,
            "engines": {k: {"version": inst[k]["version"], "sha256": inst[k]["sha256"]} for k in LOCKED}}
    if inst["mvt"].get("packages"):  # MVT sha256 = 아래 패키지 묶음의 지문. 실행 시 패키지별 RECORD와 파일 해시도 대조
        lock["engines"]["mvt"]["packages"] = {n: {**p, **(wheels or {}).get(n, {})}
                                              for n, p in sorted(inst["mvt"]["packages"].items())}
    head = ("# HackNyang MFC 검증된 엔진 (02 문서 11.1). `hacknyang engines verify`가 회귀 시험 통과 시에만 갱신한다.\n"
            "# 손으로 바꾸지 않는다. docs/versions.md와 같은 값이어야 한다(tests가 대조).\n")
    (path or LOCK_PATH).write_text(head + yaml.safe_dump(lock, allow_unicode=True, sort_keys=False), "utf-8")


def cmd_verify(golden_id: str, root: Path, positive: str, live_case: str | None = None, fetch=_fetch) -> int:
    golden = casemod.resolve_case(root, golden_id)
    if not (golden / "acquisition" / "acquisition.json").is_file():
        print("골든 케이스에 AndroidQF 수집물이 없습니다")
        return 2
    inst = installed()
    if any(inst[k]["version"] is None for k in LOCKED):
        print("엔진 버전을 조회하지 못했습니다:", [k for k in LOCKED if inst[k]["version"] is None])
        return 2
    if inst["mvt"].get("files_bad"):
        print("MVT 환경 파일이 설치 기록(RECORD)과 다릅니다:", inst["mvt"]["files_bad"])
        return 2
    problems, wheels = wheel_provenance(engines.engine_paths()["mvt-android"], fetch)
    for p in problems:
        print(" - wheel 출처 확인 실패:", p)
    ok, checks, reg_id = regression(golden, root, positive)
    checks.append(f"MVT 의존성 {len(wheels)}개: PyPI wheel SHA-256과 설치 파일 대조 "
                  + ("일치" if not problems else f"실패 {len(problems)}건"))
    ok &= not problems
    if live_case:  # ADB·AndroidQF는 실제 기기 수집이 있어야 검증된다: 같은 엔진으로 방금 끝낸 AVD 검사
        lc = casemod.resolve_case(root, live_case)
        s = json.loads((lc / "summary.json").read_text("utf-8"))
        st = s.get("stages", {})
        vers = st.get("engines", {}).get("versions", {})
        live_ok = (s.get("overall") == "completed" and st.get("collector_residue", {}).get("status") == "ok"
                   and all(vers.get(VERSION_KEY[k]) == inst[k]["version"] for k in LOCKED))
        checks.append(f"실기 수집 케이스 {live_case}: {'완료·잔존 없음·같은 엔진 버전' if live_ok else '조건 불충족'}")
        ok &= live_ok
    else:
        checks.append("실기 수집 케이스 없음: ADB·AndroidQF 버전이 lock과 다르면 검증할 수 없음")
        lock = load_lock()
        ok &= all(inst[k]["version"] == lock["engines"][k]["version"] for k in ("adb", "androidqf"))
    for c in checks:
        print(" -", c)
    if not ok:
        print(f"회귀 시험 실패 — engines.lock을 바꾸지 않습니다 (회귀 케이스 {reg_id})")
        return 1
    write_lock(inst, f"engines verify: 골든 {golden_id} → 회귀 {reg_id}" + (f", 실기 {live_case}" if live_case else ""),
               wheels=wheels)
    print(f"통과 — engines.lock 갱신 (회귀 케이스 {reg_id}). docs/versions.md도 함께 갱신하세요.")
    return 0
