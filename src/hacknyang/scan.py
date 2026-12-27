"""`hacknyang scan` — 기기 확인 → 동의 → 케이스 → ADB → kill-server → AndroidQF → 무결성 → MVT → summary.json
(01 문서 8장 데이터 흐름, 21장 Phase 2). 재시도 없이 실패는 기록하고, 터미널과 summary.json에는 비식별 요약만 낸다.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import analyze
from . import case as casemod
from . import enginelock, engines, osplat
from . import androidqf as aqf
from .models import clean

CASES_LABEL = r"%LOCALAPPDATA%\HackNyang\MFC\cases" if osplat.IS_WINDOWS else "~/HackNyangLab/cases/"
CONSENT_TEXT = (
    "HackNyang MFC 검사 동의\n"
    "- 목적: 이 기기의 보안 설정·권한·침해 흔적 점검\n"
    "- 수집: ADB 조회 결과, AndroidQF 수집 자료(백업·APK 사본 제외), MVT 분석 결과\n"
    "- 기기 영향: AndroidQF collector가 기기 임시 디렉터리에서 일시 실행됨\n"
    f"- 저장: 이 PC의 {CASES_LABEL} (외부 전송 없음)\n"
    "- 데이터 소유자 본인 또는 소유자의 명시적 동의가 있어야 함(MVT License 1.1)\n"
)
FIXTURE_ADB_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,80}\.txt$")
MAX_PACKAGE_DUMPS = 9999  # 색인 번호가 네 자리다
PACKAGE_DUMP_SECONDS = 600  # 앱 권한을 읽는 데 쓰는 시간. 넘으면 남은 앱은 '확인하지 못함'으로 알린다
AQF_LONGEST_OUTPUT = 100  # acquisition-archive/<UUID>.zip과 임시 이름의 여유


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Run:
    """한 번의 검사 상태와 비식별 기록."""

    def __init__(self, case_id: str, case: Path, secrets: list[str], quiet: bool):
        self.case_id, self.case, self.secrets, self.quiet = case_id, case, secrets, quiet
        self.stages: dict[str, dict] = {}
        self.views: list[Path] = []  # 외부 엔진에 넘긴 짧은 경로(osplat.short_case). 기록에서 <case>로 바꾼다
        self.cmdlog = casemod.safe_join(case, "commands.jsonl")

    def say(self, msg: str) -> None:
        if not self.quiet:
            print(clean(msg).replace("\n", " "), flush=True)  # 엔진과 휴대폰의 글이 섞여도 한 줄은 한 줄이다

    def log_cmd(self, stage: str, cmd: engines.Cmd) -> None:
        """실행 명령 기록(01 문서 13.1): 시리얼 마스킹, 경로는 <case>/~ 로 축약."""
        def short(s: str) -> str:
            for p in (*self.views, self.case, osplat.plain_path(self.case)):
                s = s.replace(str(p), "<case>")
            s = s.replace(str(Path.home()), "~")
            return engines.mask(s, self.secrets)
        rec = {"stage": stage, "args": [short(a) for a in cmd.args], "rc": cmd.rc,
               "duration_s": cmd.duration_s, "timed_out": cmd.timed_out, "stderr": short(cmd.err)}
        with open(self.cmdlog, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def stage(self, name: str, status: str, **info) -> dict:
        self.stages[name] = {"status": status, **info}
        return self.stages[name]


# ---------------------------------------------------------------- 단계

def stage_adb(r: Run, adb: engines.Adb, suffix: str = "") -> dict:
    out_dir = casemod.safe_join(r.case, "adb")
    failed, empty = [], []
    third, answers = [], {}
    names = list(engines.ADB_QUERIES) if not suffix else ["tmp_listing"]
    for name in names:
        cmd = adb.query(name)
        r.log_cmd("adb", cmd)
        casemod.write_private(casemod.safe_join(out_dir, f"{name}{suffix}.txt"), cmd.out)
        answers[name] = cmd.out
        if not cmd.ok or engines.reply_problem(name, cmd.out.decode("utf-8", "replace")):  # 0으로 끝나도 답이 오류 문장일 수 있다
            failed.append(name)
        elif not cmd.out.strip():
            empty.append(name)  # 빈 출력은 정상으로 단정하지 않고 분석 단계에서 해석
        if name == "packages_third_party" and cmd.ok:
            third = engines.third_party_packages(cmd.out)
    dumps, index = 0, []
    if not suffix and third:
        pkg_dir = casemod.safe_join(out_dir, "packages")
        pkg_dir.mkdir(mode=0o700)
        until = time.monotonic() + PACKAGE_DUMP_SECONDS
        order = engines.risky_first(third, answers["packages_third_party"], *(answers[k] for k in (
            "accessibility_services", "notification_listeners", "device_policy")))
        for i, pkg in enumerate(order[:MAX_PACKAGE_DUMPS]):
            left = until - time.monotonic()
            if left <= 0:
                break
            cmd = adb.package_dump(pkg, min(60, max(left, 1)))
            # 명령 기록에는 기기에서 온 패키지명 대신 색인 번호(원문은 케이스 내부 index.tsv에만)
            r.log_cmd("adb", engines.Cmd([*cmd.args[:-1], f"<pkg:{i:04d}>"], cmd.rc, b"", cmd.err,
                                         cmd.duration_s, cmd.timed_out))
            # 기기에서 온 이름을 파일명으로 쓰지 않는다(13.2) → 번호 파일 + 색인
            casemod.write_private(casemod.safe_join(pkg_dir, f"{i:04d}.txt"), cmd.out)
            index.append(f"{i:04d}\t{pkg}\t{cmd.rc}\n")
            good = cmd.ok and not engines.reply_problem("package_dump", cmd.out.decode("utf-8", "replace"))
            dumps += good
            if not good:
                failed.append("package_dump")
            if i % 100 == 99:
                r.say(f"[ADB] 앱 권한 읽는 중 — {i + 1}/{len(third)}")
        casemod.write_private(casemod.safe_join(pkg_dir, "index.tsv"), "".join(index).encode())
    capped = not suffix and len(third) > len(index)  # 권한을 보지 않은 앱이 있다
    status = "partial" if capped and not failed else "ok" if not failed else ("failed" if len(failed) >= len(names) else "partial")
    return {"status": status, "queries": len(names), "failed": sorted(set(failed)), "empty": empty,
            "third_party_packages": len(third), "package_dumps": dumps, "package_dumps_tried": len(index),
            "package_dumps_capped": capped}


def copy_fixture(r: Run, fixture: Path) -> tuple[dict, dict]:
    """--dry-run: 합성 픽스처의 adb/·acquisition/을 케이스로 복사(기기·ADB·AndroidQF 미실행)."""
    adb_src, acq_src = fixture / "adb", fixture / "acquisition"
    n = 0
    for p in sorted(adb_src.glob("*.txt")) if adb_src.is_dir() else []:
        if p.is_file() and not p.is_symlink() and FIXTURE_ADB_NAME.fullmatch(p.name):
            casemod.write_private(casemod.safe_join(r.case, "adb", p.name), p.read_bytes())
            n += 1
    adb_info = {"status": "ok" if n else "failed", "mode": "dry-run fixture", "files": n}
    if not acq_src.is_dir():
        return adb_info, {"status": "failed", "reason": "fixture has no acquisition/"}
    dest = casemod.safe_join(r.case, "acquisition")
    shutil.rmtree(dest)
    shutil.copytree(acq_src, dest, symlinks=True, ignore=lambda d, names: [
        x for x in names if (Path(d) / x).is_symlink()])
    return adb_info, {"status": "ok", "reason": "dry-run fixture copied", "mode": "dry-run fixture"}


def stage_integrity(r: Run) -> Path | None:
    acq = casemod.find_acquisition(casemod.safe_join(r.case, "acquisition"))
    if acq is None:
        r.stage("integrity", "failed", reason="acquisition.json not found (0 or >1)")
        r.say("[무결성] 실패 — 수집한 자료를 찾지 못했습니다")
        return None
    manifest = casemod.safe_join(r.case, "integrity", "acquisition.sha256")
    files = casemod.write_manifest(acq, manifest)
    hc = casemod.check_hashes_csv(acq)
    status = "ok" if hc.get("present") and hc["mismatch"] == 0 and hc["unparsed_rows"] == 0 else "warning"
    r.stage("integrity", status, files=files, hashes_csv=hc)
    r.say(f"[무결성] {status} — 파일 {files}개, hashes.csv 일치 {hc.get('match')} / 불일치 {hc.get('mismatch')}")
    if gaps := casemod.acquisition_gaps(acq):  # MVT는 없거나 빈 파일을 말없이 넘긴다
        r.stage("acquisition_files", "warning", failed=[f"{n}({why})" for n, why in gaps.items()])
        r.say(f"[무결성] 경고: 수집한 파일 {len(gaps)}개가 없거나 온전하지 않습니다({', '.join(gaps)})")
    return acq


# ---------------------------------------------------------------- 흐름

def scan(opts: argparse.Namespace) -> int:
    paths = engines.engine_paths()
    if opts.dry_run:
        paths = {k: v for k, v in paths.items() if k == "mvt-android"}
    if not opts.dry_run and not opts.consent:
        print(CONSENT_TEXT)
        if input("동의하면 '동의'를 입력하세요: ").strip() != "동의":
            print("동의하지 않아 검사를 시작하지 않습니다.")
            return 2
    root = Path(opts.cases_root).expanduser() if opts.cases_root else casemod.default_root()
    case_id, case = casemod.new_case(root)
    target = opts.serial or opts.connect
    r = Run(case_id, case, [t for t in (target,) if t], opts.quiet)
    started = now()
    casemod.write_private(case / "consent.json", json.dumps({
        "text": CONSENT_TEXT, "recorded_at": started,
        "mode": "dry-run" if opts.dry_run else ("flag --consent" if opts.consent else "interactive")},
        ensure_ascii=False, indent=1).encode())
    r.say(f"HackNyang MFC — 케이스 {case_id}")

    try:
        _run_stages(r, paths, opts)
    except OSError as e:  # 디스크 부족·권한 오류는 '검사 실패'(01 문서 13.2), 트레이스백 대신 기록
        code = errno.errorcode.get(e.errno, 'OSError')
        r.stage("storage", "failed", reason=f"{code}: disk full or permission error")
        r.say(f"[저장] 파일을 쓰지 못했습니다({code}). 디스크 공간과 권한을 확인하세요.")
    return finish(r, started, opts)


def _run_stages(r: Run, paths: dict[str, Path], opts: argparse.Namespace) -> None:
    # 1. 엔진 확인
    missing = missing_of(paths)
    vers = engines.versions(engines.engine_paths())  # 없는 엔진은 None
    try:  # engines.lock 대조(11.1): 다르면 '미검증 버전'으로 기록·보고서 표기, 검사는 계속
        inst = {k: {"version": vers[enginelock.VERSION_KEY[k]], "sha256": enginelock.sha256(paths[enginelock.PATH_KEY[k]])}
                for k in ("adb", "androidqf")}
        inst["mvt"] = {"version": vers["mvt"], **enginelock.mvt_env(paths["mvt-android"])}  # 패키지별 RECORD·파일 대조
        lock = enginelock.check(inst)
    except (OSError, ValueError, KeyError, TypeError) as e:
        lock = {"verified": False, "unverified": list(enginelock.LOCKED), "error": type(e).__name__}
    ioc = enginelock.ioc_info()
    r.stage("engines", "failed" if missing else "ok", missing=missing, versions=vers, lock=lock, ioc=ioc)
    r.say(f"[엔진] {'누락: ' + ', '.join(missing) if missing else '확인 ' + json.dumps(vers)}")
    if not lock["verified"]:
        r.say(f"[엔진] 경고: 미검증 버전 {', '.join(lock['unverified'])} — engines.lock과 다릅니다(hacknyang engines verify)")
    if ioc["stale"]:
        r.say(f"[IOC] 경고: 지표 갱신 후 {ioc['age_days']}일 경과(기준 {enginelock.IOC_STALE_DAYS}일) — "
              "mvt-android download-iocs로 직접 갱신하세요" if ioc["age_days"] is not None else "[IOC] 경고: 갱신일을 확인할 수 없습니다")

    acq = None
    if opts.dry_run:
        r.stage("device", "skipped", reason="dry-run")
        adb_info, aqf_info = copy_fixture(r, Path(opts.fixture))
        r.stages["adb"] = adb_info
        r.stages["androidqf"] = aqf_info
        r.say(f"[ADB] dry-run 픽스처 {adb_info.get('files', 0)}개 / [AndroidQF] {aqf_info['status']}")
    elif "adb" in missing:
        r.stage("device", "failed", reason="adb missing")
    else:
        acq_ok = run_device_stages(r, paths, opts)
        if not acq_ok:
            return

    if r.stages.get("androidqf", {}).get("status") in ("ok", "warning"):
        r.say("[무결성] 수집물 SHA-256 기록")
        acq = stage_integrity(r)
    else:
        r.stage("integrity", "skipped", reason="androidqf not ok")

    # MVT
    if acq is None:
        r.stage("mvt", "skipped", reason="no acquisition")
    elif "mvt-android" in missing:
        r.stage("mvt", "failed", reason="mvt-android missing")
    else:
        r.say("[MVT — 모바일 침해 흔적 분석 도구] IOC 분석 중")
        out = casemod.safe_join(r.case, "mvt")
        cmd = engines.run_mvt(paths["mvt-android"], r.case, opts.mvt_timeout)
        r.log_cmd("mvt", cmd)
        alerts = engines.mvt_alerts(out) if cmd.ok else None
        status = "ok" if cmd.ok and alerts is not None else "failed"
        extra = {}
        if status == "ok" and (bad_modules := engines.mvt_failed_modules(out)):
            status, extra = "warning", {"failed": bad_modules}  # 종료 코드는 0이어도 일부 모듈이 읽지 못했다
        r.stage("mvt", status, rc=cmd.rc, timed_out=cmd.timed_out, duration_s=cmd.duration_s,
                alerts=alerts, reason=None if status != "failed" else
                ("timeout" if cmd.timed_out else "path too long for MVT" if "path too long" in cmd.err
                 else "exit code or alerts.json unreadable"), **extra)
        bad = casemod.verify_manifest(acq, casemod.safe_join(r.case, "integrity", "acquisition.sha256"))
        r.stage("integrity_after_mvt", "ok" if not bad else "failed", mismatch=len(bad))
        r.say(f"[MVT] {status} — 경고 {json.dumps(alerts, ensure_ascii=False) if alerts else '판정 불가'}"
              f" / 원본 재확인 {'일치' if not bad else f'불일치 {len(bad)}건'}")
        if not ioc["indicators"]:
            r.say("[MVT] 경고: 비교할 침해 지표가 하나도 없어 대조하지 못했습니다")


def run_device_stages(r: Run, paths: dict[str, Path], opts: argparse.Namespace) -> bool:
    exe = paths["adb"]
    # 2. 기기 확인
    if opts.connect:
        r.log_cmd("device", engines.adb_connect(exe, opts.connect))
    cmd, devs = engines.adb_devices(exe)
    r.log_cmd("device", cmd)
    ready = [s for s, st in devs.items() if st == "device"]
    serial = opts.serial or opts.connect or (ready[0] if len(ready) == 1 else None)
    if serial is None or devs.get(serial) != "device":
        r.stage("device", "failed", reason="no single authorized device",
                devices=len(devs), states=sorted(set(devs.values())))
        r.say("[기기] 연결된 기기 확인 실패 — 기기가 1대이고 USB 디버깅이 승인되었는지 확인하세요")
        if osplat.IS_WINDOWS:
            r.say("[기기] 다른 프로그램(에뮬레이터, Android Studio 등)의 adb가 USB 기기를 먼저 잡고 있으면 보이지 않을 수 있습니다")
        return False
    r.secrets.append(serial)
    r.stage("device", "ok", kind=engines.transport(serial))  # --connect 여부가 아니라 실제 시리얼 형식
    r.say("[기기] 연결 확인")
    adb = engines.Adb(exe, serial)

    # 3. ADB 읽기 조회
    r.say("[ADB — Google 공식 Android 도구] 시스템 검사 중")
    info = stage_adb(r, adb)
    r.stages["adb"] = info
    r.say(f"[ADB] {info['status']} (조회 {info['queries'] - len(info['failed'])}/{info['queries']}, "
          f"사용자 앱 {info['third_party_packages']}개)")
    if info["package_dumps_capped"]:
        r.say(f"[ADB] 경고: 앱이 많아 {info['package_dumps_tried']}개만 권한을 읽었습니다. 나머지 앱의 권한은 확인하지 못했습니다")

    # 4. ADB 단일 서버 규칙: AndroidQF 전 kill-server (병렬 실행 없음)
    r.log_cmd("adb", engines.adb_kill_server(exe))
    if "androidqf" in missing_of(paths):
        r.stage("androidqf", "failed", reason="androidqf missing")
        return False
    r.say("[AndroidQF — MVT 프로젝트 수집 도구] 데이터 수집 중 (수 분 소요)")
    res, status, extra = stage_androidqf(r, paths, opts, serial)
    r.stage("androidqf", status, reason=res.reason, answered=res.answered, duration_s=res.duration_s, **extra)
    r.say(f"[AndroidQF] { {'ok': '완료', 'warning': '일부 모듈 미완료: '}.get(status, '실패: ')}"
          + ("" if status == "ok" else res.reason))

    # 5. AndroidQF 후 ADB 재시작 + collector 잔존 확인
    r.log_cmd("adb", engines.adb_kill_server(exe))
    if opts.connect:
        r.log_cmd("adb", engines.adb_connect(exe, opts.connect))
    after = stage_adb(r, adb, suffix="_after_androidqf")
    def listed(name: str) -> list[str]:
        p = casemod.safe_join(r.case, "adb", f"{name}.txt")
        return [ln.split()[-1] for ln in p.read_text("utf-8", "replace").splitlines()
                if ln.split() and not re.fullmatch(r"total \d+", ln.strip()) and ln.split()[-1] not in (".", "..")]  # 옛 안드로이드는 total 줄이 없다
    if after["status"] != "ok":
        r.stage("collector_residue", after["status"], entries=None)
        r.say("[AndroidQF] 수집 프로그램이 지워졌는지 확인 실패")
    else:
        now_there = listed("tmp_listing_after_androidqf")
        left = len(set(now_there) - set(listed("tmp_listing")))  # 검사 전부터 있던 파일은 빼고 센다
        if left:  # 파일 이름은 기기의 값이라 개수만 남긴다
            r.stage("collector_residue", "warning", entries=len(now_there), failed=[f"휴대폰 임시 폴더에 남은 파일 {left}개"])
            r.say(f"[AndroidQF] 경고: 휴대폰 임시 폴더에 파일 {left}개가 남아 있습니다. 수집 프로그램일 수 있습니다")
        else:
            r.stage("collector_residue", "ok", entries=len(now_there))
    if osplat.IS_WINDOWS:  # MFC 전용 포트의 서버라 남기지 않는다(다른 프로그램의 adb에는 영향 없음)
        r.log_cmd("adb", engines.adb_kill_server(exe))
    return status != "failed"


def stage_androidqf(r: Run, paths: dict[str, Path], opts: argparse.Namespace,
                    serial: str) -> tuple[aqf.AqfResult, str, dict]:
    """버전에 맞는 방식으로 수집. 반환: (결과, 단계 상태, 추가 기록). 수집본은 항상 <case>/acquisition/ 바로 아래."""
    exe, acq_dir = paths["androidqf"], casemod.safe_join(r.case, "acquisition")
    log = casemod.safe_join(r.case, "androidqf-console.log")
    target = {"connect": opts.connect} if opts.connect else {"serial": serial}
    if not aqf.supports_unattended(engines.versions(paths)["androidqf"]):
        if osplat.IS_WINDOWS:
            return aqf.AqfResult(False, None, "AndroidQF 1.8.4+ required on Windows"), "failed", {}
        args = aqf.build_args(exe, acq_dir, **target)
        res = aqf.run_androidqf(args, cwd=r.case, log_path=log, timeout_s=opts.androidqf_timeout)
        log_aqf(r, args, res)
        return res, "ok" if res.ok else "failed", {}

    # 1.8.4+: zip 하나로 저장된다 → 원본 zip은 따로 보존하고 풀어서 기존 무결성·분석 단계에 넘긴다
    archive = casemod.safe_join(r.case, "acquisition-archive")
    archive.mkdir(mode=0o700)
    if osplat.IS_WINDOWS:  # AndroidQF는 PATH의 adb.exe를 먼저 쓴다 → MFC와 같은 adb로 고정
        os.environ["PATH"] = str(paths["adb"].parent) + os.pathsep + os.environ.get("PATH", "")
    with osplat.short_case(r.case, AQF_LONGEST_OUTPUT) as view:
        r.views.append(view)
        args = aqf.build_args(exe, view / archive.name, **target) + aqf.UNATTENDED
        res = aqf.run_unattended(args, view, log, opts.androidqf_timeout,
                                 lambda s: r.say(f"[AndroidQF] 수집 중 — {s // 60}분 {s % 60:02d}초 경과"))
    log_aqf(r, args, res)
    if not res.ok and not res.reason.startswith("exit code"):
        return res, "failed", {}
    problem, renamed = aqf.unpack(archive, acq_dir)
    if problem:
        res.ok, res.reason = False, f"{res.reason}; {problem}"
        return res, "failed", {}
    casemod.write_manifest(archive, casemod.safe_join(r.case, "integrity", "archive.sha256"))
    failed = aqf.incomplete_modules(acq_dir)
    if not res.ok and not failed:
        failed.append(res.reason)
    if renamed:  # Windows가 못 쓰는 이름. hashes.csv 대조에서도 빠지므로 숨기지 않는다
        failed.append(f"이름을 바꿔 저장한 파일 {renamed}개")
    return res, "warning" if failed else "ok", {"archive": True, "failed": failed}


def log_aqf(r: Run, args: list[str], res: aqf.AqfResult) -> None:
    r.log_cmd("androidqf", engines.Cmd(args, res.returncode, b"", res.reason, res.duration_s, res.reason == "timeout"))


def missing_of(paths: dict[str, Path]) -> list[str]:
    return [k for k, p in paths.items() if not osplat.is_runnable(p)]


def _seal(r: Run) -> None:
    """ADB 답과 MVT 결과의 해시도 남긴다. 나중에 바뀌면 다시 볼 때 알린다."""
    for name in ("adb", "mvt"):
        src, out = casemod.safe_join(r.case, name), casemod.safe_join(r.case, "integrity", casemod.MANIFESTS[name])
        if src.is_dir() and any(src.iterdir()) and not out.exists():
            casemod.write_manifest(src, out)


def finish(r: Run, started: str, opts: argparse.Namespace) -> int:
    try:
        _seal(r)
    except OSError as e:
        code = errno.errorcode.get(e.errno, "OSError")
        r.stages.setdefault("storage", {"status": "failed", "reason": f"{code}: disk full or permission error"})
        r.say(f"[저장] 파일을 쓰지 못했습니다({code}). 디스크 공간과 권한을 확인하세요.")
    st = {k: v["status"] for k, v in r.stages.items()}
    critical = ["engines", "device", "androidqf", "integrity", "mvt", "integrity_after_mvt", "storage"]
    if any(st.get(k) == "failed" for k in critical) or st.get("mvt") not in ("ok", "warning"):
        overall, code = "failed", 2
    elif all(v in ("ok", "skipped") for v in st.values()):
        overall, code = "completed", 0
    else:
        overall, code = "partial", 1
    mode = getattr(opts, "mode", None) or ("dry-run" if opts.dry_run else "device")
    summary = {"case_id": r.case_id, "mode": mode,
               "started": started, "finished": now(), "overall": overall, "stages": r.stages,
               "note": "dry-run은 합성 픽스처 결과이며 실제 기기 검사 성공이 아니다" if opts.dry_run else
               "예제 자료로 만든 결과이며 실제 휴대폰을 검사한 것이 아니다" if mode == "example" else None}
    try:
        casemod.write_private(casemod.safe_join(r.case, "summary.json"),
                              json.dumps(summary, ensure_ascii=False, indent=1).encode())
    except OSError as e:
        r.say(f"[저장] summary.json을 쓰지 못했습니다({errno.errorcode.get(e.errno, 'OSError')}).")
        r.say("결과: failed — 검사 기록을 저장하지 못해 결과를 볼 수 없습니다. 디스크 공간과 권한을 확인하고 다시 검사하세요.")
        return 2
    r.say("[HackNyang — 자체 분석] 결과 통합 중")
    try:
        n = analyze.analyze(r.case)
        analyze.write(r.case, n)
        r.say("[HackNyang] " + ", ".join(f"{k} {v}" for k, v in n.counts.items() if v))
    except Exception as e:  # 검사 기록은 그대로 둔다(재분석: hacknyang analyze). 볼 결과가 없으므로 완료라고 하지 않는다
        overall, code = ("partial", 1) if code == 0 else (overall, code)
        r.say(f"[HackNyang] 분석 실패({type(e).__name__}) — hacknyang analyze {r.case_id}로 다시 실행")
    r.say(f"결과: {overall} — {json.dumps(st, ensure_ascii=False)}")
    r.say(f"요약: <case>/summary.json (케이스 {r.case_id})")
    return code


def main(argv: list[str] | None = None) -> int:
    if not osplat.supported_python():
        print("Windows에서는 Python 3.12.4 이상이 필요합니다(케이스 폴더 접근 권한).", file=sys.stderr)
        return 2
    if osplat.IS_WINDOWS:  # 파일·파이프로 내보내면 cp949라 일부 글자에서 멈춘다
        for f in (sys.stdout, sys.stderr):
            if hasattr(f, "reconfigure") and not f.isatty():
                f.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="hacknyang")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="ADB → AndroidQF → MVT 순차 검사")
    tgt = s.add_mutually_exclusive_group()
    tgt.add_argument("--serial", help="USB 기기 시리얼(기기가 여러 대일 때)")
    tgt.add_argument("--connect", help="네트워크 ADB 기기 ip:port (AVD)")
    s.add_argument("--consent", action="store_true", help="데이터 소유자 동의를 명시(동의 질문 생략, 기록됨)")
    s.add_argument("--dry-run", action="store_true", help="기기 없이 합성 픽스처로 흐름 실행")
    s.add_argument("--fixture", help="--dry-run 픽스처 디렉터리(adb/, acquisition/)")
    s.add_argument("--cases-root", help=f"케이스 루트(기본 {CASES_LABEL.replace('%', '%%')})")
    s.add_argument("--androidqf-timeout", type=float, default=3600)
    s.add_argument("--mvt-timeout", type=float, default=1800)
    s.add_argument("--quiet", action="store_true")
    a = sub.add_parser("analyze", help="케이스를 다시 분석해 report/normalized.json 생성")
    a.add_argument("case_id")
    a.add_argument("--cases-root")
    if osplat.IS_WINDOWS:
        x = sub.add_parser("example", help="휴대폰 없이 결과 화면을 볼 수 있는 예제 검사를 만든다(합성 자료)")
        x.add_argument("--cases-root")
    v = sub.add_parser("serve", help="127.0.0.1 대시보드")
    v.add_argument("--port", type=int, default=8765)
    v.add_argument("--connect", help="대시보드에서 검사할 네트워크 ADB 기기 ip:port (AVD)")
    v.add_argument("--cases-root")
    e = sub.add_parser("engines", help="엔진 버전 관리(engines.lock)")
    esub = e.add_subparsers(dest="ecmd", required=True)
    esub.add_parser("check", help="공식 배포처의 새 버전 확인(인터넷 접속, 설치하지 않음)")
    ev = esub.add_parser("verify", help="골든 케이스 + 테스트 IOC 회귀 시험, 통과 시 engines.lock 갱신")
    ev.add_argument("--golden", required=True, help="골든 케이스 ID(AVD 수집물이 있는 케이스)")
    ev.add_argument("--positive", required=True, help="골든 기기에 설치된 정상 앱 패키지(테스트 IOC 양성)")
    ev.add_argument("--live-case", help="같은 엔진으로 방금 완료한 실기(AVD) 검사 케이스 ID — ADB·AndroidQF 검증용")
    ev.add_argument("--cases-root")
    t = sub.add_parser("trust", help="Trust Center 근거(보안 검사 10종) 재실행")
    tsub = t.add_subparsers(dest="tcmd", required=True)
    tv = tsub.add_parser("verify", help="10개 검사를 다시 실행해 docs/security/trust.yaml 자동 갱신(수동 수정 금지)")
    tv.add_argument("--cases-root", help="AVD 케이스 루트(실제 검사·권한 확인)")
    tv.add_argument("--connect", help="strace·패킷 캡처 아래에서 검사할 네트워크 ADB 기기 ip:port (AVD)")
    tv.add_argument("--only", help="쉼표로 구분한 검사 id만 다시 실행(나머지는 이전 결과·날짜 유지)")
    opts = ap.parse_args(argv)
    if opts.cmd == "trust":
        from . import trust
        only = opts.only.split(",") if opts.only else None
        if only and not set(only) <= set(trust.CHECK_IDS):
            ap.error(f"--only: {', '.join(trust.CHECK_IDS)} 중에서")
        if opts.connect and not engines.SERIAL_RE.fullmatch(opts.connect):
            ap.error("invalid device target")
        return trust.cmd_verify(Path(opts.cases_root).expanduser() if opts.cases_root else None, opts.connect, only)
    if opts.cmd == "engines":
        if opts.ecmd == "check":
            return enginelock.cmd_check()
        if not engines.PACKAGE_RE.fullmatch(opts.positive):
            ap.error("--positive: 패키지 이름 형식이 아닙니다")
        root = Path(opts.cases_root).expanduser() if opts.cases_root else casemod.default_root()
        return enginelock.cmd_verify(opts.golden, root, opts.positive, opts.live_case)
    root = Path(opts.cases_root).expanduser() if opts.cases_root else casemod.default_root()
    if opts.cmd == "example":
        from . import example
        return example.main(root)
    if opts.cmd == "analyze":
        case = casemod.resolve_case(root, opts.case_id)
        n = analyze.analyze(case)
        print(analyze.write(case, n).relative_to(case), json.dumps({k: v for k, v in n.counts.items() if v},
                                                                     ensure_ascii=False))
        return 0
    if opts.cmd == "serve":
        if opts.connect and not engines.SERIAL_RE.fullmatch(opts.connect):
            ap.error("invalid device target")
        from .web import serve
        return serve(root, opts.port, opts.connect)
    if opts.dry_run != bool(opts.fixture):
        ap.error("--dry-run과 --fixture는 함께 사용")
    for t in (opts.serial, opts.connect):
        if t is not None and not engines.SERIAL_RE.fullmatch(t):
            ap.error("invalid device target")
    return scan(opts)


if __name__ == "__main__":
    sys.exit(main())
