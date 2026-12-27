"""외부 엔진 호출 (01 문서 13.1). 인자 리스트·shell=False·timeout만 사용한다."""

from __future__ import annotations

import errno
import json
import os
import re
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from . import case as casemod
from . import osplat

SERIAL_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
MAX_JSON = 64 * 1024 * 1024
MVT_LONGEST_OUTPUT = 80  # <case>/mvt 아래 결과 파일 이름의 여유
osplat.configure_environment()  # ADB_MDNS=0, Windows는 MFC 전용 adb 포트·UTF-8


def engine_paths() -> dict[str, Path]:
    """실행 파일 고정 경로. 환경변수는 테스트·장애 주입용 덮어쓰기."""
    tools = osplat.data_root() / "tools"
    return {
        "adb": Path(os.environ.get("HACKNYANG_ADB", tools / "platform-tools" / osplat.exe_name("adb"))),
        "androidqf": Path(os.environ.get("HACKNYANG_ANDROIDQF", tools / osplat.exe_name("androidqf"))),
        "mvt-android": Path(os.environ.get("HACKNYANG_MVT", osplat.which_mvt())),
    }


def mask(text: str, secrets: list[str]) -> str:
    """시리얼 등 민감 값을 가린다(앞 2자만 남김)."""
    for s in secrets:
        if s:
            text = text.replace(s, s[:2] + "*" * max(len(s) - 2, 2))
    return text


@dataclass
class Cmd:
    args: list[str]
    rc: int | None
    out: bytes
    err: str  # stderr 끝부분 요약 (마스킹 전)
    duration_s: float
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.timed_out


def run(args: list[str], timeout: float, cwd: Path | None = None) -> Cmd:
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise TypeError("args must be list[str]")
    t = time.monotonic()
    try:
        if osplat.IS_WINDOWS:
            p = _run_windows(args, timeout, cwd)
        else:
            p = subprocess.run(args, capture_output=True, timeout=timeout, shell=False, check=False, cwd=cwd)
    except subprocess.TimeoutExpired as e:
        return Cmd(args, None, e.stdout or b"", "timeout", round(time.monotonic() - t, 2), True)
    except OSError as e:  # 실행 파일 없음·권한 오류
        return Cmd(args, None, b"", type(e).__name__, round(time.monotonic() - t, 2))
    return Cmd(args, p.returncode, p.stdout, p.stderr.decode("utf-8", "replace")[-300:],  # 원인은 보통 끝줄에 있음
               round(time.monotonic() - t, 2))


def _run_windows(args: list[str], timeout: float, cwd: Path | None) -> subprocess.CompletedProcess:
    """Windows: 시간 초과 시 자식만이 아니라 손자(adb 서버, collector)까지 종료한다.
    adb 서버가 출력 파이프를 물고 있으면 communicate가 끝나지 않으므로 stdout은 임시 파일로 받는다."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(args, stdout=out, stderr=err, stdin=subprocess.DEVNULL, cwd=cwd, shell=False,
                                **osplat.new_group())
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            out.seek(0)
            raise subprocess.TimeoutExpired(args, timeout, output=out.read()) from None
        finally:
            osplat.kill_tree(proc)  # 시간 초과·Ctrl+C. 이미 끝났으면 아무 일도 하지 않는다
            proc.wait()
        out.seek(0)
        err.seek(0)
        return subprocess.CompletedProcess(args, proc.returncode, out.read(), err.read())


# ---------------------------------------------------------------- versions

def versions(paths: dict[str, Path]) -> dict[str, str | None]:
    """실행 시 조회한 엔진 버전(01 문서 14장). 조회 실패는 None."""
    def first(cmd: Cmd, pattern: str) -> str | None:
        m = re.search(pattern, cmd.out.decode("utf-8", "replace")) if cmd.ok else None
        return m.group(1) if m else None
    return {
        "adb": first(run([str(paths["adb"]), "version"], 15), r"Version (\S+)"),
        "androidqf": first(run([str(paths["androidqf"]), "-version"], 15), r"AndroidQF version: (\S+)"),
        "mvt": first(run([str(paths["mvt-android"]), "--disable-update-check", "version"], 60), r"Version: (\S+)"),
    }


# ---------------------------------------------------------------- ADB (읽기 전용 allowlist)

ADB_PROPS = ["ro.product.manufacturer", "ro.product.model", "ro.build.version.release",
             "ro.build.version.sdk", "ro.build.version.security_patch", "ro.build.type",
             "ro.product.cpu.abi"]
# 이름 -> adb shell 인자. 사용자 데이터·설정을 바꾸는 명령은 넣지 않는다(01 문서 0.2 규칙 5).
ADB_QUERIES: dict[str, list[str]] = {
    **{f"prop_{p}": ["getprop", p] for p in ADB_PROPS},
    "packages_third_party": ["pm", "list", "packages", "-3", "-i"],
    "packages_system": ["pm", "list", "packages", "-s"],
    "packages_paths": ["pm", "list", "packages", "-f"],
    "accessibility_services": ["settings", "get", "secure", "enabled_accessibility_services"],
    "notification_listeners": ["settings", "get", "secure", "enabled_notification_listeners"],
    "adb_enabled": ["settings", "get", "global", "adb_enabled"],
    "development_settings_enabled": ["settings", "get", "global", "development_settings_enabled"],
    "device_policy": ["dumpsys", "device_policy"],
    "processes": ["ps", "-A"],
    "tmp_listing": ["ls", "-la", "/data/local/tmp"],
}


# 종료 코드는 0인데 답 대신 오류 문장이 온 경우(Android의 dumpsys·cmd가 실제로 이렇게 한다)
_REPLY_ERROR = re.compile(
    r"^(?!\s)(?:Can't find service: |Exception in thread |cmd: |Failure calling service|Failed transaction|Error(?: |:)|error: |Security exception: |"
    r"Exception occurred while |java\.lang\.\w+Exception|android\.os\.\w+Exception|Permission Denial|Permission denied|Unable to find package: |"
    r"\*\*\* SERVICE '[^'\n]{0,80}' DUMP TIMEOUT|/system/bin/sh: |sh: )", re.M)
_REPLY_SHAPE = {  # 조회가 성공했으면 반드시 있는 모양
    "packages_third_party": re.compile(r"\A\s*+\Z|^package:", re.M),  # 사용자 앱이 하나도 없으면 빈 답이 맞다
    "packages_system": re.compile(r"^package:", re.M),
    # settings는 정한 적이 없으면 "null", 마지막 서비스를 꺼서 빈 글이면 줄 바꿈 하나를 답한다. 한 글자도 없으면 답이 오지 않은 것이다
    "accessibility_services": re.compile(r"[\s\S]"),
    "notification_listeners": re.compile(r"[\s\S]"),
    "adb_enabled": re.compile(r"\S"),  # 정한 적이 없으면 "null"이라고 답한다. 빈 답은 답이 아니다
    "development_settings_enabled": re.compile(r"\S"),
    "device_policy": re.compile(r"Device Policy Manager|Enabled Device Admins|admin=ComponentInfo|^[ \t]*[\w.]++/[\w.$]++:?[ \t\r]*$", re.M),
}


def reply_problem(name: str, text: str) -> str | None:
    """조회의 답을 믿을 수 없는 까닭. 괜찮으면 None. 실패한 답을 '없음'이나 '꺼짐'으로 읽지 않게 한다."""
    if _REPLY_ERROR.search(text):
        return "답 대신 오류 문장이 왔습니다"
    shape = _REPLY_SHAPE.get(name)
    if shape and not shape.search(text):
        return "답이 비었거나 알 수 없는 모양입니다"
    if name in ("packages_third_party", "packages_system") and text and not text.endswith("\n"):
        return "목록이 중간에 끊겼습니다"
    return None


class Adb:
    def __init__(self, exe: Path, serial: str):
        if not SERIAL_RE.fullmatch(serial):
            raise ValueError("invalid serial")
        self.exe, self.serial = exe, serial

    def query(self, name: str, timeout: float = 60) -> Cmd:
        if name not in ADB_QUERIES:
            raise ValueError("query not in allowlist")
        return run([str(self.exe), "-s", self.serial, "shell", *ADB_QUERIES[name]], timeout)

    def package_dump(self, package: str, timeout: float = 60) -> Cmd:
        # 기기에서 온 값: 정규식 통과 시에만 단일 인자로 전달(01 문서 13.1, TC-SEC-01/03)
        if not PACKAGE_RE.fullmatch(package):
            raise ValueError("invalid package name")
        return run([str(self.exe), "-s", self.serial, "shell", "dumpsys", "package", package], timeout)


def adb_devices(exe: Path) -> tuple[Cmd, dict[str, str]]:
    cmd = run([str(exe), "devices"], 30)
    devs = {}
    for line in cmd.out.decode("utf-8", "replace").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and SERIAL_RE.fullmatch(parts[0]):
            devs[parts[0]] = parts[1]
    return cmd, devs


NET_SERIAL = re.compile(r"^(\d{1,3}\.){3}\d{1,3}:\d{1,5}$|\._adb-tls-connect\._tcp")


def transport(serial: str, fields: list[str] | None = None) -> str:
    """연결 방식: adb devices -l의 usb: 필드와 시리얼 형식으로 판단(serve·scan의 --connect 여부가 아님)."""
    if any(f.startswith("usb:") for f in fields or []):
        return "USB"
    if NET_SERIAL.search(serial):
        return "네트워크"
    if serial.startswith("emulator-"):
        return "에뮬레이터(로컬)"
    return "USB" if fields is None else "알 수 없음"


def adb_connect(exe: Path, addr: str) -> Cmd:
    if not SERIAL_RE.fullmatch(addr) or ":" not in addr:
        raise ValueError("invalid address")
    return run([str(exe), "connect", addr], 30)


def adb_kill_server(exe: Path) -> Cmd:
    return run([str(exe), "kill-server"], 30)


def third_party_packages(pm_output: bytes) -> list[str]:
    """`pm list packages -3 -i` → 정규식을 통과한 패키지명만."""
    pkgs = []
    for line in pm_output.decode("utf-8", "replace").split("\n")[:-1]:  # 줄 바꿈으로 끝나지 않은 마지막 줄은 끊긴 이름일 수 있다
        if line.startswith("package:"):
            name = line[len("package:"):].split()[0] if line[len("package:"):].strip() else ""
            if PACKAGE_RE.fullmatch(name):
                pkgs.append(name)
    return list(dict.fromkeys(pkgs))  # 같은 줄이 두 번 나와도 한 번만


def risky_first(third: list[str], pm_output: bytes, *claims: bytes) -> list[str]:
    """권한을 볼 차례: 접근성·알림 접근·기기 관리자를 가진 앱, 스토어 밖에서 깐 앱, 나머지. 다 보지 못하게 되어도 위험한 쪽부터 본다."""
    strong = {m.decode() for t in claims for m in re.findall(rb"(?<![\w.])[A-Za-z][\w.]*+(?=/)", t)}
    store = {m.decode() for m in re.findall(rb"^package:([\w.]++)[ \t]+installer=(?:com\.android\.vending|com\.sec\.android\.app\.samsungapps)(?![\w.])",
                                            pm_output, re.M)}
    return sorted(third, key=lambda p: 0 if p in strong else 1 if p not in store else 2)


# ---------------------------------------------------------------- MVT

def mvt_args(exe: Path, acquisition_dir: Path, out_dir: Path) -> list[str]:
    # 검사 중 외부 통신 방지: 업데이트 확인 끄기(mvt-android --help 전역 옵션). --virustotal 금지.
    return [str(exe), "--disable-update-check", "--disable-indicator-update-check",
            "check-androidqf", "-n", "--output", str(out_dir), str(acquisition_dir)]


def run_mvt(exe: Path, case: Path, timeout: float, extra: list[str] | None = None) -> Cmd:
    """<case>/acquisition을 분석해 <case>/mvt에 쓴다. extra는 check-androidqf의 추가 인자.
    Windows에서 경로가 MVT가 읽을 수 없을 만큼 길면 실행하지 않고 실패(rc None)로 돌려준다."""
    acq = casemod.find_acquisition(case / "acquisition") or case / "acquisition"
    rel = acq.relative_to(case)
    longest = max((len(str(p.relative_to(case))) for p in acq.rglob("*")), default=0) if osplat.IS_WINDOWS else 0
    try:
        with osplat.short_case(case, max(longest, len("mvt") + MVT_LONGEST_OUTPUT)) as view:
            args = mvt_args(exe, view / rel, view / "mvt")
            i = args.index("check-androidqf") + 1
            args[i:i] = extra or []
            cmd = run(args, timeout)
            cmd.args = [a.replace(str(view), str(case)) for a in cmd.args]  # 기록에는 연결 폴더가 아니라 케이스
            return cmd
    except OSError as e:
        return Cmd(mvt_args(exe, acq, case / "mvt"), None, b"", f"{type(e).__name__}: " + ("path too long for MVT" if e.errno == errno.ENAMETOOLONG
                                                                                             else str(e.strerror or "folder link failed")), 0.0)


_MVT_LOG = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+ - (\S+) - ERROR - (.*)")
# 앱이 멈춘 기록이 하나도 없는 휴대폰에서 MVT가 오류라고 적는 문장. 못 본 것이 아니라 볼 것이 없는 것이다.
# 버그 리포트 자체가 망가졌으면 MVT가 통째로 멈추거나 다른 모듈이 "Unable to find dumpstate file"을 남긴다
_NO_CRASHES = "Unable to find any tombstone files."


def mvt_failed_modules(out_dir: Path) -> list[str]:
    """command.log에 오류를 남긴 모듈. MVT는 모듈이 실패해도 종료 코드 0과 info.json을 남기므로(common/module.py
    run_module) 이것까지 봐야 '경고 0건'을 믿을 수 있다. 기록이 없으면 확인할 수 없으므로 실패로 본다."""
    try:
        with open(out_dir / "command.log", encoding="utf-8", errors="replace") as f:
            hits = [m.group(1).rsplit(".", 1)[-1][:40] for ln in f
                    if (m := _MVT_LOG.match(ln)) and not m.group(2).startswith(_NO_CRASHES)]
    except OSError:
        return ["command.log 없음"]
    return list(dict.fromkeys(hits))[:20]


def mvt_alerts(out_dir: Path) -> dict | None:
    """alerts.json → 레벨별 개수와 IOC 일치 수. 손상·MVT 미완료는 None(=판정 불가).
    MVT는 경고가 없으면 alerts.json을 쓰지 않는다(common/command.py _store_alerts) →
    info.json(실행 완료 기록)이 있을 때만 '경고 0건'으로 본다."""
    p = out_dir / "alerts.json"
    if not p.exists():
        return {"total": 0, "by_level": {}, "ioc_matches": 0} if (out_dir / "info.json").is_file() else None
    try:
        if p.stat().st_size > MAX_JSON:
            return None
        alerts = json.loads(p.read_bytes())
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(alerts, list):
        return None
    levels: dict[str, int] = {}
    ioc = 0
    for a in alerts:
        if isinstance(a, dict):
            lv = str(a.get("level"))
            levels[lv] = levels.get(lv, 0) + 1
            ioc += a.get("matched_indicator") is not None
    return {"total": sum(levels.values()), "by_level": levels, "ioc_matches": ioc}
