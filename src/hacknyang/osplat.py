"""운영체제마다 다른 일(경로, 실행 파일, adb 포트, 프로세스 정리, 파일 이름)을 모은 계층.

분석·판정·UI·보고서는 공통이고 여기서만 Linux와 Windows가 갈라진다. Linux 동작은 이식 전과 같다.
Windows에서 무엇을 실측했고 무엇이 남았는지는 docs/windows/PORTING.md.

권한: Python 3.12.4부터 Windows의 mkdir(mode=0o700)이 소유자·SYSTEM·관리자만 허용하는 ACL을 만든다.
그래서 케이스 폴더 코드는 두 OS가 같다. 그보다 낮은 버전은 supported_python()이 막는다.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"
# 기본 5037은 PC의 다른 프로그램과 adb 서버를 공유해 kill-server가 서로를 끊는다 → Windows는 MFC 전용 포트
WINDOWS_ADB_PORT = "15037"
_ILLEGAL = re.compile(r'[<>:"\\|?*\x00-\x1f]')
_RESERVED = re.compile(r"^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)", re.I)


def supported_python() -> bool:
    return not IS_WINDOWS or sys.version_info >= (3, 12, 4)


def configure_environment() -> None:
    """자식 프로세스(adb, AndroidQF, MVT)가 상속하는 환경변수."""
    os.environ.setdefault("ADB_MDNS", "0")  # adb 서버가 0.0.0.0:5353(mDNS)을 열지 않게 (단계 4 strace 실측)
    port = os.environ.get("HACKNYANG_ADB_PORT") or (WINDOWS_ADB_PORT if IS_WINDOWS else "")
    if re.fullmatch(r"[0-9]{4,5}", port) and 1024 <= int(port) <= 65535:
        os.environ["ANDROID_ADB_SERVER_PORT"] = port
    if IS_WINDOWS:
        os.environ.setdefault("PYTHONUTF8", "1")  # 한국어 Windows의 파이프 출력은 cp949


# ---------------------------------------------------------------- 경로

def _local_appdata() -> Path:
    return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")


def data_root() -> Path:
    """작업 폴더. Windows는 OneDrive가 동기화하는 문서 폴더를 피한다."""
    return _local_appdata() / "HackNyang" / "MFC" if IS_WINDOWS else Path.home() / "HackNyangLab"


def exe_name(name: str) -> str:
    return name + ".exe" if IS_WINDOWS else name


def mvt_indicators_dir() -> Path:
    """MVT가 지표를 두는 곳(mvt/common/indicators.py: MVT_DATA_FOLDER 또는 appdirs.user_data_dir('mvt'))."""
    env = os.environ.get("MVT_DATA_FOLDER")
    if IS_WINDOWS:
        return (Path(env) if env else _local_appdata() / "mvt" / "mvt") / "indicators"
    return Path.home() / ".local" / "share" / "mvt" / "indicators"


def is_runnable(p: Path) -> bool:
    if IS_WINDOWS:  # 실행 비트가 없어 확장자로 판단
        return p.is_file() and p.suffix.lower() in (".exe", ".cmd", ".bat")
    return p.is_file() and bool(p.stat().st_mode & 0o111)


def mvt_site_packages(mvt_exe: Path) -> tuple[Path, Path] | None:
    """mvt-android가 속한 가상환경과 그 site-packages. 없으면 None."""
    if not IS_WINDOWS:
        env = mvt_exe.resolve().parents[1]
        sites = sorted(env.glob("lib/python3*/site-packages"))
        return (env, sites[0]) if sites else None
    envs = [mvt_exe.resolve().parent.parent]
    # uv tool은 링크가 아니라 사본을 ~/.local/bin에 둔다 → 내용이 같은 실행 파일을 가진 도구 환경만 인정
    tools = os.environ.get("UV_TOOL_DIR") or Path(os.environ.get("APPDATA") or Path.home()) / "uv" / "tools"
    original = Path(tools) / "mvt" / "Scripts" / mvt_exe.name
    if original.is_file() and mvt_exe.is_file() and original.read_bytes() == mvt_exe.read_bytes():
        envs.append(Path(tools) / "mvt")
    for env in envs:
        if (env / "Lib" / "site-packages").is_dir():
            return env, env / "Lib" / "site-packages"
    return None


def venv_python(env: Path) -> Path:
    return env / "Scripts" / "python.exe" if IS_WINDOWS else env / "bin" / "python3"


def safe_name(part: str) -> str:
    """기기에서 온 파일 이름 한 조각. Windows가 못 쓰는 이름만 바꾼다(':'는 숨은 스트림이 되므로 반드시)."""
    if not IS_WINDOWS:
        return part
    s = _ILLEGAL.sub("_", part)
    if s.endswith((".", " ")):
        s = s[:-1] + "_"
    return "_" + s if _RESERVED.match(s) else s


# ---------------------------------------------------------------- 프로세스

def new_group() -> dict:
    """Popen에 넘길 '새 프로세스 그룹' 인자."""
    if IS_WINDOWS:
        return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200)}
    return {"start_new_session": True}


def interrupt(proc: subprocess.Popen) -> None:
    """정상 종료 요청. AndroidQF는 이 신호를 받으면 기기의 collector를 지우고 끝낸다."""
    try:
        proc.send_signal(signal.CTRL_BREAK_EVENT if sys.platform == "win32" else signal.SIGINT)
    except OSError:
        pass  # 이미 끝났거나 콘솔이 없음 → 호출자가 kill_tree로 끝낸다


def kill_tree(proc: subprocess.Popen) -> None:
    """자식과 손자까지 강제 종료. new_group()으로 띄운 프로세스에만 쓴다."""
    if proc.poll() is not None:
        return
    if IS_WINDOWS:
        exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
        try:
            subprocess.run([str(exe), "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass
        proc.kill()  # taskkill이 실패해도 자식은 끝낸다(이미 끝났으면 아무 일 없음)
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def which_mvt() -> Path:
    return Path(shutil.which("mvt-android") or Path.home() / ".local" / "bin" / exe_name("mvt-android"))
