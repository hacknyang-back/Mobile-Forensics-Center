"""운영체제마다 다른 일(경로, 실행 파일, adb 포트, 프로세스 정리, 파일 이름)을 모은 계층.

분석·판정·UI·보고서는 공통이고 여기서만 Linux와 Windows가 갈라진다. Linux 동작은 이식 전과 같다.
Windows에서 무엇을 실측했고 무엇이 남았는지는 docs/windows/PORTING.md.

권한: Python 3.12.4부터 Windows의 mkdir(mode=0o700)이 소유자·SYSTEM·관리자만 허용하는 ACL을 만든다.
그래서 케이스 폴더 코드는 두 OS가 같다. 그보다 낮은 버전은 supported_python()이 막는다.
"""

from __future__ import annotations

import errno
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"
# 기본 5037은 PC의 다른 프로그램과 adb 서버를 공유해 kill-server가 서로를 끊는다 → Windows는 MFC 전용 포트
WINDOWS_ADB_PORT = "15037"
_ILLEGAL = re.compile(r'[<>:"\\|?*\x00-\x1f]')
_RESERVED = re.compile(r"^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)", re.I)
_LONG, _LONG_UNC = "\\\\?\\", "\\\\?\\UNC\\"
PLAIN_LIMIT = 240  # 접두어 없는 경로의 안전선. Windows 한계는 파일 259자, 폴더 247자
STALE_LINK_S = 2 * 24 * 3600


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
        # Python은 TMPDIR를 TEMP보다 먼저 쓴다. 다른 프로그램이 모두가 읽는 공용 폴더로 바꿔 둔 PC가 있었다
        # → 엔진 출력(앱 목록 등)이 그리로 가지 않게 Windows 표준인 TEMP(사용자 전용)만 쓴다
        os.environ.pop("TMPDIR", None)
        # Windows는 실행 파일을 PATH보다 현재 폴더에서 먼저 찾는다 → 내려받기 폴더의 가짜 파일이 실행되지 않게 끈다
        os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
        # 자식 Python(검사, MVT)이 다른 프로그램의 Python 설정이나 사용자 폴더의 꾸러미, 현재 폴더를 끌어오지 않게
        for k in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP"):
            os.environ.pop(k, None)
        os.environ["PYTHONNOUSERSITE"] = os.environ["PYTHONSAFEPATH"] = "1"


# ---------------------------------------------------------------- 경로

def _local_appdata() -> Path:
    return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")


def data_root() -> Path:
    """작업 폴더. Windows는 OneDrive가 동기화하는 문서 폴더를 피한다."""
    return _local_appdata() / "HackNyang" / "MFC" if IS_WINDOWS else Path.home() / "HackNyangLab"


def long_path(p: Path) -> Path:
    """260자가 넘어도 읽고 쓸 수 있는 형태(Windows의 '\\\\?\\' 접두어). 여러 번 불러도 같다. Linux는 그대로."""
    if os.name != "nt" or str(p).startswith(_LONG):
        return p
    s = os.path.abspath(p)
    return Path(_LONG_UNC + s[2:] if s.startswith("\\\\") else _LONG + s)


def plain_path(p: Path) -> Path:
    """접두어를 뗀 보통 경로. 외부 프로그램에는 이 형태만 넘긴다(MVT는 접두어가 있으면 모듈이 파일을 못 찾는다)."""
    s = str(p)
    if s.startswith(_LONG_UNC):
        return Path("\\\\" + s[len(_LONG_UNC):])
    return Path(s[len(_LONG):]) if s.startswith(_LONG) else p


@contextmanager
def short_case(case: Path, longest: int) -> Iterator[Path]:
    """외부 엔진에 넘길 케이스 경로. longest는 그 아래에서 쓸 가장 긴 상대 경로의 글자 수.

    Linux와 짧은 경로는 있는 그대로. Windows에서 길면 짧은 연결 폴더(junction, 관리자 권한 불필요)를 잠시 만든다.
    자료를 복사하지 않으므로 증거가 다른 곳에 남지 않고, 끝나면 연결만 지운다. 그래도 길면 OSError."""
    if os.name != "nt":
        yield case
        return
    plain = plain_path(case)
    if len(str(plain)) + 1 + longest <= PLAIN_LIMIT:
        yield plain
        return
    import _winapi  # Windows에만 있다
    too_long = OSError(errno.ENAMETOOLONG, "path too long for external engines")
    if str(plain).startswith("\\\\"):  # 네트워크 폴더에는 연결을 만들 수 없다
        raise too_long
    home = data_root() / "links"
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    for old in home.iterdir():  # 강제 종료된 검사가 남긴 연결. rmdir은 연결만 지우고 안의 자료는 건드리지 않는다
        if old.is_junction() and time.time() - old.lstat().st_ctime > STALE_LINK_S:
            os.rmdir(old)
    made: list[Path] = []

    def link(target: Path) -> Path:
        p = home / secrets.token_hex(4)
        try:
            _winapi.CreateJunction(str(target), str(p))
        except OSError:
            raise too_long from None
        made.append(p)
        return p
    try:
        base = Path(plain.anchor)
        for part in plain.parts[1:]:  # 연결 대상도 260자를 못 넘으므로 긴 경로는 나눠서 잇는다
            if len(str(base / part)) > PLAIN_LIMIT:
                base = link(base)
            base = base / part
        view = link(base)
        if len(str(view)) + 1 + longest > PLAIN_LIMIT:
            raise too_long
        yield view
    finally:
        for p in reversed(made):
            os.rmdir(p)


def exe_name(name: str) -> str:
    return name + ".exe" if IS_WINDOWS else name


def mvt_indicators_dir() -> Path:
    """MVT가 지표를 두는 곳(mvt/common/indicators.py: MVT_DATA_FOLDER 또는 appdirs.user_data_dir('mvt'))."""
    env = os.environ.get("MVT_DATA_FOLDER")
    if env:
        return Path(env) / "indicators"
    if IS_WINDOWS:
        return _local_appdata() / "mvt" / "mvt" / "indicators"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "mvt" / "indicators"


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
    own = data_root() / "tools" / "mvt" / "Scripts" / "mvt-android.exe"  # Windows 엔진 화면이 안내하는 설치 위치
    if IS_WINDOWS and own.is_file():
        return own
    return Path(shutil.which("mvt-android") or Path.home() / ".local" / "bin" / exe_name("mvt-android"))
