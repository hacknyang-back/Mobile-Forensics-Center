"""Windows 설치판 실행기: 바로가기가 `python -I -m hacknyang.winapp`을 실행한다.

이 PC(127.0.0.1)에서만 열리는 화면을 켜고 브라우저를 연다. 검은 창을 닫으면 꺼진다.
`purge --yes`는 제거 프로그램이 사용자가 "예"라고 답했을 때만 부른다(검사 기록과 검사 도구 삭제)."""

from __future__ import annotations

import ctypes
import os
import secrets
import shutil
import socket
import stat
import sys
import threading
import webbrowser

from . import osplat

MUTEX = "HackNyangMFC"  # installer/windows/mfc.iss의 AppMutex와 같아야 한다(켜진 채로 제거·업데이트하지 않게)
PORT = 8765
ERROR_ALREADY_EXISTS = 183


def _kernel():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateMutexW.restype = ctypes.c_void_p
    k.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    k.CloseHandle.argtypes = [ctypes.c_void_p]
    return k


def single() -> int | None:
    """처음 켠 것이면 핸들, 이미 켜져 있으면 None. 핸들은 프로세스가 끝나면 Windows가 닫는다."""
    k = _kernel()
    h = k.CreateMutexW(None, 0, MUTEX)
    if h and ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        k.CloseHandle(h)
        return None
    return h


def release(handle: int) -> None:
    _kernel().CloseHandle(handle)


def listen(port: int) -> socket.socket:
    """127.0.0.1에만 연다. SO_EXCLUSIVEADDRUSE: 다른 프로그램이 같은 포트를 겹쳐 열어 접속을 가로채지 못하게."""
    for p in (port, 0):  # 이미 쓰는 포트면 Windows가 주는 빈 포트
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            s.bind(("127.0.0.1", p))
            s.listen(128)
            return s
        except OSError:
            s.close()
            if p == 0:
                raise
    raise OSError("no free port")


def purge() -> int:
    """작업 폴더(%LOCALAPPDATA%\\HackNyang\\MFC)를 지운다. 폴더 연결은 연결만 지우고 가리키는 곳은 건드리지 않는다."""
    root = osplat.long_path(osplat.data_root())
    if not os.path.lexists(root):
        return 0
    if root.is_symlink() or root.is_junction() or not root.is_dir():
        print("작업 폴더가 다른 곳을 가리키고 있어 지우지 않았습니다.")
        return 1
    left = []
    # 기록을 다른 드라이브로 옮기고 연결해 둔 경우: 연결만 지워지므로 '모두 지움'이 아니다. links는 MFC가 만든 별명이라 뺀다
    moved = [p for p in root.iterdir() if p.name != "links" and (p.is_junction() or p.is_symlink())]

    def unlock(fn, path, _exc):
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)  # 수집물은 읽기 전용으로 잠겨 있다
            fn(path)
        except OSError:
            left.append(path)
    shutil.rmtree(root, onexc=unlock)
    if left:
        print(f"지우지 못한 항목이 {len(left)}개 있습니다. 다른 프로그램이 쓰고 있는지 확인하세요.")
        return 1
    try:
        if not root.parent.is_junction():  # 연결이면 다른 제품이 그 길로 자료를 쓰고 있을 수 있다
            root.parent.rmdir()  # 다른 HackNyang 제품이 쓰고 있으면 비어 있지 않아 남는다
    except OSError:
        pass
    if moved:
        print(f"다른 곳으로 옮겨 연결해 둔 폴더({', '.join(p.name for p in moved)})의 자료는 남아 있습니다. 직접 지우세요.")
        return 3
    return 0


def run(browser: bool) -> int:
    import uvicorn

    from . import case as casemod
    from .web import create_app
    root = casemod.default_root()
    osplat.long_path(root).mkdir(mode=0o700, parents=True, exist_ok=True)
    sock, token = listen(PORT), secrets.token_urlsafe(32)
    port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}/?token={token}"
    print("HackNyang MFC가 켜졌습니다. 이 창을 닫으면 꺼집니다. 검사 중에는 닫지 마세요.\n"
          f"브라우저가 열리지 않았거나 닫았으면 이 창에서 Enter를 누르세요.\n주소(지금 켠 동안만 쓸 수 있음): {url}", flush=True)
    app = create_app(root, port, token)  # 첫 화면은 엔진 확인을 기다리지 않는다(Cached.soon)
    if browser:
        webbrowser.open(url)

        def reopen():
            for _ in sys.stdin or ():
                webbrowser.open(url)
        threading.Thread(target=reopen, daemon=True).start()
    try:
        uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="warning")).run(sockets=[sock])
    except KeyboardInterrupt:
        pass
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    osplat.configure_environment()
    if argv[:1] == ["purge"]:
        if argv != ["purge", "--yes"]:
            print("검사 기록과 검사 도구를 모두 지우는 명령입니다. 정말 지우려면 purge --yes 로 실행하세요.")
            return 2
        return purge()
    held = single()
    if not held:
        print("HackNyang MFC가 이미 켜져 있습니다. 먼저 열린 검은 창에서 Enter를 누르면 화면이 다시 열립니다.")
        if "--no-browser" not in argv:
            input("이 창은 Enter를 누르면 닫힙니다. ")
        return 1
    ctypes.windll.kernel32.SetConsoleTitleW("HackNyang MFC")
    try:
        return run("--no-browser" not in argv)
    except Exception as e:  # noqa: BLE001 — 바로가기로 켜면 창이 바로 닫혀 이유를 볼 수 없다
        print(f"켜지 못했습니다: {type(e).__name__}: {e}")
        if "--no-browser" not in argv:
            input("Enter를 누르면 닫힙니다. ")
        return 1
    finally:
        release(held)


if __name__ == "__main__":
    sys.exit(main())
