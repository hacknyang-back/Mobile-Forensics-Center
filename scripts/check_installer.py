#!/usr/bin/env python3
"""설치 파일을 진짜로 설치하고, 켜 보고, 업데이트하고, 제거해 본다. GitHub의 Windows 실행기 전용.

    python scripts/check_installer.py dist/windows/HackNyang-MFC-Setup-<버전>-x64.exe [지난 버전의 설치 파일]

지난 버전의 설치 파일을 주면, 그것을 깔고 검사를 하나 저장한 다음 새 버전을 덮어 깔아 저장한 검사가 그대로 열리는지도 본다.

이 PC의 사용자 폴더에 설치하고 검사 기록 폴더를 지우는 시험이라, GitHub 실행기가 아니거나 HackNyang 제품이 있는 PC에서는 시작하지 않는다."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import time
import urllib.request
import winreg
from pathlib import Path

LOCAL = Path(os.environ["LOCALAPPDATA"])
APP = LOCAL / "Programs" / "HackNyang MFC"
DATA = LOCAL / "HackNyang" / "MFC"
MENU = Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/HackNyang MFC.lnk"
UNINSTALL = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
QUIET = ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
PY = [str(APP / "python" / "python.exe"), "-I", "-X", "utf8", "-m"]


def step(text: str, ok: bool = True) -> None:
    print(("통과: " if ok else "실패: ") + text, flush=True)
    if not ok:
        sys.exit(1)


def wait(cond, seconds: int = 60) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.5)
    return cond()


def registered() -> list[str]:
    """이 사용자 계정의 '설치된 앱' 목록에서 MFC 항목의 버전."""
    out = []
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL) as k:
        for i in range(winreg.QueryInfoKey(k)[0]):
            with winreg.OpenKey(k, winreg.EnumKey(k, i)) as s:
                try:
                    if winreg.QueryValueEx(s, "DisplayName")[0] == "HackNyang MFC":
                        out.append(winreg.QueryValueEx(s, "DisplayVersion")[0])
                except OSError:
                    pass
    return out


def install(setup: Path) -> int:
    return subprocess.run([str(setup), *QUIET, f"/LOG={setup.parent / 'install.log'}"], timeout=600).returncode


def uninstall(*extra: str) -> int:
    # 제거 프로그램은 자기 복사본을 임시 폴더에서 실행하고 먼저 끝난다 → 폴더가 사라지는 것으로 확인
    return subprocess.run([str(APP / "unins000.exe"), *QUIET, *extra], timeout=600).returncode


def start() -> tuple[subprocess.Popen, str]:
    p = subprocess.Popen([*PY, "hacknyang.winapp", "--no-browser"], cwd=APP, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, encoding="utf-8")
    for line in p.stdout:
        if m := re.search(r"http://127\.0\.0\.1:\d+/\?token=\S+", line):
            return p, m.group(0)
    step("켜기", False)
    raise SystemExit(1)


def cases() -> list[str]:
    return sorted(p.name for p in (DATA / "cases").glob("2*-*")) if (DATA / "cases").is_dir() else []


def files_of(folder: Path) -> dict[str, str]:
    return {str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.rglob("*") if p.is_file()}


def sizes(folder: Path) -> dict[str, int]:
    return {p.relative_to(folder).as_posix(): p.stat().st_size for p in folder.rglob("*") if p.is_file()}


def upgrade(old: Path, new: Path) -> None:
    """지난 버전을 깔고, 검사를 저장하고, 새 버전을 덮어 깔아 그 검사를 연다."""
    was, now = (re.search(r"Setup-(.+)-x64", p.name).group(1) for p in (old, new))
    step(f"지난 버전 {was} 설치", install(old) == 0 and registered() == [was])
    old_app = sizes(APP)
    step("지난 버전으로 예제 검사 저장", subprocess.run([*PY, "hacknyang.scan", "example"], cwd=APP, timeout=300).returncode == 0 and len(cases()) == 2)  # 예제는 비교해 볼 수 있게 둘이다
    case = DATA / "cases" / cases()[0]
    before = files_of(case)
    step(f"{now}으로 올리기", install(new) == 0 and registered() == [now])
    new_app = sizes(APP)
    print(f"설치 크기: {was} {sum(old_app.values()) / 2**20:.1f}MB(파일 {len(old_app)}개), {now} {sum(new_app.values()) / 2**20:.1f}MB(파일 {len(new_app)}개)")
    print("더해진 파일:", *sorted(new_app.keys() - old_app.keys()), sep="\n  ")
    print("바뀐 파일:", *sorted(k for k in new_app.keys() & old_app.keys() if new_app[k] != old_app[k]), sep="\n  ")
    gone = sorted(old_app.keys() - new_app.keys())
    print("빠진 파일:", *gone, sep="\n  ")
    step("지난 버전에 있던 파일이 빠지지 않음", not gone)
    p, url = start()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    opener.open(url, timeout=60).close()
    base = url.split("?")[0]
    pages = {}
    for path in ("cases", f"cases/{case.name}", f"cases/{case.name}/report"):
        with opener.open(base + path, timeout=60) as r:
            pages[path] = r.read().decode()
    p.kill()
    p.wait(30)
    step("저장한 검사가 목록에 있음", case.name in pages["cases"])
    step("저장한 검사가 열리고, 지난 버전이 만든 결과라고 알림", all("v0.2.4까지의 버전이 만든 결과" in t and "예제" in t for k, t in pages.items() if k != "cases"))
    step("여는 것만으로는 저장한 검사가 한 바이트도 바뀌지 않음", files_of(case) == before)
    step("새 버전으로 다시 분석", subprocess.run([*PY, "hacknyang.scan", "analyze", case.name], cwd=APP, timeout=300).returncode == 0)
    after = files_of(case)
    step("다시 분석해도 결과 파일만 바뀜", {k for k in before | after if before.get(k) != after.get(k)} == {str(Path("report", "normalized.json"))})
    uninstall("/DELETEDATA")
    step("올린 버전을 기록까지 제거", wait(lambda: not APP.exists() and not DATA.exists()))
    if DATA.parent.exists():
        DATA.parent.rmdir()


def main() -> int:
    setup = Path(sys.argv[1]).resolve()
    if os.environ.get("GITHUB_ACTIONS") != "true":
        sys.exit("설치와 삭제를 진짜로 하는 시험이라 GitHub의 일회용 Windows에서만 실행합니다.")
    if APP.exists() or DATA.parent.exists():
        sys.exit("이미 HackNyang 제품이 있는 PC입니다. 기록을 지키려고 시작하지 않습니다.")
    version = re.search(r"Setup-(.+)-x64", setup.name).group(1)
    if len(sys.argv) > 2:
        upgrade(Path(sys.argv[2]).resolve(), setup)

    step("조용한 설치", install(setup) == 0 and (APP / "src/hacknyang/winapp.py").is_file())
    step("시작 메뉴 바로가기", MENU.is_file())
    step(f"설치된 앱 목록에 {version}", registered() == [version])
    step("엔진은 들어 있지 않음", not [p for p in APP.rglob("*") if re.fullmatch(r"(adb|androidqf|mvt-android).*\.exe", p.name)])
    before = {p for p in APP.rglob("*")}

    p, url = start()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    with opener.open(url, timeout=60) as r:
        step("첫 화면", r.status == 200 and "처음 시작" in r.read().decode())
    with opener.open(url.split("?")[0] + "guide", timeout=60) as r:
        step("처음 시작 안내", "USB 디버깅 끄기" in r.read().decode())
    step("예제 검사", subprocess.run([*PY, "hacknyang.scan", "example"], cwd=APP, timeout=300).returncode == 0 and len(cases()) == 2)
    kept = cases()

    uninstall()
    time.sleep(10)  # 종료 코드는 임시 폴더의 복사본 결과가 아닐 수 있어 파일로 확인
    step("켜진 채로는 제거되지 않음", {x for x in APP.rglob("*")} == before and MENU.is_file())
    p.kill()
    p.wait(30)
    step("켜고 써도 설치 폴더에 새 파일이 생기지 않음", {x for x in APP.rglob("*")} == before)

    stale = [APP / "src/hacknyang/old_version_only.py", APP / "python/Lib/site-packages/old_dependency.py"]
    for f in stale:
        f.write_text("raise SystemExit\n", "utf-8")
    step("덮어 설치(업데이트)하면 옛 파일이 사라지고 기록은 남음",
         install(setup) == 0 and not [f for f in stale if f.exists()] and cases() == kept)

    uninstall()
    step("제거하면 설치 폴더와 바로가기가 사라짐", wait(lambda: not APP.exists() and not MENU.exists()) and registered() == [])
    step("조용히 제거해도 검사 기록은 남음", cases() == kept)

    other = DATA.parent / "OtherProduct"
    other.mkdir()
    step("다시 설치하면 기록이 그대로", install(setup) == 0 and cases() == kept)
    with (DATA / "busy.txt").open("w"):  # Python이 연 파일은 다른 프로그램이 지울 수 없다
        uninstall("/DELETEDATA")
        time.sleep(10)
        step("기록을 다 지우지 못하면 제거를 멈춤", (APP / "unins000.exe").is_file() and DATA.exists())
    uninstall("/DELETEDATA")
    step("기록까지 지우라고 하면 지움", wait(lambda: not APP.exists() and not DATA.exists()))
    step("다른 제품 폴더는 그대로", other.is_dir())
    other.rmdir()
    DATA.parent.rmdir()
    print("설치 시험을 모두 통과했습니다.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
