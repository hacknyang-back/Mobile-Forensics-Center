#!/usr/bin/env python3
"""Windows 설치 묶음 만들기(개발용). dist/windows/app/ 폴더를 만들고, Inno Setup이 있으면 설치 파일까지 만든다.

    uv run python scripts/build_windows.py [--iscc "C:/Program Files (x86)/Inno Setup 6/ISCC.exe"]

묶음 = Python 실행 환경(python-build-standalone, uv가 해시를 확인하고 받음) + uv.lock의 의존성(해시 확인) + MFC 코드.
검사 엔진(ADB, AndroidQF, MVT)은 넣지 않는다. 사용자가 공식 배포처에서 직접 받는다(엔진 화면이 안내).
Git에 등록된 파일만, 그중에서도 아래 목록에 있는 것만 담는다(개인 파일이 섞이지 않게)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tomllib
from email.parser import HeaderParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHON = "3.12.16"
ENV = {k: v for k, v in os.environ.items() if k not in ("UV_PYTHON_PREFERENCE", "VIRTUAL_ENV", "PYTHONPATH", "PYTHONHOME")}
APP_PREFIXES = ("src/hacknyang/", "rules/", "docs/security/windows/")
APP_FILES = ("engines.windows.lock", "engines.windows.sources.yaml", "engines.windows.mvt-requirements.txt",
             "docs/security/trust.windows.yaml", "installer/windows/mfc.ico", "LICENSE", "NOTICE", "BRAND.md")
# 화면 없는 서버에 필요 없는 것: 시험 묶음, tkinter, C 개발 파일, pip(venv가 쓰는 ensurepip은 남긴다 — MVT 설치 안내에 필요)
PRUNE = ("include", "libs", "tcl", "Scripts", "Lib/test", "Lib/idlelib", "Lib/tkinter", "Lib/turtledemo", "Lib/lib2to3",
         "Lib/turtle.py", "Lib/site-packages")
PRUNE_DLLS = ("_test*.pyd", "_ctypes_test.pyd", "_tkinter.pyd", "tcl86t.dll", "tk86t.dll")


def sh(args: list[str], timeout: int = 900) -> str:
    r = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, env=ENV)
    if r.returncode:
        sys.exit(f"실패: {Path(args[0]).name} {' '.join(args[1:3])}\n{r.stdout[-2000:]}{r.stderr[-4000:]}")
    return r.stdout


def app_files() -> list[str]:
    tracked = sh(["git", "ls-files", "-z"]).split("\0")
    return sorted(f for f in tracked if f and (f.startswith(APP_PREFIXES) or f in APP_FILES))


def version() -> str:
    return tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["version"]


def runtime(uv: str, app: Path) -> Path:
    find = [uv, "python", "find", "--managed-python", "--system", "--no-project", PYTHON]
    if subprocess.run(find, cwd=ROOT, capture_output=True, timeout=120, env=ENV).returncode:
        sh([uv, "python", "install", PYTHON])
    base = Path(sh(find).strip()).resolve().parent
    py = app / "python"
    shutil.copytree(base, py, ignore=shutil.ignore_patterns("__pycache__"))
    for rel in PRUNE:
        p = py / rel
        shutil.rmtree(p) if p.is_dir() else p.unlink(missing_ok=True)
    for pat in PRUNE_DLLS:
        for p in (py / "DLLs").glob(pat):
            p.unlink()
    (py / "Lib" / "site-packages").mkdir()
    return py


def dependencies(uv: str, py: Path, work: Path) -> None:
    req = work / "requirements.txt"
    sh([uv, "export", "--frozen", "--no-dev", "--no-emit-project", "--format", "requirements.txt", "-o", str(req)])
    site = py / "Lib" / "site-packages"
    sh([uv, "pip", "install", "--python", str(py / "python.exe"), "--target", str(site), "--require-hashes", "--no-deps",
        "--only-binary", ":all:", "--link-mode", "copy", "-r", str(req)])
    shutil.rmtree(site / "bin", ignore_errors=True)  # 만든 PC의 경로가 들어간 실행 파일. 쓰지 않는다
    (site / "hacknyang.pth").write_text("../../../src\n", "utf-8")  # python/Lib/site-packages → src


def notices(app: Path, py: Path) -> None:
    out = ["HackNyang MFC Windows판에 함께 들어 있는 다른 사람의 소프트웨어입니다. 각 라이선스 원문을 아래에 붙였습니다.\n"
           "검사 엔진(ADB, AndroidQF, MVT)은 들어 있지 않습니다. 직접 받을 때 각 배포처의 조건을 확인하세요.\n"
           "글꼴(Pretendard)과 아이콘(Lucide)의 라이선스는 src/hacknyang/static/licenses/에 있습니다.\n"]

    def add(title: str, text: str) -> None:
        out.append(f"\n{'=' * 78}\n{title}\n{'=' * 78}\n{text.strip()}\n")
    add(f"Python {PYTHON} (python-build-standalone {(py / 'BUILD').read_text().strip()})", (py / "LICENSE.txt").read_text("utf-8", "replace"))
    for p in sorted((ROOT / "installer" / "windows" / "licenses").glob("*.txt")):
        add(f"{p.stem} (Python 실행 환경에 포함)", p.read_text("utf-8", "replace"))
    for d in sorted((py / "Lib" / "site-packages").glob("*.dist-info")):
        m = HeaderParser().parsestr((d / "METADATA").read_text("utf-8"))
        texts = [p.read_text("utf-8", "replace") for p in sorted(d.rglob("*")) if p.is_file()
                 and p.name.upper().startswith(("LICEN", "COPYING", "NOTICE", "AUTHORS"))]
        if not texts:
            texts = [f"(묶음에 원문 파일이 없음) License: {m.get('License-Expression') or m.get('License') or '?'}\n"
                     f"https://pypi.org/project/{m['Name']}/{m['Version']}/"]
        add(f"{m['Name']} {m['Version']}", "\n\n".join(texts))
    (app / "THIRD-PARTY-NOTICES.txt").write_text("".join(out), "utf-8")


def build(out: Path) -> Path:
    uv = shutil.which("uv") or sys.exit("uv가 필요합니다")
    app = out / "app"
    shutil.rmtree(out, ignore_errors=True)
    app.mkdir(parents=True)
    py = runtime(uv, app)
    dependencies(uv, py, out)
    for f in app_files():
        dst = app / f
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / f, dst)
    notices(app, py)
    (app / "build-info.json").write_text(json.dumps({
        "version": version(), "python": PYTHON, "python_build_standalone": (py / "BUILD").read_text().strip(),
        "requirements_sha256": hashlib.sha256((out / "requirements.txt").read_bytes()).hexdigest()}, indent=1), "utf-8")
    # 미리 컴파일: 설치 뒤 새 파일이 생기지 않아 제거가 깨끗하다. -s는 만든 PC의 경로를 빼는 옵션
    sh([str(py / "python.exe"), "-I", "-B", "-X", "utf8", "-m", "compileall", "-q", "-f", "--invalidation-mode", "unchecked-hash",
        "-s", str(app), str(py / "Lib"), str(app / "src")])
    here = str(ROOT).encode()
    leaked = [p.relative_to(app).as_posix() for p in app.rglob("*") if p.is_file() and here in p.read_bytes()]
    if leaked:
        sys.exit(f"만든 PC의 경로가 남은 파일: {leaked[:5]}")
    return app


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="dist/windows")
    ap.add_argument("--iscc", help="Inno Setup 컴파일러(ISCC.exe). 없으면 묶음 폴더까지만 만든다")
    a = ap.parse_args()
    if os.name != "nt":
        sys.exit("Windows에서만 만들 수 있습니다")
    out = (ROOT / a.out).resolve()
    if ROOT / "dist" not in out.parents:  # 통째로 지우고 다시 만드는 폴더
        sys.exit("--out은 저장소의 dist 아래 폴더여야 합니다")
    app = build(out)
    files = [p for p in app.rglob("*") if p.is_file()]
    print(f"묶음: {len(files)}개 파일, {sum(p.stat().st_size for p in files) / 1e6:.0f} MB")
    if a.iscc:
        sh([a.iscc, "/Q", f"/DAppVersion={version()}", f"/DAppDir={app}", f"/O{out}", str(ROOT / "installer" / "windows" / "mfc.iss")])
        exe = next(out.glob("HackNyang-MFC-Setup-*.exe"))
        digest = hashlib.sha256(exe.read_bytes()).hexdigest()
        (out / f"{exe.name}.sha256").write_text(f"{digest}  {exe.name}\n", "utf-8", newline="\n")
        print(f"설치 파일: {exe.name} {exe.stat().st_size / 1e6:.0f} MB\nSHA-256: {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
