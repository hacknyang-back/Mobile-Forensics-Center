"""가짜 휴대폰 한 대를 제품에 그대로 통과시킨다: scan 전체 흐름 → report/normalized.json.

바꿔 끼우는 것은 바깥 프로그램(adb, AndroidQF, MVT)을 부르는 자리뿐이다. 저장, 압축 풀기, 무결성, 분석은 제품 코드다.
진짜 adb는 부르지 않는다. 모르는 명령이 오면 멈춘다.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import phone as P

from hacknyang import androidqf, engines, enginelock, scan


def tools(folder: Path) -> dict[str, str]:
    """실행 파일 자리에 놓는 빈 껍데기. 실행되지 않는다(run을 바꿔 끼운다)."""
    folder.mkdir(parents=True, exist_ok=True)
    out = {}
    for name in ("adb", "androidqf", "mvt"):
        f = folder / (name + (".cmd" if sys.platform == "win32" else ""))
        f.write_text("exit 97\n")
        f.chmod(0o700)
        out[f"HACKNYANG_{name.upper()}"] = str(f)
    return out


class World:
    """plan 하나에 답하는 바깥 세상."""

    def __init__(self, plan: dict, real_mvt: Path | None = None):
        self.p, self.real = plan, real_mvt
        self.how = {t["kind"]: t for t in plan["troubles"]}

    def run(self, args: list[str], timeout: float, cwd=None) -> engines.Cmd:
        rc, out, err, late = self.answer(args)
        return engines.Cmd(args, rc, out, err, 0.01, late)

    def answer(self, args: list[str]) -> tuple[int | None, bytes, str, bool]:
        exe = Path(args[0]).stem
        if exe == "adb":
            if args[1:] == ["version"]:
                return 0, b"Android Debug Bridge version 1.0.41\nVersion 37.0.1-1\n", "", False
            if args[1:] == ["devices"]:
                return 0, f"List of devices attached\n{P.SERIAL}\tdevice\n".encode(), "", False
            if args[1] in ("kill-server", "connect"):
                return 0, b"", "", False
            assert args[1:4] == ["-s", P.SERIAL, "shell"], args
            shell = args[4:]
            if shell[:2] == ["dumpsys", "package"]:
                rc, out = P.dump_answer(self.p, shell[2])
            else:
                name = next(k for k, v in engines.ADB_QUERIES.items() if v == shell)
                rc, out = P.adb_answer(self.p, name)
            return rc, out, "" if rc == 0 else f"error: device {P.SERIAL} offline", False
        if exe == "androidqf" and args[1:] == ["-version"]:
            return 0, b"AndroidQF version: v1.8.4\n", "", False
        if exe == "mvt" and "version" in args:
            return 0, b"Version: 2026.11.30\n", "", False
        if exe == "mvt" and "check-androidqf" in args:
            return self.mvt(Path(args[args.index("--output") + 1]), Path(args[-1]), args)
        raise AssertionError(f"모르는 명령: {args}")

    def mvt(self, out: Path, acq: Path, args: list[str]) -> tuple[int | None, bytes, str, bool]:
        how = self.how.get("mvt", {}).get("how")
        if self.real:
            data = out.parent / "mvt-data"
            (data / "indicators").mkdir(parents=True, exist_ok=True)
            if self.how.get("ioc", {}).get("how") != "none":
                for test, label, f in ((True, P.TEST_LABEL, P.TEST_STIX), (False, P.REAL_LABEL, P.REAL_STIX)):
                    names = sorted({i["app"] for i in self.p["ioc"] if i["test"] == test})
                    (data / "indicators" / f).write_text(P.stix(names or ["com.example.nothing.planted"], label), "utf-8")
            r = subprocess.run([str(self.real), *args[1:]], capture_output=True, timeout=300, check=False,
                               env={**os.environ, "MVT_DATA_FOLDER": str(data), "PYTHONUTF8": "1"})
            return r.returncode, r.stdout, r.stderr.decode("utf-8", "replace")[-300:], False
        alerts, errors = P.mvt_result(self.p)
        text = json.dumps(alerts, ensure_ascii=False, indent=1)
        log = "2026-12-01 10:00:00,000 - mvt.x - INFO - start\n"
        said = {"tombstones": "Unable to find any tombstone files. Did you provide a valid bugreport archive?"}  # 멈춘 기록이 없을 뿐이다
        log += "".join(f"2026-12-01 10:00:01,000 - mvt.android.modules.androidqf.{m} - ERROR - "
                       f"{said.get(m, 'Error in running extraction from module')}\n" for m in errors)
        (out / "command.log").write_text(log, "utf-8")
        if how == "killed":  # 결과를 쓰기 전에 죽었다
            return -9, b"", "Killed", False
        if P.broken_zip(self.p):
            return 1, b"", "BadZipFile: File is not a zip file", False
        if alerts or how == "cut":
            (out / "alerts.json").write_text(text[:len(text) // 2] if how == "cut" else text, "utf-8")
        if how == "timeout":
            return None, b"", "timeout", True
        if how == "exit":
            return 1, b"", "Traceback (most recent call last)", False
        (out / "info.json").write_text("{}", "utf-8")
        return 0, b"", "", False

    def androidqf(self, args, cwd, log_path, timeout_s=3600, on_tick=None) -> androidqf.AqfResult:
        how = self.how.get("aqf", {}).get("how")
        Path(log_path).write_bytes(b"synthetic\n")
        if how == "dead":
            return androidqf.AqfResult(False, None, "timeout")
        with zipfile.ZipFile(Path(args[args.index("-output") + 1]) / "synthetic.zip", "w") as z:
            for name, data in P.acquisition(self.p).items():
                z.writestr(name, data)
        return androidqf.AqfResult(True, 0, "completed") if how != "module" else androidqf.AqfResult(False, 1, "exit code 1")

    def ioc(self, *_a, **_k) -> dict:
        how, age = self.how.get("ioc", {}).get("how"), self.p["ioc_age"]
        if how == "none":
            return {"updated": None, "age_days": None, "files": 0, "indicators": 0, "unique": 0, "stale": True}
        age = 400 if how == "old" else age
        return {"updated": None if age is None else "2026-01-01", "age_days": age, "files": 3, "indicators": self.p["ioc_count"],
                "unique": self.p["ioc_count"], "stale": age is None or age > 30}


@contextlib.contextmanager
def swapped(world: World, exes: dict[str, str]):
    """제품이 바깥 프로그램을 부르는 자리만 바꾼다."""
    spots = [(engines, "run", world.run), (androidqf, "run_unattended", world.androidqf), (enginelock, "ioc_info", world.ioc),
             (enginelock, "mvt_env", lambda _p: {"sha256": None, "packages": {}, "files_bad": []})]
    before = [(m, n, getattr(m, n)) for m, n, _ in spots]
    env = {k: os.environ.get(k) for k in (*exes, "PATH")}
    os.environ.update(exes)
    for m, n, f in spots:
        setattr(m, n, f)
    try:
        yield
    finally:
        for m, n, f in before:
            setattr(m, n, f)
        for k, v in env.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)


def options(root: Path, **over) -> argparse.Namespace:
    return argparse.Namespace(**{"dry_run": False, "consent": True, "cases_root": str(root), "serial": None, "connect": None, "quiet": False,
                                 "fixture": None, "androidqf_timeout": 60.0, "mvt_timeout": 300.0, **over})


def play(plan: dict, root: Path, real_mvt: Path | None = None) -> tuple[Path, dict, str]:
    """반환: (케이스 폴더, normalized.json 내용, 명령 창에 나온 글)."""
    root.mkdir(parents=True, exist_ok=True)
    before = {x.name for x in root.iterdir()}
    screen = io.StringIO()
    with swapped(World(plan, real_mvt), tools(root.parent / "tools")), contextlib.redirect_stdout(screen):
        scan.scan(options(root))
    case = next(x for x in root.iterdir() if x.name not in before)
    f = case / "report" / "normalized.json"
    return case, json.loads(f.read_text("utf-8")) if f.is_file() else {}, screen.getvalue()
