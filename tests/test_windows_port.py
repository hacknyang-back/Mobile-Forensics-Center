"""OS 계층(osplat)과 AndroidQF 1.8.4 무인 경로. 가짜 엔진이라 결과는 PASS (synthetic)이고 실기기 근거가 아니다."""
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

import pytest
from fakes import FIX, WINDOWS, fake_exe

from hacknyang import androidqf as aqf
from hacknyang import case as C
from hacknyang import engines as E
from hacknyang import enginelock, osplat
from hacknyang.scan import main

FAKE184 = FIX / "fake_androidqf184.py"


@pytest.fixture
def fakes(monkeypatch, tmp_path):
    monkeypatch.setenv("HACKNYANG_ADB", fake_exe("adb"))
    monkeypatch.setenv("HACKNYANG_ANDROIDQF", fake_exe("androidqf") if WINDOWS else str(FAKE184))
    monkeypatch.setenv("HACKNYANG_MVT", fake_exe("mvt"))
    monkeypatch.setenv("FAKE_ADB_LOG", str(tmp_path / "adb.log"))
    monkeypatch.setenv("FAKE_AQF_SCENARIO", "normal")
    monkeypatch.setenv("FAKE_MVT_SCENARIO", "none")
    monkeypatch.setenv("PATH", os.environ["PATH"])  # scan이 Windows에서 바꾸는 PATH를 시험 뒤 되돌린다
    return tmp_path


def _scan(tmp_path):
    root = tmp_path / "cases"
    code = main(["scan", "--consent", "--quiet", "--cases-root", str(root)])
    case = next(root.iterdir())
    return code, case, json.loads((case / "summary.json").read_text("utf-8"))


# ------------------------------------------------ 1.8.4 전체 흐름

def test_scan_184_completes_and_keeps_layout(fakes):
    code, case, s = _scan(fakes)
    assert code == 0 and s["overall"] == "completed", s["stages"]
    # 분석기는 acquisition/ 바로 아래를 읽는다. zip 원본은 따로, 해시와 함께 보존
    assert (case / "acquisition" / "getprop.txt").is_file()
    assert s["stages"]["integrity"]["hashes_csv"]["mismatch"] == 0
    assert C.verify_manifest(case / "acquisition-archive", case / "integrity" / "archive.sha256") == []


def test_scan_184_partial_module_is_not_reported_as_complete(fakes, monkeypatch):
    monkeypatch.setenv("FAKE_AQF_SCENARIO", "partial")
    code, case, s = _scan(fakes)
    assert code == 1 and s["overall"] == "partial"
    assert s["stages"]["androidqf"]["status"] == "warning" and s["stages"]["androidqf"]["failed"] == ["bugreport"]
    assert s["stages"]["mvt"]["status"] == "ok"
    n = json.loads((case / "report" / "normalized.json").read_text("utf-8"))
    failed = [f for f in n["findings"] if f["status"] == "검사 실패" and f["id"].startswith("STAGE-")]
    assert [f["id"] for f in failed] == ["STAGE-androidqf"] and "bugreport" in failed[0]["detail"]


def test_scan_184_no_archive_is_failed(fakes, monkeypatch):
    monkeypatch.setenv("FAKE_AQF_SCENARIO", "remove")
    code, _, s = _scan(fakes)
    assert code == 2 and s["stages"]["androidqf"]["status"] == "failed" and "mvt" not in s["stages"]


# ------------------------------------------------ 시간 초과와 정리

def _hang(tmp_path, monkeypatch, scenario):
    flag = tmp_path / "cleaned"
    monkeypatch.setenv("FAKE_AQF_SCENARIO", scenario)
    monkeypatch.setenv("FAKE_AQF_CLEANED", str(flag))
    args = [sys.executable, str(FAKE184), "-output", str(tmp_path), *aqf.UNATTENDED]
    ticks = []
    monkeypatch.setattr(aqf, "TICK_S", 0.5)
    r = aqf.run_unattended(args, tmp_path, tmp_path / "log.txt", 3, ticks.append)
    assert (tmp_path / "cleaned.ready").is_file() and ticks
    return r, flag


def test_timeout_lets_androidqf_clean_up_first(tmp_path, monkeypatch):
    r, flag = _hang(tmp_path, monkeypatch, "hang")
    assert not r.ok and r.reason == "timeout" and flag.is_file()


def test_timeout_kills_when_signal_is_ignored(tmp_path, monkeypatch):
    monkeypatch.setattr(aqf, "STOP_GRACE_S", 1.0)
    r, flag = _hang(tmp_path, monkeypatch, "stubborn")
    assert r.reason == "timeout" and not flag.exists() and r.duration_s < 20


def test_kill_tree_ends_grandchild(tmp_path):
    beat = tmp_path / "beat"
    child = ("import pathlib,time\nfor i in range(300):\n pathlib.Path(r'%s').write_text(str(i)); time.sleep(0.1)" % beat)
    parent = f"import subprocess,sys; subprocess.run([sys.executable, '-c', {child!r}])"
    p = subprocess.Popen([sys.executable, "-c", parent], **osplat.new_group())
    for _ in range(100):
        if beat.exists():
            break
        time.sleep(0.1)
    osplat.kill_tree(p)
    p.wait(10)
    time.sleep(0.5)
    last = beat.read_text()
    time.sleep(0.6)
    assert beat.read_text() == last


# ------------------------------------------------ zip 풀기

def _unpack(tmp_path, files):
    arc, dest = tmp_path / "arc", tmp_path / "dest"
    arc.mkdir()
    dest.mkdir()
    with zipfile.ZipFile(arc / "a.zip", "w") as z:
        for n in files:
            z.writestr(n, b"x")
    return aqf.unpack(arc, dest), dest


@pytest.mark.parametrize("bad", ["../evil.txt", "/abs.txt", "a/../../evil.txt", "a//b"])
def test_unpack_rejects_escape(tmp_path, bad):
    (problem, _), _ = _unpack(tmp_path, ["acquisition.json", bad])
    assert problem == "unsafe path in zip" and not (tmp_path / "evil.txt").exists()


def test_unpack_requires_one_zip_and_acquisition(tmp_path):
    assert aqf.unpack(tmp_path, tmp_path)[0] == "expected 1 zip, found 0"
    (problem, _), _ = _unpack(tmp_path, ["other.txt"])
    assert problem == "no acquisition.json in zip"


def test_unpack_corrupt_and_oversize(tmp_path, monkeypatch):
    (tmp_path / "x.zip").write_bytes(b"not a zip")
    assert aqf.unpack(tmp_path, tmp_path)[0].startswith("unreadable zip")
    monkeypatch.setattr(aqf, "MAX_UNPACK_BYTES", 1)
    (problem, _), _ = _unpack(tmp_path, ["acquisition.json", "b"])
    assert problem == "zip too large"


def test_unpack_windows_names_are_changed_and_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(osplat, "IS_WINDOWS", True)
    (problem, renamed), dest = _unpack(tmp_path, ["acquisition.json", "logs/a:b.txt", "logs/CON", "Case.txt", "case.txt"])
    assert problem is None and renamed == 3
    assert sorted(p.name for p in dest.rglob("*") if p.is_file()) == ["Case.txt", "_CON", "a_b.txt", "acquisition.json", "case.txt~1"]


# ------------------------------------------------ OS 계층

@pytest.mark.parametrize("v,ok", [("1.8.4-rc.1", True), ("v1.9.0", True), ("2.0.0", True), ("1.8.3", False),
                                  ("0.0.0-fake", False), (None, False)])
def test_supports_unattended(v, ok):
    assert aqf.supports_unattended(v) is ok


def test_adb_port_is_separate_only_on_windows(monkeypatch):
    monkeypatch.setenv("ANDROID_ADB_SERVER_PORT", "x")  # 먼저 등록해야 시험 뒤 원래 값으로 돌아간다
    monkeypatch.setenv("PYTHONUTF8", os.environ.get("PYTHONUTF8", "1"))

    def port(win, override=None):
        monkeypatch.setattr(osplat, "IS_WINDOWS", win)
        monkeypatch.delenv("ANDROID_ADB_SERVER_PORT", raising=False)
        monkeypatch.setenv("HACKNYANG_ADB_PORT", override or "")
        osplat.configure_environment()
        return os.environ.get("ANDROID_ADB_SERVER_PORT")
    assert port(False) is None and port(True) == "15037"
    assert port(True, "5037") == "5037" and port(True, "80") is None and port(False, "1;x") is None


def test_windows_mvt_env_from_uv_copy(tmp_path, monkeypatch):
    """uv는 ~/.local/bin에 사본을 둔다. 내용이 같은 도구 환경만 인정한다."""
    monkeypatch.setattr(osplat, "IS_WINDOWS", True)
    monkeypatch.setenv("UV_TOOL_DIR", str(tmp_path / "tools"))
    env = tmp_path / "tools" / "mvt"
    (env / "Lib" / "site-packages").mkdir(parents=True)
    (env / "Scripts").mkdir()
    (env / "Scripts" / "mvt-android.exe").write_bytes(b"same")
    (tmp_path / "bin").mkdir()
    exe = tmp_path / "bin" / "mvt-android.exe"
    exe.write_bytes(b"same")
    assert osplat.mvt_site_packages(exe) == (env, env / "Lib" / "site-packages")
    exe.write_bytes(b"other")
    assert osplat.mvt_site_packages(exe) is None
    assert enginelock.mvt_env(exe)["files_bad"] == ["site-packages 없음"]


def test_windows_lock_starts_unverified():
    """Windows 엔진은 아직 회귀 시험 전이다. Linux 검증 결과가 옮겨 붙으면 안 된다."""
    lock = enginelock.load_lock(Path(__file__).parents[1] / "engines.windows.lock")
    if lock["verified_at"]:
        pytest.skip("engines verify가 Windows lock을 갱신함")
    linux = enginelock.load_lock(Path(__file__).parents[1] / "engines.lock")["engines"]
    r = enginelock.check({k: dict(linux[k]) for k in enginelock.LOCKED}, lock)
    assert not r["verified"] and set(r["unverified"]) == set(enginelock.LOCKED)


def test_serve_starts_in_a_plain_process(tmp_path):
    """UTF-8 설정 없이 띄워도 파이프로 한국어를 내보내고 화면이 열린다(한국어 Windows는 cp949)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    p = subprocess.Popen([sys.executable, "-m", "hacknyang.scan", "serve", "--port", str(port), "--cases-root",
                          str(tmp_path / "cases")], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    try:
        line = p.stdout.readline().decode("utf-8")
        url = re.search(r"http://127\.0\.0\.1:\d+/\?token=\S+", line)
        assert "대시보드" in line and url, line
        for _ in range(100):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        assert "HackNyang" in opener.open(url.group(0), timeout=30).read().decode("utf-8")
    finally:
        p.kill()
        p.wait(10)


# ------------------------------------------------ 실제 Windows에서만 의미가 있는 것

@pytest.mark.skipif(not WINDOWS, reason="Windows ACL")
def test_case_folder_acl_is_private(tmp_path):
    _, case = C.new_case(tmp_path / "cases")
    C.write_private(case / "adb" / "x.txt", b"a\nb")
    assert (case / "adb" / "x.txt").read_bytes() == b"a\nb"
    for p in (case, case / "adb", case / "adb" / "x.txt"):
        script = f"(Get-Acl -LiteralPath '{p}').Access | ForEach-Object {{ $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }}"
        out = subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=60,
                             env={k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"})  # pwsh 7 모듈 경로가 섞이면 Get-Acl을 못 찾는다
        sids = set(out.stdout.split())
        me = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=30).stdout
        allowed = {"S-1-5-18", "S-1-5-32-544", "S-1-3-4", me.strip().rsplit(",", 1)[-1].strip('"')}
        assert sids and sids <= allowed, (str(p), sids, out.stderr)


@pytest.mark.skipif(not WINDOWS, reason="파이프를 물고 있는 손자 프로세스")
def test_run_returns_while_daemon_keeps_output_open(tmp_path):
    """adb 서버처럼 부모가 끝난 뒤에도 출력 핸들을 물고 있는 프로세스가 있어도 멈추지 않는다."""
    code = "import subprocess,sys; subprocess.Popen([sys.executable,'-c','import time;time.sleep(8)']); print('ok')"
    c = E.run([sys.executable, "-c", code], 30)
    assert c.ok and c.out.strip() == b"ok" and c.duration_s < 6
