"""설치판 실행기와 설치 묶음(Windows). 실제 설치·제거 시험은 GitHub Windows 실행기에서 scripts/check_installer.py가 한다."""
import importlib.util
import os
import re
import socket
import stat
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path

import pytest
from fakes import WINDOWS

from hacknyang import osplat

ROOT = Path(__file__).resolve().parents[1]
only_windows = pytest.mark.skipif(not WINDOWS, reason="Windows 설치판")


def script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# ------------------------------------------------ 실행기

@pytest.fixture
def data(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    root = tmp_path / "local" / "HackNyang" / "MFC"
    root.mkdir(parents=True)
    return root


@only_windows
def test_children_ignore_python_settings_of_other_software(monkeypatch):
    for k in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP"):
        monkeypatch.setenv(k, r"C:\other")
    monkeypatch.delenv("PYTHONNOUSERSITE", raising=False)
    monkeypatch.delenv("PYTHONSAFEPATH", raising=False)
    osplat.configure_environment()
    assert not {"PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP"} & set(os.environ)
    assert os.environ["PYTHONNOUSERSITE"] == "1" and os.environ["PYTHONSAFEPATH"] == "1"


@only_windows
def test_listens_on_this_pc_only_and_nobody_can_share_the_port():
    from hacknyang import winapp
    a = winapp.listen(0)
    try:
        host, port = a.getsockname()
        assert host == "127.0.0.1"
        with socket.socket() as thief:  # 같은 포트를 겹쳐 열어 접속을 가로채는 것을 막는다
            thief.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with pytest.raises(OSError):
                thief.bind(("127.0.0.1", port))
        b = winapp.listen(port)  # 이미 쓰는 포트면 빈 포트로
        assert b.getsockname()[0] == "127.0.0.1" and b.getsockname()[1] != port
        b.close()
    finally:
        a.close()


@only_windows
def test_only_one_copy_runs(monkeypatch):
    from hacknyang import winapp
    monkeypatch.setattr(winapp, "MUTEX", f"HackNyangMFC-test-{os.getpid()}")
    first = winapp.single()
    assert first and not winapp.single()
    winapp.release(first)
    again = winapp.single()
    assert again
    winapp.release(again)


@only_windows
def test_app_starts_and_shows_the_guide(data):
    p = subprocess.Popen([sys.executable, "-X", "utf8", "-m", "hacknyang.winapp", "--no-browser"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8")
    try:
        url = ""
        for line in p.stdout:
            if m := re.search(r"http://127\.0\.0\.1:\d+/\?token=\S+", line):
                url = m.group(0)
                break
        assert url
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        with opener.open(url, timeout=60) as r:
            assert r.status == 200 and "처음 시작" in r.read().decode()
    finally:
        p.kill()
        p.wait(20)


# ------------------------------------------------ 제거할 때 기록 지우기

@only_windows
def test_purge_needs_an_explicit_yes(data, capsys):
    from hacknyang import winapp
    (data / "cases").mkdir()
    assert winapp.main(["purge"]) == 2 and (data / "cases").is_dir()


@only_windows
def test_purge_removes_locked_and_long_records_but_nothing_outside(data, tmp_path):
    import _winapi

    from hacknyang import winapp
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep")
    deep = osplat.long_path(data / "cases" / ("a" * 120) / ("b" * 120))
    deep.mkdir(parents=True)
    f = deep / "locked.txt"
    f.write_text("x")
    os.chmod(f, stat.S_IREAD)
    (data / "links").mkdir()
    _winapi.CreateJunction(str(outside), str(data / "links" / "j"))
    other = data.parent / "OtherProduct"
    other.mkdir()
    assert winapp.main(["purge", "--yes"]) == 0
    assert not data.exists() and other.is_dir() and (outside / "keep.txt").read_text() == "keep"


@only_windows
def test_purge_refuses_a_redirected_data_folder(tmp_path, monkeypatch):
    """작업 폴더 자체가 다른 곳을 가리키는 연결이면 지우지 않는다."""
    import _winapi

    from hacknyang import winapp
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    target = tmp_path / "important"
    target.mkdir()
    (target / "keep.txt").write_text("keep")
    (tmp_path / "local" / "HackNyang").mkdir(parents=True)
    _winapi.CreateJunction(str(target), str(tmp_path / "local" / "HackNyang" / "MFC"))
    assert winapp.main(["purge", "--yes"]) == 1 and (target / "keep.txt").exists()


# ------------------------------------------------ 설치 묶음

def test_bundle_has_what_the_app_needs_and_nothing_private():
    files = set(script("build_windows").app_files())
    need = {"src/hacknyang/winapp.py", "src/hacknyang/templates/guide.html", "src/hacknyang/example_data/before/mvt/alerts.json",
            "rules/analysis.yaml", "engines.windows.lock", "engines.windows.sources.yaml", "engines.windows.mvt-requirements.txt",
            "LICENSE", "NOTICE", "BRAND.md"}
    assert need <= files, need - files
    bad = [f for f in files if f.startswith(("tests/", ".", "scripts/", "docs/phase")) or "local" in f.lower() or f == "CLAUDE.md"
           or f.endswith((".exe", ".zip")) or "adb.exe" in f]
    assert not bad, bad


def test_installer_script_is_per_user_and_matches_the_app():
    t = (ROOT / "installer" / "windows" / "mfc.iss").read_text("utf-8-sig")
    assert re.search(r"^PrivilegesRequired=lowest\s*$", t, re.M) and "PrivilegesRequiredOverridesAllowed" not in t
    mutex = re.search(r'^MUTEX = "(\w+)"', (ROOT / "src/hacknyang/winapp.py").read_text("utf-8"), re.M).group(1)
    assert re.search(rf"^AppMutex={mutex}\s*$", t, re.M)
    assert "MB_DEFBUTTON2" in t and "UninstallSilent" in t  # 기록은 묻고, 기본값은 '남기기'
    assert not re.search(r"androidqf|adb\.exe|platform-tools", t, re.I)  # 엔진은 넣지 않는다


def test_notices_cover_every_bundled_part():
    """함께 나눠 주는 부품의 라이선스 원문이 묶음에 들어간다."""
    have = {p.stem for p in (ROOT / "installer" / "windows" / "licenses").glob("*.txt")}
    assert {"openssl-3", "libffi", "sqlite", "bzip2", "liblzma", "expat", "mpdecimal", "zlib"} <= have


# ------------------------------------------------ 느린 엔진 확인이 화면을 막지 않는다

def test_slow_check_runs_behind_the_page():
    """MVT 파일 2천여 개의 해시 확인은 이 PC에서 약 20초. 그동안 빈 화면을 보여 주지 않는다."""
    import threading
    from hacknyang.console import Cached
    go, calls = threading.Event(), []

    def slow():
        calls.append(1)
        go.wait(10)
        return "done"
    c = Cached(slow)
    assert c.soon(0.05) is None and c.soon(0.05) is None
    go.set()
    assert c.get() == "done" and c.soon() == "done" and len(calls) == 1  # 두 번 돌리지 않는다


def test_failed_check_is_not_hidden_as_waiting():
    from hacknyang.console import Cached

    def broken():
        raise RuntimeError("no lock file")
    c = Cached(broken)
    with pytest.raises(RuntimeError):
        c.soon(1)
        c.soon(1)


@only_windows
@pytest.mark.parametrize("url", ["/", "/guide", "/engines", "/trust"])
def test_pages_say_checking_and_reload(url, tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from hacknyang import console, web, winsetup
    monkeypatch.setattr(console.Cached, "soon", lambda self, wait=0: None)
    monkeypatch.setattr(web, "device_status", lambda connect, props=False: {"ok": False, "text": "없음", "devices": [], "target": None})
    monkeypatch.setattr(winsetup, "other_adb", lambda: None)
    c = TestClient(web.create_app(tmp_path, 8765, "tok"), base_url="http://127.0.0.1:8765", cookies={"hn_session": "tok"})
    r = c.get(url)
    assert r.status_code == 200 and "확인하는 중" in r.text and 'http-equiv="refresh"' in r.text
    assert "미검증 버전" not in r.text and "준비되지 않은" not in r.text  # 모르는 것을 단정하지 않는다


def test_old_result_is_not_shown_as_current(monkeypatch):
    """확인한 지 오래된 값을 지금 값처럼 보여 주지 않는다(화면은 '확인하는 중')."""
    from hacknyang import console
    gate, n = threading.Event(), []

    def fn():
        n.append(1)
        if len(n) > 1:
            gate.wait(10)
        return f"v{len(n)}"
    c = console.Cached(fn, ttl=600)
    assert c.get() == "v1" and c.soon(0.05) == "v1"
    c.at -= 601
    assert c.soon(0.05) is None
    gate.set()
    c.worker.join(10)
    assert c.soon(0.05) == "v2"


@only_windows
def test_purge_says_so_when_records_live_elsewhere(data, tmp_path, capsys):
    """기록 폴더를 다른 드라이브로 옮겨 연결해 둔 PC: 연결만 지워지고 기록은 남는다. '모두 지움'이라고 하지 않는다."""
    import _winapi

    from hacknyang import winapp
    moved = tmp_path / "moved"
    moved.mkdir()
    (moved / "record.txt").write_text("x")
    _winapi.CreateJunction(str(moved), str(data / "cases"))
    assert winapp.main(["purge", "--yes"]) == 3
    assert (moved / "record.txt").is_file() and not data.exists() and "남아" in capsys.readouterr().out


@only_windows
def test_purge_keeps_a_redirected_parent_folder(tmp_path, monkeypatch):
    """HackNyang 폴더 자체가 연결이면 다른 제품이 쓰는 길일 수 있어 연결을 지우지 않는다."""
    import _winapi

    from hacknyang import winapp
    local, real = tmp_path / "local", tmp_path / "real"
    (real / "MFC").mkdir(parents=True)
    local.mkdir()
    _winapi.CreateJunction(str(real), str(local / "HackNyang"))
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    assert winapp.main(["purge", "--yes"]) == 0
    assert not (real / "MFC").exists() and (local / "HackNyang").is_junction()


def test_update_cleans_python_before_the_file_it_checks():
    """Inno는 [InstallDelete]의 Check를 줄마다 따로 본다. src를 먼저 지우면 IsOurFolder가 거짓이 되어 python이 남는다."""
    s = (ROOT / "installer/windows/mfc.iss").read_text("utf-8-sig")
    assert s.index(r'Name: "{app}\python"; Check') < s.index(r'Name: "{app}\src"; Check')


@only_windows
@pytest.mark.parametrize("out", ["src", ".git", ".", "dist"])
def test_build_folder_cannot_be_a_source_folder(out, monkeypatch):
    """--out 폴더는 통째로 지우고 다시 만든다. dist 아래가 아니면 시작하지 않는다."""
    b = script("build_windows")
    monkeypatch.setattr(b, "build", lambda o: pytest.fail("지우기 시작함"))
    monkeypatch.setattr(sys, "argv", ["build_windows.py", "--out", out])
    with pytest.raises(SystemExit):
        b.main()


@only_windows
def test_installer_check_only_runs_on_a_throwaway_pc(tmp_path, monkeypatch):
    """다른 HackNyang 제품을 쓰는 PC에서 그 자료를 지울 수 있는 시험이라 GitHub 실행기에서만 돈다."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    c = script("check_installer")
    monkeypatch.setattr(c, "install", lambda s: pytest.fail("설치를 시작함"))
    monkeypatch.setattr(sys, "argv", ["check_installer.py", "HackNyang-MFC-Setup-0-x64.exe"])
    with pytest.raises(SystemExit):
        c.main()
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    (tmp_path / "HackNyang" / "Other").mkdir(parents=True)
    with pytest.raises(SystemExit):
        c.main()
    assert "rmtree" not in (ROOT / "scripts/check_installer.py").read_text("utf-8")
