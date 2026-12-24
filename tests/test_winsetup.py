"""엔진 준비 안내(Windows). 외부 명령은 부르지 않고 상태 판단과 화면 문구를 본다."""
import re
from pathlib import Path

import pytest
import yaml
from fakes import WINDOWS
from fastapi.testclient import TestClient

from hacknyang import console, enginelock, osplat, web, winsetup

REPO = Path(__file__).parents[1]
SRC = yaml.safe_load((REPO / "engines.windows.sources.yaml").read_text("utf-8"))
GOOD = {"adb": {"version": SRC["adb"]["version"], "sha256": SRC["adb"]["sha256"]},
        "androidqf": {"version": "1.8.4", "sha256": "a" * 64},
        "mvt": {"version": SRC["mvt"]["version"], "sha256": "b" * 64, "files_bad": [], "packages": {"mvt": {}}}}
NONE = {"adb": {"version": None, "sha256": None}, "androidqf": {"version": None, "sha256": None},
        "mvt": {"version": None, "sha256": None, "files_bad": ["site-packages 없음"], "packages": {}}}
EMPTY_LOCK = {"verified_at": "", "engines": {k: {"version": None, "sha256": None} for k in enginelock.LOCKED}}


def states(inst, lock=EMPTY_LOCK):
    r = winsetup.readiness(inst, lock)
    return r, {e["key"]: e["state"] for e in r["engines"]}


def test_nothing_installed_says_what_to_get_and_where():
    r, st = states(NONE)
    assert not r["ready"] and set(st.values()) == {"missing"}
    by = {e["key"]: e for e in r["engines"]}
    assert by["adb"]["url"].startswith("https://dl.google.com/") and SRC["adb"]["zip_sha256"] in str(by["adb"]["steps"])
    assert by["androidqf"]["url"].startswith("https://github.com/mvt-project/androidqf")
    assert "--require-hashes" in str(by["mvt"]["steps"])
    for e in by.values():
        assert str(Path.home()) not in str(e)
        if WINDOWS:
            assert e["where"].startswith("%LOCALAPPDATA%\\HackNyang\\MFC\\tools\\")


def test_official_file_is_not_called_verified():
    """공식 파일과 같아도 회귀 시험 전이면 '검증됨'이 아니다."""
    r, st = states(GOOD)
    assert r["ready"] and st == {"adb": "official", "androidqf": "unverified", "mvt": "official"}
    assert not any("검증됨" in e["label"] for e in r["engines"])


def test_verified_only_from_lock():
    lock = {"verified_at": "2027-01-01", "engines": {k: {"version": GOOD[k]["version"], "sha256": GOOD[k]["sha256"]}
                                                     for k in enginelock.LOCKED}}
    assert set(states(GOOD, lock)[1].values()) == {"verified"}


@pytest.mark.parametrize("key,change,state", [
    ("androidqf", {"version": "1.8.3"}, "too_old"),
    ("adb", {"sha256": "0" * 64}, "changed"),
    ("adb", {"version": "36.0.0-1", "sha256": "0" * 64}, "unverified"),
    ("mvt", {"files_bad": ["rich"]}, "changed"),
    ("adb", {"version": None}, "broken"),
])
def test_problem_states(key, change, state):
    inst = {**GOOD, key: {**GOOD[key], **change}}
    r, st = states(inst)
    assert st[key] == state
    assert r["ready"] is (state == "unverified")  # 다른 버전은 쓸 수 있지만 미검증, 나머지는 준비 안 됨


# ------------------------------------------------ 다른 프로그램의 adb

NETSTAT = """
활성 연결

  프로토콜  로컬 주소              외부 주소              상태            PID
  TCP    127.0.0.1:5037         0.0.0.0:0              LISTENING       4321
  TCP    127.0.0.1:15037        0.0.0.0:0              LISTENING       99
  TCP    127.0.0.1:50370        0.0.0.0:0              LISTENING       98
  TCP    127.0.0.1:60000        127.0.0.1:5037         ESTABLISHED     77
"""


def test_other_adb_is_found_without_talking_to_it(monkeypatch):
    calls = []

    def run(args, timeout, cwd=None):
        calls.append(args)
        out = NETSTAT if "netstat" in args[0].lower() else '"adb.exe","4321","Console","1","9,000 K"\n'
        return winsetup.engines.Cmd(args, 0, out.encode("utf-8"), "", 0.1)
    monkeypatch.setattr(winsetup.engines, "run", run)
    assert winsetup.other_adb() == "adb.exe"
    assert all("adb" not in Path(a[0]).name.lower() for a in calls)  # 다른 adb를 실행하거나 끄지 않는다


def test_no_other_adb(monkeypatch):
    monkeypatch.setattr(winsetup.engines, "run",
                        lambda a, t, cwd=None: winsetup.engines.Cmd(a, 0, NETSTAT.replace(":5037 ", ":5038 ").encode(), "", 0.1))
    assert winsetup.other_adb() is None


def test_device_message_mentions_other_adb_only_on_windows_without_a_phone(monkeypatch, tmp_path):
    exe = tmp_path / "adb.exe"
    exe.write_bytes(b"")
    exe.chmod(0o755)
    monkeypatch.setenv("HACKNYANG_ADB", str(exe))
    monkeypatch.setattr(winsetup, "other_adb", lambda: "adb.exe")
    found = []
    monkeypatch.setattr(console, "adb_devices_long", lambda e: (winsetup.engines.Cmd([], 0, b"", "", 0), list(found)))
    monkeypatch.setattr(osplat, "IS_WINDOWS", True)
    assert "다른 프로그램" in console.devices(None)["hint"]
    monkeypatch.setattr(osplat, "IS_WINDOWS", False)
    assert "hint" not in console.devices(None)
    monkeypatch.setattr(osplat, "IS_WINDOWS", True)
    found.append({"serial": "SYNTHETIC1", "state": "device", "transport": "USB"})
    assert "hint" not in console.devices(None)


def test_missing_adb_points_to_engine_page(monkeypatch, tmp_path):
    monkeypatch.setenv("HACKNYANG_ADB", str(tmp_path / "adb.exe"))
    monkeypatch.setattr(osplat, "IS_WINDOWS", True)
    d = console.devices(None)
    assert d["ok"] is False and "ADB가 없습니다" in d["text"] and "엔진" in d["hint"]


# ------------------------------------------------ 화면

def _client(monkeypatch, tmp_path, inst, windows=True):
    monkeypatch.setattr(osplat, "IS_WINDOWS", windows)
    monkeypatch.setattr(enginelock, "installed", lambda paths=None: inst)
    monkeypatch.setattr(enginelock, "load_lock", lambda path=None: EMPTY_LOCK)
    monkeypatch.setattr(winsetup, "other_adb", lambda: "adb.exe")
    c = TestClient(web.create_app(tmp_path, 8765, "tok"), base_url="http://127.0.0.1:8765", cookies={"hn_session": "tok"})
    return c


def test_engine_page_shows_readiness_on_windows(monkeypatch, tmp_path):
    t = _client(monkeypatch, tmp_path, NONE).get("/engines").text
    assert "엔진 준비" in t and "platform-tools_r37.0.3-win.zip" in t and "다른 프로그램의 adb" in t
    assert "None" not in t and str(Path.home()) not in t


def test_engine_page_unchanged_on_linux(monkeypatch, tmp_path):
    t = _client(monkeypatch, tmp_path, NONE, windows=False).get("/engines").text
    assert "엔진 준비" not in t and "다른 프로그램의 adb" not in t


def test_recheck_button_needs_csrf_and_reads_again(monkeypatch, tmp_path):
    c = _client(monkeypatch, tmp_path, NONE)
    page = c.get("/engines").text
    token = re.search(r'name="csrf" value="([0-9a-f]{64})"', page).group(1)
    monkeypatch.setattr(enginelock, "installed", lambda paths=None: GOOD)
    h = {"origin": "http://127.0.0.1:8765", "content-type": "application/x-www-form-urlencoded"}
    assert c.post("/engines/refresh", content="", headers=h).status_code == 403
    r = c.post("/engines/refresh", content=f"csrf={token}", headers=h, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/engines"
    assert "검사할 준비가 되었습니다" in c.get("/engines").text


# ------------------------------------------------ 실행 파일을 엉뚱한 곳에서 찾지 않기

@pytest.mark.skipif(not WINDOWS, reason="Windows의 실행 파일 검색 순서")
def test_mvt_is_never_taken_from_the_current_folder(monkeypatch, tmp_path):
    """Windows는 PATH보다 현재 폴더를 먼저 본다. 내려받기 폴더에 놓인 가짜 mvt-android가 실행되면 안 된다."""
    (tmp_path / "mvt-android.bat").write_text("@echo planted\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    assert osplat.which_mvt().parent != Path(".") and "mvt-android.bat" not in str(osplat.which_mvt()).lower()


def test_mvt_in_our_tools_folder_comes_first(monkeypatch, tmp_path):
    monkeypatch.setattr(osplat, "IS_WINDOWS", True)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    exe = tmp_path / "HackNyang" / "MFC" / "tools" / "mvt" / "Scripts" / "mvt-android.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"")
    assert osplat.which_mvt() == exe


def test_requirements_match_linux_versions():
    """같은 MVT라도 의존성 버전이 다르면 결과를 비교할 수 없다."""
    text = (REPO / "engines.windows.mvt-requirements.txt").read_text("utf-8")
    rows = dict(re.findall(r"^([a-z0-9-]+)==(\S+) --hash=sha256:[0-9a-f]{64}$", text, re.M))
    linux = {k: v["version"] for k, v in enginelock.load_lock(REPO / "engines.lock")["engines"]["mvt"]["packages"].items()
             if k != "_interpreter"}
    assert len(rows) == sum(not ln.startswith("#") for ln in text.splitlines())
    assert {k: v for k, v in rows.items() if k != "colorama"} == linux and rows["mvt"] == SRC["mvt"]["version"]
