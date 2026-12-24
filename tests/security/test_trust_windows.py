"""Windows판 Trust Center: 할 수 있는 검사만 하고, 못 하는 것은 '지원하지 않음'으로 보여 준다(통과로 세지 않는다)."""
import json
from pathlib import Path, PureWindowsPath

import pytest
from fakes import WINDOWS
from fastapi.testclient import TestClient

from hacknyang import console, enginelock, trust, web, winsetup

only_windows = pytest.mark.skipif(not WINDOWS, reason="Windows판")
ROOT = Path(__file__).resolve().parents[2]
UNSUPPORTED = {"dast", "network", "behavior"}


@pytest.fixture
def tdir(tmp_path, monkeypatch):
    (tmp_path / "evidence").mkdir()
    monkeypatch.setattr(trust, "EVIDENCE_DIR", tmp_path / "evidence")
    monkeypatch.setattr(trust, "TRUST_PATH", tmp_path / "trust.yaml")
    monkeypatch.setattr(trust, "RAW_ROOT", tmp_path / "raw")
    return tmp_path


def test_windows_paths_and_ids_are_masked():
    s = r'C:\Users\kim\x "C:\\Users\\kim\\y" C:/Users/kim/z owner S-1-5-21-111-222-333-1001'
    out = trust.Masker()(s)
    assert "kim" not in out and "S-1-5-21" not in out and trust.leaks(out) == []
    assert set(trust.leaks(s)) >= {"홈 경로", "계정 SID"}


@only_windows
def test_windows_has_its_own_record_separate_from_linux():
    assert trust.TRUST_PATH.name == "trust.windows.yaml" and trust.EVIDENCE_DIR == ROOT / "docs" / "security" / "windows"
    assert "Defender" in next(c["tool"] for c in trust.CHECKS if c["id"] == "malware")


@only_windows
def test_verify_marks_what_windows_cannot_do(tdir, monkeypatch):
    fakes = {c: (lambda cx: trust.result("v1", True, "괜찮음")) for c in trust.CHECK_IDS if c not in UNSUPPORTED}
    monkeypatch.setattr(trust, "RUNNERS", {**trust.RUNNERS, **fakes})
    assert trust.cmd_verify(None, None) == 0  # 지원하지 않는 검사는 실패가 아니다
    t = trust.load()
    by = {c["id"]: c for c in t["checks"]}
    assert {i for i, c in by.items() if c["status"] == "N/A"} == UNSUPPORTED
    for i in UNSUPPORTED:
        assert by[i]["ok"] is False and by[i]["result"] and by[i]["evidence"] == []
    assert not any("AVD" in x for x in t["limits"])


def _trust_page(tdir, monkeypatch) -> str:
    monkeypatch.setattr(console, "engine_status", lambda: {"verified": False, "unverified": ["adb"], "verified_at": "", "evidence": "",
                                                          "rows": [], "setup": {"ready": False, "engines": [], "checked_at": ""}})
    monkeypatch.setattr(enginelock, "IOC_DIR", tdir / "none")
    monkeypatch.setattr(winsetup, "other_adb", lambda: None)
    c = TestClient(web.create_app(tdir / "cases", 8765, "tok"), base_url="http://127.0.0.1:8765", cookies={"hn_session": "tok"})
    return c.get("/trust").text


@only_windows
def test_page_does_not_count_unsupported_as_passed(tdir, monkeypatch):
    fakes = {c: (lambda cx: trust.result("v1", True, "괜찮음")) for c in trust.CHECK_IDS if c not in UNSUPPORTED}
    monkeypatch.setattr(trust, "RUNNERS", {**trust.RUNNERS, **fakes})
    trust.cmd_verify(None, None)
    t = _trust_page(tdir, monkeypatch)
    assert "7/7 통과" in t and "지원하지 않음 3" in t and t.count(">지원하지 않음</span>") >= 3
    assert "측정(AVD)" not in t and "ClamAV" not in t


def test_sddl_reader_finds_other_people():
    own = "S-1-5-21-1-2-3-1001"
    ok = f"O:{own}G:{own}D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FA;;;{own})"
    assert trust.other_readers(ok) == []
    assert trust.other_readers(ok + "(A;OICI;0x1200a9;;;BU)(A;;FR;;;WD)") == ["BU", "WD"]
    assert trust.other_readers("O:BAG:BAD:NO_ACCESS_CONTROL") == ["모두(권한 목록 없음)"]


@only_windows
def test_access_check_sees_a_shared_folder(tmp_path):
    import subprocess
    d = tmp_path / "case"
    d.mkdir(mode=0o700)
    (d / "f.txt").write_text("x")
    assert trust.folder_readers(d) == {}
    subprocess.run(["icacls", str(d / "f.txt"), "/grant", "*S-1-1-0:R"], check=True, capture_output=True, timeout=30)  # Everyone
    assert trust.folder_readers(d) == {"WD": 1}


@only_windows
def test_defender_result_is_not_read_as_clean_when_it_could_not_run(tdir, monkeypatch):
    f = tdir / "adb.exe"
    f.write_bytes(b"x")
    monkeypatch.setattr(trust, "_engine_targets", lambda: ({"ADB": f}, ["AndroidQF", "MVT"]))
    monkeypatch.setattr(trust, "_defender", lambda: {"on": False})
    assert trust.RUNNERS["malware"](trust.Ctx(tdir, None, None))["status"] == "BLOCKED"
    monkeypatch.setattr(trust, "_defender", lambda: {"on": True, "exe": "x", "engine": "4", "signatures": "1", "updated": "2026-12-24"})
    for rc, status in ((0, "PARTIAL"), (2, "FAIL"), (124, "BLOCKED"), (127, "BLOCKED")):
        monkeypatch.setattr(trust, "run", lambda args, timeout, rc=rc, **kw: __import__("subprocess").CompletedProcess(args, rc, "", ""))
        r = trust.RUNNERS["malware"](trust.Ctx(tdir, None, None))
        assert r["status"] == status and "AndroidQF" in r["result"], rc  # 없는 엔진은 검사하지 않았다고 적는다


@only_windows
def test_integrity_check_proves_it_catches_a_change(tdir):
    """합성 수집물을 고정한 뒤 한 글자를 바꾸면 불일치로 잡아야 통과. MVT가 없으면 '확인 못 함'."""
    from hacknyang import case as casemod
    acq, manifest = tdir / "acquisition", tdir / "acquisition.sha256"
    acq.mkdir()
    (acq / "a.txt").write_text("one")
    casemod.write_manifest(acq, manifest)
    assert trust.tamper_is_caught(acq, manifest) is True
    assert (acq / "a.txt").read_text() == "one" and casemod.verify_manifest(acq, manifest) == []  # 원본은 건드리지 않는다


@only_windows
def test_repo_record_exists_and_every_result_is_explained():
    t = trust.load()
    assert [c["id"] for c in t["checks"]] == trust.CHECK_IDS and all(c["status"] != "NOT RUN" for c in t["checks"])
    assert {c["id"] for c in t["checks"] if c["status"] == "N/A"} == UNSUPPORTED
    assert all(c["result"] for c in t["checks"]) and json.dumps(t, ensure_ascii=False, default=str)


@only_windows
@pytest.mark.parametrize("text", [r"C:\\Users\\Hong Gildong\\hn", "C:/Users/Hong Gildong/hn", r"c:\users\hong gildong\hn", r"by HONG GILDONG on x"])
def test_account_names_with_a_space_are_fully_masked(text, monkeypatch):
    monkeypatch.setattr(trust.Path, "home", lambda: PureWindowsPath(r"C:\Users\Hong Gildong"))
    monkeypatch.setattr(trust.getpass, "getuser", lambda: "Hong Gildong")
    assert trust.leaks(text)
    out = trust.Masker()(text)
    assert "gildong" not in out.lower() and "hong" not in out.lower() and trust.leaks(out) == []


@only_windows
def test_checks_that_never_ran_are_shown(tdir, monkeypatch):
    """--only로 일부만 돌리면 나머지는 '미실행'으로 남는다. 시험을 안 돌렸는데 '실패 0' 초록으로 보이지 않는다."""
    monkeypatch.setattr(trust, "RUNNERS", {**trust.RUNNERS, "sast": lambda cx: trust.result("v1", True, "괜찮음")})
    assert trust.cmd_verify(None, None, ["sast"]) == 1
    t = trust.load()
    by = {c["id"]: c for c in t["checks"]}
    assert list(by) == trust.CHECK_IDS and by["input"]["status"] == "NOT RUN" and not by["input"]["ok"]
    assert t["tests"] == {"passed": None, "failed": None}
    page = _trust_page(tdir, monkeypatch)
    assert "None" not in page and "미실행" in page and "실패 0" not in page and "1/7 통과" in page


@only_windows
def test_malware_check_is_not_a_pass_when_an_engine_is_missing(tmp_path, tdir, monkeypatch):
    adb = tmp_path / "pt"
    adb.mkdir()
    (adb / "adb.exe").write_bytes(b"x")
    d = {"on": True, "exe": "x", "engine": "1", "signatures": "2", "updated": "2026-12-25"}
    monkeypatch.setattr(trust, "_defender", lambda: d)
    monkeypatch.setattr(trust, "run", lambda a, t, **k: trust.subprocess.CompletedProcess(a, 0, "", ""))
    monkeypatch.setattr(trust, "_engine_targets", lambda: ({"ADB": adb}, ["AndroidQF"]))
    r = trust.w_malware(trust.Ctx(tmp_path, None, None))
    assert r["status"] == "PARTIAL" and not r["ok"] and "AndroidQF" in r["result"]
    monkeypatch.setattr(trust, "_engine_targets", lambda: ({"ADB": adb}, []))
    assert trust.w_malware(trust.Ctx(tmp_path, None, None))["status"] == "PASS"


@only_windows
def test_ipv6_listener_is_noticed():
    net = "  TCP    127.0.0.1:8765   0.0.0.0:0   LISTENING   1\n  TCP    [::]:8765   [::]:0   LISTENING   2\n  UDP    0.0.0.0:8765   *:*   3\n"
    assert trust.listeners(net, 8765) == ["TCP 127.0.0.1:8765 0.0.0.0:0 LISTENING", "TCP [::]:8765 [::]:0 LISTENING"]


@only_windows
def test_powershell_does_not_inherit_modules_of_another_version(monkeypatch):
    """PowerShell 7에서 켜면 7의 모듈 경로를 물려받아 Get-Acl이 실행되지 않는다(GitHub의 Windows에서 실패)."""
    seen = {}

    def run(args, timeout, **kw):
        seen.update(kw["env"])
        return trust.subprocess.CompletedProcess(args, 0, "", "")
    monkeypatch.setenv("PSModulePath", r"C:\Program Files\PowerShell\7\Modules")
    monkeypatch.setattr(trust, "run", run)
    trust._powershell("x")
    assert seen and "PSMODULEPATH" not in {k.upper() for k in seen}
