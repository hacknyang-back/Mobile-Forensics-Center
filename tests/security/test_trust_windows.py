"""Windows판 Trust Center: 할 수 있는 검사만 하고, 못 하는 것은 '지원하지 않음'으로 보여 준다(통과로 세지 않는다)."""
import json
from pathlib import Path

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


@only_windows
def test_page_does_not_count_unsupported_as_passed(tdir, monkeypatch):
    fakes = {c: (lambda cx: trust.result("v1", True, "괜찮음")) for c in trust.CHECK_IDS if c not in UNSUPPORTED}
    monkeypatch.setattr(trust, "RUNNERS", {**trust.RUNNERS, **fakes})
    trust.cmd_verify(None, None)
    monkeypatch.setattr(console, "engine_status", lambda: {"verified": False, "unverified": ["adb"], "verified_at": "", "evidence": "",
                                                          "rows": [], "setup": {"ready": False, "engines": [], "checked_at": ""}})
    monkeypatch.setattr(enginelock, "IOC_DIR", tdir / "none")
    monkeypatch.setattr(winsetup, "other_adb", lambda: None)
    c = TestClient(web.create_app(tdir / "cases", 8765, "tok"), base_url="http://127.0.0.1:8765", cookies={"hn_session": "tok"})
    t = c.get("/trust").text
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
    for rc, status in ((0, "PASS"), (2, "FAIL"), (124, "BLOCKED"), (127, "BLOCKED")):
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
    assert {c["id"] for c in t["checks"] if c["status"] == "N/A"} == UNSUPPORTED
    assert all(c["result"] for c in t["checks"]) and json.dumps(t, ensure_ascii=False, default=str)
