"""01 문서 13장 규칙 테스트 + hacknyang scan 흐름(가짜 엔진). 모두 VERIFIED (synthetic) — 실제 엔진·기기 성공 근거 아님."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from fakes import WINDOWS, assert_private, fake_exe

from hacknyang import case as C
from hacknyang import engines as E
from hacknyang.scan import main

FIX = Path(__file__).parent / "fixtures"
SRC = Path(__file__).parents[1] / "src"
SERIAL = "R5CTSECRET01"


# ------------------------------------------------ 13.1 외부 명령

def test_no_shell_true_or_os_system_in_src():
    bad = re.compile(r"shell\s*=\s*True|os\.system|os\.popen")
    hits = [f"{p}:{i}" for p in SRC.rglob("*.py") for i, ln in enumerate(p.read_text().splitlines(), 1)
            if bad.search(ln)]
    assert hits == []


def test_run_requires_arg_list():
    with pytest.raises(TypeError):
        E.run("adb devices", 5)


def test_run_timeout_marks_failure():  # TC-SEC-04
    c = E.run([sys.executable, "-c", "import time; time.sleep(10)"], timeout=1)
    assert c.timed_out and not c.ok and c.rc is None


def test_run_missing_binary_is_failure():  # TC-SEC-05
    c = E.run(["/nonexistent/adb", "devices"], 5)
    assert not c.ok and c.err == "FileNotFoundError"


@pytest.mark.parametrize("bad", ["com.a;id", "com.a$(id)", "com.a`id`", "com.a && reboot", "-x", "a", "com..a", ""])
def test_package_injection_rejected_before_exec(bad, tmp_path):  # TC-SEC-01
    log = tmp_path / "adb.log"
    adb = E.Adb(Path("/nonexistent/adb"), "abc")
    with pytest.raises(ValueError):
        adb.package_dump(bad)
    assert not log.exists()


@pytest.mark.parametrize("bad", ["-s x", "abc def", "", "a;b", "a" * 65])
def test_serial_injection_rejected(bad):  # TC-SEC-02
    with pytest.raises(ValueError):
        E.Adb(Path("/x"), bad)


def test_adb_allowlist_only():
    with pytest.raises(ValueError):
        E.Adb(Path("/x"), "abc").query("reboot")


def test_allowlist_has_no_state_changing_commands():
    forbidden = {"install", "uninstall", "put", "delete", "reboot", "rm", "clear", "disable", "enable",
                 "grant", "revoke", "push", "root", "remount", "am", "svc"}
    for args in E.ADB_QUERIES.values():
        assert not forbidden & set(args), args


def test_third_party_parser_drops_invalid_names():  # TC-SEC-03
    out = b"package:com.ok.app  installer=x\npackage:com.evil;reboot  installer=null\npackage:\n"
    assert E.third_party_packages(out) == ["com.ok.app"]


def test_mask_serial():  # TC-SEC-22
    assert SERIAL not in E.mask(f"adb -s {SERIAL} shell", [SERIAL])


# ------------------------------------------------ 13.2 파일과 경로

@pytest.mark.parametrize("bad", ["../../x", "20261209-000000-abcdef/../..", "/etc", "x", "20261209-000000-ABCDEF"])
def test_case_id_traversal_rejected(tmp_path, bad):  # TC-SEC-17
    with pytest.raises(ValueError):
        C.resolve_case(tmp_path, bad)


def test_safe_join_blocks_escape(tmp_path):
    with pytest.raises(ValueError):
        C.safe_join(tmp_path, "..", "evil")


def test_new_case_private(tmp_path):
    cid, case = C.new_case(tmp_path / "cases")
    assert C.CASE_ID_RE.fullmatch(cid)
    for p in (case, *(case / d for d in C.SUBDIRS)):
        assert_private(p, 0o700)


def test_manifest_detects_tamper(tmp_path):  # TC-SEC-19
    acq = tmp_path / "acq"
    acq.mkdir()
    (acq / "a.txt").write_text("x")
    m = tmp_path / "m.sha256"
    assert C.write_manifest(acq, m) == 1
    assert C.verify_manifest(acq, m) == []
    (acq / "a.txt").chmod(0o600)
    (acq / "a.txt").write_text("tampered")
    assert C.verify_manifest(acq, m) == ["./a.txt"]


def test_hashes_csv_on_fixture_ignores_command_log():  # ISSUE-09
    r = C.check_hashes_csv(FIX / "dryrun-synthetic" / "acquisition")
    assert r["present"] and r["mismatch"] == 0 and r["unparsed_rows"] == 0 and r["match"] == 10  # 기록된 파일 12개에서 command.log와 자기 자신을 뺀 모두


def test_find_acquisition_ignores_inner_zip(tmp_path):  # ISSUE-06
    (tmp_path / "bugreport.zip").write_bytes(b"PK")
    assert C.find_acquisition(tmp_path) is None
    (tmp_path / "acquisition.json").write_text("{}")
    assert C.find_acquisition(tmp_path) == tmp_path


# ------------------------------------------------ 13.3 파싱 (MVT 결과)

def _mvt_dir(tmp_path, info=True, alerts=None):
    d = tmp_path / "mvt"
    d.mkdir()
    if info:
        (d / "info.json").write_text("{}")
    if alerts is not None:
        (d / "alerts.json").write_text(alerts)
    return d


def test_mvt_no_alerts_file_with_info_is_zero(tmp_path):
    assert E.mvt_alerts(_mvt_dir(tmp_path))["total"] == 0


def test_mvt_incomplete_is_unknown_not_zero(tmp_path):  # TC-SEC-10
    assert E.mvt_alerts(_mvt_dir(tmp_path, info=False)) is None


@pytest.mark.parametrize("raw", ["{bad", "{}", '"x"', ""])
def test_mvt_corrupt_alerts_is_unknown(tmp_path, raw):  # TC-SEC-10
    assert E.mvt_alerts(_mvt_dir(tmp_path, alerts=raw)) is None


# ------------------------------------------------ hacknyang scan (가짜 엔진)

@pytest.fixture
def fakes(monkeypatch, tmp_path):
    monkeypatch.setenv("HACKNYANG_ADB", fake_exe("adb"))
    monkeypatch.setenv("HACKNYANG_ANDROIDQF", fake_exe("androidqf"))
    monkeypatch.setenv("HACKNYANG_MVT", fake_exe("mvt"))
    monkeypatch.setenv("FAKE_ADB_LOG", str(tmp_path / "adb.log"))
    monkeypatch.setenv("FAKE_AQF_SCENARIO", "normal")
    monkeypatch.setenv("FAKE_MVT_SCENARIO", "none")
    return tmp_path


def _scan(tmp_path, *extra):
    root = tmp_path / "cases"
    code = main(["scan", "--consent", "--quiet", "--cases-root", str(root), *extra])
    case = next(root.iterdir())
    return code, case, json.loads((case / "summary.json").read_text())


def test_scan_full_flow_completed(fakes, capsys):
    code, case, s = _scan(fakes)
    assert code == 0 and s["overall"] == "completed", s["stages"]
    st = s["stages"]
    assert st["adb"]["third_party_packages"] == 1 and st["adb"]["package_dumps"] == 1
    if not WINDOWS:  # 질문 응답은 1.8.3(POSIX)만. 1.8.4는 플래그로 답한다
        assert st["androidqf"]["answered"] == {"Backup": "No backup", "Download": "Do not download any"}
    assert st["integrity"]["status"] == "ok" and st["integrity_after_mvt"]["status"] == "ok"
    assert st["collector_residue"]["entries"] == 0
    # 비식별: summary·명령 기록·터미널에 시리얼·패키지명 원문 없음(TC-SEC-22, 7.5)
    for text in ((case / "summary.json").read_text(), (case / "commands.jsonl").read_text(),
                 capsys.readouterr().out):
        assert SERIAL not in text
        assert "com.example.benign" not in text
    # 기기 이름을 파일명으로 쓰지 않음(13.2)
    assert sorted(p.name for p in (case / "adb" / "packages").iterdir()) == ["0000.txt", "index.tsv"]


def test_scan_sequence_kill_server_before_androidqf(fakes):
    _scan(fakes)
    calls = [json.loads(ln) for ln in (fakes / "adb.log").read_text().splitlines()]
    kills = [i for i, c in enumerate(calls) if c == ["kill-server"]]
    last_query_before = max(i for i, c in enumerate(calls) if "dumpsys" in c)
    assert kills and kills[0] > last_query_before  # ADB 조회 → kill-server → AndroidQF (병렬 없음)


def test_scan_engine_failure_is_failed(fakes, monkeypatch):  # TC-SEC-05, Phase 2 종료 기준
    monkeypatch.setenv("FAKE_MVT_SCENARIO", "fail")
    code, _, s = _scan(fakes)
    assert code == 2 and s["overall"] == "failed" and s["stages"]["mvt"]["status"] == "failed"


def test_scan_mvt_corrupt_is_failed(fakes, monkeypatch):
    monkeypatch.setenv("FAKE_MVT_SCENARIO", "corrupt")
    code, _, s = _scan(fakes)
    assert code == 2 and s["stages"]["mvt"]["status"] == "failed"


def test_scan_mvt_timeout_is_failed(fakes, monkeypatch):  # TC-SEC-04
    monkeypatch.setenv("FAKE_MVT_SCENARIO", "hang")
    code, _, s = _scan(fakes, "--mvt-timeout", "2")
    assert code == 2 and s["stages"]["mvt"]["reason"] == "timeout"


def test_scan_androidqf_failure_stops_before_mvt(fakes, monkeypatch):
    monkeypatch.setenv("FAKE_AQF_SCENARIO", "remove")
    code, _, s = _scan(fakes)
    assert code == 2 and s["stages"]["androidqf"]["status"] == "failed"
    assert "mvt" not in s["stages"]


def test_scan_alerts_counted(fakes, monkeypatch):
    monkeypatch.setenv("FAKE_MVT_SCENARIO", "alerts")
    _, _, s = _scan(fakes)
    assert s["stages"]["mvt"]["alerts"] == {"total": 2, "by_level": {"HIGH": 1, "CRITICAL": 1}, "ioc_matches": 1}


def test_scan_no_device_is_failed(fakes, monkeypatch):  # TC-SEC-24 일부
    monkeypatch.setenv("FAKE_ADB_DEVICES", f"{SERIAL}:unauthorized")
    code, _, s = _scan(fakes)
    assert code == 2 and s["stages"]["device"]["status"] == "failed"


def test_scan_multiple_devices_requires_serial(fakes, monkeypatch):
    monkeypatch.setenv("FAKE_ADB_DEVICES", f"{SERIAL}:device,OTHER0002:device")
    code, _, s = _scan(fakes)
    assert code == 2 and s["stages"]["device"]["reason"] == "no single authorized device"


def test_scan_adb_partial_failure_is_partial(fakes, monkeypatch):
    monkeypatch.setenv("FAKE_ADB_FAIL", "ps")
    code, _, s = _scan(fakes)
    assert code == 1 and s["overall"] == "partial" and "processes" in s["stages"]["adb"]["failed"]


def test_cli_rejects_bad_target():
    with pytest.raises(SystemExit):
        main(["scan", "--serial", "a;reboot", "--consent"])


def test_dry_run_requires_fixture():
    with pytest.raises(SystemExit):
        main(["scan", "--dry-run"])
