"""검사하지 못한 것을 "문제 없음"으로 말하지 않는다. 판정은 Linux와 Windows가 같은 코드를 쓴다."""
import json
from pathlib import Path

import pytest
from fakes import WINDOWS, fake_exe
from test_analyze import OK_STAGES, by_id, make_case

import hacknyang
from hacknyang import osplat, trust
from hacknyang.analyze import analyze
from hacknyang.scan import main

FIXTURE = Path(__file__).parent / "fixtures" / "dryrun-synthetic"


@pytest.fixture(params=[False, True], ids=["linux", "windows"], autouse=True)
def system(request, monkeypatch):
    monkeypatch.setattr(osplat, "IS_WINDOWS", request.param)


def _scan(tmp_path, monkeypatch, scenario):
    if osplat.IS_WINDOWS and not WINDOWS:
        pytest.skip("Windows 방식의 실행은 Linux에서 할 수 없다")
    monkeypatch.setenv("HACKNYANG_MVT", fake_exe("mvt"))
    monkeypatch.setenv("FAKE_MVT_SCENARIO", scenario)
    root = tmp_path / "cases"
    code = main(["scan", "--dry-run", "--fixture", str(FIXTURE), "--quiet", "--cases-root", str(root)])
    case = next(root.iterdir())
    return code, json.loads((case / "summary.json").read_text("utf-8")), json.loads((case / "report" / "normalized.json").read_text("utf-8"))


def test_mvt_module_error_is_not_reported_as_complete(tmp_path, monkeypatch):
    """MVT는 모듈이 실패해도 종료 코드 0과 info.json을 남긴다. '경고 0건'으로 읽으면 안 된다."""
    code, s, n = _scan(tmp_path, monkeypatch, "module-error")
    assert s["stages"]["mvt"]["status"] == "warning" and s["stages"]["mvt"]["failed"] == ["aqf_packages"]
    assert code == 1 and s["overall"] == "partial"
    ids = {f["id"]: f for f in n["findings"]}
    assert "aqf_packages" in ids["STAGE-mvt"]["detail"] and ids["STAGE-mvt"]["status"] == "검사 실패"
    assert "IOC-NONE" not in ids and n["verdict"]["level"] != "green"
    assert "발견되지 않았" not in n["verdict"]["sentence"] and "검사하지 못한" in n["verdict"]["sentence"]


def test_mvt_without_its_log_is_not_ok(tmp_path, monkeypatch):
    code, s, _ = _scan(tmp_path, monkeypatch, "no-log")
    assert s["stages"]["mvt"]["status"] == "warning" and code == 1


def test_no_indicators_is_not_no_match(tmp_path):
    """침해 지표가 0개면 '일치한 항목 없음'은 아무 뜻이 없다. 대조하지 못했다고 말한다."""
    s = {"case_id": "c", "mode": "device", "overall": "completed",
         "stages": {**OK_STAGES, "engines": {"status": "ok", "ioc": {"indicators": 0, "files": 0}}}}
    n = analyze(make_case(tmp_path, summary=s))
    f = by_id(n)
    assert "IOC-NONE" not in f and f["IOC-EMPTY"].status == "검사 실패" and "발견되지 않았" not in n.verdict.sentence
    assert n.verdict.level == "orange"


def test_failed_stage_does_not_say_nothing_was_found(tmp_path):
    s = {"case_id": "c", "mode": "device", "overall": "partial",
         "stages": {**OK_STAGES, "mvt": {"status": "failed", "reason": "timeout"}}}
    v = analyze(make_case(tmp_path, summary=s)).verdict
    assert v.level != "green" and "발견되지 않았" not in v.sentence and "검사하지 못한" in v.sentence


def test_trust_record_does_not_count_tests_that_did_not_run(tmp_path):
    """돌리지 않은 시험은 '실패 0'이 아니다."""
    out = tmp_path / "trust.yaml"
    trust.write([], out)
    assert trust.yaml.safe_load(out.read_text("utf-8"))["tests"] == {"passed": None, "failed": None}


def test_verdict_code_does_not_depend_on_the_system():
    """v0.2.0에서는 고친 판정이 Windows에서만 켜져 Linux판에 거짓 안심이 남았다. 다시 갈라지지 않게 막는다."""
    src = Path(hacknyang.__file__).parent
    assert "IS_WINDOWS" not in (src / "analyze.py").read_text("utf-8")


def test_indicators_are_counted_where_mvt_reads_them(tmp_path, monkeypatch):
    """MVT가 읽는 폴더와 다른 폴더를 세면, MVT가 빈 목록으로 검사해도 '일치한 항목 없음'이라고 말하게 된다."""
    monkeypatch.setenv("MVT_DATA_FOLDER", str(tmp_path / "moved"))
    assert osplat.mvt_indicators_dir() == tmp_path / "moved" / "indicators"
    if not osplat.IS_WINDOWS:  # MVT가 쓰는 appdirs는 Linux에서 XDG_DATA_HOME을 따른다
        monkeypatch.delenv("MVT_DATA_FOLDER")
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        assert osplat.mvt_indicators_dir() == tmp_path / "xdg" / "mvt" / "indicators"
        monkeypatch.delenv("XDG_DATA_HOME")
        assert osplat.mvt_indicators_dir() == Path.home() / ".local" / "share" / "mvt" / "indicators"
