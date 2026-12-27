"""화면이 실제보다 좋게 말하지 않는다(v0.2.4). 합성 자료와 가짜 엔진만."""
import json
import re
import shutil

import pytest
from fakes import WINDOWS, fake_exe
from fastapi.testclient import TestClient

from hacknyang import scan, web
from hacknyang import case as C
from hacknyang.analyze import analyze, write
from hacknyang.compare import compare, unknown
from hacknyang.models import Normalized
from test_analyze import OK_STAGES, by_id, make_case

PORT, TOKEN = 8765, "t0k3n-synthetic"
BASE = f"http://127.0.0.1:{PORT}"
IOC = {"updated": "2026-12-09T00:00:00+00:00", "age_days": 1, "stale": False, "indicators": 5, "unique": 5}


@pytest.fixture
def fakes(monkeypatch, tmp_path):
    for name, var in (("adb", "ADB"), ("androidqf", "ANDROIDQF"), ("mvt", "MVT")):
        monkeypatch.setenv(f"HACKNYANG_{var}", fake_exe(name))
    monkeypatch.setenv("FAKE_AQF_SCENARIO", "normal")
    monkeypatch.setenv("FAKE_MVT_SCENARIO", "none")
    monkeypatch.setattr(scan.enginelock, "ioc_info", lambda: dict(IOC))
    return tmp_path


def run_scan(tmp, capsys):
    capsys.readouterr()
    code = scan.main(["scan", "--consent", "--cases-root", str(tmp / "cases")])
    case = next((tmp / "cases").iterdir())
    return code, case, capsys.readouterr().out.splitlines()


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "device_status", lambda connect, props=False: {"ok": True, "text": "기기 1대", "devices": [], "target": None})
    monkeypatch.setattr(web.console, "engine_status", lambda: {"rows": [], "verified": True, "unverified": [], "verified_at": "2026-12-09",
                                                               "evidence": "synthetic"})
    monkeypatch.setattr(web.console.enginelock, "IOC_DIR", tmp_path / "no-iocs" / "indicators")
    (tmp_path / "cases").mkdir()
    c = TestClient(web.create_app(tmp_path / "cases", PORT, TOKEN), base_url=BASE)
    c.get(f"/?token={TOKEN}")
    return c


def summary(**kw):
    stages = {**OK_STAGES, "engines": {"status": "ok", "versions": {"mvt": "x"}}, **kw.pop("stages", {})}
    return {"case_id": "20261209-000000-abcdef", "mode": "device", "overall": "completed", "stages": stages, **kw}


# ------------------------------------------------ 1. 앱이 300개를 넘을 때

THREE = "".join(f"package:com.example.app{i}  installer=com.android.vending\n" for i in range(3))
CAPPED = {"status": "partial", "failed": [], "third_party_packages": 3, "package_dumps": 1, "package_dumps_capped": True}


def test_apps_over_the_limit_are_reported_not_skipped_silently(tmp_path):
    n = analyze(make_case(tmp_path, {"packages_third_party.txt": THREE}, dumps={"com.example.app0": "  x\n"},
                          summary=summary(overall="partial", stages={"adb": CAPPED})))
    f = by_id(n)["PERM-LIMIT"]
    assert f.status == "검사 실패" and "2개" in f.title
    assert {e.value for e in f.evidence} == {"com.example.app1", "com.example.app2"}
    assert n.verdict.level == "orange" and "위협이 없다고 말할 수 없습니다" in n.verdict.sentence
    mine = next(a for a in n.verdict.actions if "PERM-LIMIT" in a.findings)
    assert "다시 검사" not in mine.text  # 다시 검사해도 똑같이 앞의 앱만 본다
    assert "STAGE-adb" not in by_id(n)


def test_all_apps_read_has_no_limit_finding(tmp_path):
    n = analyze(make_case(tmp_path, {"packages_third_party.txt": THREE}, dumps={f"com.example.app{i}": "  x\n" for i in range(3)}))
    assert "PERM-LIMIT" not in by_id(n)


def test_scan_over_the_limit_is_partial_and_says_so(fakes, monkeypatch, capsys):
    monkeypatch.setattr(scan, "MAX_PACKAGE_DUMPS", 0)
    code, case, lines = run_scan(fakes, capsys)
    s = json.loads((case / "summary.json").read_text("utf-8"))
    assert code == 1 and s["overall"] == "partial" and s["stages"]["adb"]["package_dumps_capped"] is True
    assert web.step_states(lines, False)["[ADB"] == "fail"
    assert "PERM-LIMIT" in by_id(web.load_normalized(case))
    assert unknown(case) == set()  # 앱 목록 조회는 성공했으므로 비교는 그대로 된다


# ------------------------------------------------ 2. 진행 화면

def test_step_keys_match_the_page():
    page = (web.STATIC.parent / "templates" / "progress.html").read_text("utf-8")
    assert re.findall(r'data-key="([^"]+)"', page) == list(web.STEP_KEYS)


def test_completed_scan_marks_every_step_done(fakes, capsys):
    code, _, lines = run_scan(fakes, capsys)
    got = web.step_states(lines, False)
    got.pop("[엔진]")  # 가짜 엔진이라 '미검증 버전' 경고가 맞다
    assert code == 0 and set(got.values()) == {"done"}, (got, lines)


def test_steps_that_never_ran_are_not_done(fakes, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_ADB_DEVICES", "R5CTSECRET01:unauthorized")
    _, _, lines = run_scan(fakes, capsys)
    s = web.step_states(lines, False)
    assert s["[기기]"] == "fail" and s["[HackNyang"] == "done"
    assert [s[k] for k in ("[ADB", "[AndroidQF", "[무결성]", "[MVT")] == ["notrun"] * 4


def test_partial_adb_step_is_not_done(fakes, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_ADB_FAIL", "ps")
    _, _, lines = run_scan(fakes, capsys)
    assert web.step_states(lines, False)["[ADB"] == "fail"


@pytest.mark.parametrize("scenario", ["fail", "corrupt"])
def test_failed_mvt_step_is_not_done(fakes, monkeypatch, capsys, scenario):
    monkeypatch.setenv("FAKE_MVT_SCENARIO", scenario)
    _, _, lines = run_scan(fakes, capsys)
    assert web.step_states(lines, False)["[MVT"] == "fail"


def test_missing_acquisition_is_not_done(fakes, monkeypatch, capsys):
    monkeypatch.setattr(C, "find_acquisition", lambda p: None)
    _, _, lines = run_scan(fakes, capsys)
    s = web.step_states(lines, False)
    assert s["[무결성]"] == "fail" and s["[MVT"] == "notrun"


def test_leftover_check_failure_is_shown(fakes, monkeypatch, capsys):
    real = scan.stage_adb
    monkeypatch.setattr(scan, "stage_adb", lambda r, adb, suffix="": {**real(r, adb, suffix), **({"status": "failed"} if suffix else {})})
    _, _, lines = run_scan(fakes, capsys)
    assert web.step_states(lines, False)["[AndroidQF"] == "fail"


def test_step_states_of_lines():
    start = ["HackNyang MFC — 케이스 20261209-000000-abcdef", "[엔진] 확인 {}", "[기기] 연결 확인"]
    assert set(web.step_states([], False).values()) == {""}
    s = web.step_states(start, True)
    assert (s["[엔진]"], s["[기기]"], s["[ADB"]) == ("done", "now", "")
    s = web.step_states(start, False)  # 끝맺는 줄 없이 멈춤(강제 종료)
    assert (s["[기기]"], s["[ADB"]) == ("fail", "notrun")
    s = web.step_states([*start, "[ADB — Google 공식 Android 도구] 시스템 검사 중", "[저장] 파일을 쓰지 못했습니다(ENOSPC).",
                         "[HackNyang — 자체 분석] 결과 통합 중", "결과: failed — {}"], False)
    assert (s["[ADB"], s["[MVT"], s["[HackNyang"]) == ("fail", "notrun", "done")
    ok = web.step_states([*start, '[MVT] ok — 경고 {"total": 2} / 원본 재확인 일치', "[HackNyang] 특이사항 없음 3, 검사 실패 2",
                          "결과: completed — {}"], False)
    assert ok["[MVT"] == "done" and ok["[HackNyang"] == "done"  # 낱말만 보고 실패라고 하지 않는다
    bad = web.step_states([*start, "[무결성] warning — 파일 3개, hashes.csv 일치 2 / 불일치 1", "[MVT] warning — 경고 {}",
                           "[HackNyang] 분석 실패(ValueError)", "결과: partial — {}"], False)
    assert [bad[k] for k in ("[무결성]", "[MVT", "[HackNyang")] == ["fail"] * 3
    assert web.step_states(["[엔진] 확인 {}", "[IOC] 경고: 지표 갱신 후 99일 경과", "[기기] 연결 확인"], True)["[엔진]"] == "fail"


def test_status_keeps_early_steps_of_a_long_scan(client, monkeypatch):
    seen = []
    monkeypatch.setattr(web.ScanJob, "start", lambda self, args: seen.append(self) or True)
    token = re.search(r'name="csrf" value="([0-9a-f]{64})"', client.get("/new").text).group(1)
    client.post("/scan", data={"csrf": token, "consent": "yes"}, headers={"origin": BASE})
    seen[0].lines += ["[엔진] 누락: androidqf"] + [f"[AndroidQF] 수집 중 — {i}분 00초 경과" for i in range(60)]
    seen[0].proc = object()  # 돌고 있는 검사
    s = client.get("/api/status").json()
    assert len(s["lines"]) == 40 and s["steps"]["[엔진]"] == "fail" and s["steps"]["[AndroidQF"] == "now"


# ------------------------------------------------ 3. 개요의 '최근 판정'

def analyzed_case(tmp_path):
    c = make_case(tmp_path / "cases")
    write(c, analyze(c))
    return c


NOTICE = "가장 최근 검사"


def test_overview_says_when_the_verdict_is_not_the_latest_scan(client, tmp_path):
    analyzed_case(tmp_path)
    assert NOTICE not in client.get("/").text
    newer = tmp_path / "cases" / "20261210-000000-abcdef"
    newer.mkdir()
    t = client.get("/").text
    assert NOTICE in t and "결과가 없습니다" in t and t.index(NOTICE) < t.index("요약 판정")


# ------------------------------------------------ 4. 보고서의 수집 방식

def profile(tmp_path, version, status="ok", mode="device"):
    st = {"engines": {"status": "ok", "versions": {"mvt": "x", "androidqf": version}}, "androidqf": {"status": status}}
    if status is None:
        del st["androidqf"]
    s = summary(mode=mode, stages=st)
    if status is None:
        s["stages"].pop("androidqf")
        s["stages"]["device"] = {"status": "failed", "reason": "no single authorized device"}
    t = web.render_report(analyze(make_case(tmp_path, summary=s)))
    return re.search(r"AndroidQF 수집 프로필</th><td>(.*?)</td>", t, re.S).group(1)


def test_report_says_how_it_was_collected(tmp_path):
    assert "1.8.3 대화형 질문에 자동 응답" in profile(tmp_path / "a", "1.8.3")
    new = profile(tmp_path / "b", "1.8.4", "warning")
    assert "질문 없는 실행" in new and "1.8.4" in new and "자동 응답" not in new


@pytest.mark.parametrize(("version", "status", "mode"), [("1.8.4", "ok", "example"), ("1.8.3", "ok", "dry-run"),
                                                         ("1.8.3", None, "device")])
def test_report_does_not_claim_a_collection_that_never_ran(tmp_path, version, status, mode):
    t = profile(tmp_path, version, status, mode)
    assert "실행하지 않음" in t and "자동 응답" not in t


def test_report_says_when_collection_failed(tmp_path):
    assert "끝내지 못함" in profile(tmp_path, "1.8.4", "failed")


def test_report_does_not_guess_an_unknown_version(tmp_path):
    t = profile(tmp_path, None)
    assert "1.8.3" not in t and "자동 응답" not in t


# ------------------------------------------------ 5. 예전 버전이 저장한 결과

def old_result(tmp_path, adb_stage, apps="", dumps=None):
    """v0.2.2처럼 실패를 모르고 만든 결과: 성공한 검사로 분석해 저장한 뒤 실제 기록으로 되돌린다."""
    case = make_case(tmp_path / "cases", {"packages_third_party.txt": apps, "adb_enabled.txt": "0\n"}, dumps=dumps)
    n = analyze(case)
    n.findings = [f for f in n.findings if f.id != "PERM-LIMIT"]
    write(case, n)
    s = summary(overall="partial")
    s["stages"].pop("adb") if adb_stage is None else s["stages"].update(adb=adb_stage)
    (case / "summary.json").write_text(json.dumps(s), "utf-8")
    return case


@pytest.mark.parametrize("stage", [{"status": "partial", "failed": ["packages_third_party"]}, None])
def test_old_result_does_not_say_zero_apps(client, tmp_path, stage):
    case = old_result(tmp_path, stage)
    raw = Normalized.model_validate_json((case / "report" / "normalized.json").read_bytes())
    assert by_id(raw)["APP-LIST"].title == "사용자 설치 앱 0개"  # 저장된 파일은 예전 글 그대로
    for path in (f"/cases/{case.name}", f"/cases/{case.name}/report"):
        t = client.get(path).text
        assert "사용자 설치 앱 0개" not in t and "앱이 없다는 뜻이 아닙니다" in t, path
    n = web.load_normalized(case)
    real = [f for f in n.findings if not f.test_ioc]
    assert n.counts == {k: sum(f.status == k for f in real) for k in n.counts}
    assert n.verdict.level == "orange" and ["FAIL-앱 목록" in a.findings for a in n.verdict.actions].count(True) == 1


def test_old_result_with_too_many_apps(tmp_path):
    case = old_result(tmp_path, {**CAPPED, "status": "ok"}, THREE, {"com.example.app0": "  x\n"})
    assert "PERM-LIMIT" in by_id(web.load_normalized(case))


def test_correct_results_are_left_alone(tmp_path):
    for i, stage in enumerate(({"status": "ok"}, {"status": "partial", "failed": ["processes"]})):
        case = old_result(tmp_path / str(i), stage)  # 앱이 정말 0개
        raw = Normalized.model_validate_json((case / "report" / "normalized.json").read_bytes())
        assert web.load_normalized(case) == raw


def test_comparing_a_capped_scan_still_works(tmp_path):
    def one(name):
        c = make_case(tmp_path / name, {"packages_third_party.txt": THREE}, dumps={"com.example.app0": "  x\n"},
                      summary=summary(overall="partial", stages={"adb": CAPPED}))
        write(c, analyze(c))
        return c
    r = compare(one("a"), one("b"))
    assert r["unknown"] == [] and r["all_agree"]


def test_step_classes_are_not_used_elsewhere():
    """'skip'은 '본문으로 건너뛰기' 링크의 모양이라, 단계에 쓰면 그 단계가 화면 밖으로 사라진다."""
    css = (web.STATIC / "app.css").read_text("utf-8")
    for name in ("done", "now", "fail", "notrun"):
        assert f"li.{name}" in css and not re.search(rf"(?:^|[\s,}}])\.{name}\b", css, re.M), name


# ------------------------------------------------ 고친 뒤 다시 본 검토에서 나온 것

def test_one_broken_case_does_not_hide_the_others(client, tmp_path, monkeypatch):
    good = analyzed_case(tmp_path)
    bad = good.parent / "20261211-000000-abcdef"
    shutil.copytree(good, bad)
    (bad / "summary.json").write_text("[" * 200_000, "utf-8")
    for path in ("/", "/cases", "/reports", f"/cases/{bad.name}"):
        assert client.get(path).status_code == 200, path

    def locked(self, rel):
        raise PermissionError(13, "locked")
    monkeypatch.setattr(web.analyze.Ctx, "text", locked)
    monkeypatch.setattr(web.analyze.Ctx, "json", locked)
    assert good.name in client.get("/cases").text


def test_reanalyzed_broken_scan_is_still_the_latest(client, tmp_path):
    old = analyzed_case(tmp_path)
    newer = tmp_path / "cases" / "20261210-000000-abcdef"  # summary.json을 쓰기 전에 멈춘 검사
    for d in ("adb", "report"):
        (newer / d).mkdir(parents=True)
    write(newer, analyze(newer))
    t = client.get("/").text
    assert f'href="/cases/{newer.name}"><span class="t-k">' in t and "2회" in t, old.name


def test_report_admits_when_it_cannot_know(tmp_path):
    s = summary(stages={"storage": {"status": "failed", "reason": "ENOSPC"}})  # 수집 뒤 저장하다 멈추면 수집 기록이 없다
    s["stages"].pop("androidqf")
    assert "알 수 없음" in web.how_collected(analyze(make_case(tmp_path, summary=s)))


def test_failed_collection_does_not_describe_a_method(tmp_path):
    """시작도 못 한 경우(엔진 없음, Windows의 1.8.3)와 하다가 멈춘 경우를 결과만 보고 나눌 수 없다."""
    t = profile(tmp_path, "1.8.3", "failed")
    assert "자동 응답" not in t and "백업 없음" not in t


def test_odd_engine_version_does_not_break_the_report(tmp_path):
    assert "버전을 확인하지 못함" in profile(tmp_path, 5)


def test_limit_does_not_push_out_the_failed_stage(tmp_path):
    s = summary(overall="failed", stages={"adb": CAPPED, "mvt": {"status": "failed", "reason": "timeout"}})
    n = analyze(make_case(tmp_path, {
        "packages_third_party.txt": THREE + "package:com.example.side  installer=null\n", "development_settings_enabled.txt": "1\n",
        "accessibility_services.txt": "com.example.app1/com.example.app1.Svc\n"},
        dumps={"com.example.app0": "  android.permission.CAMERA: granted=true\n"}, summary=s))
    assert any("STAGE-mvt" in a.findings for a in n.verdict.actions)


def test_only_the_limit_does_not_ask_for_a_rescan(tmp_path):
    n = analyze(make_case(tmp_path, {"packages_third_party.txt": THREE, "adb_enabled.txt": "0\n"}, dumps={"com.example.app0": "  x\n"},
                          summary=summary(overall="partial", stages={"adb": CAPPED})))
    assert "위협이 없다고 말할 수 없습니다" in n.verdict.sentence and "다시 검사" not in n.verdict.sentence


def test_capped_scan_without_index_still_says_partial(tmp_path):
    n = analyze(make_case(tmp_path, {"packages_third_party.txt": THREE}, summary=summary(overall="partial", stages={"adb": CAPPED})))
    assert by_id(n)["STAGE-adb"].status == "검사 실패"


def test_repeated_package_lines_are_read_once():
    assert scan.engines.third_party_packages(b"package:com.example.a\npackage:com.example.a\npackage:com.example.b\n") == [
        "com.example.a", "com.example.b"]


def test_old_capped_result_is_not_called_complete(tmp_path):
    n = web.load_normalized(old_result(tmp_path, {**CAPPED, "status": "ok"}, THREE, {"com.example.app0": "  x\n"}))
    assert n.overall == "partial" and n.stages["adb"] == "partial"


def test_deleted_raw_files_do_not_erase_a_real_app_list(tmp_path):
    case = analyzed_case(tmp_path)
    (case / "summary.json").unlink()
    (case / "adb" / "packages_third_party.txt").unlink()
    assert by_id(web.load_normalized(case))["APP-LIST"].title == "사용자 설치 앱 2개"


def test_killed_scan_is_not_called_finished(client, monkeypatch):
    """Windows의 강제 종료와 예상하지 못한 오류도 종료 코드가 1이라 '일부 실패로 끝남'과 같다."""
    seen = []
    monkeypatch.setattr(web.ScanJob, "start", lambda self, args: seen.append(self) or True)
    token = re.search(r'name="csrf" value="([0-9a-f]{64})"', client.get("/new").text).group(1)
    client.post("/scan", data={"csrf": token, "consent": "yes"}, headers={"origin": BASE})
    seen[0].lines, seen[0].exit = ["[엔진] 확인 {}", "[기기] 연결 확인"], 1
    assert client.get("/api/status").json()["exit"] == 2
    seen[0].lines.append("결과: partial — {}")
    assert client.get("/api/status").json()["exit"] == 1


def test_file_left_on_the_phone_is_reported(fakes, monkeypatch, capsys):
    real = scan.stage_adb

    def left(r, adb, suffix=""):
        out = real(r, adb, suffix)
        if suffix:
            p = r.case / "adb" / f"tmp_listing{suffix}.txt"
            p.write_text(p.read_text("utf-8") + "\n-rwxr-xr-x 1 shell shell 9 2026-12-09 00:00 collector_synthetic\n", "utf-8")
        return out
    monkeypatch.setattr(scan, "stage_adb", left)
    code, case, lines = run_scan(fakes, capsys)
    assert code == 1 and web.step_states(lines, False)["[AndroidQF"] == "fail"
    assert "STAGE-collector_residue" in by_id(web.load_normalized(case))
    assert "collector_synthetic" not in "\n".join(lines) + (case / "summary.json").read_text("utf-8")  # 기기의 파일 이름은 내보내지 않는다


def test_file_that_was_already_there_is_not_blamed_on_the_scan(fakes, monkeypatch, capsys):
    real = scan.stage_adb

    def both(r, adb, suffix=""):
        out = real(r, adb, suffix)
        p = r.case / "adb" / f"tmp_listing{suffix}.txt"
        p.write_text(p.read_text("utf-8") + "\n-rw-r--r-- 1 shell shell 9 2026-12-01 00:00 mine.txt\n", "utf-8")
        return out
    monkeypatch.setattr(scan, "stage_adb", both)
    code, _, _ = run_scan(fakes, capsys)
    assert code == 0


def test_mvt_without_indicators_is_not_done(fakes, monkeypatch, capsys):
    monkeypatch.setattr(scan.enginelock, "ioc_info", lambda: {**IOC, "indicators": 0})
    _, _, lines = run_scan(fakes, capsys)
    assert web.step_states(lines, False)["[MVT"] == "fail"
