"""v0.3.0을 만들며 실제로 깨졌던 경우를 가장 짧게 줄인 것. 무작위로 찾은 것은 씨앗이 아니라 까닭으로 남긴다."""
import json
import time

import pytest
from test_analyze import OK_STAGES, analyze, by_id, make_case

from hacknyang import engines, models, scan, web
from hacknyang.analyze import write
from hacknyang.compare import compare

QUIET = {"accessibility_services.txt": "null\n", "device_policy.txt": "Enabled Device Admins:\n", "adb_enabled.txt": "0\n"}


def summary(**stages) -> dict:
    st = {**OK_STAGES, **stages}
    return {"case_id": "c", "mode": "device", "overall": "completed", "stages": {k: v for k, v in st.items() if v is not None}}


@pytest.mark.parametrize("stage", ["integrity", "collector_residue", "device"])
@pytest.mark.parametrize("record", [None, {"status": "skipped"}, {"status": "언젠가"}, {}])
def test_stage_without_a_good_record_is_said(tmp_path, stage, record):
    """단계의 기록이 없거나 모르는 말이면 아무 말도 없이 초록이 나왔다."""
    n = analyze(make_case(tmp_path, summary=summary(**{stage: record})))
    said = [(f.id, f.status) for f in n.findings if f.id.startswith("STAGE-")]
    assert said == [(f"STAGE-{stage}" if record == {"status": "언젠가"} else "STAGE-not-done", "검사 실패")] and n.verdict.level != "green"


@pytest.mark.parametrize("reply,ids,change", [("\n", [], {"added": [], "removed": ["com.example.screenreader"]}),  # 마지막 서비스를 껐다
                                              ("null\n", [], {"added": [], "removed": ["com.example.screenreader"]}),
                                              ("", ["FAIL-접근성 서비스"], {"error": "확인하지 못함"})])  # 답이 오지 않았다
def test_empty_line_is_none_but_no_byte_is_no_answer(tmp_path, reply, ids, change):
    """결과 화면은 '확인하지 못함', 비교 화면은 '제거'라고 서로 다르게 말했다."""
    a, b = make_case(tmp_path / "a", summary=summary()), make_case(tmp_path / "b", adb={"accessibility_services.txt": reply}, summary=summary())
    for c in (a, b):
        write(c, analyze(c))
    assert [f.id for f in analyze(b).findings if "접근성" in f.id] == ids
    assert compare(a, b)["accessibility"]["raw"] == change


def test_scan_that_stopped_before_the_first_step(tmp_path):
    """첫 단계도 못 하고 꺼지면 진행 화면의 모든 단계가 '아직'으로 남아 있었다."""
    assert set(web.step_states(["HackNyang MFC — 케이스 x"], False).values()) == {"notrun"}
    assert set(web.step_states([], False).values()) == {""}


def test_odd_letters_in_a_module_name_do_not_reach_the_page(tmp_path):
    n = analyze(make_case(tmp_path, alerts=[{"level": "HIGH", "module": "a\u202eb", "message": "x"}]))
    assert not models._ODD.search(n.model_dump_json()) and not models._ODD.search(web.render_report(n))


def test_terminal_line_stays_one_line(tmp_path, capsys):
    r = scan.Run("x", tmp_path, [], False)
    r.say("a\u2028b\x1b]0;x\x07\n결과: completed")
    assert capsys.readouterr().out == "a\ufffdb\ufffd]0;x\ufffd 결과: completed\n"


def test_blank_lines_do_not_stall_the_reply_check():
    """빈 줄 300만 개짜리 답 하나에 검사가 멈춘 것처럼 보였다."""
    t = time.monotonic()
    assert engines.reply_problem("device_policy", "\n" * 1_000_000)
    assert time.monotonic() - t < 5


def test_patch_date_is_not_a_phone_number():
    assert models.redact("2026-12-07") == "2026-12-07" and models.redact("010-1234-5678") == "<number>"


@pytest.mark.parametrize("nl", ["\n", "\r\n", "\r\r\n"])
def test_old_android_permissions_with_any_newline(tmp_path, nl):
    """Android 5의 권한 목록은 모양이 다르고, 줄 바꿈이 두 번 바뀌어 온 자료에서는 빈 줄이 끼어 있다."""
    body = "Package [com.example.screenreader] (1):\n    grantedPermissions:\n      android.permission.READ_SMS\n      android.permission.CAMERA\n    User 0: x\n"
    case = make_case(tmp_path, dumps={"com.example.screenreader": "x"})
    (case / "adb" / "packages" / "0000.txt").write_bytes(("Package [com.example.screenreader]\n" + body).replace("\n", nl).encode())
    n = analyze(case)
    assert by_id(n)["PERM-runtime-com.example.screenreader"].evidence[0].value == "android.permission.CAMERA, android.permission.READ_SMS"


def test_broken_alert_means_the_match_was_not_finished(tmp_path):
    """MVT 경고 하나를 읽지 못했는데 '알려진 IOC와 일치한 항목 없음'이라고 했다."""
    ids = set(by_id(analyze(make_case(tmp_path, alerts=json.dumps([1])))))
    assert "FAIL-MVT 경고 #0" in ids and "IOC-NONE" not in ids


@pytest.mark.parametrize("ioc,said", [({"indicators": 1200, "stale": True, "age_days": 31}, ["IOC-OLD"]), ({"indicators": 1200, "stale": True, "age_days": None}, ["IOC-OLD"]),
                                      ({"indicators": 0, "stale": True}, ["IOC-EMPTY"]), ({"indicators": 1200, "stale": False, "age_days": 30}, [])])
def test_old_or_missing_indicators_alone_are_not_green(tmp_path, ioc, said):
    """안전장치를 빼 보는 시험에서 찾았다: 낡은 지표를 알리는 코드를 빼도 아무 시험도 알아채지 못했다."""
    n = analyze(make_case(tmp_path, summary=summary(engines={"status": "ok", "ioc": ioc}), adb=QUIET))
    assert [f.id for f in n.findings if f.status == "검사 실패"] == said and n.verdict.level == ("orange" if said else "green")


@pytest.mark.parametrize("patch", ["", "언젠가\n", "2026-12-20\n"])
def test_old_patch_told_only_by_mvt_is_not_buried(tmp_path, patch):
    """v0.2.4에서 진짜 MVT의 경고 가운데 사라진 여섯 건이 모두 이것이었다: 조회가 실패한 항목에 경고를 근거로만 붙였다."""
    say = "This phone has not received security updates for more than six months (last update: 2025-01-01)"
    n = analyze(make_case(tmp_path, adb={"prop_ro.build.version.security_patch.txt": patch}, alerts=[{"level": "MEDIUM", "module": "aqf_get_prop", "message": say},
                                                                                                    {"level": "MEDIUM", "module": "getprop", "message": say}]))
    told = [f for f in n.findings if any(e.path == "mvt/alerts.json" for e in f.evidence)]
    assert [(f.title, f.status, len(f.evidence)) for f in told] == [("보안 패치가 6개월 넘게 지남", "보안 설정 개선 권장", 2)]
