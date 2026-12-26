"""조회가 실패한 검사와 비교할 때 '제거'라고 하지 않는다(v0.2.3). 합성 자료만."""
import json

import pytest

from hacknyang.analyze import analyze
from hacknyang.compare import compare
from test_analyze import OK_STAGES, make_case

KEYS = ("third", "accessibility", "notification", "admin")


def case(tmp, name, adb=None, adb_stage="ok"):
    """adb_stage: "ok", 실패한 조회 이름 목록, 또는 None(휴대폰이 끊겨 ADB 단계가 돌지 않음)."""
    stages = {**OK_STAGES, "engines": {"status": "ok", "versions": {"mvt": "x"}}}
    if adb_stage is None:
        stages.pop("adb", None)
    elif adb_stage != "ok":
        stages["adb"] = {"status": "partial", "failed": adb_stage}
    summary = {"case_id": "20261209-000000-abcdef", "mode": "device",
               "overall": "completed" if adb_stage == "ok" else "partial", "stages": stages}
    c = make_case(tmp / name, adb=adb, summary=summary)
    (c / "report" / "normalized.json").write_text(analyze(c).model_dump_json(), "utf-8")
    return c


def assert_unknown(row):
    for side in ("raw", "hacknyang"):
        assert row[side] == {"error": "확인하지 못함"}, row
    assert row["agree"] is False


def test_failed_app_list_query_is_not_a_removal(tmp_path):
    a = case(tmp_path, "a")
    b = case(tmp_path, "b", {"packages_third_party.txt": ""}, adb_stage=["packages_third_party"])
    r = compare(a, b)
    for k in KEYS:  # 앱 목록을 모르면 '사용자 앱만' 거르는 접근성·알림·관리자도 모른다
        assert_unknown(r[k])
    assert r["third_party_count"] == {"raw": [2, None], "hacknyang": [2, None]}
    assert r["all_agree"] is False


def test_failed_app_list_query_in_the_first_scan_is_not_an_addition(tmp_path):
    a = case(tmp_path, "a", {"packages_third_party.txt": ""}, adb_stage=["packages_third_party"])
    b = case(tmp_path, "b")
    assert_unknown(compare(a, b)["third"])


@pytest.mark.parametrize(("query", "key"), [("accessibility_services", "accessibility"),
                                            ("notification_listeners", "notification"),
                                            ("device_policy", "admin")])
def test_one_failed_query_hides_only_its_own_row(tmp_path, query, key):
    a = case(tmp_path, "a")
    b = case(tmp_path, "b", {f"{query}.txt": ""}, adb_stage=[query])
    r = compare(a, b)
    assert_unknown(r[key])
    for other in set(KEYS) - {key}:
        assert r[other]["raw"] == {"added": [], "removed": []} and r[other]["agree"], other


def test_scan_without_adb_stage_is_unknown(tmp_path):
    a = case(tmp_path, "a")
    b = case(tmp_path, "b", {"packages_third_party.txt": None, "accessibility_services.txt": None,
                             "notification_listeners.txt": None, "device_policy.txt": None}, adb_stage=None)
    r = compare(a, b)
    for k in KEYS:
        assert_unknown(r[k])


def test_successful_empty_app_list_is_still_a_removal(tmp_path):
    """조회에 성공했고 앱이 하나도 없으면, 그것은 진짜 '제거'다."""
    a = case(tmp_path, "a")
    b = case(tmp_path, "b", {"packages_third_party.txt": ""})
    assert compare(a, b)["third"]["raw"]["removed"] == ["com.example.mdm", "com.example.screenreader"]


def test_failed_app_list_query_is_not_reported_as_zero_apps(tmp_path):
    n = analyze(case(tmp_path, "b", {"packages_third_party.txt": ""}, adb_stage=["packages_third_party"]))
    assert "APP-LIST" not in {f.id for f in n.findings}
    assert any(f.status == "검사 실패" and "앱 목록" in f.title for f in n.findings)
    assert "사용자 설치 앱 0개" not in json.dumps(n.model_dump(mode="json"), ensure_ascii=False)


def test_successful_empty_accessibility_is_still_a_removal(tmp_path):
    """마지막 접근성 서비스를 끄면 빈 줄이 나올 수 있다. 조회에 성공했으면 '제거'가 맞다."""
    third = (make_case(tmp_path / "t") / "adb" / "packages_third_party.txt").read_text()
    a = case(tmp_path, "a")
    b = case(tmp_path, "b", {"accessibility_services.txt": "\n", "packages_third_party.txt": third})
    r = compare(a, b)
    assert r["accessibility"]["raw"] == {"added": [], "removed": ["com.example.screenreader"]}
    assert r["accessibility"]["agree"] and r["unknown"] == []


def test_scan_without_adb_stage_does_not_report_zero_apps(tmp_path):
    n = analyze(case(tmp_path, "b", {"packages_third_party.txt": ""}, adb_stage=None))
    assert "APP-LIST" not in {f.id for f in n.findings}
