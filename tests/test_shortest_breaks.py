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


# ---------------------------------------------------------------- 고친 곳을 보는 새 검토에서 나온 것

def own(tmp_path, reply: str, alerts=None, **adb):
    return analyze(make_case(tmp_path, summary=summary(), alerts=alerts, adb={**QUIET, "accessibility_services.txt": reply, **adb}))


def test_app_in_neither_list_is_not_called_built_in(tmp_path):
    """업무 프로필의 앱은 두 앱 목록에 없다. 처음부터 있던 앱이라고 하면서 초록을 냈다."""
    on = [{"level": "MEDIUM", "module": "dumpsys_accessibility", "message": 'Found accessibility service: "com.evil.spy/com.evil.spy.Svc" (enabled)'}]
    n = own(tmp_path, "com.evil.spy/.Svc\n", on, **{"notification_listeners.txt": "com.evil.spy/.N\n",
                                                   "device_policy.txt": "  Enabled Device Admins (User 10):\n    com.evil.spy/.Admin:\n      uid=1\n    com.android.x/y z\n"})
    f = by_id(n)
    want = {f"PERM-{k}-com.evil.spy" for k in ("accessibility_services", "notification_listeners", "admin")}
    assert {i for i in f if i.startswith("PERM-")} == want and all("어느" not in f[i].detail and "다른 공간" in f[i].detail for i in want)
    assert n.verdict.level == "orange" and not any("처음부터 들어 있던 접근성" in x.title for x in n.findings)


@pytest.mark.parametrize("reply", ["com.example.mdm/가.나\n", "com.example.mdm\n", "null:com.example.mdm/.S-1\n"])
def test_service_name_in_any_letters_does_not_hide_the_app(tmp_path, reply):
    on = [{"level": "MEDIUM", "module": "aqf_settings", "message": 'Found suspicious "secure" setting "accessibility_enabled = 1" (enabled accessibility services)'}]
    n = own(tmp_path, reply, on)
    assert "PERM-accessibility_services-com.example.mdm" in by_id(n) and "처음부터 들어 있던 접근성 기능뿐" not in n.model_dump_json()


@pytest.mark.parametrize("reply,said", [("WARNING: linker: libdvm.so has text relocations. This is wasting memory\nnull\n", []),
                                        ('Exception in thread "main" java.lang.NullPointerException\n\tat com.android.x.Y(Z.java:1)\n', ["FAIL-접근성 서비스", "STAGE-adb"]),
                                        ("something.like.an.app\n", ["FAIL-접근성 서비스"])])
def test_words_of_an_error_are_not_apps(tmp_path, reply, said):
    n = own(tmp_path, reply)
    assert [f.id for f in n.findings if f.id.startswith("PERM-")] == [] and sorted(f.id for f in n.findings if f.status == "검사 실패") == said


def test_cut_system_list_does_not_make_built_in_apps_suspicious(tmp_path):
    n = own(tmp_path, "com.google.android.marvin.talkback/.T\n", **{"packages_system.txt": "package:android\npackage:com.goo"})
    assert [f.id for f in n.findings if f.id.startswith("PERM-")] == [] and [f.id for f in n.findings if f.status == "검사 실패"] == ["STAGE-adb"]


def test_target_of_a_policy_is_not_an_admin(tmp_path):
    text = "  Enabled Device Admins (User 0):\n    ComponentNamePolicyValue { mValue= ComponentInfo{com.example.kiosk/com.example.kiosk.Home} }\n"
    assert not [f.id for f in own(tmp_path, "null\n", **{"device_policy.txt": text}).findings if f.id.startswith("PERM-")]


NO_SYSTEM = {"packages_system.txt": "Error: Failed transaction\n"}
WORK = {"accessibility_services.txt": "com.work.reader/.S\n"}


@pytest.mark.parametrize("before,after,old,want", [
    (WORK, WORK, True, "same"),                    # v0.2.4가 저장한 결과에는 이 앱이 없다. '새로 생김'이라고 했다
    ({**WORK, **NO_SYSTEM}, WORK, False, "same"),  # 정체는 몰라도 양쪽에 똑같이 있다
    (NO_SYSTEM, WORK, False, "unknown"),           # 말없이 뺐다
    ({}, {**WORK, **NO_SYSTEM}, False, "unknown"),  # 열 배 깨 보기(씨앗 7100)를 보다가 찾았다: 못 읽은 쪽에만 있으면 '변화 없음'이라고 했다
    ({**WORK, **NO_SYSTEM}, NO_SYSTEM, False, "unknown"),
    ({}, WORK, False, "added")])
def test_app_outside_both_lists_in_a_comparison(tmp_path, before, after, old, want):
    cases = [make_case(tmp_path / n, summary=summary(), adb={**QUIET, **x}) for n, x in (("a", before), ("b", after))]
    for c in cases:
        n = analyze(c)
        write(c, n.model_copy(update={"app_version": None, "findings": [f for f in n.findings if not f.id.startswith("PERM-")]}) if old and c is cases[0] else n)
    r = compare(*cases)
    what = {"same": {"added": [], "removed": []}, "added": {"added": ["com.work.reader"], "removed": []}, "unknown": {"error": "확인하지 못함"}}[want]
    assert r["accessibility"]["raw"] == r["accessibility"]["hacknyang"] == what and r["unknown"] == (["accessibility"] if want == "unknown" else [])
    assert r["third"]["raw"] == {"added": [], "removed": []}


def test_unreadable_service_name_is_said(tmp_path):
    n = own(tmp_path, "com.google.android.marvin.talkback/.T:???/.S\n")
    assert [f.id for f in n.findings if f.status == "검사 실패"] == ["FAIL-접근성 서비스"] and n.verdict.level == "orange"


@pytest.mark.parametrize("account", ["kim.min.ji.90@DESKTOP", "kim.min.ji.90@example.com", "kim.min.ji@a.b", "a.b.c-d.e@x"])
def test_no_part_of_an_account_is_shown(account):
    assert models.redact(f"host key ({account}) of com.example.my.app") == "host key (<account>) of com.example.my.app"


def test_one_long_word_in_each_message_is_quick():
    t = time.monotonic()
    for _ in range(200):
        models.redact("a" * 3990 + " b and more text here")
    assert time.monotonic() - t < 2


@pytest.mark.parametrize("message,title", [("Root detected /system partition is mounted as read-write (rw)", "시스템 영역(/system)이 고쳐 쓸 수 있게 열려 있음"),
                                           ("Suspicious mount options found for /system: rw", "시스템 영역(/system)이 고쳐 쓸 수 있게 열려 있음"),
                                           ("Suspicious mount options found for /system/etc: noatime", "MVT 경고: mounts")])
def test_only_a_writable_mount_is_called_writable(tmp_path, message, title):
    n = analyze(make_case(tmp_path, alerts=[{"level": "MEDIUM", "module": "mounts", "message": message}]))
    assert [f.title for f in n.findings if f.id.startswith("MVT-")] == [title]


def test_crafted_mount_message_is_quick(tmp_path):
    t = time.monotonic()
    analyze(make_case(tmp_path, alerts=[{"level": "MEDIUM", "module": "mounts", "message": ": " * 100_000}]))
    assert time.monotonic() - t < 3


def test_missing_record_of_permissions_is_said(tmp_path):
    n = analyze(make_case(tmp_path, summary=summary(adb={"status": "ok", "third_party_packages": 2}), adb=QUIET))
    assert [f.id for f in n.findings if f.status == "검사 실패"] == ["FAIL-권한"]


def test_old_green_result_with_a_misread_answer_is_not_green_in_the_list(tmp_path):
    """v0.2.4가 초록으로 저장한 결과가 목록과 개요에서 그대로 초록이었다."""
    case = make_case(tmp_path, summary=summary(), adb=QUIET)
    n = analyze(case)
    assert n.verdict.level == "green"
    write(case, n.model_copy(update={"app_version": None}))
    assert "예전 버전의 결과" in web.list_cases(tmp_path)[0]["label"]
    (case / "adb" / "notification_listeners.txt").write_text("cmd: Failure calling service settings: Failed transaction\n")
    row, seen = web.list_cases(tmp_path)[0], web.load_normalized(case)
    assert row["level"] == "orange" and row["overall"] == "partial" and "알림 접근" in by_id(seen)["FAIL-ADB 답"].detail


def test_changed_original_has_something_to_do(tmp_path):
    case = make_case(tmp_path, summary=summary(), adb=QUIET)
    (case / "integrity" / "adb.sha256").write_text("0" * 64 + "  ./adb_enabled.txt\n")
    n = analyze(case)
    assert n.verdict.level == "orange" and n.verdict.actions[0].findings == ["INT-CHANGED"]  # 다른 할 일이 많아도 밀려나지 않는다


def test_app_is_said_even_when_both_app_lists_are_lost(tmp_path):
    """안전장치를 빼 보는 시험에서 찾았다: 두 앱 목록을 모두 못 읽은 휴대폰이 짧은 판에 없었다."""
    lost = "Error: Failed transaction\n"
    n = own(tmp_path, "com.evil.spy/.Svc\n", **{"packages_third_party.txt": lost, "packages_system.txt": lost})
    f = by_id(n)
    assert "확인하지 못했습니다" in f["PERM-accessibility_services-com.evil.spy"].detail
    assert {"FAIL-앱 목록", "STAGE-adb"} == {f.id for f in n.findings if f.status == "검사 실패"}


def test_long_text_without_an_account_is_quick():
    """안전장치를 빼 보는 시험에서 찾았다: 큰 자료 시험은 멈춰 버려서, 틀렸다고 말하지 못했다."""
    t = time.monotonic()
    models.redact("_" * 60_000)  # 영어 글자는 긴 키로 먼저 가려진다
    assert time.monotonic() - t < 1
