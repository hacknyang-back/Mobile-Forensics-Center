"""AVD 실사용 피드백 1~5 재현 + 요약 판정(초록·주황·빨강) — 합성 케이스, VERIFIED (synthetic)."""
import re
from datetime import date, timedelta

import pytest

from hacknyang.analyze import analyze
from hacknyang.web import env, render_report
from test_analyze import make_case

FP = ":".join(["AB", "CD", "EF", "01"] * 4)  # 16바이트 콜론 지문
OLD = "2020-01-01"
EMU = "[ro.kernel.qemu]: [1]\n[ro.hardware]: [ranchu]\n"
REAL = "[ro.hardware]: [qcom]\n"
FORBIDDEN = ["안전", "감염 아님", "감염되지 않", "무감염", "깨끗"]


def case_with(tmp_path, getprop=None, **kw):
    case = make_case(tmp_path, **kw)
    if getprop is not None:
        (case / "acquisition" / "getprop.txt").write_text(getprop)
    return case


def fmap(n):
    return {f.id: f for f in n.findings}


def green_adb(**over):
    """요약 판정 초록이 나오는 ADB 출력(사용자 앱은 Play 설치, 접근성·관리자는 시스템 앱뿐)."""
    d = {"adb_enabled.txt": "0\n", "development_settings_enabled.txt": "0\n",
         "accessibility_services.txt": "com.google.android.marvin.talkback/.TalkBackService\n",
         "device_policy.txt": "  admin=ComponentInfo{com.android.systemadmin/.A}\n"}
    d.update(over)
    return d


# ---- 1. 개발자 옵션 null/누락

def test_dev_options_null_with_usb_debug_on_is_inferred_on(tmp_path):
    f = fmap(analyze(case_with(tmp_path, adb={"development_settings_enabled.txt": "null\n"})))["SET-DEV-OPTIONS"]
    assert f.status == "보안 설정 개선 권장" and "추론" in f.title
    assert {e.path for e in f.evidence} == {"adb/development_settings_enabled.txt", "adb/adb_enabled.txt"}


@pytest.mark.parametrize("val", ["null\n", "", None])
def test_dev_options_unknown_is_not_reported_off(tmp_path, val):
    n = analyze(case_with(tmp_path, adb={"development_settings_enabled.txt": val, "adb_enabled.txt": "0\n"}))
    f = fmap(n)["SET-DEV-OPTIONS"]
    assert f.status == "검사 실패" and "확인 불가" in f.title and "꺼" not in f.title


def test_usb_debug_null_is_failure(tmp_path):
    f = fmap(analyze(case_with(tmp_path, adb={"adb_enabled.txt": "null\n"})))["SET-USB-DEBUG"]
    assert f.status == "검사 실패"


# ---- 2. 키·지문·시리얼 마스킹

def test_adb_host_key_fingerprint_masked_everywhere(tmp_path):
    msg = f"Found a trusted ADB host key different from the AndroidQF acquisition host: {FP} (user@lab-pc)"
    alerts = [{"level": "LOW", "module": "dumpsys_adb_state", "message": msg},
              {"level": "LOW", "module": "dumpsys_adb_state",
               "message": "key QAAAAGxkc2FmbGtqc2RmbGtqc2RsZmtqc2xka2Zqc2xka2Zq serialno=R5CTSECRET01"}]
    n = analyze(case_with(tmp_path, alerts=alerts))
    html = env.get_template("case.html").render(n=n, csrf="x") + render_report(n)
    blob = n.model_dump_json() + html
    for secret in (FP, "AB:CD:EF:01", "user@lab-pc", "QAAAAGxkc2Zm", "R5CTSECRET01"):
        assert secret not in blob, secret
    assert "<fingerprint>" in blob and "<serial>" in blob


# ---- 3. 같은 사실 묶기

def test_patch_merged_into_single_finding(tmp_path):
    m = f"This phone has not received security updates for more than six months (last update: {OLD})."
    alerts = [{"level": "MEDIUM", "module": "aqf_get_prop", "message": m},
              {"level": "MEDIUM", "module": "dumpsys_get_prop", "message": m}]
    n = analyze(case_with(tmp_path, alerts=alerts, adb={"prop_ro.build.version.security_patch.txt": OLD + "\n"}))
    patch = [f for f in n.findings if "패치" in f.title]
    assert [f.id for f in patch] == ["SYS-PATCH"]
    assert [e.source for e in patch[0].evidence] == ["adb", "mvt", "mvt"]
    assert not any(f.id.startswith("MVT-patch") for f in n.findings)


def test_same_setting_from_two_modules_merged(tmp_path):
    m = 'Found suspicious "global" setting "package_verifier_enable = 0" (disable package verification)'
    n = analyze(case_with(tmp_path, alerts=[{"level": "MEDIUM", "module": "aqf_settings", "message": m},
                                            {"level": "MEDIUM", "module": "settings", "message": m}]))
    hits = [f for f in n.findings if f.id.startswith("MVT-setting-dangerous")]
    assert len(hits) == 1 and len(hits[0].evidence) == 2


# ---- 4. 규칙별 설명, 에뮬레이터 구분

SU = 'Found root binary "su" at path "/system/xbin/su"'


def test_rule_specific_text(tmp_path):
    alerts = [{"level": "HIGH", "module": "root_binaries", "message": SU},
              {"level": "LOW", "module": "dumpsys_adb_state", "message": f"Found a trusted ADB host key ...: {FP}"}]
    n = analyze(case_with(tmp_path, getprop=REAL, alerts=alerts))
    a, b = (f for f in n.findings if f.id.startswith("MVT-"))
    assert a.detail != b.detail and a.remediation != b.remediation and "루팅" in a.title and "ADB" in b.title


def test_emulator_su_is_context_only(tmp_path):
    n = analyze(case_with(tmp_path, getprop=EMU, alerts=[{"level": "HIGH", "module": "root_binaries", "message": SU}],
                          adb={"prop_ro.build.type.txt": "userdebug\n"}))
    f = next(f for f in n.findings if f.id.startswith("MVT-root-binary"))
    assert f.status == "확인 필요" and f.context_only and "에뮬레이터·시스템 구성" in f.detail
    assert n.device.emulator and n.verdict.level != "red"


def test_real_device_su_stays_suspicious_and_red(tmp_path):
    n = analyze(case_with(tmp_path, getprop=REAL, alerts=[{"level": "HIGH", "module": "root_binaries", "message": SU}],
                          adb={"prop_ro.build.type.txt": "userdebug\n"}))
    f = next(f for f in n.findings if f.id.startswith("MVT-root-binary"))
    assert f.status == "의심 흔적 발견" and not f.context_only and "에뮬레이터" not in f.detail
    assert n.verdict.level == "red" and "루팅" in n.verdict.actions[0].text


@pytest.mark.parametrize("module,msg,status", [
    ("aqf_packages", 'Found a non-system package installed via adb or another method: "com.android.privatespace"',
     "특이사항 없음"),
    ("aqf_settings", 'Found suspicious "global" setting "verifier_verify_adb_installs = 0" (x)', "확인 필요"),
])
def test_emulator_known_benign(tmp_path, module, msg, status):
    n = analyze(case_with(tmp_path, getprop=EMU, alerts=[{"level": "MEDIUM", "module": module, "message": msg}]))
    f = next(f for f in n.findings if f.id.startswith("MVT-") and f.id != "MVT-")
    assert f.status == status and f.context_only
    real = analyze(case_with(tmp_path / "r", getprop=REAL, alerts=[{"level": "MEDIUM", "module": module, "message": msg}]))
    g = next(f for f in real.findings if f.id.startswith("MVT-"))
    assert g.status == "확인 필요" and not g.context_only


# ---- 5. 제조사별 메뉴

@pytest.mark.parametrize("maker,want,avoid", [
    ("samsung", "설정 > 개발자 옵션", "시스템 > 개발자"),
    ("Google", "설정 > 시스템 > 개발자 옵션", None),
    ("Xiaomi", "'개발자 옵션'을 검색", None),
])
def test_menu_paths_by_manufacturer(tmp_path, maker, want, avoid):
    n = analyze(case_with(tmp_path, adb={"prop_ro.product.manufacturer.txt": maker + "\n"}))
    rem = fmap(n)["SET-USB-DEBUG"].remediation
    assert want in rem and (avoid is None or avoid not in rem)
    texts = [x for f in n.findings for x in (f.detail, f.remediation or "")]
    texts += [s for a in n.verdict.actions for s in a.steps]
    assert not any("{menu:" in t for t in texts)


# ---- 요약 판정

def test_verdict_green(tmp_path):
    n = analyze(case_with(tmp_path, getprop=REAL, adb=green_adb()))
    assert n.verdict.level == "green" and n.verdict.label == "알려진 위협 없음" and n.verdict.actions == []


def test_verdict_orange_with_ordered_actions(tmp_path):
    n = analyze(case_with(tmp_path, getprop=REAL,
                          adb={"prop_ro.build.version.security_patch.txt": OLD + "\n"}))
    v = n.verdict
    assert v.level == "orange" and 1 <= len(v.actions) <= 5
    texts = [a.text for a in v.actions]
    assert texts.index(next(t for t in texts if "업데이트" in t)) < texts.index(next(t for t in texts if "USB" in t))
    assert all(a.findings and a.steps for a in v.actions)


def test_verdict_red_on_ioc(tmp_path):
    alerts = [{"level": "CRITICAL", "module": "aqf_packages", "message": "x",
               "matched_indicator": {"stix2_file_name": "real.stix2"}}]
    n = analyze(case_with(tmp_path, getprop=REAL, alerts=alerts, adb=green_adb()))
    assert n.verdict.level == "red" and n.verdict.actions[0].findings == ["IOC-0"]


def test_test_ioc_and_emulator_only_do_not_change_verdict(tmp_path):
    alerts = [{"level": "CRITICAL", "module": "aqf_packages", "message": "t",
               "matched_indicator": {"stix2_file_name": "hacknyang-test-edu.stix2"}},
              {"level": "HIGH", "module": "root_binaries", "message": SU}]
    n = analyze(case_with(tmp_path, getprop=EMU, alerts=alerts,
                          adb=green_adb(**{"prop_ro.build.type.txt": "userdebug\n"})))
    assert n.verdict.level == "green"
    assert [f.id for f in n.findings if f.context_only] == ["SYS-BUILD", "MVT-root-binary-1"] and [f.id for f in n.findings if f.test_ioc] == ["IOC-0"]


def test_actions_capped_at_five(tmp_path):
    alerts = [{"level": "HIGH", "module": "root_binaries", "message": SU},
              {"level": "CRITICAL", "module": "x", "message": "i", "matched_indicator": {"stix2_file_name": "r"}},
              {"level": "MEDIUM", "module": "aqf_packages", "message": 'Found a package installed via a browser (installer="b"): "com.x.y"'}]
    n = analyze(case_with(tmp_path, getprop=REAL, alerts=alerts,
                          adb={"prop_ro.build.version.security_patch.txt": OLD + "\n", "adb_enabled.txt": None},
                          dumps={"com.example.screenreader": "  android.permission.READ_SMS: granted=true\n"}))
    assert n.verdict.level == "red" and len(n.verdict.actions) == 5
    assert n.verdict.actions[0].findings == ["IOC-1"]


@pytest.mark.parametrize("variant", ["green", "orange", "red"])
def test_no_guarantee_wording(tmp_path, variant):
    alerts = [{"level": "CRITICAL", "module": "x", "message": "i", "matched_indicator": {"stix2_file_name": "r"}}]
    n = analyze(case_with(tmp_path, getprop=REAL, adb=green_adb() if variant != "orange" else None,
                          alerts=alerts if variant == "red" else None))
    assert n.verdict.level == variant
    text = " ".join([n.verdict.label, n.verdict.sentence] + [a.text for a in n.verdict.actions]
                    + [s for a in n.verdict.actions for s in a.steps])
    assert not [w for w in FORBIDDEN if w in text]


def test_screen_summary_first_details_collapsed_and_report_first_page(tmp_path):
    n = analyze(case_with(tmp_path, getprop=REAL))
    page = env.get_template("case.html").render(n=n, csrf="x")
    assert page.index('class="card verdict') < page.index('<details class="more">') < page.index('class="finding')
    assert "방법 보기" in page
    rep = render_report(n)
    assert rep.index('class="card verdict') < rep.index("1. 검사 개요")
    assert re.search(r'class="finding', rep)  # 상세·근거는 그대로 유지


# ---- 요약 화면 다듬기 (2차 피드백 1~3)

def test_usb_and_dev_options_single_action_with_both_evidence(tmp_path):
    n = analyze(case_with(tmp_path, getprop=REAL, adb=green_adb(**{"adb_enabled.txt": "1\n",
                                                                  "development_settings_enabled.txt": "1\n"})))
    acts = [a for a in n.verdict.actions if "개발자 옵션" in a.text or "USB" in a.text]
    assert len(acts) == 1 and sorted(acts[0].findings) == ["SET-DEV-OPTIONS", "SET-USB-DEBUG"]


def test_no_vague_actions(tmp_path):
    alerts = [{"level": "MEDIUM", "module": "unknown_module", "message": "something"}]
    n = analyze(case_with(tmp_path, getprop=REAL, alerts=alerts, adb=green_adb()))
    assert n.verdict.level == "orange"  # 확인 필요 항목이 있어 주황이지만
    assert n.verdict.actions == []      # 구체적 행동이 없으면 할 일에 넣지 않는다
    assert not any("살펴보" in a.text or "자세히" in a.text for a in n.verdict.actions)


def test_summary_hides_finding_codes_but_details_keep_them(tmp_path):
    n = analyze(case_with(tmp_path, getprop=REAL, adb={"prop_ro.build.version.security_patch.txt": OLD + "\n"}))
    page = env.get_template("case.html").render(n=n, csrf="x")
    summary, details = page.split('<details class="more">', 1)
    assert "SYS-PATCH" not in summary and "관련 상세 항목" not in summary
    assert "SYS-PATCH" in details
    rep = render_report(n)
    head, rest = rep.split("자세히 보기", 1)
    assert "SYS-PATCH" not in head and "SYS-PATCH" in rest


def test_appops_shell_rule_from_avd(tmp_path):
    # AVD 실측(케이스 20261209-055155-5f7045)에서 늘어난 MEDIUM 1건의 문구 형식
    m = "Risky package 'com.android.shell' had 'VIBRATE' permission set to 'access' at 2026-12-09 14:28:33.664000"
    n = analyze(case_with(tmp_path, getprop=REAL, alerts=[{"level": "MEDIUM", "module": "dumpsys_appops", "message": m}]))
    f = next(f for f in n.findings if f.id.startswith("MVT-appops-shell"))
    assert f.status == "확인 필요" and "ADB" in f.title and not f.context_only
