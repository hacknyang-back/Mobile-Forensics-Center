"""Phase 3 분석 규칙 테스트 — 합성 케이스(VERIFIED (synthetic))."""
import json
from datetime import date, timedelta
from pathlib import Path

import pytest

from hacknyang.analyze import analyze, redact
from hacknyang.models import STATUSES

BAD = {"의심 흔적 발견", "침해 지표 일치"}
OK_STAGES = {k: {"status": "ok"} for k in ("engines", "device", "adb", "androidqf", "collector_residue", "integrity",
                                           "mvt", "integrity_after_mvt")}  # 휴대폰 검사가 실제로 남기는 단계 모두


def make_case(tmp_path: Path, adb: dict[str, str] | None = None, alerts=None, summary=None, dumps=None) -> Path:
    case = tmp_path / "20261209-000000-abcdef"
    for d in ("adb", "acquisition", "mvt", "integrity", "report"):
        (case / d).mkdir(parents=True)
    recent = (date.today() - timedelta(days=10)).isoformat()
    files = {
        "prop_ro.product.manufacturer.txt": "Synthetic\n", "prop_ro.product.model.txt": "SYN-1\n",
        "prop_ro.build.version.release.txt": "16\n", "prop_ro.build.version.sdk.txt": "36\n",
        "prop_ro.build.version.security_patch.txt": recent + "\n", "prop_ro.build.type.txt": "user\n",
        "packages_third_party.txt": "package:com.example.screenreader  installer=com.android.vending\n"
                                    "package:com.example.mdm  installer=com.android.vending\n",
        "packages_system.txt": "package:com.google.android.marvin.talkback\npackage:com.android.systemadmin\n",
        "accessibility_services.txt": "com.google.android.marvin.talkback/.TalkBackService:"
                                      "com.example.screenreader/com.example.screenreader.Svc\n",
        "notification_listeners.txt": "null\n",
        "adb_enabled.txt": "1\n", "development_settings_enabled.txt": "0\n",
        "device_policy.txt": "Enabled Device Admins:\n  admin=ComponentInfo{com.example.mdm/com.example.mdm.Admin}\n"
                             "  admin=ComponentInfo{com.android.systemadmin/.A}\n",
    }
    files.update(adb or {})
    for name, text in files.items():
        if text is not None:
            (case / "adb" / name).write_text(text)
    if dumps:
        (case / "adb" / "packages").mkdir()
        idx = []
        for i, (pkg, text) in enumerate(dumps.items()):
            if text.strip():  # 실제 dumpsys package처럼 앱 이름이 있는 답. 빈 답은 빈 채로 둔다
                text = f"Packages:\n  Package [{pkg}] (1a2b3c):\n{text}"
            (case / "adb" / "packages" / f"{i:04d}.txt").write_text(text)
            idx.append(f"{i:04d}\t{pkg}\t0\n")
        (case / "adb" / "packages" / "index.tsv").write_text("".join(idx))
    (case / "mvt" / "info.json").write_text("{}")
    (case / "integrity" / "acquisition.sha256").write_text("")
    if alerts is not None:
        (case / "mvt" / "alerts.json").write_text(alerts if isinstance(alerts, str) else json.dumps(alerts))
    s = summary or {"case_id": case.name, "mode": "device", "overall": "completed",
                    "stages": {**OK_STAGES, "engines": {"status": "ok", "versions": {"mvt": "x"}}}}
    (case / "summary.json").write_text(json.dumps(s))
    return case


def failed(n) -> list[str]:
    """'검사 실패' 항목 전부. 하나라도 있는지가 아니라 꼭 이것뿐인지를 본다."""
    return sorted(f.id for f in n.findings if f.status == "검사 실패")


def by_id(n):
    return {f.id: f for f in n.findings}


def test_every_finding_traceable_to_existing_source(tmp_path):  # Phase 3 종료 기준
    case = make_case(tmp_path, alerts=[{"level": "HIGH", "module": "root_binaries", "message": "su"}],
                     dumps={"com.example.screenreader": "  android.permission.CAMERA: granted=true\n"})
    n = analyze(case)
    assert n.findings
    repo = Path(__file__).parents[1]
    for f in n.findings:
        assert f.evidence, f.id
        for e in f.evidence:
            base = repo if e.source == "rules" else case
            assert (base / e.path).exists(), (f.id, e.path)


def test_normal_accessibility_and_admin_apps_not_malicious(tmp_path):
    n = analyze(make_case(tmp_path))
    f = by_id(n)
    assert not [x for x in n.findings if x.status in BAD]
    assert f["PERM-accessibility_services-com.example.screenreader"].status == "확인 필요"
    assert f["PERM-admin-com.example.mdm"].status == "확인 필요"
    # 사전 설치(시스템) 접근성·관리자 앱은 표시하지 않는다
    assert not any("talkback" in x.id or "systemadmin" in x.id for x in n.findings)


def test_sensitive_permission_is_check_needed_not_malicious(tmp_path):
    n = analyze(make_case(tmp_path, dumps={"com.example.screenreader":
                                           "    android.permission.READ_SMS: granted=true\n"
                                           "    android.permission.INTERNET: granted=true\n"}))
    f = by_id(n)["PERM-runtime-com.example.screenreader"]
    assert f.status == "확인 필요" and "문자 읽기" in f.detail and "INTERNET" not in f.evidence[0].value


@pytest.mark.parametrize("name,ids", [("adb_enabled.txt", ["SET-DEV-OPTIONS", "SET-USB-DEBUG"]),  # USB를 모르면 개발자 옵션도 추론할 수 없다
                                      ("accessibility_services.txt", ["FAIL-접근성 서비스"]),
                                      ("notification_listeners.txt", ["FAIL-알림 접근"]), ("device_policy.txt", ["FAIL-기기 관리자"]),
                                      ("prop_ro.build.version.security_patch.txt", ["SYS-PATCH"])])
def test_empty_output_is_failure_not_normal(tmp_path, name, ids):
    n = analyze(make_case(tmp_path, adb={name: "", **({"development_settings_enabled.txt": "null\n"} if name == "adb_enabled.txt" else {})}))
    assert [x for x in failed(n) if x != "STAGE-adb"] == ids and n.verdict.level != "green"


def test_missing_files_are_failures(tmp_path):
    n = analyze(make_case(tmp_path, adb={"packages_third_party.txt": None, "adb_enabled.txt": None, "development_settings_enabled.txt": None}))
    assert failed(n) == ["FAIL-앱 목록", "SET-DEV-OPTIONS", "SET-USB-DEBUG"]


def test_invalid_package_names_dropped(tmp_path):
    n = analyze(make_case(tmp_path, adb={"packages_third_party.txt":
                                         "package:com.evil;reboot  installer=null\n"
                                         "package:<script>x</script>  installer=null\n"
                                         "package:com.side.load  installer=null\n"}))
    ids = [x.id for x in n.findings if x.id.startswith("APP-SRC-")]
    assert ids == ["APP-SRC-com.side.load"]


def test_side_loaded_app_is_check_needed(tmp_path):
    n = analyze(make_case(tmp_path, adb={"packages_third_party.txt": "package:com.side.load  installer=null\n"}))
    assert by_id(n)["APP-SRC-com.side.load"].status == "확인 필요"


def test_old_patch_and_usb_debug_are_recommendations(tmp_path):
    n = analyze(make_case(tmp_path, adb={"prop_ro.build.version.security_patch.txt": "2020-01-01\n"}))
    f = by_id(n)
    assert f["SYS-PATCH"].status == "보안 설정 개선 권장"
    assert f["SET-USB-DEBUG"].status == "보안 설정 개선 권장"
    # fixture: adb_enabled=1, development_settings_enabled=0 → 개발자 옵션 켜짐으로 추론(모순 해소)
    assert f["SET-DEV-OPTIONS"].status == "보안 설정 개선 권장" and "추론" in f["SET-DEV-OPTIONS"].title


def test_ioc_match_and_test_ioc_separated(tmp_path):
    alerts = [
        {"level": "CRITICAL", "module": "aqf_packages", "message": "Found +82 10 1234 5678 a@b.com",
         "matched_indicator": {"value": "x", "type": "app_ids", "name": "n", "stix2_file_name": "real.stix2"}},
        {"level": "CRITICAL", "module": "aqf_packages", "message": "test",
         "matched_indicator": {"value": "y", "type": "app_ids", "name": "t",
                               "stix2_file_name": "/x/hacknyang-test-edu.stix2"}},
        {"level": "MEDIUM", "module": "aqf_settings", "message": "m"},
    ]
    n = analyze(make_case(tmp_path, alerts=alerts))
    f = by_id(n)
    assert f["IOC-0"].status == "침해 지표 일치" and not f["IOC-0"].test_ioc
    assert "1234" not in f["IOC-0"].evidence[0].value and "a@b.com" not in f["IOC-0"].evidence[0].value
    assert f["IOC-1"].test_ioc and "테스트" in f["IOC-1"].title
    assert f["MVT-module:aqf_settings-2"].status == "확인 필요"
    assert "IOC-NONE" not in f
    assert n.counts["침해 지표 일치"] == 1  # 테스트 IOC는 집계에서 제외


def test_no_alerts_file_means_no_ioc_but_not_guarantee(tmp_path):
    f = by_id(analyze(make_case(tmp_path)))["IOC-NONE"]
    assert f.status == "특이사항 없음" and "보증" in f.detail


@pytest.mark.parametrize("bad,ids", [("{broken", ["FAIL-MVT"]), ('{"a":1}', ["FAIL-MVT 결과"]), ('[1, "x"]', ["FAIL-MVT 경고 #0", "FAIL-MVT 경고 #1"])])
def test_corrupt_alerts_partial_failure(tmp_path, bad, ids):
    n = analyze(make_case(tmp_path, alerts=bad))
    assert failed(n) == ids and "IOC-NONE" not in by_id(n)
    other = {f.id for f in analyze(make_case(tmp_path / "ok")).findings} - {"IOC-NONE"}
    assert other <= set(by_id(n))  # 다른 섹션은 하나도 빠지지 않고 계속 분석


def test_failed_stage_shown_and_no_clean_claim(tmp_path):
    s = {"case_id": "c", "mode": "device", "overall": "failed",
         "stages": {**OK_STAGES, "mvt": {"status": "failed", "reason": "timeout"}}}
    f = by_id(analyze(make_case(tmp_path, summary=s)))
    assert f["STAGE-mvt"].status == "검사 실패" and "IOC-NONE" not in f


def test_missing_summary_is_failure(tmp_path):
    case = make_case(tmp_path)
    (case / "summary.json").unlink()
    n = analyze(case)
    assert n.overall == "failed" and failed(n) == ["FAIL-검사 요약"] and n.verdict.level != "green"


def test_counts_cover_all_statuses(tmp_path):
    n = analyze(make_case(tmp_path))
    assert set(n.counts) == set(STATUSES)


def test_redact():
    assert redact("call 010-1234-5678 imei 356938035643809 mail x.y@ex.com") == \
        "call <number> imei <number> mail <account>"
