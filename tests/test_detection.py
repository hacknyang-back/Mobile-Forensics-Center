"""TC-DET 도구(비교 스크립트·테스트 IOC 생성)의 합성 검증. 실제 탐지 실증은 AVD·DEVICE 결과로 판정한다."""
import json
import subprocess
import sys
from pathlib import Path

from hacknyang.analyze import analyze
from test_analyze import make_case

ROOT = Path(__file__).resolve().parents[1]
NEW = "package:com.example.newapp  installer=com.android.vending\n"


def case(tmp, name, adb=None):
    c = make_case(tmp / name, adb=adb)
    (c / "report" / "normalized.json").write_text(analyze(c).model_dump_json())
    return c


def compare(a, b):
    p = subprocess.run([sys.executable, str(ROOT / "scripts" / "compare_cases.py"), str(a), str(b)],
                       capture_output=True, text=True, timeout=60)
    return p.returncode, json.loads(p.stdout)


def test_app_list_lists_store_apps(tmp_path):
    n = analyze(make_case(tmp_path))
    f = next(f for f in n.findings if f.id == "APP-LIST")
    assert f.status == "특이사항 없음" and len(f.evidence) == 2
    assert n.verdict.level == analyze(make_case(tmp_path / "x")).verdict.level  # 판정에 영향 없음


def test_det02_new_app_detected_not_malicious(tmp_path):
    a = case(tmp_path, "a")
    third = (a / "adb" / "packages_third_party.txt").read_text()
    b = case(tmp_path, "b", {"packages_third_party.txt": third + NEW})
    rc, r = compare(a, b)
    assert rc == 0 and r["third"]["raw"]["added"] == ["com.example.newapp"] and r["third"]["agree"]
    assert r["after"]["malicious_status"] == [] and r["after"]["ioc_real"] == 0


def test_det03_accessibility_on_off(tmp_path):
    third = (make_case(tmp_path / "t") / "adb" / "packages_third_party.txt").read_text() + NEW
    off = case(tmp_path, "off", {"packages_third_party.txt": third})
    on = case(tmp_path, "on", {"packages_third_party.txt": third, "accessibility_services.txt":
                               "com.example.screenreader/com.example.screenreader.Svc:"
                               "com.example.newapp/com.example.newapp.A11y\n"})
    rc, r = compare(off, on)
    assert rc == 0 and r["accessibility"]["raw"]["added"] == ["com.example.newapp"] and r["accessibility"]["agree"]
    rc, r = compare(on, off)
    assert rc == 0 and r["accessibility"]["hacknyang"]["removed"] == ["com.example.newapp"]


def test_compare_detects_disagreement(tmp_path):
    a = case(tmp_path, "a")
    b = case(tmp_path, "b", {"packages_third_party.txt": (a / "adb" / "packages_third_party.txt").read_text() + NEW})
    n = json.loads((b / "report" / "normalized.json").read_text())
    n["findings"] = [f for f in n["findings"] if f["id"] != "APP-LIST"]  # 분석이 앱을 놓친 경우
    (b / "report" / "normalized.json").write_text(json.dumps(n))
    rc, r = compare(a, b)
    assert rc == 1 and not r["all_agree"]


def test_make_test_ioc(tmp_path):
    script = str(ROOT / "scripts" / "make_test_ioc.py")
    out = tmp_path / "hacknyang-test-positive.stix2"
    assert subprocess.run([sys.executable, script, "com.example.newapp", str(out)], timeout=30).returncode == 0
    pats = [o["pattern"] for o in json.loads(out.read_text())["objects"] if o["type"] == "indicator"]
    assert pats == ["[app:id='com.example.newapp']"]
    for bad in (["com.x'];evil", str(out)], ["com.example.a", str(tmp_path / "real.stix2")]):
        assert subprocess.run([sys.executable, script, *bad], timeout=30, capture_output=True).returncode == 2


def test_det04_same_indicator_merged_and_isolated(tmp_path):
    mi = {"value": "com.example.newapp", "type": "app_ids", "name": "HackNyang TEST IOC",
          "stix2_file_name": "hacknyang-test-positive.stix2"}
    alerts = [{"module": m, "level": "CRITICAL", "message": "x", "matched_indicator": mi}
              for m in ("aqf_packages", "dumpsys_receivers", "dumpsys_receivers")]
    n = analyze(make_case(tmp_path, alerts=alerts))
    io = [f for f in n.findings if f.id.startswith("IOC-") and f.id != "IOC-NONE"]
    assert len(io) == 1 and io[0].test_ioc and len(io[0].evidence) == 3 and "여러 모듈" in io[0].title
    assert "IOC-NONE" in {f.id for f in n.findings} and n.counts["침해 지표 일치"] == 0 and n.verdict.level != "red"
