"""관리 콘솔 페이지별 보안·정확성 테스트 — VERIFIED (synthetic). 실제 화면은 AVD 케이스로 따로 확인한다."""
import hashlib
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from fakes import WINDOWS, assert_private, fake_exe
from fastapi.testclient import TestClient

from hacknyang import console, enginelock, engines, web
from hacknyang.analyze import analyze, write
from test_analyze import make_case

PORT, TOKEN = 8765, "t0k3n-console"
BASE = f"http://127.0.0.1:{PORT}"
FIX = Path(__file__).resolve().parents[1] / "fixtures"
ROOT = Path(__file__).resolve().parents[2]
XSS = "<script>alert(1)</script>"
PAGES = ["/", "/devices", "/new", "/cases", "/reports", "/rules", "/engines", "/trust", "/audit", "/progress"]
ORIG_ENGINE_STATUS = console.engine_status
ENG = {"rows": [], "verified": True, "unverified": [], "verified_at": "2026-12-09", "evidence": "synthetic"}
FORM = {"origin": BASE, "content-type": "application/x-www-form-urlencoded"}


def lock_summary(case, verified=True, ioc_age=3):
    s = json.loads((case / "summary.json").read_text())
    upd = (datetime.now() - timedelta(days=ioc_age)).date().isoformat()
    s["stages"]["engines"].update(lock={"verified": verified, "unverified": [] if verified else ["mvt"],
                                        "lock_verified_at": "2026-12-09"},
                                  ioc={"updated": upd, "age_days": ioc_age, "stale": ioc_age > 30, "indicators": 42})
    (case / "summary.json").write_text(json.dumps(s))


@pytest.fixture
def con(tmp_path, monkeypatch):
    """실제 console.devices + 가짜 adb. 엔진 상태·IOC 폴더는 합성."""
    log = tmp_path / "adb.log"
    monkeypatch.setenv("HACKNYANG_ADB", fake_exe("adb"))
    monkeypatch.setenv("FAKE_ADB_LOG", str(log))
    monkeypatch.setenv("FAKE_ADB_DEVICES", "192.0.2.1:15555:device")
    monkeypatch.setenv("FAKE_ADB_PROP", XSS)
    monkeypatch.setattr(console, "engine_status", lambda: ENG)
    iocdir = tmp_path / "mvt" / "indicators"
    iocdir.mkdir(parents=True)
    monkeypatch.setattr(enginelock, "IOC_DIR", iocdir)
    root = tmp_path / "cases"
    root.mkdir()
    started = []
    monkeypatch.setattr(web.ScanJob, "start", lambda self, args: started.append(args) or True)
    client = TestClient(web.create_app(root, PORT, TOKEN), base_url=BASE)
    client.get(f"/?token={TOKEN}", follow_redirects=False)
    return client, root, log, iocdir, started


def add_case(root, name, alerts=None, **kw):
    c = make_case(root / "tmp" / name, alerts=alerts, **kw)
    dest = root / name
    c.rename(dest)
    (dest / "summary.json").write_text((dest / "summary.json").read_text().replace(c.name, name))
    return dest


def csrf(client):
    return re.search(r'name="csrf" value="([0-9a-f]{64})"', client.get("/new").text).group(1)


# ---------------------------------------------------------------- 모든 페이지 공통

@pytest.mark.parametrize("path", PAGES)
def test_every_page_requires_token_and_host(con, path):
    client, root, *_ = con
    anon = TestClient(web.create_app(root, PORT, TOKEN), base_url=BASE)
    assert anon.get(path).status_code == 401
    assert client.get(path, headers={"host": "evil.example:8765"}).status_code == 400


@pytest.mark.parametrize("path", PAGES)
def test_every_page_headers_nav_no_external(con, path):
    client, *_ = con
    r = client.get(path)
    assert r.status_code == 200
    assert "default-src 'none'" in r.headers["content-security-policy"] and r.headers["x-frame-options"] == "DENY"
    assert 'class="side"' in r.text and "Trust Center" in r.text
    assert not re.search(r'(src|href|action)="(https?:)?//', r.text), "외부 리소스 금지"
    assert TOKEN not in r.text and "<script>alert" not in r.text
    assert re.findall(r"<script[^>]*>", r.text) in ([], ['<script src="/static/progress.js">'])  # 인라인 스크립트 없음


def test_get_pages_have_no_side_effects(con):
    client, root, _, _, started = con
    for p in PAGES:
        client.get(p)
    assert not started and not (root / console.AUDIT_NAME).exists()


def test_nav_marks_current_page(con):
    client, *_ = con
    assert re.search(r'href="/trust" class="active" aria-current="page"', client.get("/trust").text)


# ---------------------------------------------------------------- 기기

def test_transport_detection():
    assert engines.transport("192.0.2.1:15555", ["product:x"]) == "네트워크"
    assert engines.transport("R5CT123", ["usb:1-1", "product:x"]) == "USB"
    assert engines.transport("emulator-5554", ["product:x"]) == "에뮬레이터(로컬)"
    assert engines.transport("adb-R5C-xyz._adb-tls-connect._tcp", []) == "네트워크"
    assert engines.transport("192.0.2.1:15555") == "네트워크"  # scan(devices -l 없음)


def test_network_avd_not_shown_as_usb_without_connect(con):
    """버그 재현: serve를 --connect 없이 띄워도 이미 연결된 AVD(ip:port)는 네트워크로 표시."""
    client, *_ = con
    for path in ("/devices", "/new", "/"):
        t = client.get(path).text
        assert "네트워크" in t and "USB 기기" not in t
    assert ">USB<" not in client.get("/devices").text


def test_usb_device_shown_as_usb(con, monkeypatch):
    client, *_ = con
    monkeypatch.setenv("FAKE_ADB_DEVICES", "R5CTSECRET01:device")
    assert ">USB<" in client.get("/devices").text


def test_devices_page_masks_serial_and_escapes_props(con, monkeypatch):
    client, *_ = con
    monkeypatch.setenv("FAKE_ADB_DEVICES", "R5CTSECRET01:device")
    t = client.get("/devices").text
    assert "R5CTSECRET01" not in t and "R5**" in t
    assert XSS not in t and "&lt;script&gt;" in t


def test_devices_page_uses_query_allowlist_only(con):
    client, _, log, *_ = con
    client.get("/devices")
    calls = [json.loads(ln) for ln in log.read_text().splitlines()]
    shells = [c[3:] for c in calls if len(c) > 2 and c[2] == "shell"]
    assert shells and all(s[0] == "getprop" for s in shells)
    assert not any(w in json.dumps(calls) for w in ("install", "reboot", "settings\", \"put"))


def test_no_adb_while_scan_running(con, monkeypatch):
    client, _, log, *_ = con
    monkeypatch.setattr(web.ScanJob, "running", property(lambda self: True))
    for p in ("/", "/devices", "/new"):
        assert "조회하지 않습니다" in client.get(p).text
    assert not log.exists() or not log.read_text().strip()


# ---------------------------------------------------------------- 개요·검사 기록·비교

def test_overview_cards_trend_and_recent(con):
    client, root, *_ = con
    add_case(root, "20261201-100000-aaaaaa")
    add_case(root, "20261205-100000-bbbbbb",
             alerts=[{"level": "HIGH", "module": "root_binaries", "message": "su found"}])
    for c in root.iterdir():
        if c.name != "tmp":
            write(c, analyze(c))
    t = client.get("/").text
    for k in ("연결 기기", "최근 판정", "검사 횟수", "IOC 갱신일", "엔진 검증", "판정 추이", "최근 검사"):
        assert k in t
    assert t.count('class="lvmark pt-') == 2 and "2회" in t
    assert re.search(r'<rect class="seg s0" x="[0-9.]+" y="[0-9.]+" width="[0-9.]+" height="[0-9.]+"/>', t)
    assert "기기 검사만 셈" in t


def test_trend_stacks_counts_by_status():
    cases = [{"id": "20261205-100000-bbbbbb", "level": "red", "counts": {"침해 지표 일치": 1, "특이사항 없음": 3}},
             {"id": "20261201-100000-aaaaaa", "level": "green", "counts": {"특이사항 없음": 2}},
             {"id": "20261130-100000-cccccc", "level": None, "counts": {}}]
    t = console.trend(cases)
    assert [b["id"] for b in t["bars"]] == ["20261201-100000-aaaaaa", "20261205-100000-bbbbbb"]  # 오래된 것 먼저, 분석 없음 제외
    red = t["bars"][1]
    assert [s["status"] for s in red["segs"]] == ["특이사항 없음", "침해 지표 일치"] and red["total"] == 4
    assert red["segs"][0]["h"] + red["segs"][1]["h"] == 110 and t["bars"][0]["segs"][0]["h"] == 55
    assert t["top"] == 4 and [s for _, s in t["legend"]] == ["특이사항 없음", "침해 지표 일치"]


def test_history_filter_validation(con):
    client, *_ = con
    for q in ("verdict=purple", f"verdict={XSS}", "date_from=2026-13", "date_to=;rm", "date_from=20261201"):
        assert client.get(f"/cases?{q}").status_code == 400
    assert client.get("/cases?verdict=green&date_from=2026-12-01&date_to=2026-12-31").status_code == 200


def test_history_filter_by_level_and_date(con):
    client, root, *_ = con
    a = add_case(root, "20261201-100000-aaaaaa")
    b = add_case(root, "20261205-100000-bbbbbb", alerts=[{"level": "HIGH", "module": "root_binaries", "message": "su"}])
    for c in (a, b):
        write(c, analyze(c))
    lv_b = analyze(b).verdict.level
    t = client.get(f"/cases?verdict={lv_b}").text
    assert "20261205-100000-bbbbbb" in t
    t = client.get("/cases?date_from=2026-12-03").text
    assert "20261205-100000-bbbbbb" in t and "20261201-100000-aaaaaa" not in t


def test_compare_validation_and_result(con):
    client, root, *_ = con
    a = add_case(root, "20261201-100000-aaaaaa")
    third = (a / "adb" / "packages_third_party.txt").read_text()
    b = add_case(root, "20261205-100000-bbbbbb",
                 adb={"packages_third_party.txt": third + "package:com.example.newapp  installer=com.android.vending\n"})
    for c in (a, b):
        write(c, analyze(c))
    for q in ("a=../../etc&b=20261205-100000-bbbbbb", "a=20261201-100000-aaaaaa&b=20261201-100000-aaaaaa",
              "a=20261201-100000-aaaaaa", f"a={XSS}&b=x"):
        assert client.get(f"/cases/compare?{q}").status_code == 400
    t = client.get("/cases/compare?a=20261201-100000-aaaaaa&b=20261205-100000-bbbbbb").text
    assert "com.example.newapp" in t and "같은 변화" in t


def test_compare_page_says_unknown_when_a_query_failed(con):
    client, root, *_ = con
    a = add_case(root, "20261201-100000-aaaaaa")
    b = add_case(root, "20261205-100000-bbbbbb", adb={"packages_third_party.txt": ""})
    s = json.loads((b / "summary.json").read_text())
    s["stages"]["adb"] = {"status": "partial", "failed": ["packages_third_party"]}
    (b / "summary.json").write_text(json.dumps(s))
    for c in (a, b):
        write(c, analyze(c))
    t = client.get("/cases/compare?a=20261201-100000-aaaaaa&b=20261205-100000-bbbbbb").text
    assert "확인하지 못함" in t and "지워졌다고 볼 수 없습니다" in t
    assert "com.example.screenreader" not in t and "com.example.mdm" not in t
    assert "같은 변화" not in t and "분석 누락" not in t


# ---------------------------------------------------------------- 탐지 규칙·IOC

# Windows 파일 이름에는 <>가 올 수 없어 &로 이스케이프를 본다
IOC_XSS, IOC_ESCAPED = ("&img=x.stix2", "&amp;img=x") if WINDOWS else ("<img src=x onerror=alert(1)>.stix2", "&lt;img src=x")


def test_rules_page_escapes_and_flags_test_ioc(con, monkeypatch, tmp_path):
    client, _, _, iocdir, _ = con
    (iocdir / IOC_XSS).write_text('{"objects":[{"type":"indicator"}]}')
    (iocdir / "hacknyang-test-positive.stix2").write_text('{"objects":[{"type":"indicator"}]}')
    (iocdir / "broken.stix2").write_text("{not json")
    (iocdir.parent / "latest_indicators_update").write_text(str(int((datetime.now() - timedelta(days=45)).timestamp())))
    rules = tmp_path / "rules.yaml"
    rules.write_text(f"version: 9\nnote: '{XSS}'\n")
    monkeypatch.setattr(console, "RULES_PATH", rules)
    t = client.get("/rules").text
    assert XSS not in t and "&lt;script&gt;" in t and "<img src=x" not in t and IOC_ESCAPED in t
    assert "테스트 IOC 파일이 기본 지표 폴더에 있습니다" in t and "확인 불가" in t
    assert "45일이 지났습니다" in t and "mvt-android download-iocs" in t


def test_ioc_unique_matches_mvt_rules_and_listing(con):
    """고유 수는 MVT처럼 (컬렉션, 종류, 값) 중복 제거, 대소문자(도메인)·따옴표 정규화, 미지원 종류 제외."""
    client, _, _, iocdir, _ = con
    ind = lambda i, pat: {"type": "indicator", "id": f"indicator--{i}", "pattern": pat, "created": "2024-01-02T00:00:00Z"}
    objs = [{"type": "malware", "id": "malware--1", "name": "Pegasus"},
            ind(1, "[domain-name:value='Evil.com']"), ind(2, "[domain-name:value='evil.com']"),
            ind(3, "[app:id='com.bad']"), ind(4, "[file:hashes.'SHA-256'='ab']"), ind(5, "[file:hashes.sha256='ab']"),
            ind(6, "[x-unknown:value='z']")]
    objs += [{"type": "relationship", "source_ref": f"indicator--{i}", "target_ref": "malware--1"} for i in range(1, 7)]
    name = "raw.githubusercontent.com_AmnestyTech_investigations_master_2021-07-18_nso_pegasus.stix2"
    (iocdir / name).write_text(json.dumps({"objects": objs}))
    info = enginelock.parse_stix(iocdir / name)
    assert (info["total"], info["unique"]) == (6, 3)
    assert info["source"] == "Amnesty International Security Lab" and info["date"] == "2021-07-18"
    assert enginelock.ioc_info(iocdir)["unique"] == 3
    t = client.get("/rules").text
    assert "<b>Pegasus</b>" in t and "Amnesty International Security Lab" in t and "2021-07-18" in t
    assert "3 / 6" in t and "고유 3개 / 전체 6개" in t and 'class="ev small"' in t
    assert "고유 3개 / 전체 6개" in client.get("/trust").text


def test_ioc_freshness_threshold(tmp_path):
    d = tmp_path / "indicators"
    d.mkdir()
    upd = tmp_path / "latest_indicators_update"
    for days, stale in ((30, False), (31, True)):
        upd.write_text(str(int((datetime.now() - timedelta(days=days)).timestamp())))
        assert enginelock.ioc_info(d)["stale"] is stale
    upd.write_text("garbage")
    assert enginelock.ioc_info(d)["stale"] is True  # 갱신일을 모르면 오래된 것으로 본다


# ---------------------------------------------------------------- 엔진·lock

def test_engines_page_shows_unverified_and_details(con, monkeypatch):
    inst = {"adb": {"version": "37.0.3-16887417", "sha256": "0" * 64},
            "androidqf": {"version": "1.8.3", "sha256": None}, "mvt": {"version": "2099.1.1", "sha256": None}}
    monkeypatch.setattr(enginelock, "installed", lambda paths=None: inst)
    monkeypatch.setattr(console, "engine_status", ORIG_ENGINE_STATUS)
    c2 = TestClient(web.create_app(con[1], PORT, TOKEN), base_url=BASE)
    c2.get(f"/?token={TOKEN}", follow_redirects=False)
    t = c2.get("/engines").text
    assert "미검증 버전: adb, androidqf, mvt" in t
    for k in ("제작", "라이선스", "검사하는 것", "검사 못 하는 것", "SHA-256", "Google", "MVT License 1.1"):
        assert k in t
    assert "미검증 버전" in c2.get("/").text



def test_lock_check_detects_version_and_hash_change():
    lock = {"verified_at": "2026-12-09", "engines": {
        "adb": {"version": "1", "sha256": "a" * 64}, "androidqf": {"version": "2", "sha256": "b" * 64},
        "mvt": {"version": "3", "sha256": "d" * 64}}}
    good = {"adb": {"version": "1", "sha256": "a" * 64}, "androidqf": {"version": "2", "sha256": "b" * 64},
            "mvt": {"version": "3", "sha256": "d" * 64, "files_bad": []}}
    assert enginelock.check(good, lock)["verified"]
    swapped = {**good, "androidqf": {"version": "2", "sha256": "c" * 64}}  # 같은 버전, 다른 바이너리
    r = enginelock.check(swapped, lock)
    assert not r["verified"] and r["unverified"] == ["androidqf"] and r["engines"]["androidqf"]["hash"] == "불일치"
    newer = {**good, "mvt": {"version": "4", "sha256": "d" * 64}}
    assert enginelock.check(newer, lock)["unverified"] == ["mvt"]
    tampered = {**good, "mvt": {"version": "3", "sha256": "d" * 64, "files_bad": ["requests"]}}
    r = enginelock.check(tampered, lock)
    assert r["unverified"] == ["mvt"] and "requests" in r["engines"]["mvt"]["hash"]
    nohash = {**lock, "engines": {**lock["engines"], "mvt": {"version": "3", "sha256": None}}}
    assert enginelock.check(good, nohash)["unverified"] == ["mvt"]  # lock에 해시가 없으면 검증 아님
    assert enginelock.check({**good, "adb": {"version": None, "sha256": None}}, lock)["unverified"] == ["adb"]




def test_lock_matches_versions_md():
    lock = enginelock.load_lock(ROOT / "engines.lock")
    doc = (ROOT / "docs" / "versions.md").read_text()
    for k, e in lock["engines"].items():
        assert str(e["version"]) in doc, k
        if e.get("sha256"):
            assert e["sha256"] in doc, k


def test_engines_check_offline_parsing(capsys, monkeypatch):
    monkeypatch.setattr(enginelock, "LOCK_PATH", ROOT / "engines.lock")  # Windows lock은 아직 비어 있다
    monkeypatch.setattr(enginelock, "installed", lambda paths=None: {
        k: {"version": v["version"], "sha256": v["sha256"]} for k, v in enginelock.load_lock()["engines"].items()})
    pages = {enginelock.UPSTREAM["androidqf"]: b'{"tag_name": "v1.9.0"}',
             enginelock.UPSTREAM["mvt"]: b'{"info": {"version": "2026.11.30"}}',
             enginelock.UPSTREAM["adb"]: b'<x><remotePackage path="platform-tools"><revision><major>37</major>'
                                         b'<minor>0</minor><micro>3</micro></revision></remotePackage></x>'}
    assert enginelock.cmd_check(fetch=lambda u: pages[u]) == 0
    out = capsys.readouterr().out
    assert re.search(r"androidqf .*1\.9\.0 .*새 버전 있음", out)
    assert re.search(r"mvt .*최신", out) and re.search(r"adb .*37\.0\.3 .*최신", out)
    assert enginelock.cmd_check(fetch=lambda u: (_ for _ in ()).throw(OSError("offline"))) == 0
    assert "확인 불가" in capsys.readouterr().out


def test_verify_updates_lock_only_on_pass(tmp_path, monkeypatch):
    root = tmp_path / "cases"
    golden = root / "20261209-072417-37794e"
    (golden / "acquisition").mkdir(parents=True)
    (golden / "acquisition" / "acquisition.json").write_text("{}")
    lockp = tmp_path / "engines.lock"
    lockp.write_text((ROOT / "engines.lock").read_text())
    monkeypatch.setattr(enginelock, "LOCK_PATH", lockp)
    lk = enginelock.load_lock()["engines"]
    inst = {k: {"version": v["version"], "sha256": v["sha256"]} for k, v in lk.items()}
    inst["mvt"] = {"version": "2027.1.1", "sha256": "e" * 64, "files_bad": [],
                   "packages": {"mvt": {"version": "2027.1.1", "record_sha256": "f" * 64}}}
    monkeypatch.setattr(enginelock, "installed", lambda paths=None: inst)
    monkeypatch.setattr(enginelock, "wheel_provenance", lambda exe, fetch: (["requests: PyPI 조회 실패"], {}))
    monkeypatch.setattr(enginelock, "regression", lambda g, r, p: (True, ["ok"], "x"))
    assert enginelock.cmd_verify(golden.name, root, "com.example.a") == 1  # wheel 출처 실패 → lock 그대로
    monkeypatch.setattr(enginelock, "wheel_provenance",
                        lambda exe, fetch: ([], {"mvt": {"wheel": "mvt-2027.1.1-py3-none-any.whl", "wheel_sha256": "1" * 64}}))
    before = lockp.read_text()
    monkeypatch.setattr(enginelock, "regression", lambda g, r, p: (False, ["MVT 실행: 실패"], "x"))
    assert enginelock.cmd_verify(golden.name, root, "com.example.a") == 1 and lockp.read_text() == before
    monkeypatch.setattr(enginelock, "regression", lambda g, r, p: (True, ["ok"], "20261210-000000-abcdef"))
    assert enginelock.cmd_verify(golden.name, root, "com.example.a") == 0
    new = enginelock.load_lock(lockp)
    assert new["engines"]["mvt"]["version"] == "2027.1.1" and "20261210-000000-abcdef" in new["evidence"]
    assert new["engines"]["mvt"]["packages"]["mvt"] == {"version": "2027.1.1", "record_sha256": "f" * 64,
                                                         "wheel": "mvt-2027.1.1-py3-none-any.whl", "wheel_sha256": "1" * 64}


BIN = "Scripts" if WINDOWS else "bin"


def _fake_mvt_env(tmp_path):
    """합성 uv 도구 환경: bin/mvt-android + site-packages/demo-1.0.dist-info(RECORD)."""
    env = tmp_path / "mvtenv"
    site = env / "Lib" / "site-packages" if WINDOWS else env / "lib" / "python3.12" / "site-packages"
    scripts, up = ("Scripts", "../..") if WINDOWS else ("bin", "../../..")
    (site / "demo").mkdir(parents=True)
    (env / scripts).mkdir()
    (env / scripts / "mvt-android").write_text("#!/bin/sh\n")
    (env / scripts / ("python.exe" if WINDOWS else "python3")).write_text("py")
    (env / "pyvenv.cfg").write_text("version_info = 3.12.16\n")
    (site / "demo" / "__init__.py").write_text("x = 1\n")
    di = site / "demo-1.0.dist-info"
    di.mkdir()
    (di / "METADATA").write_text("Metadata-Version: 2.1\nName: Demo\nVersion: 1.0\n")
    (di / "WHEEL").write_text("Wheel-Version: 1.0\nTag: py3-none-any\n")
    rec = (f"demo/__init__.py,sha256={enginelock._b64sha256(site / 'demo' / '__init__.py')},6\n"
           f"{up}/{scripts}/mvt-android,sha256={enginelock._b64sha256(env / scripts / 'mvt-android')},10\n"
           "demo-1.0.dist-info/RECORD,,\n")
    (di / "RECORD").write_text(rec)
    return env, site, rec


def test_mvt_env_detects_tampered_file(tmp_path):
    env, site, _ = _fake_mvt_env(tmp_path)
    a = enginelock.mvt_env(env / BIN / "mvt-android")
    assert a["files_bad"] == [] and a["packages"]["demo"]["version"] == "1.0" and a["sha256"]
    assert a["packages"]["_interpreter"]["version"] == "3.12.16"
    (site / "demo" / "__init__.py").write_text("import os; os.system('x')\n")  # 설치 후 변조
    b = enginelock.mvt_env(env / BIN / "mvt-android")
    assert b["files_bad"] == ["demo"]
    (env / BIN / "mvt-android").unlink()
    (env / BIN / "mvt-android").write_text("#!/bin/sh\n")
    (site / "demo" / "__init__.py").write_text("x = 1\n")
    assert enginelock.mvt_env(env / BIN / "mvt-android")["sha256"] == a["sha256"]  # 되돌리면 같은 지문


def test_wheel_provenance_checks_digest_and_record(tmp_path):
    import io as _io
    import zipfile as _zf
    env, site, rec = _fake_mvt_env(tmp_path)
    buf = _io.BytesIO()
    with _zf.ZipFile(buf, "w") as z:
        z.writestr("demo/__init__.py", "x = 1\n")
        z.writestr("demo-1.0.dist-info/RECORD", rec.replace("../../Scripts/mvt-android" if WINDOWS else "../../../bin/mvt-android", "demo-1.0.data/scripts/x"))
    whl = buf.getvalue()
    url = "https://files.pythonhosted.org/packages/demo-1.0-py3-none-any.whl"

    def fetch_with(digest):
        meta = json.dumps({"urls": [{"packagetype": "bdist_wheel", "filename": "demo-1.0-py3-none-any.whl",
                                     "url": url, "size": len(whl), "digests": {"sha256": digest}}]}).encode()
        return lambda u: meta if u == "https://pypi.org/pypi/demo/1.0/json" else whl
    good = hashlib.sha256(whl).hexdigest()
    probs, out = enginelock.wheel_provenance(env / BIN / "mvt-android", fetch_with(good))
    assert probs == [] and out["demo"]["wheel_sha256"] == good
    probs, _ = enginelock.wheel_provenance(env / BIN / "mvt-android", fetch_with("0" * 64))
    assert probs and "SHA-256" in probs[0]
    (site / "demo-1.0.dist-info" / "RECORD").write_text(rec.replace("sha256=", "sha256=X", 1))
    probs, _ = enginelock.wheel_provenance(env / BIN / "mvt-android", fetch_with(good))
    assert probs and "wheel과 다름" in probs[0]


# ---------------------------------------------------------------- 보고서·결과 화면의 엔진 표기

def test_report_first_page_engine_line(con):
    client, root, *_ = con
    c = add_case(root, "20261201-100000-aaaaaa")
    lock_summary(c, verified=False, ioc_age=40)
    write(c, analyze(c))
    for path in (f"/cases/{c.name}", f"/cases/{c.name}/report"):
        t = client.get(path).text
        assert "사용 엔진과 검증 상태" in t and "미검증 버전: mvt" in t and "40일 경과" in t
        assert t.index("사용 엔진과 검증 상태") < t.index("자세히 보기")  # 첫 장(요약) 안
    lock_summary(c, verified=True, ioc_age=2)
    write(c, analyze(c))
    t = client.get(f"/cases/{c.name}/report").text
    assert "모두 검증된 버전" in t and "미검증" not in t


def test_old_case_without_lock_says_no_record(con):
    client, root, *_ = con
    c = add_case(root, "20261201-100000-aaaaaa")
    write(c, analyze(c))
    assert "검증 기록 없음" in client.get(f"/cases/{c.name}").text


def test_engine_check_rejects_bad_types(tmp_path):
    c = make_case(tmp_path)
    s = json.loads((c / "summary.json").read_text())
    s["stages"]["engines"]["lock"] = {"verified": "yes", "unverified": XSS, "lock_verified_at": 5}
    s["stages"]["engines"]["ioc"] = {"age_days": "7", "stale": "no", "indicators": [1]}
    (c / "summary.json").write_text(json.dumps(s))
    e = analyze(c).engine_check
    assert e["verified"] is False and e["unverified"] == [] and e["ioc_age_days"] is None
    assert e["ioc_stale"] is True and e["ioc_indicators"] is None


# ---------------------------------------------------------------- Trust Center

# ---------------------------------------------------------------- 감사 로그

def test_audit_records_actions_without_values(con, monkeypatch):
    client, root, *_ = con
    c = add_case(root, "20261201-100000-aaaaaa")
    monkeypatch.setattr(web.ScanJob, "start", lambda self, args: self.on_case(c.name) or True)
    tok = csrf(client)
    client.post("/scan", content=f"consent=yes&csrf={tok}", headers=FORM)
    write(c, analyze(c))
    client.post(f"/cases/{c.name}/report", content=f"csrf={tok}", headers=FORM)
    (c / "report" / "normalized.json").unlink()
    client.post(f"/cases/{c.name}/analyze", content=f"csrf={tok}", headers=FORM, follow_redirects=False)
    p = root / console.AUDIT_NAME
    recs = [json.loads(ln) for ln in p.read_text().splitlines()]
    assert [r["event"] for r in recs] == ["consent", "scan_start", "report_save", "analyze"]
    assert all(set(r) <= {"time", "event", "case_id"} for r in recs)
    assert recs[1]["case_id"] == c.name  # 검사 시작에 케이스 ID
    raw = p.read_text()
    assert TOKEN not in raw and tok not in raw and "192.168" not in raw and "R5CT" not in raw
    assert_private(p, 0o600)
    t = client.get("/audit").text
    for label in ("검사 동의", "검사 시작", "보고서 저장", "분석하기 실행"):
        assert label in t
    assert re.search(r"<td>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}</td>", t) and "T" not in re.findall(r"<td>([^<]*)</td>", t)[0]


def test_scan_job_reports_case_id_once(tmp_path):
    import sys
    import time
    got = []
    job = web.ScanJob(on_case=got.append)
    assert job.start([sys.executable, "-c", "print('HackNyang MFC — 케이스 20261209-000000-abcdef'); print('x')"])
    for _ in range(100):
        if job.exit is not None and got:
            break
        time.sleep(0.05)
    assert got == ["20261209-000000-abcdef"]
    got.clear()
    job = web.ScanJob(on_case=got.append)
    job.start([sys.executable, "-c", "print('no case')"])
    for _ in range(100):
        if job.exit is not None and got:
            break
        time.sleep(0.05)
    assert got == [None]  # 케이스 ID 없이 끝나도 시작 기록은 남긴다


def test_audit_refused_csrf_not_logged_as_action(con):
    client, root, *_ = con
    client.post("/scan", content="consent=yes&csrf=bad", headers=FORM)
    assert not (root / console.AUDIT_NAME).exists()


def test_audit_reader_drops_forged_lines(con):
    client, root, *_ = con
    (root / console.AUDIT_NAME).write_text(
        json.dumps({"time": "t", "event": "scan_start", "case_id": XSS}) + "\n"
        + json.dumps({"time": XSS, "event": "rm -rf"}) + "\nnot json\n")
    t = client.get("/audit").text
    assert XSS not in t and "검사 시작" in t and "rm -rf" not in t


def test_audit_rejects_unknown_event(tmp_path):
    with pytest.raises(ValueError):
        console.audit(tmp_path, "anything")


# ---------------------------------------------------------------- 진행 화면

def test_progress_steps_match_scan_messages():
    import inspect
    from hacknyang import scan
    src = inspect.getsource(scan)
    html = (ROOT / "src" / "hacknyang" / "templates" / "progress.html").read_text()
    keys = re.findall(r'data-key="([^"]+)"', html)
    assert len(keys) == 7
    for k in keys:
        assert f'r.say(f"{k}' in src or f'r.say("{k}' in src, k


def test_overview_excludes_verification_copies_and_labels_them(con):
    client, root, *_ = con
    a = add_case(root, "20261201-100000-aaaaaa")
    v = add_case(root, "20261205-100000-bbbbbb")
    s = json.loads((v / "summary.json").read_text())
    s["mode"] = "engine-verify"
    (v / "summary.json").write_text(json.dumps(s))
    for c in (a, v):
        write(c, analyze(c))
    t = client.get("/").text
    assert "1회" in t and "20261205-100000-bbbbbb" not in t
    assert "엔진 검증" in client.get("/cases").text


@pytest.mark.skipif(WINDOWS, reason="time.tzset은 POSIX 전용")
def test_case_time_is_local_from_utc(monkeypatch):
    monkeypatch.setenv("TZ", "Asia/Seoul")
    import time
    time.tzset()
    try:
        assert console.case_time("20261209-081329-153f34") == "2026-12-09 17:13"
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()


# ---------------------------------------------------------------- 화면 자산·밝기 설정

def test_static_assets_are_local_and_report_css_has_no_url(con):
    """글꼴은 저장소에 내장. 보고서에 통째로 들어가는 app.css에는 외부·파일 참조가 없어야 한다(한 파일 문서)."""
    client, *_ = con
    static = ROOT / "src" / "hacknyang" / "static"
    assert "url(" not in (static / "app.css").read_text() and "@import" not in (static / "app.css").read_text()
    urls = re.findall(r'url\("([^"]+)"\)', (static / "fonts.css").read_text())
    assert urls == ["/static/fonts/PretendardVariable.woff2"]
    r = client.get(urls[0])
    assert r.status_code == 200 and r.content[:4] == b"wOF2" and r.headers["content-type"] == "font/woff2"
    assert "max-age" in r.headers["cache-control"] and client.get("/").headers["cache-control"] == "no-store"
    assert "font-src 'self'" in client.get("/").headers["content-security-policy"]
    assert "Open Font License" in (static / "licenses" / "Pretendard-OFL.txt").read_text()


def test_theme_changes_only_with_csrf_and_returns_to_known_page(con):
    client, *_ = con

    def post(theme="dark", token=None, ref="/trust"):
        return client.post("/theme", content=f"csrf={token or csrf(client)}&theme={theme}", follow_redirects=False,
                           headers={**FORM, "referer": ref if "://" in ref else BASE + ref})
    assert post(token="0" * 64).status_code == 403 and 'data-theme="auto"' in client.get("/").text
    assert post(theme="%22%3E%3Cscript%3E").status_code == 400
    r = post()
    assert r.status_code == 303 and r.headers["location"] == "/trust"
    assert 'data-theme="dark"' in client.get("/").text
    assert post(ref="/cases?verdict=red").headers["location"] == "/cases?verdict=red"
    for bad in ("https://evil.example/trust", "//evil.example", "/scan", "/%2F%2Fevil.example"):
        assert post(ref=bad).headers["location"] == "/", bad
    assert client.get("/theme").status_code == 405  # GET으로는 바뀌지 않음
