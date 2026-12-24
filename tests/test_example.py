"""예제 검사와 처음 시작 안내(Windows). 예제 자료는 전부 합성이며 기기 결과가 아니다."""
import json
import re
from datetime import date, timedelta
from pathlib import Path

import pytest
from fakes import WINDOWS
from fastapi.testclient import TestClient

from hacknyang import case as C
from hacknyang import console, example, osplat, web, winsetup

HOST = {"origin": "http://127.0.0.1:8765", "content-type": "application/x-www-form-urlencoded"}


def load(case):
    return json.loads((case / "report" / "normalized.json").read_text("utf-8"))


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    root = tmp_path_factory.mktemp("ex") / "cases"
    ids = example.create(root)
    return root, ids


def test_example_needs_no_engine_and_is_marked_everywhere(made):
    root, ids = made
    assert len(ids) == 2 and ids == sorted(ids)  # 뒤에 만든 것이 '고친 뒤'
    for cid in ids:
        case = C.resolve_case(root, cid)
        s = json.loads((case / "summary.json").read_text("utf-8"))
        assert s["mode"] == "example" and "예제" in s["note"]
        assert s["stages"]["adb"]["status"] == "ok" and s["stages"]["device"]["status"] == "skipped"
        assert s["stages"]["integrity"]["hashes_csv"]["mismatch"] == 0 and s["stages"]["integrity"]["status"] == "ok"
        n = load(case)
        mark = next(f for f in n["findings"] if f["id"] == "STAGE-example")
        assert mark["status"] == "검사 미지원" and "실제 휴대폰" in mark["detail"]
        assert "예제" in json.dumps(n["engines"], ensure_ascii=False)


def test_before_and_after_tell_a_story(made):
    root, (a, b) = made
    before, after = (load(C.resolve_case(root, x)) for x in (a, b))
    ids = {f["id"] for f in before["findings"]}
    assert {"SET-USB-DEBUG", "APP-SRC-com.example.flashlight", "PERM-accessibility_services-com.example.flashlight"} <= ids
    assert any(f["test_ioc"] for f in before["findings"])  # 지표 일치가 어떻게 보이는지. 요약 판정에는 넣지 않는다
    assert not any("flashlight" in f["id"] for f in after["findings"])
    assert next(f for f in after["findings"] if f["id"] == "SYS-PATCH")["status"] == "특이사항 없음"
    patch = (C.resolve_case(root, b) / "adb" / "prop_ro.build.version.security_patch.txt").read_text("utf-8").strip()
    assert date.fromisoformat(patch) == date.today() - timedelta(days=20)


def test_package_data_has_no_placeholder_left_and_no_personal_path(made):
    root, ids = made
    for p in C.resolve_case(root, ids[1]).rglob("*"):
        if p.is_file():
            t = p.read_text("utf-8", "replace")
            assert "@RECENT@" not in t, p
    for p in (example.DATA).rglob("*"):
        if p.is_file():
            assert not re.search(r"[A-Z]:\\\\?Users|/home/|/Users/", p.read_text("utf-8")), p


def test_remove_deletes_only_examples(tmp_path):
    root = tmp_path / "cases"
    example.create(root)
    _, real = C.new_case(root)
    C.write_private(real / "summary.json", b'{"mode": "device"}')
    _, broken = C.new_case(root)  # summary.json이 없는 기록은 예제라고 볼 근거가 없다
    assert example.remove(root) == 2
    left = {p.name for p in osplat.long_path(root).iterdir()}
    assert left == {real.name, broken.name}


# ------------------------------------------------ 화면

@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(osplat, "IS_WINDOWS", True)
    monkeypatch.setattr(web, "device_status", lambda connect, props=False: {"ok": False, "text": "없음", "devices": [], "target": None})
    monkeypatch.setattr(console, "engine_status", lambda: {"rows": [], "verified": False, "unverified": ["adb"], "verified_at": "",
                                                          "evidence": "", "setup": {"ready": False, "engines": [], "checked_at": "2026-12-25",
                                                                                      "ioc": {"ok": False, "count": 0, "updated": None, "steps": []}}})
    monkeypatch.setattr(winsetup, "other_adb", lambda: None)
    root = tmp_path / "cases"
    root.mkdir()
    c = TestClient(web.create_app(root, 8765, "tok"), base_url="http://127.0.0.1:8765", cookies={"hn_session": "tok"})
    return c, root


def token(c):
    return re.search(r'name="csrf" value="([0-9a-f]{64})"', c.get("/guide").text).group(1)


@pytest.mark.skipif(not WINDOWS, reason="안내 화면은 Windows판에만 있다")
def test_guide_walks_through_every_step(client):
    c, _ = client
    t = c.get("/guide").text
    for word in ("빌드번호", "USB 디버깅", "허용", "새 검사", "결과 읽기", "USB 디버깅 끄기", "드라이버", "예제 검사"):
        assert word in t, word
    assert t.count("<svg class=\"pic\"") >= 5 and "style=" not in t
    assert 'href="/guide"' in c.get("/").text  # 메뉴와 첫 화면에서 갈 수 있다


@pytest.mark.skipif(not WINDOWS, reason="예제 화면은 Windows판에만 있다")
def test_example_from_the_screen(client, monkeypatch):
    c, root = client
    started = []
    monkeypatch.setattr(web.ScanJob, "start", lambda self, args: started.append(args) or True)
    assert c.post("/example", content="", headers=HOST).status_code == 403
    r = c.post("/example", content=f"csrf={token(c)}", headers=HOST, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/progress"
    assert started[0][1:4] == ["-m", "hacknyang.scan", "example"] and str(C.osplat.long_path(root)) in started[0]


@pytest.mark.skipif(not WINDOWS, reason="예제 화면은 Windows판에만 있다")
def test_every_screen_says_example(client):
    c, root = client
    a, b = example.create(root)
    assert "예제 자료로 보여 주는 화면" in c.get("/").text
    for url in ("/cases", "/reports", f"/cases/{a}", f"/cases/{a}/report", f"/cases/compare?a={a}&b={b}"):
        r = c.get(url)
        assert r.status_code == 200 and "예제" in r.text, url
    assert "엔진 검증 기능 이전에" not in c.get(f"/cases/{a}").text  # 예제에 틀린 설명이 붙지 않는다
    assert "consent.json" not in c.get(f"/cases/{a}/report").text  # 예제에는 동의 기록이 없다
    r = c.post("/example/remove", content=f"csrf={token(c)}", headers=HOST, follow_redirects=False)
    assert r.status_code == 303 and not [p for p in root.iterdir() if C.CASE_ID_RE.fullmatch(p.name)]


@pytest.mark.skipif(not WINDOWS, reason="예제 화면은 Windows판에만 있다")
def test_real_case_replaces_the_example_on_the_overview(client):
    c, root = client
    example.create(root)
    _, real = C.new_case(root)
    C.write_private(real / "summary.json", json.dumps({"case_id": real.name, "mode": "device", "overall": "failed", "stages": {}}).encode())
    from hacknyang.analyze import analyze, write
    write(real, analyze(real))
    t = c.get("/").text
    assert "예제 자료로 보여 주는 화면" not in t and "1회" in t


@pytest.mark.skipif(WINDOWS, reason="Linux 화면은 그대로")
def test_linux_has_no_guide(tmp_path):
    c = TestClient(web.create_app(tmp_path, 8765, "tok"), base_url="http://127.0.0.1:8765", cookies={"hn_session": "tok"})
    assert c.get("/guide").status_code == 404 and not any(m["key"] == "guide" for m in web.NAV)


def test_cli_prints_the_same_steps_as_a_real_scan(tmp_path, capsys):
    assert example.main(tmp_path / "cases", pause=0) == 0
    out = capsys.readouterr().out
    keys = ["HackNyang MFC — 케이스 ", "[엔진]", "[기기]", "[ADB", "[AndroidQF", "[무결성]", "[MVT", "[HackNyang"]
    assert [out.find(k) for k in keys] == sorted(out.find(k) for k in keys) and -1 not in [out.find(k) for k in keys]
    assert out.count("예제") >= 3
