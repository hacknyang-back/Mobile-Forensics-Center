"""01 문서 13.4(대시보드)·13.5(보고서) 테스트 — VERIFIED (synthetic)."""
import re

import pytest
from fakes import assert_private
from fastapi.testclient import TestClient

from hacknyang import web
from hacknyang.analyze import analyze, write
from test_analyze import make_case

PORT, TOKEN = 8765, "t0k3n-synthetic"
BASE = f"http://127.0.0.1:{PORT}"
XSS = "<script>alert(1)</script><img src=x onerror=alert(2)>"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "device_status", lambda connect: {"ok": True, "text": "기기 1대 연결됨 (R5**)"})
    monkeypatch.setattr(web.console, "engine_status", lambda: ENGINES_OK)  # 실제 엔진 실행 안 함
    monkeypatch.setattr(web.console.enginelock, "IOC_DIR", tmp_path / "no-iocs" / "indicators")
    case = make_case(tmp_path, alerts=[{"level": "HIGH", "module": XSS, "message": XSS + " 010-1234-5678"}])
    write(case, analyze(case))
    started = []
    monkeypatch.setattr(web.ScanJob, "start", lambda self, args: started.append(args) or True)
    client = TestClient(web.create_app(tmp_path, PORT, TOKEN), base_url=BASE)
    return client, case, started


def login(client):
    r = client.get(f"/?token={TOKEN}", follow_redirects=False)
    assert r.status_code == 303
    return r


FORM = "application/x-www-form-urlencoded"
ENGINES_OK = {"rows": [], "verified": True, "unverified": [], "verified_at": "2026-12-09", "evidence": "synthetic"}
# Firefox/Chrome가 Referrer-Policy no-referrer 아래 같은 출처 폼 POST에서 실제로 보내는 형태(Fetch 표준)
BROWSER_NULL = {"origin": "null", "sec-fetch-site": "same-origin", "content-type": FORM}


def csrf_of(client, path="/new"):
    m = re.search(r'name="csrf" value="([0-9a-f]{64})"', client.get(path).text)
    assert m, "csrf hidden input missing"
    return m.group(1)


def test_bind_address_is_loopback():
    import inspect
    src = inspect.getsource(web.serve)
    assert 'host="127.0.0.1"' in src and "0.0.0.0" not in src


def test_requires_token(env):
    client, case, _ = env
    assert client.get("/").status_code == 401
    assert client.get("/api/status").status_code == 401
    assert client.get(f"/?token=wrong").status_code == 403
    assert client.get(f"/cases/{case.name}").status_code == 401


def test_token_sets_strict_httponly_cookie(env):
    client, _, _ = env
    sc = login(client).headers["set-cookie"].lower()
    assert "httponly" in sc and "samesite=strict" in sc
    assert client.get("/").status_code == 200


@pytest.mark.parametrize("host", ["evil.example:8765", "127.0.0.1:9999", "192.168.0.5:8765", ""])
def test_host_header_rejected(env, host):  # DNS rebinding
    client, _, _ = env
    login(client)
    assert client.get("/", headers={"host": host}).status_code == 400


@pytest.mark.parametrize("origin", [None, "http://evil.example", "http://127.0.0.1:9999", "null"])
def test_post_requires_same_origin(env, origin):  # CSRF
    client, _, started = env
    login(client)
    h = {"origin": origin} if origin else {}
    body = f"consent=yes&csrf={csrf_of(client)}"
    r = client.post("/scan", content=body, headers={**h, "content-type": FORM})
    assert r.status_code == 403 and not started


def test_scan_start_takes_no_command_or_path(env):
    client, _, started = env
    login(client)
    r = client.post("/scan", content=f"csrf={csrf_of(client)}&consent=yes&serial=x;reboot&cases_root=/etc&cmd=rm",
                    headers={"origin": BASE, "content-type": "application/x-www-form-urlencoded"},
                    follow_redirects=False)
    assert r.status_code == 303
    args = started[0]
    assert "reboot" not in " ".join(args) and "/etc" not in args and "rm" not in args
    assert args[2:5] == ["hacknyang.scan", "scan", "--consent"]


def test_scan_requires_consent(env):
    client, _, started = env
    login(client)
    r = client.post("/scan", content=f"csrf={csrf_of(client)}", headers={"origin": BASE,
                                                  "content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 200 and "동의가 필요" in r.text and not started


def test_get_does_not_start_scan(env):
    client, _, started = env
    login(client)
    assert client.get("/scan").status_code in (404, 405) and not started


def test_no_cors_and_security_headers(env):
    client, _, _ = env
    login(client)
    r = client.get("/", headers={"origin": "http://evil.example"})
    assert "access-control-allow-origin" not in r.headers
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"


def test_other_methods_rejected(env):
    client, _, _ = env
    login(client)
    assert client.delete("/").status_code == 405


@pytest.mark.parametrize("bad", ["..%2F..%2Fetc", "20261209-000000-abcdeg", "x"])
def test_case_path_traversal(env, bad):
    client, _, _ = env
    login(client)
    r = client.get(f"/cases/{bad}")
    assert r.status_code == 404 if "%2F" in bad else ("결과 없음" in r.text and "다시 분석" not in r.text and "/analyze" not in r.text), r.text[:300]


def test_case_page_escapes_engine_text(env):  # 13.5 XSS
    client, case, _ = env
    login(client)
    r = client.get(f"/cases/{case.name}")
    assert r.status_code == 200
    assert "<script>alert(1)" not in r.text and "&lt;script&gt;" in r.text
    assert "1234-5678" not in r.text  # 마스킹


def test_report_self_contained_escaped_masked(env):
    client, case, _ = env
    login(client)
    r = client.get(f"/cases/{case.name}/report")
    html = r.text
    assert r.status_code == 200 and "<script>alert" not in html and "<img src=x" not in html
    assert not re.search(r'(src|href)="(https?:)?//', html)  # 외부 리소스 없음
    assert "<script" not in html.lower()
    assert 'http-equiv="Content-Security-Policy"' in html and "보증하지 않습니다" in html
    assert "1234-5678" not in html


def test_report_csp_hashes_its_only_style_block(env):
    """보고서 CSP: 'unsafe-inline' 없이 <style> 내용의 SHA-256만, frame-ancestors 'none'(ZAP 10055 Medium 2건 수정)."""
    import base64
    import hashlib
    client, case, _ = env
    login(client)
    r = client.get(f"/cases/{case.name}/report")
    csp = r.headers["content-security-policy"]
    assert "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp and "script-src" not in csp
    styles = re.findall(r"<style>(.*?)</style>", r.text, re.S)
    assert len(styles) == 1 and ' style="' not in r.text
    h = base64.b64encode(hashlib.sha256(styles[0].encode()).digest()).decode()
    assert f"'sha256-{h}'" in csp
    meta = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', r.text).group(1)
    assert f"sha256-{h}" in meta and "frame-ancestors" not in meta  # 저장 파일도 같은 정책(meta에선 무효 지시어 제외)


def test_error_responses_have_content_type(env):
    client, _, _ = env
    login(client)
    r = client.get("/trust/evidence/no-such.json")
    assert r.status_code == 404 and r.headers["content-type"].startswith("text/plain")


def test_report_saved_into_case(env):
    client, case, _ = env
    login(client)
    r = client.post(f"/cases/{case.name}/report", content=f"csrf={csrf_of(client, f'/cases/{case.name}')}",
                    headers={"origin": BASE, "content-type": FORM})
    assert r.status_code == 200
    out = case / "report" / "report.html"
    assert out.is_file()
    assert_private(out, 0o600)


def test_progress_js_uses_textcontent_only():
    js = (web.STATIC / "progress.js").read_text()
    assert ".innerHTML" not in js and "insertAdjacentHTML" not in js and "textContent" in js


def test_templates_have_no_safe_filter_except_report_css():
    for p in (web.STATIC.parent / "templates").glob("*.html"):
        for m in re.finditer(r"\|\s*safe", p.read_text()):
            assert p.name == "report.html" and "css|safe" in p.read_text()


def test_status_never_lists_serial(env, monkeypatch):
    client, _, _ = env
    login(client)
    r = client.get("/")
    assert "R5**" in r.text  # 마스킹된 형태만


# ---- 실제 브라우저 헤더 재현 (Firefox "bad origin" 회귀)

def test_referrer_policy_same_origin(env):
    client, _, _ = env
    login(client)
    assert client.get("/").headers["referrer-policy"] == "same-origin"


def test_browser_null_origin_same_site_with_csrf_allowed(env):
    client, _, started = env
    login(client)
    r = client.post("/scan", content=f"consent=yes&csrf={csrf_of(client)}", headers=BROWSER_NULL,
                    follow_redirects=False)
    assert r.status_code == 303 and len(started) == 1


def test_browser_real_origin_with_csrf_allowed(env):
    client, _, started = env
    login(client)
    r = client.post("/scan", content=f"consent=yes&csrf={csrf_of(client)}",
                    headers={"origin": BASE, "sec-fetch-site": "same-origin", "content-type": FORM},
                    follow_redirects=False)
    assert r.status_code == 303 and len(started) == 1


def test_localhost_origin_allowed(env):
    client, _, started = env
    login(client)
    lh = f"http://localhost:{PORT}"
    r = client.post("/scan", content=f"consent=yes&csrf={csrf_of(client)}",
                    headers={"origin": lh, "host": f"localhost:{PORT}", "content-type": FORM},
                    follow_redirects=False)
    assert r.status_code == 303 and len(started) == 1


@pytest.mark.parametrize("csrf", ["", "0" * 64, "abc"])
def test_null_origin_without_valid_csrf_rejected(env, csrf):
    client, _, started = env
    login(client)
    r = client.post("/scan", content=f"consent=yes&csrf={csrf}", headers=BROWSER_NULL)
    assert r.status_code == 403 and not started


@pytest.mark.parametrize("site", ["cross-site", "same-site", "none", None])
def test_null_origin_cross_site_rejected_even_with_csrf(env, site):
    client, _, started = env
    login(client)
    h = {"origin": "null", "content-type": FORM, **({"sec-fetch-site": site} if site else {})}
    r = client.post("/scan", content=f"consent=yes&csrf={csrf_of(client)}", headers=h)
    assert r.status_code == 403 and not started


def test_valid_origin_without_csrf_rejected(env):
    client, _, started = env
    login(client)
    r = client.post("/scan", content="consent=yes", headers={"origin": BASE, "content-type": FORM})
    assert r.status_code == 403 and not started


def test_report_save_null_origin_needs_csrf(env):
    client, case, _ = env
    login(client)
    assert client.post(f"/cases/{case.name}/report", content="", headers=BROWSER_NULL).status_code == 403
    tok = csrf_of(client, f"/cases/{case.name}")
    assert client.post(f"/cases/{case.name}/report", content=f"csrf={tok}", headers=BROWSER_NULL).status_code == 200


def test_csrf_token_is_not_session_token(env):
    client, _, _ = env
    login(client)
    assert TOKEN not in client.get("/").text


# ---- 옛 케이스 [분석하기] (2차 피드백 4)

@pytest.fixture
def unanalyzed(env):
    client, case, started = env
    (case / "report" / "normalized.json").unlink()
    login(client)
    return client, case


def test_unanalyzed_case_shows_analyze_button(unanalyzed):
    client, case = unanalyzed
    assert f'action="/cases/{case.name}/analyze"' in client.get("/cases").text
    assert "분석하기" in client.get(f"/cases/{case.name}").text


def test_analyze_button_creates_result(unanalyzed):
    client, case = unanalyzed
    r = client.post(f"/cases/{case.name}/analyze", content=f"csrf={csrf_of(client)}",
                    headers={"origin": BASE, "content-type": FORM}, follow_redirects=False)
    assert r.status_code == 303 and (case / "report" / "normalized.json").is_file()
    assert 'class="card verdict' in client.get(f"/cases/{case.name}").text


@pytest.mark.parametrize("headers,body", [
    ({"origin": "http://evil.example", "content-type": FORM}, "csrf"),
    ({"origin": BASE, "content-type": FORM}, ""),
])
def test_analyze_requires_origin_and_csrf(unanalyzed, headers, body):
    client, case = unanalyzed
    content = f"csrf={csrf_of(client)}" if body else ""
    assert client.post(f"/cases/{case.name}/analyze", content=content, headers=headers).status_code == 403
    assert not (case / "report" / "normalized.json").exists()


@pytest.mark.parametrize("bad", ["..", "x", "20261209-000000-abcdeg"])
def test_analyze_rejects_bad_case_id(unanalyzed, bad):
    client, _ = unanalyzed
    r = client.post(f"/cases/{bad}/analyze", content=f"csrf={csrf_of(client)}",
                    headers={"origin": BASE, "content-type": FORM})
    assert r.status_code in (403, 404, 405)


def test_analyze_get_not_allowed(unanalyzed):
    client, case = unanalyzed
    assert client.get(f"/cases/{case.name}/analyze").status_code in (404, 405)
    assert not (case / "report" / "normalized.json").exists()
