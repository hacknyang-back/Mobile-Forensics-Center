"""Trust Center 근거(hacknyang trust verify): 가리기, strace·TShark 해석, 증거 제공 조건, trust.yaml 자동 생성·digest."""

import getpass
import hashlib
import json
import re
import socket
from pathlib import Path

import pytest
import yaml
from fakes import WINDOWS
from fastapi.testclient import TestClient

from hacknyang import console, enginelock, trust, web

linux_only = pytest.mark.skipif(WINDOWS, reason="Linux 경로로 쓴 시험. Windows판은 test_trust_windows.py")

ROOT = Path(__file__).resolve().parents[2]
PORT, TOKEN, BASE = 8765, "t" * 43, "http://127.0.0.1:8765"


def test_masker_hides_env_values_and_keeps_public_ip():
    m = trust.Masker(["SECRET-TOKEN"])
    home, user, host = str(Path.home()), getpass.getuser(), socket.gethostname()
    s = (f"{home}/HackNyangLab/x /home/other/y {user}@{host} 10.0.2.2:15555 10.0.0.5 10.0.2.2 "
         f"160.79.104.10 127.0.0.1 0.0.0.0 aa:bb:cc:dd:ee:ff cookie=SECRET-TOKEN version 2026.11.30")
    out = m(s)
    assert trust.leaks(out) == []
    assert "<lan-1>:15555" in out and out.count("<lan-1>") == 2 and "<lan-2>" in out  # 같은 IP는 같은 이름
    assert "160.79.104.10" in out and "127.0.0.1" in out and "0.0.0.0" in out and "2026.11.30" in out
    assert "<token>" in out and "<mac>" in out and "~/HackNyangLab/x" in out
    assert set(trust.leaks(s)) >= {"홈 경로", "사설 IP", "MAC 주소"}


def test_common_word_account_name_is_masked_and_evidence_still_opens(tmp_path, monkeypatch):
    """계정 이름이 'user'처럼 흔한 단어여도 가린 결과를 '노출'로 잘못 보지 않고, 증거 화면도 열린다(Windows PC에서 발견)."""
    monkeypatch.setattr(getpass, "getuser", lambda: "user")
    out = trust.Masker()("owner=user, path=/x")
    assert "<user>" in out and trust.leaks(out) == []
    assert trust.leaks("owner=user") == ["사용자 이름"]  # 가리지 않은 값은 그대로 잡는다
    if WINDOWS:  # 다른 PC에서 만들어 배포한 증거: 보는 사람의 계정 이름과 우연히 같은 단어는 노출이 아니다
        monkeypatch.setattr(trust, "EVIDENCE_DIR", tmp_path)
        (tmp_path / "a.txt").write_bytes(b"user agent")
        t = {"checks": [{"evidence": [{"file": "a.txt", "sha256": hashlib.sha256(b"user agent").hexdigest()}]}]}
        assert trust.evidence_file("a.txt", t) is not None


STRACE = """\
101 execve("/home/u/.venv/bin/python", ["python", "-m", "hacknyang.scan"], 0x1 /* 30 vars */) = 0
102 execve("/usr/local/sbin/adb", ["adb", "devices"], 0x1) = -1 ENOENT (No such file or directory)
102 execve("/t/platform-tools/adb", ["adb", "-s", "10.0.2.2:15555", "shell", "getprop"], 0x1) = 0
103 execve("/t/platform-tools/adb", ["adb", "-s", "x", "shell", "pm list packages -3"], 0x1) = 0
104 execve("/t/platform-tools/adb", ["adb", "-s", "x", "shell", "settings put global adb_enabled 0"], 0x1) = 0
105 execve("/t/platform-tools/adb", ["adb", "-s", "x", "install", "a.apk"], 0x1) = 0
106 execve("/t/androidqf", ["androidqf", "-o", "y"], 0x1) = 0
102 connect(3, {sa_family=AF_INET, sin_port=htons(5037), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
102 connect(4, {sa_family=AF_INET, sin_port=htons(15555), sin_addr=inet_addr("10.0.2.2")}, 16) = 0
107 connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("151.101.0.223")}, 16) = -1 EINPROGRESS
107 connect(6, {sa_family=AF_INET6, sin6_port=htons(53), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::ffff:8.8.8.8", &sin6_addr), sin6_scope_id=0}, 28) = 0
108 bind(7, {sa_family=AF_INET, sin_port=htons(5037), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
108 bind(8, {sa_family=AF_INET, sin_port=htons(5353), sin_addr=inet_addr("0.0.0.0")}, 16) = 0
109 connect(9, {sa_family=AF_UNIX, sun_path="/run/x"}, 110) = 0
"""


def test_parse_strace_finds_external_bind_and_writes():
    s = trust.parse_strace(STRACE, "10.0.2.2")
    assert s["executables"] == {"python": 1, "adb": 4, "androidqf": 1}  # ENOENT(PATH 탐색)은 실행 아님
    assert s["external_connect"] == ["151.101.0.223:443", "8.8.8.8:53"]  # 루프백·검사 대상 제외, v4-mapped 풀기
    assert s["non_loopback_bind"] == ["0.0.0.0:5353"]
    assert len(s["state_changing_adb"]) == 2 and "settings put" in s["state_changing_adb"][0]


@pytest.mark.parametrize("argv,write", [
    (["adb", "-s", "x", "shell", "getprop", "ro.build"], False),
    (["adb", "-s", "x", "shell", "dumpsys", "package"], False),
    (["adb", "connect", "10.0.2.2:15555"], False),
    (["adb", "kill-server"], False),
    (["adb", "-s", "install", "shell", "id"], False),  # 시리얼 이름이 install이어도 명령은 shell
    (["adb", "-s", "x", "uninstall", "com.a"], True),
    (["adb", "reboot"], True),
    (["adb", "-s", "x", "shell", "pm", "grant", "com.a", "p"], True),
    (["adb", "-s", "x", "shell", "pm list packages"], False),
])
def test_adb_writes(argv, write):
    assert trust.adb_writes(argv) is write


CONV = """================================================================================
IPv4 Conversations
                                               |       <-      | |       ->      | |     Total     |
10.0.2.15      <-> 10.0.2.2             36 4096    40 5000    76 9096 0.1 270
10.0.2.15      <-> 160.79.104.10             10 1000    10 1000    20 2000 0.1 270
10.0.2.50       <-> 224.0.0.251               3 300       0 0        3 300 0.1 270
10.0.2.15      <-> 10.0.2.255           1 100       0 0        1 100 0.1 270
"""


def test_tshark_external_comparison():
    ips = trust.conv_ips(CONV)
    assert "160.79.104.10" in ips and "10.0.2.2" in ips
    ext = trust._external(ips, {"10.0.2.15"}, "10.0.2.2")
    assert ext == {"160.79.104.10", "10.0.2.50"}  # 멀티캐스트·브로드캐스트·자기 주소·검사 대상 제외


# ---------------------------------------------------------------- trust.yaml 자동 생성

def fake_row(cid, ok=True, files=()):
    meta = next(c for c in trust.CHECKS if c["id"] == cid)
    return {**meta, **trust.result("v1", ok, f"{cid} 결과"), "date": "2026-12-09", "external": None,
            "evidence": [{"file": f, "sha256": hashlib.sha256((trust.EVIDENCE_DIR / f).read_bytes()).hexdigest()}
                         for f in files]}


@pytest.fixture
def tdir(tmp_path, monkeypatch):
    ev = tmp_path / "evidence"
    ev.mkdir()
    monkeypatch.setattr(trust, "EVIDENCE_DIR", ev)
    monkeypatch.setattr(trust, "TRUST_PATH", tmp_path / "trust.yaml")
    monkeypatch.setattr(trust, "RAW_ROOT", tmp_path / "raw")
    return tmp_path


@linux_only
def test_cmd_verify_only_reruns_selected_and_writes_digest(tdir, monkeypatch):
    calls = []

    def fake(cid):
        def run(cx):
            calls.append(cid)
            cx.save(cid, f"{cid}.txt", f"{cid} 출력 {Path.home()}/x 192.168.0.9")
            return trust.result("v2", cid != "sca", f"{cid} 다시 실행")
        return run
    monkeypatch.setattr(trust, "RUNNERS", {c: fake(c) for c in trust.CHECK_IDS})
    assert trust.cmd_verify(None, None) == 1  # sca 실패 → 1
    t = trust.load()
    assert [c["id"] for c in t["checks"]] == trust.CHECK_IDS and t["digest"] == trust.digest(t["checks"])
    assert t["generator"] == "hacknyang trust verify" and t["checks"][1]["status"] == "FAIL"
    assert all(c["external"] is None and c["asvs"] for c in t["checks"])
    first = {c["id"]: c for c in t["checks"]}
    assert (tdir / "evidence" / "sast.txt").read_text() == "sast 출력 ~/x <lan-1>"  # 가린 사본만 공개
    assert "/home/" in next((tdir / "raw").glob("trust-*/sast.txt")).read_text()  # 원본은 저장소 밖
    calls.clear()
    assert trust.cmd_verify(None, None, ["input"]) == 1
    t2 = {c["id"]: c for c in trust.load()["checks"]}
    assert calls == ["input"] and t2["sast"] == first["sast"] and t2["input"]["result"] == "input 다시 실행"
    # 다시 실행하지 않은 검사도 매핑은 현재 정의를 따른다(결과는 유지)
    monkeypatch.setattr(trust, "CHECKS", [{**c, "asvs": "V0.0.0 새 매핑"} for c in trust.CHECKS])
    trust.cmd_verify(None, None, ["input"])
    sast = trust.load()["checks"][0]
    assert sast["asvs"] == "V0.0.0 새 매핑" and sast["result"] == first["sast"]["result"]


def test_mapping_matches_verified_clause_table():
    """CHECKS의 조항과 standards-mapping.md의 대조 표가 같아야 한다."""
    doc = (ROOT / "docs" / "security" / "standards-mapping.md").read_text("utf-8")
    for key, heading in (("asvs", "OWASP ASVS"), ("iso27037", "ISO/IEC 27037"), ("nist", "NIST SP 800-101")):
        table = doc.split(f"## {heading}", 1)[1].split("\n## ", 1)[0]
        verified = set(re.findall(r"^\| (V?[\d.]+) \|", table, re.M))
        used = {p.split()[0] for c in trust.CHECKS if c[key] != "-" for p in c[key].split(" · ")}
        assert used == verified, key


@linux_only
def test_blocked_runner_error_is_recorded_not_raised(tdir, monkeypatch):
    monkeypatch.setattr(trust, "RUNNERS", {c: (lambda cx: 1 / 0) for c in trust.CHECK_IDS})
    assert trust.cmd_verify(None, None, ["sast"]) == 1
    row = trust.load()["checks"][0]
    assert row["status"] == "BLOCKED" and "ZeroDivisionError" in row["result"]


def test_live_checks_blocked_without_device(tdir):
    cx = trust.Ctx(tdir, None, None)
    for f in (trust.c_behavior, trust.c_network, trust.c_integrity):
        r = f(cx)
        assert r["status"] == "BLOCKED" and "실제 기기 검사 필요" in r["result"]


def test_repo_trust_yaml_is_generated_and_untampered():
    """저장소의 trust.yaml은 자동 생성본이어야 하고, 증거 파일 해시·가리기가 맞아야 한다."""
    t = trust.load()
    assert t["generator"] == "hacknyang trust verify"
    assert t["digest"] == trust.digest(t["checks"]), "trust.yaml을 손으로 고쳤습니다 — hacknyang trust verify"
    assert [c["id"] for c in t["checks"]] == trust.CHECK_IDS
    assert [{k: r[k] for k in c} for r, c in zip(t["checks"], trust.CHECKS)] == trust.CHECKS, "매핑이 옛 값입니다"
    for c in t["checks"]:
        assert c["version"] and c["external"] is None
        for e in c["evidence"]:
            found = trust.evidence_file(e["file"], t)
            assert found is not None, e["file"]


# ---------------------------------------------------------------- 화면·증거 제공

@pytest.fixture
def client(tdir, monkeypatch):
    (tdir / "evidence" / "bandit.json").write_text('{"results": []}')
    (tdir / "evidence" / "zap-report.html").write_text("<html><script>alert(1)</script>ok</html>")
    (tdir / "evidence" / "leak.txt").write_text(f"{Path.home()}/secret")
    (tdir / "evidence" / "notlisted.txt").write_text("x")
    rows = [fake_row(c, files={"sast": ["bandit.json"], "dast": ["zap-report.html"], "input": ["leak.txt"]}
                     .get(c, ())) for c in trust.CHECK_IDS]
    rows[3]["status"], rows[3]["ok"] = "BLOCKED", False
    trust.write(rows)
    monkeypatch.setattr(console, "engine_status", lambda: {"verified": True, "unverified": [], "verified_at": "x",
                                                           "evidence": "", "rows": []})
    monkeypatch.setattr(enginelock, "IOC_DIR", tdir / "none")
    c = TestClient(web.create_app(tdir / "cases", PORT, TOKEN), base_url=BASE)
    c.get(f"/?token={TOKEN}", follow_redirects=False)
    return c


def test_trust_page_columns_and_honest_external(client):
    t = client.get("/trust").text
    for k in ("도구·버전", "자체 검사", "외부 검증", "원본 증거", "OWASP ASVS", "ISO/IEC 27037", "NIST SP 800-101",
              "9/10 통과", "BLOCKED", "외부 검증</span><span class=\"t-v\">없음"):
        assert k in t, k
    assert t.count("<td class=\"muted\">없음</td>") == 10
    assert 'href="/trust/evidence/bandit.json"' in t and "digest 불일치" not in t


def test_trust_page_warns_on_manual_edit(client):
    p = trust.TRUST_PATH
    p.write_text(p.read_text().replace("sast 결과", "모두 안전"))
    assert "digest 불일치" in client.get("/trust").text


def test_evidence_route_allowlist_hash_and_mask(client):
    r = client.get("/trust/evidence/bandit.json")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    h = client.get("/trust/evidence/zap-report.html")
    assert h.status_code == 200 and h.headers["content-security-policy"].startswith("sandbox;")
    assert "script-src" not in h.headers["content-security-policy"]
    for bad in ("leak.txt", "notlisted.txt", "..%2Ftrust.yaml", "BANDIT.json", "x.sh"):
        assert client.get(f"/trust/evidence/{bad}").status_code == 404, bad
    (trust.EVIDENCE_DIR / "bandit.json").write_text('{"results": [1]}')  # 기록 후 바뀐 증거
    assert client.get("/trust/evidence/bandit.json").status_code == 404
    anon = TestClient(web.create_app(Path("/nonexistent"), PORT, TOKEN), base_url=BASE)
    assert anon.get("/trust/evidence/zap-report.html").status_code == 401


def test_report_preview_keeps_its_own_csp(client):
    """미들웨어가 라우트의 CSP를 덮어쓰지 않는다(예전에는 보고서 CSP가 대시보드 CSP로 바뀌었음)."""
    r = client.get("/rules")
    assert r.headers["content-security-policy"] == web.CSP


@linux_only
def test_live_scan_stops_on_last_line_even_if_daemon_holds_pipe(tdir, monkeypatch):
    """adb 서버 데몬처럼 stdout을 물고 남는 자식이 있어도, 검사의 마지막 줄을 보면 끝낸다(이전: EOF를 무한 대기)."""
    import subprocess as sp
    import sys
    import time as _t
    child = ("import subprocess,sys,time;"
             "subprocess.Popen([sys.executable,'-c','import time; time.sleep(120)']);"  # 파이프를 상속한 채 남는 '데몬'
             "print('HackNyang MFC — 케이스 20261209-000000-abcdef');print('요약: <case>/summary.json', flush=True);"
             "time.sleep(120)")
    real_popen = sp.Popen

    def fake_popen(args, **kw):
        if args[0] == "strace":
            return real_popen([sys.executable, "-c", child], **kw)
        return real_popen([sys.executable, "-c", "import time; time.sleep(1)"], **kw)  # 캡처 대신
    monkeypatch.setattr(trust.subprocess, "Popen", fake_popen)
    real_sleep = _t.sleep
    monkeypatch.setattr(trust.time, "sleep", lambda s: real_sleep(min(s, 0.2)))
    calls = []
    monkeypatch.setattr(trust, "run", lambda args, timeout, **kw: calls.append(args[1:]))
    cx = trust.Ctx(tdir, tdir / "cases", "192.0.2.1:15555")
    t0 = _t.monotonic()
    lv = trust.live_scan(cx)
    assert lv["error"] is None and lv["case_id"] == "20261209-000000-abcdef" and _t.monotonic() - t0 < 90
    assert calls == [["kill-server"]]  # 남은 adb 서버를 멈춰 strace가 끝나게 함


@linux_only
def test_stop_escalates_to_sigkill_when_sigterm_ignored():
    """strace '-o FILE PROG'는 기본으로 SIGTERM을 막는다(-I3). 그래도 그룹을 반드시 끝낸다."""
    import subprocess as sp
    import sys
    p = sp.Popen([sys.executable, "-c", "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                  "print('ready', flush=True); time.sleep(60)"], stdout=sp.PIPE, text=True, start_new_session=True)
    p.stdout.readline()
    trust._stop(p, trust.signal.SIGTERM, grace=1)
    assert p.poll() is not None


@linux_only
def test_live_scan_error_blocks_dependents_and_stops_capture(tdir, monkeypatch):
    import subprocess as sp
    import sys
    caps = []
    real_popen = sp.Popen

    def fake_popen(args, **kw):
        if args[0] == "strace" and "-I2" in args:  # 검사 실행만 실패(버전 조회 strace -V는 통과)
            raise OSError("strace 실행 실패")
        if args[0] != "dumpcap" and args[0] != "sg":
            return real_popen(args, **kw)
        p = real_popen([sys.executable, "-c", "import time; time.sleep(60)"], **kw)
        caps.append(p)
        return p
    monkeypatch.setattr(trust.subprocess, "Popen", fake_popen)
    real_sleep = trust.time.sleep
    monkeypatch.setattr(trust.time, "sleep", lambda s: real_sleep(0.1))
    cx = trust.Ctx(tdir, tdir / "cases", "192.0.2.1:15555")
    assert trust.c_behavior(cx)["status"] == "BLOCKED"
    assert trust.c_network(cx)["status"] == "BLOCKED" and trust.c_integrity(cx)["status"] == "BLOCKED"
    assert caps and all(c.poll() is not None for c in caps)  # 캡처가 남지 않음
