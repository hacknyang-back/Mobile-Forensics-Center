"""서버의 답이 늦거나, 한 번 실패하거나, 순서가 뒤섞여도 진행 화면이 사실만 말한다. 화면을 실제 브라우저(Edge나 Chrome)로 띄워 본다.

브라우저가 없는 PC에서는 건너뛴다. 임시 프로필로 띄우므로 쓰고 있는 브라우저에는 영향이 없다."""
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from hacknyang import web

BROWSER = next((p for p in (os.environ.get("HACKNYANG_BROWSER"), shutil.which("google-chrome"), shutil.which("chromium"),
                            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                            r"C:\Program Files\Google\Chrome\Application\chrome.exe") if p and Path(p).is_file()), None)
pytestmark = pytest.mark.skipif(BROWSER is None, reason="Edge나 Chrome이 없음")
CASE = "20261209-000000-abcdef"
START = [f"HackNyang MFC — 케이스 {CASE}", "[엔진] 확인 {}", "[기기] 연결 확인", "[ADB — Google 공식 Android 도구] 시스템 검사 중"]
WHOLE = [*START, "[ADB] ok (조회 17/17, 사용자 앱 1개)", "[AndroidQF] 완료", "[무결성] ok — 파일 3개, hashes.csv 일치 2 / 불일치 0",
         "[MVT] ok — 경고 {} / 원본 재확인 일치", "[HackNyang] 특이사항 없음 3"]


class Slow:
    """제품의 콘솔 앞에 서서 /api/status의 답을 늦추거나 한 번 망친다. 로그인 쿠키는 여기서 넣어 준다."""

    def __init__(self, app, job, moments):
        self.app, self.job, self.moments, self.asked = app, job, list(moments), 0

    async def __call__(self, scope, receive, send):
        import asyncio
        if scope["type"] == "http":
            scope = {**scope, "headers": [*scope["headers"], (b"cookie", f"{web.COOKIE}=t".encode())]}
            if scope["path"] == "/api/status":
                m = self.moments[min(self.asked, len(self.moments) - 1)]
                self.asked += 1
                self.job.lines, self.job.exit = m.get("lines", []), m.get("exit")
                self.job.proc = m.get("proc", object())
                await asyncio.sleep(m.get("wait", 0))
                if m.get("broken"):
                    await send({"type": "http.response.start", "status": 500, "headers": []})
                    return await send({"type": "http.response.body", "body": b"oops"})
        return await self.app(scope, receive, send)


def show(tmp_path, monkeypatch, moments, budget=30_000) -> tuple[str, dict[str, str], bool]:
    """반환: (맨 위 글, {단계: 모양}, 결과 단추가 보이는가)."""
    jobs = []
    real = web.ScanJob.__init__
    monkeypatch.setattr(web.ScanJob, "__init__", lambda self, *a, **k: (real(self, *a, **k), jobs.append(self))[0])
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    (tmp_path / "cases").mkdir()
    slow = Slow(web.create_app(tmp_path / "cases", port, "t"), jobs[0], moments)
    server = uvicorn.Server(uvicorn.Config(slow, host="127.0.0.1", port=port, log_level="error", access_log=False))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    try:
        while not server.started:
            time.sleep(0.02)
        r = subprocess.run([BROWSER, "--headless=new", "--disable-gpu", "--no-first-run", "--no-sandbox" if sys.platform != "win32" else "--disable-sync",
                            f"--user-data-dir={tmp_path / 'profile'}", f"--virtual-time-budget={budget}", "--dump-dom", f"http://127.0.0.1:{port}/progress"],
                           capture_output=True, timeout=120, check=False)
    finally:
        server.should_exit = True
        t.join(20)
    dom = r.stdout.decode("utf-8", "replace")
    state = re.search(r'<p id="state"[^>]*>(.*?)</p>', dom, re.S)
    assert state, (dom[-500:], r.stderr[-500:])
    marks = {k: c.strip() for k, c in re.findall(r'<li data-key="([^"]+)"(?: class="([^"]*)")?>', dom)}
    return state[1], marks, re.search(r'<p id="done" hidden', dom) is None


def test_slow_answers_end_with_the_last_truth(tmp_path, monkeypatch):
    top, marks, button = show(tmp_path, monkeypatch, [{"lines": START, "wait": 3}, {"lines": START, "wait": 1.5},
                                                      {"lines": [*WHOLE, "결과: completed — {}"], "exit": 0, "wait": 3}])
    assert top == "검사 완료" and set(marks.values()) == {"done"} and button


def test_broken_answer_is_not_an_ending(tmp_path, monkeypatch):
    top, marks, button = show(tmp_path, monkeypatch, [{"lines": START}, {"broken": True, "wait": 1},
                                                      {"lines": [*START, "[ADB] failed (조회 0/17, 사용자 앱 0개)", "결과: failed — {}"], "exit": 2, "wait": 2}])
    assert top.startswith("검사 실패") and marks["[ADB"] == "fail" and marks["[MVT"] == "notrun" and button


@pytest.mark.parametrize("moments,want", [([{"lines": START, "wait": 1}], "검사 중입니다"), ([{"lines": START}, {"broken": True}], "상태를 가져오지 못했습니다")])
def test_unfinished_scan_never_says_done(tmp_path, monkeypatch, moments, want):
    top, marks, button = show(tmp_path, monkeypatch, moments, budget=12_000)
    assert top.startswith(want) and "완료" not in top and not button
    assert marks["[MVT"] == "" and marks["[ADB"] == "now"
