"""검사 프로세스를 정말로 강제로 끈다(흉내가 아니라 다른 프로세스). 가짜 adb·AndroidQF·MVT만 쓴다."""
import sys
import time

import pytest
from test_windows_port import fakes  # noqa: F401 (가짜 도구를 고르는 준비)

from hacknyang import osplat, web
from hacknyang.analyze import analyze


@pytest.mark.parametrize("moment", ["[엔진]", "[ADB", "[AndroidQF", "[MVT"])
def test_killed_scan_never_looks_done(fakes, monkeypatch, moment):  # noqa: F811
    if moment == "[MVT":  # 가짜 MVT가 먼저 끝나 버리면 MVT 도중에 끈 것이 아니다
        monkeypatch.setenv("FAKE_MVT_SCENARIO", "hang")
    root = fakes / "cases"
    job = web.ScanJob()
    job.start([sys.executable, "-m", "hacknyang.scan", "scan", "--consent", "--cases-root", str(root)])
    until = time.monotonic() + 60
    while not any(ln.startswith(moment) for ln in job.lines):
        assert time.monotonic() < until and job.running, job.lines
        time.sleep(0.002)
    osplat.kill_tree(job.proc) if osplat.IS_WINDOWS else job.proc.kill()  # 콘솔이 시간 초과 때 끄는 방법 그대로
    while job.running:
        assert time.monotonic() < until
        time.sleep(0.01)
    assert job.exit != 0 and not any(ln.startswith("결과: ") for ln in job.lines), job.lines
    states = web.step_states(job.lines, False)
    assert "now" not in states.values() and "" not in states.values() and states["[HackNyang"] == "notrun"
    case, = root.iterdir()
    n = web.load_normalized(case)
    row = web.list_cases(root)[0]
    assert n is None and row["overall"] != "completed" and row["level"] is None
    # 멈춘 검사를 사용자가 '분석하기'로 다시 분석해도 완료나 초록이 되지 않는다
    again = analyze(case)
    assert again.verdict.level != "green" and again.overall != "completed"
