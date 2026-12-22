"""AndroidQF 자동 응답 래퍼 — 합성(가짜 엔진) 테스트. 결과는 VERIFIED (synthetic)이며 실제 엔진 성공 근거가 아니다."""
import os
import sys
from pathlib import Path

import pytest

if sys.platform == "win32":
    pytest.skip("1.8.3 pty 래퍼는 POSIX 전용(Windows는 1.8.4 무인 플래그)", allow_module_level=True)

from hacknyang.androidqf import build_args, run_androidqf

FAKE = Path(__file__).parent / "fixtures" / "fake_androidqf.py"


def run(tmp_path, scenario, **kw):
    os.environ["FAKE_AQF_SCENARIO"] = scenario
    log = tmp_path / "androidqf-console.log"
    return run_androidqf([sys.executable, str(FAKE)], cwd=tmp_path, log_path=log, **kw), log


def test_normal_answers_no_backup_no_download(tmp_path):
    r, log = run(tmp_path, "normal")
    assert r.ok, r.reason
    assert r.answered == {"Backup": "No backup", "Download": "Do not download any"}
    assert log.stat().st_mode & 0o777 == 0o600


def test_conditional_intrusion_logs_prompt(tmp_path):
    r, _ = run(tmp_path, "with_il")
    assert r.ok, r.reason
    assert r.answered["Intrusion Logs"] == "No"


def test_unknown_prompt_aborts(tmp_path):
    r, _ = run(tmp_path, "remove")
    assert not r.ok and r.reason == "unexpected prompt:Remove"


def test_hang_times_out(tmp_path):
    r, _ = run(tmp_path, "hang", timeout_s=2)
    assert not r.ok and r.reason == "timeout"


def test_nonzero_exit_is_failure(tmp_path):
    r, _ = run(tmp_path, "exit_fail")
    assert not r.ok and r.reason == "exit code 1"


def test_missing_completion_marker_is_failure(tmp_path):
    r, _ = run(tmp_path, "no_finish")
    assert not r.ok and r.reason == "no completion marker"


@pytest.mark.parametrize("bad", ["com.a;id", "a b", "-s x", "", "x$(id)", "a" * 65])
def test_target_validation_rejects_injection(tmp_path, bad):
    with pytest.raises(ValueError):
        build_args(Path("/x/androidqf"), tmp_path, serial=bad)


def test_build_args_shape(tmp_path):
    assert build_args(Path("/t/androidqf"), tmp_path, connect="192.0.2.1:15555") == [
        "/t/androidqf", "-connect", "192.0.2.1:15555", "-output", str(tmp_path)]
    with pytest.raises(ValueError):
        build_args(Path("/t/androidqf"), tmp_path, serial="a", connect="b:1")
