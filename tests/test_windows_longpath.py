"""Windows의 260자 경로 제한. 저장·해시 대조·화면은 '\\\\?\\' 경로로, 외부 엔진은 짧은 연결 폴더(junction)로 넘긴다.
가짜 엔진이라 결과는 PASS (synthetic)이다. 진짜 MVT로 본 결과는 docs/windows/PORTING.md."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from fakes import WINDOWS, fake_exe

from hacknyang import case as C
from hacknyang import engines as E
from hacknyang import osplat
from hacknyang.scan import main

pytestmark = pytest.mark.skipif(not WINDOWS, reason="Windows 경로 길이 제한")
PREFIX = "\\\\?\\"


@pytest.fixture
def deep(tmp_path, monkeypatch):
    """아직 만들지 않은 300자 넘는 케이스 루트(접두어 없는 보통 경로)."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))  # 연결 폴더가 진짜 작업 폴더에 생기지 않게
    root = tmp_path.joinpath(*["d" * 50] * 5, "cases")
    assert len(str(root)) > 300
    return root


def links(tmp_path):
    d = tmp_path / "local" / "HackNyang" / "MFC" / "links"
    return list(d.iterdir()) if d.is_dir() else []


def test_case_is_saved_and_hash_checked_beyond_260(deep):
    cid, case = C.new_case(deep)
    f = case / "acquisition" / ("n" * 100) / "a.txt"
    f.parent.mkdir()
    C.write_private(f, b"x")
    m = C.safe_join(case, "integrity", "acquisition.sha256")
    assert C.write_manifest(case / "acquisition", m) == 1
    again = C.resolve_case(deep, cid)
    assert C.verify_manifest(again / "acquisition", again / "integrity" / "acquisition.sha256") == []
    f.chmod(0o600)
    f.write_bytes(b"changed")
    assert C.verify_manifest(again / "acquisition", again / "integrity" / "acquisition.sha256") == [f"./{'n' * 100}/a.txt"]


def test_safe_join_still_blocks_escape_with_long_prefix(deep):
    _, case = C.new_case(deep)
    for parts in (("..", "evil"), ("adb", "..", "..", "evil"), ("C:\\Windows",)):
        with pytest.raises(ValueError):
            C.safe_join(case, *parts)


def test_long_path_prefix_forms():
    assert str(osplat.long_path(Path(r"C:\a\b"))) == PREFIX + r"C:\a\b"
    assert osplat.long_path(Path(PREFIX + r"C:\a")) == Path(PREFIX + r"C:\a")
    assert str(osplat.long_path(Path(r"\\srv\share\x"))) == PREFIX + r"UNC\srv\share\x"
    for p in (r"C:\a\b", r"\\srv\share\x"):
        assert osplat.plain_path(osplat.long_path(Path(p))) == Path(p)


# ------------------------------------------------ 외부 엔진에 넘길 짧은 경로

def test_short_case_is_used_as_is(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    monkeypatch.setattr(osplat, "PLAIN_LIMIT", 400)
    _, case = C.new_case(tmp_path / "c")
    with osplat.short_case(case, 100) as view:
        assert view == osplat.plain_path(case) and not str(view).startswith(PREFIX)
    assert links(tmp_path) == []


def test_long_case_is_reached_through_a_link_that_is_removed(deep, tmp_path):
    _, case = C.new_case(deep)
    C.write_private(case / "adb" / "x.txt", b"hello")
    with osplat.short_case(case, 100) as view:
        assert len(str(view)) + 100 < 260 and (view / "adb" / "x.txt").read_bytes() == b"hello"
        r = E.run([sys.executable, "-c", "import os;print(open('adb/x.txt').read())"], 30, cwd=view)
        assert r.ok and r.out.strip() == b"hello"
    assert links(tmp_path) == []
    assert (case / "adb" / "x.txt").read_bytes() == b"hello"  # 연결만 지우고 자료는 남는다


def test_name_too_long_even_through_a_link_is_an_error_not_a_guess(deep, tmp_path):
    _, case = C.new_case(deep)
    with pytest.raises(OSError):
        with osplat.short_case(case, 300):
            pass
    assert links(tmp_path) == []


# ------------------------------------------------ 검사 전체 흐름

@pytest.fixture
def fakes(monkeypatch, tmp_path):
    for k in ("adb", "androidqf", "mvt"):
        monkeypatch.setenv(f"HACKNYANG_{k.upper()}", fake_exe(k))
    monkeypatch.setenv("FAKE_ADB_LOG", str(tmp_path / "adb.log"))
    monkeypatch.setenv("FAKE_AQF_SCENARIO", "normal")
    monkeypatch.setenv("FAKE_MVT_SCENARIO", "none")
    monkeypatch.setenv("PATH", os.environ["PATH"])


def _scan(root):
    code = main(["scan", "--consent", "--quiet", "--cases-root", str(root)])
    case = next(osplat.long_path(root).iterdir())
    return code, case, json.loads((case / "summary.json").read_text("utf-8"))


def test_scan_completes_under_a_long_root(deep, fakes, tmp_path):
    code, case, s = _scan(deep)
    assert code == 0 and s["overall"] == "completed", s["stages"]
    assert (case / "mvt" / "info.json").is_file() and (case / "report" / "normalized.json").is_file()
    log = (case / "commands.jsonl").read_text("utf-8")
    assert "<case>" in log and "links" not in log and "ddddd" not in log  # 기록에는 실제 경로를 남기지 않는다
    assert links(tmp_path) == []


def test_mvt_module_error_is_not_reported_as_complete(tmp_path, fakes, monkeypatch):
    """MVT는 모듈이 실패해도 종료 코드 0과 info.json을 남긴다. '경고 0건'으로 읽으면 안 된다."""
    monkeypatch.setenv("FAKE_MVT_SCENARIO", "module-error")
    code, case, s = _scan(tmp_path / "cases")
    assert s["stages"]["mvt"]["status"] == "warning" and s["stages"]["mvt"]["failed"] == ["aqf_packages"]
    assert code == 1 and s["overall"] == "partial"
    n = json.loads((case / "report" / "normalized.json").read_text("utf-8"))
    ids = {f["id"]: f for f in n["findings"]}
    assert "aqf_packages" in ids["STAGE-mvt"]["detail"] and ids["STAGE-mvt"]["status"] == "검사 실패"
    assert "IOC-NONE" not in ids and n["verdict"]["level"] != "green"
    assert "발견되지 않았" not in n["verdict"]["sentence"] and "검사하지 못한" in n["verdict"]["sentence"]


def test_no_indicators_is_not_no_match(tmp_path):
    """침해 지표가 0개면 '일치한 항목 없음'은 아무 뜻이 없다. 대조하지 못했다고 말한다."""
    from test_analyze import OK_STAGES, by_id, make_case

    from hacknyang.analyze import analyze
    s = {"case_id": "c", "mode": "device", "overall": "completed",
         "stages": {**OK_STAGES, "engines": {"status": "ok", "ioc": {"indicators": 0, "files": 0}}}}
    n = analyze(make_case(tmp_path, summary=s))
    f = by_id(n)
    assert "IOC-NONE" not in f and f["IOC-EMPTY"].status == "검사 실패" and "발견되지 않았" not in n.verdict.sentence
    assert n.verdict.level == "orange"


def test_mvt_start_error_keeps_its_real_reason(tmp_path, monkeypatch):
    """폴더 연결을 만들지 못한 이유가 권한이면 '경로가 길다'고 하지 않는다."""
    import contextlib

    @contextlib.contextmanager
    def denied(case, longest):
        raise PermissionError(13, "denied")
        yield
    monkeypatch.setattr(osplat, "short_case", denied)
    (tmp_path / "acquisition").mkdir()
    c = E.run_mvt(Path("mvt"), tmp_path, 5)
    assert c.rc is None and "PermissionError" in c.err and "too long" not in c.err


def test_mvt_without_its_log_is_not_ok(tmp_path, fakes, monkeypatch):
    monkeypatch.setenv("FAKE_MVT_SCENARIO", "no-log")
    code, _, s = _scan(tmp_path / "cases")
    assert s["stages"]["mvt"]["status"] == "warning" and code == 1


def test_console_shows_cases_under_a_long_root(deep, fakes):
    from fastapi.testclient import TestClient

    from hacknyang.web import create_app
    _scan(deep)
    app = create_app(deep, 8765, "tok")
    with TestClient(app, base_url="http://127.0.0.1:8765", cookies={"hn_session": "tok"}) as c:
        page = c.get("/cases").text
        cid = next(p.name for p in osplat.long_path(deep).iterdir() if C.CASE_ID_RE.fullmatch(p.name))
        assert cid in page and c.get(f"/cases/{cid}").status_code == 200


# ------------------------------------------------ 임시 폴더

def test_engine_output_does_not_go_to_a_shared_tmpdir(tmp_path):
    """TMPDIR는 Windows의 약속이 아닌데 Python은 먼저 읽는다. 다른 프로그램이 공용 폴더로 바꿔 둔 PC가 실제로 있었다."""
    shared = tmp_path / "shared"
    shared.mkdir()
    out = subprocess.run([sys.executable, "-c", "import hacknyang.engines, tempfile; print(tempfile.gettempdir())"],
                         env={**os.environ, "TMPDIR": str(shared)}, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0 and Path(out.stdout.strip()) != shared, out.stderr
