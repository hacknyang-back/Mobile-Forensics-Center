"""합성 자료 + 진짜 MVT 비교 기록. 비교 자체는 GitHub의 mvt-synthetic 작업이 Linux와 Windows에서 한다."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("compare_synthetic", ROOT / "scripts" / "compare_synthetic.py")
cmp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cmp)


def test_record_matches_the_linux_stage2_result():
    """docs/phase2/stage2-results.md: 합성 픽스처 + 실제 MVT → completed, 경고 0."""
    r = json.loads(cmp.RECORD.read_text("utf-8"))
    assert r["overall"] == "completed" and r["alerts"]["total"] == 0 and r["alerts"]["ioc_matches"] == 0
    assert "completed`, 경고 0" in (ROOT / "docs/phase2/stage2-results.md").read_text("utf-8")


def test_any_difference_is_reported():
    a = {"overall": "completed", "alerts": 0}
    assert cmp.differences(a, dict(a)) == []
    assert len(cmp.differences(a, {"overall": "partial", "alerts": 0, "new": 1})) == 2


def test_fixture_copy_never_gets_old(tmp_path):
    """보안 패치 날짜가 고정이면 90일 뒤부터 '오래된 패치'로 바뀌어 비교가 저절로 실패한다."""
    from datetime import date, timedelta
    f = cmp.fresh_fixture(tmp_path / "f")
    recent = (date.today() - timedelta(days=20)).isoformat()
    text = (f / "acquisition" / "getprop.txt").read_text("utf-8")
    assert recent in text and "2026-11-05" not in text
    assert (f / "adb" / "prop_ro.build.version.security_patch.txt").read_text("utf-8").strip() == recent
    rows = dict(r.rsplit("/", 1)[-1].split(",") for r in (f / "acquisition" / "hashes.csv").read_text("utf-8").split())
    assert rows["getprop.txt"] == cmp.hashlib.sha256((f / "acquisition" / "getprop.txt").read_bytes()).hexdigest()
