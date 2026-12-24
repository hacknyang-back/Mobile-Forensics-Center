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
