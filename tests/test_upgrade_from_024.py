"""v0.2.4가 저장한 검사를 새 버전으로 연다. 흉내가 아니라 v0.2.4 태그의 코드로 검사를 만들어 저장한다."""
import hashlib
import io
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "answerkey"))
import grade  # noqa: E402
import phone  # noqa: E402

from hacknyang import analyze, web  # noqa: E402
from hacknyang.compare import compare  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SEEDS = (3, 7, 11, 19, 23, 42)
MAKE = """
import sys
from pathlib import Path
sys.path[:0] = [sys.argv[1], sys.argv[2]]
import hacknyang, phone, play
assert Path(hacknyang.__file__).is_relative_to(sys.argv[1])
for seed in sys.argv[4:]:
    play.play(phone.make_plan(int(seed)), Path(sys.argv[3]) / seed)
"""


@pytest.fixture(scope="module")
def saved(tmp_path_factory):
    """{씨앗: v0.2.4가 만든 케이스 폴더}"""
    if subprocess.run(["git", "rev-parse", "-q", "--verify", "v0.2.4^{commit}"], cwd=ROOT, capture_output=True, timeout=30, check=False).returncode:
        assert os.environ.get("GITHUB_ACTIONS") != "true", "GitHub에서는 태그까지 받아야 한다(fetch-depth: 0)"
        pytest.skip("v0.2.4 태그가 없는 폴더")
    d = tmp_path_factory.mktemp("v024")
    tar = subprocess.run(["git", "archive", "v0.2.4", "src", "rules", "pyproject.toml", "engines.lock"], cwd=ROOT, capture_output=True, timeout=60, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        t.extractall(d / "old", filter="data")
    subprocess.run([sys.executable, "-c", MAKE, str(d / "old" / "src"), str(ROOT / "tests" / "answerkey"), str(d), *map(str, SEEDS)],
                   check=True, capture_output=True, timeout=300)
    return {s: next((d / str(s)).iterdir()) for s in SEEDS}


def files_of(case: Path) -> dict[str, str]:
    return {p.relative_to(case).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in case.rglob("*") if p.is_file()}


@pytest.mark.parametrize("seed", SEEDS)
def test_old_scan_opens_and_can_be_analysed_again(saved, seed):
    case, plan = saved[seed], phone.make_plan(seed)
    before = files_of(case)
    old = web.checked(case)
    assert old.app_version is None
    page = web.env.get_template("case.html").render(n=old, csrf="x", nav="cases", theme="light", running=False)
    for text in (page, web.render_report(old)):
        assert "v0.2.4까지의 버전이 만든 결과" in text and old.verdict.sentence in text
    assert not any(f.id == "INT-CHANGED" for f in old.findings)  # 예전에 없던 해시 목록을 '바뀜'이라고 하지 않는다
    assert [r["id"] for r in web.list_cases(case.parent)] == [case.name]
    assert files_of(case) == before  # 여는 것만으로는 아무것도 바뀌지 않는다
    # 다시 분석하면 예전에 모은 자료로도 정답과 모두 맞는다
    new = analyze.analyze(case)
    r = grade.grade(phone.make_key(plan), new.model_dump(mode="json"))
    assert grade.known(plan, {k: r[k] for k in ("missed", "false", "unseen_ok", "colour") if r[k]}) == {}
    assert files_of(case) == before


def test_old_scan_compares_with_itself_without_a_change(saved):
    for case in saved.values():
        got = compare(case, case)
        for k in ("third", "accessibility", "notification", "admin"):
            assert got[k]["raw"] in ({"added": [], "removed": []}, {"error": "확인하지 못함"}), (case.name, k)
