"""정답지 채점의 짧은 판(긴 판은 scripts/score_answers.py). 심은 것을 먼저 적고, 그 목록에만 견준다.

"하나라도 맞으면"이 아니라 모두 맞아야 통과한다. 예외는 아래 KNOWN에 까닭과 함께 적은 것뿐이다."""
import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "answerkey"))
import answers  # noqa: E402
import grade  # noqa: E402
import phone  # noqa: E402
import play  # noqa: E402

from hacknyang import analyze, engines  # noqa: E402


def score(tmp_path, seed, big=False):
    plan = phone.make_plan(seed, big)
    key = phone.make_key(plan)
    (tmp_path / "key.json").write_text(json.dumps(key, ensure_ascii=False), "utf-8")
    _, n, _ = play.play(plan, tmp_path / "cases")
    r = grade.grade(key, n)
    return plan, key, {k: r[k] for k in ("missed", "false", "unseen_ok", "colour") if r[k]}


def known(plan: dict, wrong: dict) -> dict:
    """알고 남겨 둔 잘못된 경고. 못 본 것이 겹쳐 가릴 방법이 없을 때만이고, 모두 '확인해 보라'는 쪽이다."""
    lost = phone.lost(plan)
    out = []
    for f in wrong.get("false", []):
        no_lists = "packages_system" in lost and any(t.get("name") == "packages_third_party" for t in plan["troubles"])
        if f["id"].startswith("MVT-accessibility") and no_lists:
            continue  # 앱 목록 둘을 모두 못 읽어 처음부터 있던 앱인지 모른다
        if f["id"].startswith("MVT-pkg-adb") and plan["emulator"] and "getprop.txt" in lost:
            continue  # 에뮬레이터인지 적힌 파일이 없다
        out.append(f)
    return {k: v for k, v in {**wrong, "false": out}.items() if v}


SHORT = [*range(80), 82, 83, 131, 200]  # 뒤의 네 대에는 앞의 80대에 없던 항목이 있다(test_short_run_covers_every_planted_thing)


@pytest.mark.parametrize("part", range(6))
def test_everything_planted_is_said_and_nothing_else(tmp_path, part):
    for seed in SHORT[part::6]:
        d = tmp_path / str(seed)
        d.mkdir()
        plan, _, wrong = score(d, seed)
        assert known(plan, wrong) == {}, (seed, plan["troubles"])


@pytest.mark.parametrize("seed", [1, 2])
def test_phones_with_more_than_300_apps_are_read_completely(tmp_path, seed):
    plan, _, wrong = score(tmp_path, seed, big=True)
    assert len(plan["apps"]) > 280 and known(plan, wrong) == {}


def test_short_run_covers_every_planted_thing():
    """짧은 판에 한 번도 안 나온 항목이 있으면, 통과해도 그 항목은 시험한 것이 아니다."""
    planted, unseen = set(), set()
    for seed in SHORT:
        key = phone.make_key(phone.make_plan(seed))
        planted |= {p["item"] for p in key["planted"]}
        unseen |= {u["item"] for u in key["unseen"]}
    assert planted == set(answers.PLANTED) and unseen == set(answers.UNSEEN)


def test_the_key_does_not_come_from_the_product():
    """정답이 제품의 규칙에서 나오면 규칙이 틀린 것을 영영 모른다."""
    for name in ("answers", "phone", "grade"):
        text = (Path(__file__).parent / "answerkey" / f"{name}.py").read_text("utf-8")
        assert not re.search(r"^\s*(?:from|import) (?:hacknyang|yaml)|importlib|open\(", text, re.M), name


def test_grader_notices_each_kind_of_mistake(tmp_path):
    """채점기가 틀린 결과를 정말 틀렸다고 하는지."""
    plan = phone.make_plan(3)
    plan.update(troubles=[], emulator=False, build_type="user", ioc_age=0, patch_age=0,
                apps=[{"name": "com.example.bank", "installer": "null", "perms": [], "light": []}])
    for k in ("acc", "acc_off", "notif", "admin", "root", "other_keys", "install_ops", "ioc", "disabled"):
        plan[k] = []
    plan.update(system_rw=False, usb=False, shell_used=False, **{"global": {}, "secure": {}})
    key = phone.make_key(plan)
    _, n, _ = play.play(plan, tmp_path / "cases")
    good = grade.grade(key, n)
    assert (good["right"], good["missed"], good["false"], good["unseen_ok"], good["colour"]) == (1, [], [], [], None)
    without = {**n, "findings": [f for f in n["findings"] if "com.example.bank" not in f["title"] and f["status"] != "확인 필요"]}
    assert len(grade.grade(key, without)["missed"]) == 1
    scary = {**n, "findings": [*n["findings"], {"id": "X", "title": "이상한 앱", "detail": "", "status": "의심 흔적 발견", "evidence": []}]}
    assert len(grade.grade(key, scary)["false"]) == 1
    twin = json.loads(json.dumps(n).replace("com.example.bank", "com.example.bank2"))
    assert len(grade.grade(key, twin)["missed"]) == 1
    assert grade.grade(key, {**n, "verdict": {**n["verdict"], "level": "green"}})["colour"] == {"said": "green", "should": "orange"}
    lost = {**key, "unseen": [{"item": "adb_enabled", "subject": "", "why": ""}]}
    assert len(grade.grade(lost, n)["unseen_ok"]) == 1


def test_rules_and_engine_names_the_key_relies_on():
    assert set(phone.KIND) <= set(engines.ADB_QUERIES)
    assert {f"android.permission.{p}" for p in answers.RISKY_PERMS} == set(analyze.load_rules()["sensitive_permissions"])
