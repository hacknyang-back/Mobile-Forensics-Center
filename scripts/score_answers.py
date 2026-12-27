"""정답지 채점: 가짜 휴대폰 여러 대를 만들고, 미리 적은 정답과 제품의 결과를 견준다.

    python scripts/score_answers.py --count 300 --seed 1 --out 결과폴더
    python scripts/score_answers.py --src 다른버전/src ...      # 다른 버전을 같은 자료로 채점
    python scripts/score_answers.py --real-mvt mvt-android ...  # 진짜 MVT로 대조하고, 사라진 경고를 센다

휴대폰마다 정답(key.json)을 먼저 저장한 다음 제품을 돌린다. 한 대라도 틀리면 종료 코드 1.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import time
import tomllib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--count", type=int, default=200)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--big", type=int, default=0, help="앱이 285~460개인 휴대폰을 몇 대 더 볼지")
    ap.add_argument("--src", type=Path, default=ROOT / "src")
    ap.add_argument("--real-mvt", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--show", type=int, default=10, help="틀린 휴대폰을 몇 대까지 자세히 보일지")
    ap.add_argument("--minutes", type=float, default=60, help="이 시간이 지나면 거기까지만 센다")
    o = ap.parse_args()
    o.src = o.src.resolve()
    sys.path[:0] = [str(o.src), str(ROOT / "tests" / "answerkey")]
    import grade
    import phone
    import play
    import hacknyang
    assert Path(hacknyang.__file__).is_relative_to(o.src), hacknyang.__file__

    out = o.out or Path(tempfile.mkdtemp(prefix="mfc-score-"))
    out.mkdir(parents=True, exist_ok=True)
    total, items, wrong, lost, unlike, crashed = Counter(), Counter(), [], [], [], []
    started, done = time.monotonic(), 0
    seeds = [(o.seed + i, False) for i in range(o.count)] + [(o.seed + i, True) for i in range(o.big)]
    for seed, big in seeds:
        if time.monotonic() - started > o.minutes * 60:
            break
        plan = phone.make_plan(seed, big)
        if o.real_mvt:  # 진짜 MVT를 일부러 죽이지는 않는다
            plan["troubles"] = [t for t in plan["troubles"] if t["kind"] != "mvt"]
        key = phone.make_key(plan)
        work = out / "work"
        shutil.rmtree(work, onexc=_unlock) if work.exists() else None
        work.mkdir()
        (work / "key.json").write_text(json.dumps(key, ensure_ascii=False, indent=1), "utf-8")  # 정답이 먼저다
        try:
            case, n, _screen = play.play(plan, work / "cases", o.real_mvt)
        except Exception as e:  # 제품이 죽는 것도 결과다
            crashed.append((seed, big, type(e).__name__, str(e)[:200]))
            continue
        done += 1
        r = grade.grade(key, n)
        items += r["items"]
        total["right"] += r["right"]
        for k in ("missed", "false", "unseen_ok"):
            total[k] += len(r[k])
        total["colour"] += r["colour"] is not None
        total["false_green"] += (r["colour"] or {}).get("said") == "green"
        total["phones_all_right"] += not (r["missed"] or r["false"] or r["unseen_ok"] or r["colour"])
        if r["missed"] or r["false"] or r["unseen_ok"] or r["colour"]:
            total["explained"] += not grade.known(plan, {k: r[k] for k in ("missed", "false", "unseen_ok", "colour") if r[k]})
            wrong.append({"seed": seed, "big": big, "troubles": plan["troubles"], **{k: r[k] for k in ("missed", "false", "unseen_ok", "colour")}})
        if o.real_mvt and n:
            _alerts(case, n, plan, phone, seed, lost, unlike)
    report = {"version": tomllib.loads((o.src.parent / "pyproject.toml").read_text("utf-8"))["project"]["version"], "phones": done, "asked": len(seeds), "seed": o.seed, "seconds": round(time.monotonic() - started, 1),
              "total": dict(total), "items": {f"{a}|{b}": c for (a, b), c in sorted(items.items())}, "crashed": crashed,
              "mvt_lost": lost, "mvt_unlike": unlike, "wrong": wrong}
    (out / "score.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), "utf-8")
    shutil.rmtree(out / "work", onexc=_unlock)
    print(table(report))
    for w in wrong[:o.show]:
        print(json.dumps(w, ensure_ascii=False)[:1500])
    for x in (crashed + lost + unlike)[:o.show]:
        print("!", x)
    print("자세히:", out / "score.json")
    return int(bool(len(wrong) > total["explained"] or crashed or lost or unlike) or done < len(seeds))


def _unlock(func, path, _exc):
    """수집물은 읽기 전용이라 지우기 전에 푼다(이 도구가 만든 임시 자료만)."""
    Path(path).chmod(0o600)
    func(path)


def _alerts(case, n, plan, phone, seed, lost, unlike) -> None:
    """MVT가 말한 경고가 결과의 근거에 하나도 빠짐없이 있는지(조회가 실패한 항목에 근거로만 붙은 것은 사라진 것으로 센다), 정답지의 가짜 MVT가 진짜와 같은 말을 하는지."""
    f = case / "mvt" / "alerts.json"
    if n["stages"].get("mvt") not in ("ok", "warning"):
        return
    alerts = json.loads(f.read_text("utf-8")) if f.is_file() else []
    used = {e["locator"] for x in n["findings"] if x["status"] != "검사 실패" or x["id"].startswith("MVT-") for e in x["evidence"] if e["path"] == "mvt/alerts.json"}
    lost += [(seed, a["module"], a["level"], a["message"][:120]) for i, a in enumerate(alerts) if f"[{i}]" not in used]
    same = lambda rows: Counter((a["level"], a["module"], a["message"], bool(a["matched_indicator"])) for a in rows)  # noqa: E731
    ours, real = same(phone.mvt_result(plan)[0]), same(alerts)
    unlike += [(seed, "가짜에만", *k) for k in (ours - real)] + [(seed, "진짜에만", *k) for k in (real - ours)]


def table(r: dict) -> str:
    t = r["total"]
    rows = [f"제품 v{r['version']}, 휴대폰 {r['phones']}대({r['seconds']}초), 모두 맞은 휴대폰 {t.get('phones_all_right', 0)}대", "",
            "| 항목 | 바르게 | 놓침 | 잘못 위험 | 못 봤는데 괜찮다 |", "|---|---:|---:|---:|---:|"]
    by: dict[str, Counter] = {}
    for k, c in r["items"].items():
        a, b = k.split("|")
        by.setdefault(a, Counter())[b] += c
    for a, c in sorted(by.items()):
        if a != "colour":
            rows.append(f"| {a} | {c['right']} | {c['missed']} | {c['false']} | {c['unseen_ok']} |")
    rows += [f"| **모두** | **{t.get('right', 0)}** | **{t.get('missed', 0)}** | **{t.get('false', 0)}** | **{t.get('unseen_ok', 0)}** |", "",
             f"전체 판정 색이 틀린 휴대폰 {t.get('colour', 0)}대(그중 못 봤거나 위험한데 초록 {t.get('false_green', 0)}대), 멈춘 휴대폰 {len(r['crashed'])}대",
             f"틀린 휴대폰 가운데 까닭을 알고 남겨 둔 것(grade.known) {t.get('explained', 0)}대"]
    return "\n".join(rows)


if __name__ == "__main__":
    sys.exit(main())
