"""채점: 제품의 결과를 미리 적은 정답에만 견준다. 정답에 없는 경고도 틀린 것으로 센다."""
from __future__ import annotations

import re
from collections import Counter

import answers as A
import phone as P

WARN = {A.SET, A.CHECK, A.SUS, A.IOC}


def words_of(f: dict) -> str:
    return " ".join([f["title"], f["detail"], *(str(e.get("value") or "") + " " + str(e.get("path") or "") for e in f["evidence"])])


def about(text: str, subject: str) -> bool:
    """이름이 통째로 나와야 한다. com.example.bank2 이야기를 com.example.bank 이야기로 세지 않는다."""
    return not subject or re.search(rf"(?<![\w.]){re.escape(subject)}(?!\w|\.\w)", text) is not None


def grade(key: dict, n: dict) -> dict:
    """반환: 다섯 가지 수와 틀린 것의 목록."""
    r = {"right": 0, "missed": [], "false": [], "unseen_ok": [], "colour": None, "items": Counter()}
    fs = [{**f, "_t": words_of(f), "_say": f["title"] + " " + f["detail"]} for f in n.get("findings", [])]
    warn = [f for f in fs if f["status"] in WARN]
    fail = [f for f in fs if f["status"] == A.FAIL]
    explained: set[int] = set()

    for p in key["planted"]:
        a = A.PLANTED[p["item"]]
        hits = [f for f in warn if any(w in f["_t"] for w in a["say"]) and about(f["_t"], p["subject"])
                and bool(f.get("test_ioc")) == (p["item"] == "test_ioc") and A.RANK[f["status"]] <= A.RANK[p["state"]]]
        good = [f for f in hits if f["status"] == p["state"] and bool(f.get("context_only")) == (not p["counts"] and p["item"] != "test_ioc")]
        full = [f for f in good if all(re.search(rf"\b{w}\b", f["_t"]) for w in p["words"])]
        explained |= {id(f) for f in hits}
        kind = "right" if full else "missed"
        r["items"][(p["item"], kind)] += 1
        if full:
            r["right"] += 1
        else:
            r["missed"].append({**p, "said": [(f["id"], f["status"]) for f in hits]})

    for u in key["unseen"]:
        a = A.UNSEEN[u["item"]]
        told = [f for f in fail if any(w in f["_t"] for w in a["say"]) and about(f["_t"], u["subject"])]
        lied = [f["id"] for f in fs if f["status"] == A.OK and any(w in f["title"] for w in a["fine"])]
        explained |= {id(f) for f in told}
        # 지표가 낡았다는 말은 결과 화면과 보고서의 엔진 줄에도 나온다. 그것도 말한 것으로 친다(판정 색은 따로 본다)
        line = u["item"] == "ioc_old" and (n.get("engine_check") or {}).get("ioc_stale") is True
        ok = (bool(told) or line) and not lied
        r["items"][(u["item"], "right" if ok else "unseen_ok")] += 1
        if ok:
            r["right"] += 1
        else:
            r["unseen_ok"].append({**u, "lied": lied})

    # 정답에 없는 말: 멀쩡한 것에 겁주거나, 다 봤는데 못 봤다고 한 것
    topics = [w for u in key["unseen"] for w in A.UNSEEN[u["item"]]["say"]]
    for f in warn + fail:
        if id(f) in explained or (f["status"] == A.FAIL and any(w in f["_t"] for w in topics)):
            continue
        r["false"].append({"id": f["id"], "status": f["status"], "title": f["title"]})
        r["items"][(_topic(f), "false")] += 1

    level = (n.get("verdict") or {}).get("level")
    r["items"][("colour", "right" if level == key["colour"] else "wrong")] += 1
    if level != key["colour"]:
        r["colour"] = {"said": level, "should": key["colour"]}
    return r


def _topic(f: dict) -> str:
    """틀린 말을 묶어 보기 위한 이름. 채점에는 쓰지 않는다."""
    if f["status"] == A.FAIL:
        return "본 것을 못 봤다고 함"
    return next((k for k, a in A.PLANTED.items() if any(w in f["title"] for w in a["say"])), "그 밖의 경고")


def known(plan: dict, wrong: dict) -> dict:
    """알고 남겨 둔 잘못된 경고. 못 본 것이 겹쳐 가릴 방법이 없을 때만이고, 모두 '확인해 보라'는 쪽이다."""
    lost = P.lost(plan)
    out = []
    for f in wrong.get("false", []):
        no_lists = "packages_system" in lost and any(t.get("name") == "packages_third_party" for t in plan["troubles"])
        if f["id"].startswith("MVT-accessibility") and no_lists:
            continue  # 앱 목록 둘을 모두 못 읽어 처음부터 있던 앱인지 모른다
        if f["id"].startswith("MVT-pkg-adb") and plan["emulator"] and "getprop.txt" in lost:
            continue  # 에뮬레이터인지 적힌 파일이 없다
        out.append(f)
    return {k: v for k, v in {**wrong, "false": out}.items() if v}
