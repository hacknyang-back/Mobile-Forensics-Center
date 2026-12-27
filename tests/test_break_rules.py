"""규칙(tests/answerkey/rules.py의 R1~R7)을 무작위로 깨 본다. 깨지면 씨앗을 알려 주므로 같은 순서로 다시 해 볼 수 있다.

긴 판: HACKNYANG_FUZZ=20 을 주면 스무 배를 돌린다. 깨졌던 경우는 가장 짧게 줄여 test_shortest_*로 남긴다."""
import json
import os
import random
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "answerkey"))
import phone  # noqa: E402
import play  # noqa: E402
import rules as R  # noqa: E402

from hacknyang import analyze, engines, models, scan, web  # noqa: E402
from hacknyang import case as casemod  # noqa: E402
from hacknyang import compare as comparemod  # noqa: E402

TIMES = int(os.environ.get("HACKNYANG_FUZZ", "1"))


def seeds(n: int, start: int = 0) -> range:
    return range(start, start + n * TIMES)


def run(world: play.World, root: Path, capsys) -> tuple[int | None, Path | None, str]:
    """검사 한 번. 반환: (종료 코드, 케이스 또는 None, 명령 창). 강제 종료면 코드는 None."""
    root.mkdir(parents=True, exist_ok=True)
    before = set(root.iterdir())
    capsys.readouterr()
    with play.swapped(world, play.tools(root.parent / "tools")):
        try:
            code = scan.scan(play.options(root))
        except R.Killed:
            code = None
    new = set(root.iterdir()) - before
    return code, next(iter(new), None), capsys.readouterr().out


# ================================================================ R1, R4, R5

def test_r1_r4_r5_unseen_is_never_green_and_every_view_agrees(tmp_path, capsys):
    for seed in seeds(40, 5000):
        plan = phone.make_plan(seed)
        key = phone.make_key(plan)
        _, case, screen = run(play.World(plan), tmp_path / str(seed), capsys)
        n = web.load_normalized(case)
        if key["unseen"] or n.counts["검사 실패"]:
            assert n.verdict.level != "green", (seed, plan["troubles"])
        assert R.same_words(case, screen, [a["name"] for a in plan["apps"]]) == [], seed


STAGES = ("engines", "device", "adb", "androidqf", "collector_residue", "integrity", "mvt", "integrity_after_mvt")


@pytest.mark.parametrize("how", ["failed", "partial", "warning", "missing", "skipped", "nonsense"])
@pytest.mark.parametrize("stage", STAGES)
def test_r1_any_stage_that_did_not_finish(tmp_path, capsys, stage, how):
    plan = quiet_phone()
    _, case, _ = run(play.World(plan), tmp_path / "c", capsys)
    assert web.load_normalized(case).verdict.level == "green"  # 다 보았고 위험한 것이 없을 때만 초록이다
    s = json.loads((case / "summary.json").read_text("utf-8"))
    if how == "missing":
        del s["stages"][stage]
    else:
        s["stages"][stage]["status"] = how
    (case / "summary.json").write_text(json.dumps(s), "utf-8")
    assert analyze.analyze(case).verdict.level != "green"


def quiet_phone() -> dict:
    """볼 것을 다 볼 수 있고 위험한 것이 없는 휴대폰."""
    p = phone.make_plan(1)
    p.update(vendor="samsung", model="SM-S942N", android="16", sdk=36, newline="\n", emulator=False, build_type="user", usb=False, patch_age=0,
             disabled=[], acc=[], acc_off=[], notif=[], admin=[], root=[], system_rw=False, other_keys=[], shell_used=False, install_ops=[],
             ioc=[], ioc_age=0, crash_record=False, troubles=[], secure={}, apps=[{"name": "com.example.bank", "installer": phone.PLAY, "perms": [], "light": []}])
    p["global"] = {}
    return p


# ================================================================ R2

def test_r2_originals_are_kept_byte_for_byte(tmp_path, capsys, monkeypatch):
    for seed in seeds(8, 6000):
        plan = phone.make_plan(seed)
        world, sent = play.World(plan), {}
        real = world.answer

        def answer(args, real=real, sent=sent):
            out = real(args)
            if args[1] == "-s" and args[4:6] != ["dumpsys", "package"]:
                sent.setdefault(next(k for k, v in engines.ADB_QUERIES.items() if v == args[4:]), out[1])
            return out
        world.answer = answer
        _, case, _ = run(world, tmp_path / str(seed), capsys)
        for name, data in sent.items():
            assert (case / "adb" / f"{name}.txt").read_bytes() == data, (seed, name)
        if (case / "acquisition" / "acquisition.json").exists():
            for name, data in phone.acquisition(plan).items():
                if name not in ("acquisition.json",):  # 만든 시각이 적힌다
                    assert (case / "acquisition" / name).read_bytes() == data, (seed, name)


@pytest.mark.parametrize("folder", list(casemod.MANIFESTS))
@pytest.mark.parametrize("how", ["one bit", "removed", "added", "emptied", "folder removed"])
def test_r2_any_change_is_announced(tmp_path, capsys, folder, how):
    r = random.Random(f"{folder}{how}")
    _, case, _ = run(play.World(quiet_phone()), tmp_path / "c", capsys)
    assert web.checked(case).verdict.level == "green"
    files = sorted(p for p in (case / folder).rglob("*") if p.is_file() and p.stat().st_size)
    f = r.choice(files)
    for p in files if how == "folder removed" else [f]:
        p.chmod(0o600)
    if how == "one bit":
        data = bytearray(f.read_bytes())
        data[r.randrange(len(data))] ^= 1
        f.write_bytes(data)
    elif how == "removed":
        f.unlink()
    elif how == "added":
        (f.parent / "later.txt").write_text("x")
    elif how == "emptied":
        f.write_bytes(b"")
    else:
        for p in files:
            p.unlink()
    for n in (web.checked(case), analyze.analyze(case)):
        assert any(x.id == "INT-CHANGED" for x in n.findings) and n.verdict.level != "green", (folder, how)
        assert not any(x.id == "INT-OK" for x in n.findings)
    assert "검사한 뒤 원본이 바뀜" in R.views(case)[2]


# ================================================================ R3

FIELDS = {"third": "packages_third_party", "accessibility": "accessibility_services", "notification": "notification_listeners", "admin": "device_policy"}


def test_r3_unseen_is_never_removed_or_added(tmp_path, capsys):
    keys = {"accessibility": "acc", "notification": "notif", "admin": "admin"}
    for seed in seeds(25, 7000):
        r = random.Random(seed)
        a = phone.make_plan(seed)
        b = json.loads(json.dumps(a))
        b["apps"] = [x for x in b["apps"] if r.random() < 0.8] + [{"name": "com.example.newcomer", "installer": "null", "perms": [], "light": []}]
        left = {x["name"] for x in b["apps"]}
        for k in (*keys.values(), "install_ops"):  # 지운 앱은 권한 목록에도 없다
            b[k] = [n for n in b[k] if n in left or n not in {x["name"] for x in a["apps"]}]
        b["acc"] = [*b["acc"], "com.example.newcomer"] if r.random() < 0.5 else b["acc"]
        toggled = set()  # 두 앱 목록 밖의 앱(업무 프로필 등)이 권한을 새로 얻거나 잃는다. 다른 주사위를 써서 앞의 차례를 바꾸지 않는다
        for k, r2 in ((k, random.Random(f"{seed} {k}")) for k in keys):
            if r2.random() < 0.3:
                toggled.add(k)
                names = b[keys[k]]
                b[keys[k]] = [n for n in names if n != "com.example.elsewhere"] if "com.example.elsewhere" in names else [*names, "com.example.elsewhere"]
        b["troubles"] = phone._troubles(r, b) if r.random() < 0.6 else []
        a["troubles"] = phone._troubles(r, a) if r.random() < 0.4 else []
        cases = [run(play.World(p), tmp_path / f"{seed}{i}", capsys)[1] for i, p in enumerate((a, b))]
        got = comparemod.compare(*cases)
        lost = [{t["name"] for t in p["troubles"] if t["kind"] == "query"} for p in (a, b)]
        for k, query in FIELDS.items():
            if any(query in x or "packages_third_party" in x for x in lost):
                assert got[k]["raw"] == got[k]["hacknyang"] == {"error": "확인하지 못함"}, (seed, k)
                continue
            user = [{x["name"] for x in p["apps"]} for p in (a, b)]
            both = not any("packages_system" in x for x in lost)  # 시스템 앱 목록까지 있어야 다른 공간의 앱을 가려낸다
            if k in toggled and not both:
                assert got[k]["raw"] == got[k]["hacknyang"] == {"error": "확인하지 못함"}, (seed, k)
                continue
            has = user if k == "third" else [set(p[keys[k]]) & (u | ({"com.example.elsewhere"} if both else set())) for p, u in zip((a, b), user, strict=True)]
            want = {"added": sorted(has[1] - has[0]), "removed": sorted(has[0] - has[1])}
            assert got[k] == {"raw": want, "hacknyang": want, "agree": True}, (seed, k)
        blind = phone.lost(b) & {"mvt"} or any(t["kind"] in ("aqf", "ioc") and t["how"] in ("dead", "none") for t in b["troubles"])
        if blind:
            assert got["after"]["ioc_real"] is None, seed


# ================================================================ R6

def check_unfinished(code, case, screen, seed) -> None:
    steps = web.step_states(screen.splitlines(), False)
    assert code != 0, seed
    assert "결과: completed" not in screen, seed
    assert set(steps.values()) & {"fail", "notrun"}, (seed, steps)
    n = web.load_normalized(case) if case else None
    if n is not None:
        assert n.overall != "completed" and n.verdict.level != "green", seed
    if case:
        row = next(x for x in web.list_cases(case.parent) if x["id"] == case.name)
        assert row["overall"] != "completed" and row["level"] != "green", seed


def calls_of_a_whole_scan(tmp_path, capsys) -> int:
    w = R.Broken(quiet_phone())
    assert run(w, tmp_path / "whole", capsys)[0] == 0
    return w.calls


def test_r6_cable_pulled_at_every_moment(tmp_path, capsys):
    total = calls_of_a_whole_scan(tmp_path, capsys)
    for at in range(total - 1):
        w = R.Broken(quiet_phone(), pull_at=at)
        code, case, screen = run(w, tmp_path / f"p{at}", capsys)
        n = web.load_normalized(case)
        if code == 0:  # 마지막 조회까지 다 끝난 뒤에 빠졌다
            assert n.verdict.level == "green" and n.counts["검사 실패"] == 0 and at >= total - 4, at
            continue
        check_unfinished(code, case, screen, at)


def test_r6_killed_at_every_moment(tmp_path, capsys):
    total = calls_of_a_whole_scan(tmp_path, capsys)
    for at in range(total):
        code, case, screen = run(R.Broken(quiet_phone(), kill_at=at), tmp_path / f"k{at}", capsys)
        assert code is None
        check_unfinished(1, case, screen, at)


def test_r6_disk_full_at_every_write(tmp_path, capsys, monkeypatch):
    counter = R.FullDisk(10**6)
    monkeypatch.setattr(casemod, "write_private", counter)
    assert run(play.World(quiet_phone()), tmp_path / "whole", capsys)[0] == 0
    total = 10**6 - counter.left
    for at in range(1, total):  # 0번째는 케이스를 만들기도 전이다
        monkeypatch.setattr(casemod, "write_private", _full(counter.real, at))
        code, case, screen = run(play.World(quiet_phone()), tmp_path / f"d{at}", capsys)
        monkeypatch.setattr(casemod, "write_private", counter.real)
        if at == total - 1:  # 결과(normalized.json)만 못 썼다: 검사는 끝났지만 결과가 없다고 해야 한다
            assert code == 1 and web.load_normalized(case) is None and "분석 실패" in screen and "결과: completed" not in screen
            assert web.step_states(screen.splitlines(), False)["[HackNyang"] == "fail"
            continue
        check_unfinished(code, case, screen, at)
        assert "Traceback" not in screen


def _full(real, at):
    f = R.FullDisk(at)
    f.real = real
    return f


def test_r6_two_troubles_at_once(tmp_path, capsys, monkeypatch):
    """케이블이 빠지고 자리도 모자란다. 자료에도 장애가 있다."""
    real = casemod.write_private
    for seed in seeds(25, 8000):
        r = random.Random(seed)
        plan = phone.make_plan(seed)
        world = R.Broken(plan, pull_at=r.randint(3, 30))
        monkeypatch.setattr(casemod, "write_private", _full(real, r.randint(2, 45)))
        code, case, screen = run(world, tmp_path / str(seed), capsys)
        monkeypatch.setattr(casemod, "write_private", real)
        n = web.load_normalized(case)
        assert "Traceback" not in screen, seed
        if code == 0:
            assert not phone.make_key(plan)["unseen"], seed
        elif n is not None:
            assert n.verdict.level != "green", seed


def test_r6_failed_reanalysis_keeps_the_old_result(tmp_path, capsys, monkeypatch):
    _, case, _ = run(play.World(quiet_phone()), tmp_path / "c", capsys)
    before = (case / "report" / "normalized.json").read_bytes()
    n = analyze.analyze(case)
    monkeypatch.setattr(casemod, "write_private", _full(casemod.write_private, 0))
    with pytest.raises(OSError):
        analyze.write(case, n)
    assert (case / "report" / "normalized.json").read_bytes() == before
    assert [p.name for p in (case / "report").iterdir()] == ["normalized.json"]


# ================================================================ R7

def test_r7_text_from_the_phone_stays_text(tmp_path, capsys):
    for seed in seeds(25, 9000):
        r = random.Random(seed)
        plan = phone.make_plan(seed)
        world = play.World(plan)
        real = world.answer

        def answer(args, real=real, r=r):
            rc, out, err, late = real(args)
            if Path(args[0]).stem == "adb" and args[1] == "-s":
                assert all(a.isprintable() and len(a) < 300 for a in args), args  # 남의 글이 명령의 인자가 되지 않는다
                assert args[4:6] != ["dumpsys", "package"] or engines.PACKAGE_RE.fullmatch(args[6]), args
                if r.random() < 0.5:
                    out = out + R.evil_text(r).encode("utf-8", "replace") + b"\n"
            if Path(args[0]).stem == "mvt" and "--output" in args and rc == 0:
                f = Path(args[args.index("--output") + 1]) / "alerts.json"
                try:
                    alerts = json.loads(f.read_text("utf-8")) if f.exists() else []
                except ValueError:  # 반만 쓰고 죽은 MVT. 그대로 둔다
                    return rc, out, err, late
                alerts += [{"level": r.choice(["MEDIUM", "HIGH", R.evil_text(r), None]), "module": r.choice(["aqf_packages", R.evil_text(r), 7]),
                            "message": R.evil_text(r), "matched_indicator": r.choice([None, R.evil_text(r), {"value": R.evil_text(r)}, []])} for _ in range(3)]
                f.write_text(json.dumps(alerts), "utf-8")
            return rc, out, err, late
        world.answer = answer
        root = tmp_path / str(seed)
        _, case, screen = run(world, root, capsys)
        assert {p.name for p in root.iterdir()} == {case.name} and {p.name for p in tmp_path.iterdir()} <= {"tools", *map(str, seeds(25, 9000))}, seed
        assert {p.parent for p in case.rglob("*") if p.is_file()} <= {case, *(case / d for d in (
            "adb", "adb/packages", "acquisition", "acquisition/logs", "acquisition-archive", "mvt", "integrity", "report"))}, seed
        n, page, report = R.views(case)
        for text in (page, report):
            low = text.lower()
            assert "<script>alert" not in low and "<img src=x" not in low and "</style><script" not in low, seed
        for text in (page, report, screen, n.model_dump_json()):
            assert not models._ODD.search(text), seed
        assert n.verdict is not None, seed


HUGE = {"one long word": "a" * 3_000_000, "dots": "a." * 1_500_000, "blank lines": "\n" * 3_000_000, "spaces": " " * 3_000_000, "digits": "1" * 3_000_000,
        "numbers": "1 " * 1_500_000, "colons": "ab:" * 1_000_000, "ats": "a@" * 1_500_000, "slashes": "a/" * 1_500_000, "packages": "package:" * 370_000,
        "granted": "grantedPermissions:\n" * 150_000, "names": "    a.b\n" * 370_000, "quotes": "\"'" * 1_500_000, "serial": "serial=" * 420_000, "long word first": ("a" * 3990 + " b\n") * 750, "almost accounts": "aa.bb.cc.9" * 300_000}


@pytest.mark.parametrize("kind", HUGE)
def test_r7_huge_text_does_not_stall(kind):
    """길이가 두 배면 시간도 두 배쯤이어야 한다. 되돌아가며 찾는 정규식은 여기서 멈춘 것처럼 보인다."""
    text = HUGE[kind]
    t = time.monotonic()
    models.redact(text)
    list(analyze.COMPONENT_RE.finditer(text))
    analyze.PERM_RE.findall(text)
    analyze.OLD_PERM_RE.findall(text)
    analyze.GETPROP_RE.findall(text)
    analyze._app_of(text)
    for q in engines.ADB_QUERIES:
        engines.reply_problem(q, text)
    engines.risky_first(["com.example.a"], text.encode(), text.encode())
    engines.third_party_packages(text.encode())
    assert time.monotonic() - t < 20, kind


def test_r7_thousands_of_apps_and_a_huge_answer(tmp_path, capsys):
    plan = quiet_phone()
    plan["apps"] = [{"name": f"com.example.app{i}", "installer": "null", "perms": ["READ_SMS"], "light": []} for i in range(1200)]
    world = play.World(plan)
    real = world.answer
    world.answer = lambda args: ((0, b"x" * 9_000_000, "", False) if args[4:] == ["dumpsys", "device_policy"] else real(args))
    t = time.monotonic()
    _, case, _ = run(world, tmp_path / "c", capsys)
    n = web.load_normalized(case)
    got = {f.id for f in n.findings}
    assert {f"PERM-runtime-com.example.app{i}" for i in range(1200)} <= got and "FAIL-기기 관리자" in got
    assert time.monotonic() - t < 120


# ================================================================ 앱이 많고 시간이 모자랄 때

def test_risky_apps_are_read_first_when_time_runs_out(tmp_path, capsys, monkeypatch):
    plan = quiet_phone()
    plan["apps"] = [{"name": f"com.example.store{i}", "installer": phone.PLAY, "perms": [], "light": []} for i in range(30)]
    plan["apps"] += [{"name": "com.example.side", "installer": "null", "perms": ["READ_SMS"], "light": []}]
    plan["apps"] += [{"name": "com.example.eyes", "installer": phone.PLAY, "perms": ["CAMERA"], "light": []}]
    plan["acc"] = ["com.example.eyes"]
    clock = {"t": 0.0}
    world = play.World(plan)
    real = world.answer

    def answer(args):
        clock["t"] += 250 if args[4:6] == ["dumpsys", "package"] else 0
        return real(args)
    world.answer = answer
    monkeypatch.setattr(scan.time, "monotonic", lambda: clock["t"])
    code, case, screen = run(world, tmp_path / "c", capsys)
    ids = {f.id: f for f in web.load_normalized(case).findings}
    assert {"PERM-runtime-com.example.eyes", "PERM-runtime-com.example.side", "PERM-LIMIT"} <= set(ids)
    assert "29개" in ids["PERM-LIMIT"].title and code == 1 and "3개만 권한을 읽었습니다" in screen
