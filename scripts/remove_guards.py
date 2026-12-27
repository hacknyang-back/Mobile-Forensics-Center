#!/usr/bin/env python3
"""안전장치를 하나씩 빼고, 시험이 정말 알아채는지 본다. 저장소는 고치지 않는다(임시 사본에서 한다).

    uv run python scripts/remove_guards.py            # 모두
    uv run python scripts/remove_guards.py 원본 앱     # 이름에 이 낱말이 든 것만
빼도 시험이 통과하면 그 안전장치는 지켜지지 않는 것이다 → 종료 코드 1."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BREAK, KEY, SHORT = "tests/test_break_rules.py", "tests/test_answer_key.py", "tests/test_shortest_breaks.py"
A, S, E, C, M = (f"src/hacknyang/{n}.py" for n in ("analyze", "scan", "engines", "case", "models"))
# (무엇을 빼나, 파일, 원래 글, 바꿀 글, 알아채야 할 시험)
GUARDS = [
    ("오류 문장을 답으로 읽지 않기", E, "    if _REPLY_ERROR.search(text):", "    if False:", [KEY]),
    ("끊긴 앱 목록 알아보기", E, '    if name in ("packages_third_party", "packages_system") and text and not text.endswith("\\n"):', "    if False:", [KEY]),
    ("없거나 빈 수집 파일 알리기", C, "    return {n: why for n in ACQUIRED if (why := _file_problem(acq / n))}", "    return {}", [KEY]),
    ("낡은 지표 알리기", A, '    elif ioc.get("stale") is True:', "    elif False:", [SHORT]),
    ("실패한 항목에 경고를 묻지 않기", A, '    if target is not None and target.status in ("검사 실패", "특이사항 없음"):', "    if False:", [SHORT]),
    ("에뮬레이터일 때만 봐주기", A, "              context_only=emulator)", "              context_only=True)", [KEY]),
    ("시스템 앱인지 모르면 모른다고 하기", A, "            return False if self.third_ok else None  # 시스템", "            return False  # 시스템", [SHORT]),
    ("어느 목록에도 없는 앱 말하기", A, "        return None if self.third_ok else True", "        return False if self.third_ok else True", [SHORT]),
    ("읽지 못한 서비스 이름 말하기", A, '        if odd - set(c.third) and c.get(f"FAIL-{what}") is None:', "        if False:", [SHORT]),
    ("예전 결과의 잘못 읽은 답 말하기", A, "    if misread:", "    if False:", [SHORT]),
    ("MVT를 못 돌렸으면 말하기", A, '    if st in (None, "skipped") and summary.get("stages"):', "    if False:", [KEY, BREAK]),
    ("하지 않은 단계 말하기", A, '    if left:\n        c.add("STAGE-not-done"', '    if False:\n        c.add("STAGE-not-done"', [BREAK]),
    ("모르는 상태를 했다고 하지 않기", A, '        elif st not in ("ok", "skipped", None):', '        elif st in ("partial", "warning"):', [BREAK]),
    ("0바이트를 답으로 읽지 않기", E, '    "accessibility_services": re.compile(r"[\\s\\S]"),', "", [SHORT]),
    ("명령 창의 한 줄 지키기", S, 'print(clean(msg).replace("\\n", " "), flush=True)', "print(msg, flush=True)", [SHORT]),
    ("저장 못 한 검사를 완료라 하지 않기", S, '        overall, code = ("partial", 1) if code == 0 else (overall, code)', "        pass", [BREAK]),
    ("원본이 바뀌면 알리기", A, "    changed = casemod.changed_originals(c.case)", "    changed = {}", [BREAK]),
    ("끼워 넣은 파일 찾기", C, "    return bad + sorted(now.keys() - listed)", "    return bad", [BREAK]),
    ("다 쓴 다음에 바꾸기", C, "        write_private(tmp, data)\n        os.replace(tmp, path)", "        path.unlink(missing_ok=True)\n        write_private(path, data)", [BREAK]),
    ("디스크가 차면 실패로 적기", S, '        r.stage("storage", "failed", reason=f"{code}: disk full or permission error")', "        pass", ["tests/security/test_tc_sec.py"]),
    ("위험한 앱부터 읽기", S, "        for i, pkg in enumerate(order[:MAX_PACKAGE_DUMPS]):", "        for i, pkg in enumerate(third[:MAX_PACKAGE_DUMPS]):", [BREAK]),
    ("못 읽은 앱 알리기", A, "    left = unread_apps(c)\n    if left:", "    left = unread_apps(c)\n    if False:", [BREAK]),
    ("앱 이름 형식 확인하기", E, '            if PACKAGE_RE.fullmatch(name):\n                pkgs.append(name)', "            if name:\n                pkgs.append(name)", [BREAK, "tests/test_rules_and_scan.py"]),
    ("시리얼 가리기", S, "            return engines.mask(s, self.secrets)", "            return s", [BREAK]),
    ("계정과 키 가리기", M, "        s = rx.sub(rep, s)\n    return s", "        pass\n    return s", [BREAK]),
    ("안 보이는 글자 바꾸기", M, '    return _ODD.sub("\\ufffd", s)', "    return s", [BREAK]),
    # 두 겹이라 하나만 빼면 다른 하나가 막아 준다 → 함께 뺀다
    ("긴 글의 두 겹 안전장치", M, ("MAX_REDACT = 4000", r"(?<![\w.+-])[\w.+-]++@[\w.-]+"), ("MAX_REDACT = 10**9", r"[\w.+-]+@[\w.-]+"), [SHORT]),
    ("비교할 때 정체를 모르는 앱 말하기", "src/hacknyang/compare.py", "                ua.add(k)\n", "                pass\n", [SHORT]),
    ("비교할 때 못 본 것 가리기", "src/hacknyang/compare.py", "    if failed is None:\n        return set(QUERIES)", "    return set()", [BREAK]),
]


def main() -> int:
    words = sys.argv[1:]
    todo = [g for g in GUARDS if not words or any(w in g[0] for w in words)]
    missed = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        box = Path(td) / "repo"
        for d in ("src", "tests", "rules", "docs", "scripts"):
            shutil.copytree(ROOT / d, box / d, ignore=shutil.ignore_patterns("__pycache__"))
        for f in ("pyproject.toml", "engines.lock"):
            shutil.copy2(ROOT / f, box / f)
        env = {**os.environ, "PYTHONPATH": str(box / "src"), "PYTHONDONTWRITEBYTECODE": "1"}

        def test(files: list[str]) -> subprocess.CompletedProcess:
            return subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *files], cwd=box, env=env, capture_output=True,
                                  text=True, encoding="utf-8", errors="replace", timeout=1200)
        for name, file, old, new, files in todo:
            src = (box / file).read_text("utf-8")
            olds, news = (old, new) if isinstance(old, tuple) else ((old,), (new,))
            if any(src.count(x) != 1 for x in olds):
                print(f"자리를 못 찾음: {name}")
                missed.append(name)
                continue
            out = src
            for x, y in zip(olds, news, strict=True):
                out = out.replace(x, y)
            (box / file).write_text(out, "utf-8", newline="\n")
            try:
                r = test(files)
                by = next((ln.split("::")[1].split(" ")[0] for ln in r.stdout.splitlines() if ln.startswith("FAILED")), "")
            except subprocess.TimeoutExpired:
                r, by = None, "시간 초과(멈춤)"
            (box / file).write_text(src, "utf-8", newline="\n")
            caught = r is None or (r.returncode == 1 and by)
            print(f"{'알아챔' if caught else '못 알아챔'}: {name} ← {by or (r.stdout[-300:] if r else '')}", flush=True)
            missed += [] if caught else [name]
    print(f"{len(todo)}개 가운데 {len(todo) - len(missed)}개를 시험이 알아챘다")
    return int(bool(missed))


if __name__ == "__main__":
    sys.exit(main())
