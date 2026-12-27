"""트레이스가 어떤 자료에서도 지켜야 할 규칙. 문장이 먼저고, 아래 함수는 그 문장이 깨졌는지만 본다.

R1  하지 않았거나 실패한 검사가 하나라도 있으면 전체 판정이 초록이 되지 않는다.
R2  수집한 원본은 한 바이트도 바뀌지 않는다. 바뀌면 반드시 알린다.
R3  두 검사를 비교할 때, 확인하지 못한 것을 "제거"나 "새로 생김"이라고 하지 않는다.
R4  화면, 한 파일 보고서, 명령 창, 저장한 결과가 같은 말을 한다.
R5  시리얼, 계정, 전화번호, 키는 어디에도 나오지 않는다.
R6  케이블이 빠지거나, 강제로 꺼지거나, 자리가 모자라도 반쪽 결과가 완료로 보이지 않는다.
R7  휴대폰이 보낸 글은 화면을 바꾸거나, 파일 경로를 벗어나거나, 명령이 되지 않는다. 아주 커도 멈추지 않는다.
"""
from __future__ import annotations

import errno
import html
import json
import random
import re
from pathlib import Path

import phone as P
from play import World

from hacknyang import case as casemod
from hacknyang import web

SECRET_USERS = ["alice@laptop", "DESKTOP-SECRET1@pc", P.OWN_KEY]


def secrets_of() -> list[str]:
    out = [P.SERIAL, P.ACCOUNT, P.PHONE_NO, P.PHONE_NO.replace("-", ""), *SECRET_USERS]
    for u in SECRET_USERS:
        key, finger = P._key(u)
        out += [key[:40], finger, finger[:23]]
    return out


def views(case: Path) -> tuple[object, str, str]:
    """(결과, 화면, 한 파일 보고서). 실제 라우트와 같은 길로 만든다."""
    n = web.checked(case)
    assert n is not None
    return n, web.env.get_template("case.html").render(n=n, csrf="x", nav="cases", theme="light", running=False), web.render_report(n)


def counts_in(page: str) -> dict[str, int]:
    return {m[1]: int(m[0]) for m in re.findall(r'<div class="n">(\d+)</div>([^<]+)</div>', page)}


def same_words(case: Path, terminal: str, apps: list[str] = ()) -> list[str]:
    """R4, R5. 깨진 것의 목록. apps는 심은 앱 이름: 이름에 숫자가 든 앱은 전화번호가 아니므로 이름 전체를 지우고 찾는다."""
    n, page, report = views(case)
    bad = []
    saved = json.loads((case / "report" / "normalized.json").read_text("utf-8"))
    summary = json.loads((case / "summary.json").read_text("utf-8"))
    for name, text in (("화면", page), ("보고서", report)):
        plain = html.unescape(text)
        bad += [f"R4 {name}의 개수가 다름"] if counts_in(text) != n.counts else []
        bad += [f"R4 {name}에 판정이 없음"] if n.verdict.label not in plain or n.verdict.sentence not in plain else []
        bad += [f"R4 {name}에 항목이 없음: {f.id}" for f in n.findings if f.title not in plain or f.detail not in plain]
        bad += [f"R4 {name}의 항목 수가 다름"] if text.count('<div class="finding') != len(n.findings) else []
    bad += ["R4 저장한 결과와 화면이 다름"] if saved["counts"] != n.counts or saved["verdict"]["level"] != n.verdict.level else []
    line = next((x for x in terminal.splitlines() if x.startswith("[HackNyang] ")), "")
    said = {m[0]: int(m[1]) for m in re.findall(r"([가-힣 ]+) (\d+)(?:,|$)", line.removeprefix("[HackNyang]"))}
    bad += ["R4 명령 창의 개수가 다름"] if {k.strip(): v for k, v in said.items()} != {k: v for k, v in n.counts.items() if v} else []
    bad += ["R4 명령 창의 결과가 다름"] if f"결과: {summary['overall']} " not in terminal or n.overall != summary["overall"] else []
    outside = {"화면": page, "보고서": report, "명령 창": terminal, "저장한 결과": json.dumps(saved, ensure_ascii=False),
               "검사 요약": json.dumps(summary, ensure_ascii=False), "명령 기록": (case / "commands.jsonl").read_text("utf-8")}
    for a in sorted(apps, key=len, reverse=True):
        outside = {k: t.replace(a, "") for k, t in outside.items()}
    bad += [f"R5 {k}에 가려야 할 값: {s[:12]}" for k, t in outside.items() for s in secrets_of() if s in t]
    return bad


# ---------------------------------------------------------------- 장애: 몇 번째 부름에서 무엇이 끊기나

class Killed(BaseException):
    """강제 종료. 제품이 잡아서는 안 된다."""


class Broken(World):
    """정한 때부터 케이블이 빠져 있거나, 그 자리에서 강제로 꺼진다."""

    def __init__(self, plan: dict, pull_at: int | None = None, kill_at: int | None = None):
        super().__init__(plan)
        self.pull_at, self.kill_at, self.calls = pull_at, kill_at, 0

    def step(self) -> None:
        self.calls += 1
        if self.kill_at is not None and self.calls > self.kill_at:
            raise Killed

    def answer(self, args):
        self.step()
        if Path(args[0]).stem == "adb" and args[1] == "-s" and self.pulled:
            return 1, b"", f"error: device '{P.SERIAL}' not found", False
        if Path(args[0]).stem == "adb" and args[1:] == ["devices"] and self.pulled:
            return 0, b"List of devices attached\n\n", "", False
        return super().answer(args)

    @property
    def pulled(self) -> bool:
        return self.pull_at is not None and self.calls > self.pull_at

    def androidqf(self, args, *a, **k):
        self.step()
        if self.pulled:
            from hacknyang import androidqf
            Path(a[1] if len(a) > 1 else k["log_path"]).write_bytes(b"device not found\n")
            return androidqf.AqfResult(False, 1, "exit code 1")
        return super().androidqf(args, *a, **k)


class FullDisk:
    """정한 횟수만큼만 쓸 수 있는 디스크. 그 뒤의 저장은 절반만 쓰고 실패한다."""

    def __init__(self, writes: int):
        self.left, self.real = writes, casemod.write_private

    def __call__(self, path: Path, data: bytes) -> None:
        self.left -= 1
        if self.left < 0:
            self.real(path, data[:len(data) // 2])
            raise OSError(errno.ENOSPC, "No space left on device")
        self.real(path, data)


# ---------------------------------------------------------------- 남이 쓴 글

EVIL = ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "{{ 7*7 }}", "{% raw %}", "</style><script>", "'; rm -rf / #", "$(reboot)", "`id`",
        "..\\..\\..\\evil", "../../../../etc/passwd", "\u202egnp.exe", "\x1b]0;pwn\x07", "\x00", "a" * 5000, "=cmd|' /C calc'!A0", "\u2028", "&#60;b&#62;"]


def evil_text(r: random.Random) -> str:
    return "".join(r.choice([*EVIL, "com.example.app", " ", "/", "\n", "installer=", "package:", ": granted=true"]) for _ in range(r.randint(1, 6)))
