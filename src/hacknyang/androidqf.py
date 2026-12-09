"""AndroidQF 1.8.3 무인 실행 래퍼 (docs/phase1/issues.md ISSUE-01 결정).

1.8.3 공식 배포본에는 -non-interactive 계열 플래그가 없고 promptui Select로 질문한다.
가상 터미널(pty)에서 실행하고, 화면의 질문 라벨을 보고 정해진 답만 넣는다.
- 모르는 질문, 기대와 다른 확정, 시간 초과는 즉시 중단하고 실패로 돌려준다(재시도 없음).
- AndroidQF 출력 원문은 log_path(케이스 디렉터리 안)에만 쓰고 반환값에는 넣지 않는다.

근거: androidqf v1.8.3 modules/backup.go·packages.go·intrusion_logs.go, main.go(systemPause),
promptui v0.9.0 select.go(Label "? {{.}}: ", Selected "✔ {{.}}") / keycodes.go(Next=Ctrl-N, Enter=CR).
"""

from __future__ import annotations

import os
import pty
import re
import select
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

KEY_NEXT = b"\x0e"  # readline.CharNext (Ctrl-N)
KEY_ENTER = b"\r"  # readline.CharEnter

# 라벨 -> (선택지 목록(1.8.3 소스 순서), 고를 값). HackNyang 기본 수집 프로필(01 문서 5.2).
ANSWERS: dict[str, tuple[list[str], str]] = {
    "Backup": (["Only SMS", "Everything", "No backup"], "No backup"),
    "Download": (["All", "Only non-system packages", "Do not download any"], "Do not download any"),
    "Intrusion Logs": (["Yes", "No"], "No"),
}

TARGET_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")  # 01 문서 13.1 시리얼 정규식 (ip:port 포함)
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_EVENT = re.compile(
    r"\? (?P<label>[A-Za-z][A-Za-z ]*?): "  # promptui Label
    r"|✔ (?P<sel>[^\r\n]*?)[ \t]*[\r\n]"  # promptui Selected (줄 끝까지 와야 확정)
    r"|Press Enter to finish"  # main.go systemPause
)


@dataclass
class AqfResult:
    ok: bool
    returncode: int | None
    reason: str  # 실패 사유(값 없는 분류 문자열). 성공이면 "completed"
    answered: dict[str, str] = field(default_factory=dict)
    duration_s: float = 0.0


def build_args(exe: Path, output_dir: Path, *, serial: str | None = None, connect: str | None = None) -> list[str]:
    """실제 실행 인자. 둘 중 정확히 하나. 1.8.3 -h에 있는 옵션만 사용."""
    if (serial is None) == (connect is None):
        raise ValueError("serial 또는 connect 중 하나만 지정")
    target = serial if serial is not None else connect
    if not TARGET_RE.fullmatch(target):
        raise ValueError("invalid device target")
    flag = "-serial" if serial is not None else "-connect"
    return [str(exe), flag, target, "-output", str(output_dir)]


def run_androidqf(args: list[str], cwd: Path, log_path: Path, timeout_s: float = 3600,
                  answer_timeout_s: float = 15) -> AqfResult:
    master, slave = pty.openpty()
    start = time.monotonic()
    proc = subprocess.Popen(args, cwd=cwd, stdin=slave, stdout=slave, stderr=slave,
                            start_new_session=True, close_fds=True)
    os.close(slave)
    answered: dict[str, str] = {}
    awaiting: tuple[str, str, float] | None = None  # (label, expected, deadline)
    finished_sent = False
    text = ""
    scan = 0  # text에서 이미 해석한 위치
    reason = "completed"

    def stop(why: str) -> str:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
        return why

    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        while True:
            now = time.monotonic()
            if now - start > timeout_s:
                reason = stop("timeout")
                break
            if awaiting and now > awaiting[2]:
                reason = stop(f"no confirmation for prompt:{awaiting[0]}")
                break
            r, _, _ = select.select([master], [], [], 0.2)
            if r:
                try:
                    chunk = os.read(master, 65536)
                except OSError:  # EIO: 자식이 pty를 닫음
                    chunk = b""
                if not chunk:
                    break
                os.write(fd, chunk)
                text += _ANSI.sub("", chunk.decode("utf-8", "replace"))
            elif proc.poll() is not None:
                break

            # 새 텍스트의 이벤트를 나온 순서대로 처리. 덜 온 부분은 다음 읽기 때 다시 본다.
            for m in _EVENT.finditer(text, scan):
                scan = m.end()
                if m.group("label"):
                    label = m.group("label")
                    if label in answered or (awaiting and awaiting[0] == label):
                        continue  # promptui 재그리기
                    if awaiting or label not in ANSWERS:
                        reason = stop(f"unexpected prompt:{label}")
                        break
                    items, want = ANSWERS[label]
                    os.write(master, KEY_NEXT * items.index(want) + KEY_ENTER)
                    awaiting = (label, want, time.monotonic() + answer_timeout_s)
                elif m.group("sel") is not None:
                    if not awaiting:
                        continue
                    if m.group("sel").strip() != awaiting[1]:
                        reason = stop(f"unexpected selection for prompt:{awaiting[0]}")
                        break
                    answered[awaiting[0]] = awaiting[1]
                    awaiting = None
                elif not finished_sent:  # _FINISH
                    os.write(master, KEY_ENTER)
                    finished_sent = True
            if reason != "completed":
                break
            text, scan = text[scan:], 0  # 처리한 부분은 버려 메모리 일정 유지
        try:
            rc = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            stop("timeout")
            rc = proc.wait()
    finally:
        os.close(fd)
        os.close(master)

    if reason == "completed":
        if awaiting:
            reason = f"exited during prompt:{awaiting[0]}"
        elif rc != 0:
            reason = f"exit code {rc}"
        elif not finished_sent:
            reason = "no completion marker"
    return AqfResult(ok=reason == "completed", returncode=rc, reason=reason,
                     answered=answered, duration_s=round(time.monotonic() - start, 1))
