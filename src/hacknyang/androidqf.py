"""AndroidQF 무인 실행. 1.8.3은 pty 래퍼, 1.8.4 이상은 무인 플래그(파일 아래쪽).

1.8.3 래퍼 (docs/phase1/issues.md ISSUE-01 결정).

1.8.3 공식 배포본에는 -non-interactive 계열 플래그가 없고 promptui Select로 질문한다.
가상 터미널(pty)에서 실행하고, 화면의 질문 라벨을 보고 정해진 답만 넣는다.
- 모르는 질문, 기대와 다른 확정, 시간 초과는 즉시 중단하고 실패로 돌려준다(재시도 없음).
- AndroidQF 출력 원문은 log_path(케이스 디렉터리 안)에만 쓰고 반환값에는 넣지 않는다.

근거: androidqf v1.8.3 modules/backup.go·packages.go·intrusion_logs.go, main.go(systemPause),
promptui v0.9.0 select.go(Label "? {{.}}: ", Selected "✔ {{.}}") / keycodes.go(Next=Ctrl-N, Enter=CR).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from . import osplat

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
    import pty  # POSIX 전용: Windows에서는 이 모듈을 import만 하고 이 함수는 부르지 않는다
    import select
    import signal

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


# ---------------------------------------------------------------- 1.8.4 이상: 무인 플래그 (Linux·Windows 공통)

# 근거: androidqf v1.8.4-rc.1 main.go(플래그), acquisition/acquisition.go(zip 최상위에 acquisition.json).
UNATTENDED = ["-non-interactive", "-backup", "none", "-download", "none", "-intrusion-logs", "no",
              "-hash-files", "no", "-browser-history", "no", "-magisk-modules", "no"]
MAX_UNPACK_BYTES = 16 * 1024**3
MAX_UNPACK_FILES = 200_000
STOP_GRACE_S = 30.0  # 중단 신호 뒤 collector를 정리할 시간
TICK_S = 30.0


def supports_unattended(version: str | None) -> bool:
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", version or "")
    return bool(m) and tuple(map(int, m.groups())) >= (1, 8, 4)


def run_unattended(args: list[str], cwd: Path, log_path: Path, timeout_s: float = 3600, on_tick=None) -> AqfResult:
    """질문 없는 실행. ok는 종료 코드 0일 때만. 일부 모듈만 실패해도 1.8.4는 1로 끝나므로 호출자가 수집본을 보고 정한다."""
    start = time.monotonic()
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as log:
        try:
            proc = subprocess.Popen(args, cwd=cwd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                    **osplat.new_group())
        except OSError as e:
            return AqfResult(False, None, f"cannot start: {type(e).__name__}")
        reason, tick = "completed", start + TICK_S
        try:
            while proc.poll() is None:
                now = time.monotonic()
                if now - start > timeout_s:
                    reason = "timeout"
                    break
                if on_tick and now >= tick:
                    on_tick(int(now - start))
                    tick = now + TICK_S
                time.sleep(0.2)
        finally:  # 시간 초과·Ctrl+C: 먼저 정상 종료를 요청하고, 안 끝나면 트리째 종료
            if proc.poll() is None:
                osplat.interrupt(proc)
                try:
                    proc.wait(STOP_GRACE_S)
                except subprocess.TimeoutExpired:
                    osplat.kill_tree(proc)
                    proc.wait()
    rc = proc.returncode
    if reason == "completed" and rc != 0:
        reason = f"exit code {rc}"
    return AqfResult(reason == "completed", rc, reason, duration_s=round(time.monotonic() - start, 1))


def unpack(archive_dir: Path, dest: Path) -> tuple[str | None, int]:
    """archive_dir의 zip 하나를 dest(빈 폴더)에 푼다. 반환: (실패 사유 또는 None, 이름을 바꾼 파일 수).
    경로 탈출·크기 초과는 거부한다. zip은 원본 증거로 그대로 둔다."""
    zips = sorted(archive_dir.glob("*.zip"))
    if len(zips) != 1:
        return f"expected 1 zip, found {len(zips)}", 0
    root, renamed, total, used = dest.resolve(), 0, 0, set()
    try:
        with zipfile.ZipFile(zips[0]) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            if len(infos) > MAX_UNPACK_FILES or sum(i.file_size for i in infos) > MAX_UNPACK_BYTES:
                return "zip too large", 0
            for info in infos:
                parts = info.orig_filename.split("/")  # filename은 Windows에서 '\\'가 '/'로 바뀐 값
                if any(p in ("", ".", "..") for p in parts):
                    return "unsafe path in zip", renamed
                rel = "/".join(osplat.safe_name(p) for p in parts)
                n, base = 1, rel
                while rel.lower() in used and osplat.IS_WINDOWS:  # 대소문자만 다른 이름
                    rel, n = f"{base}~{n}", n + 1
                used.add(rel.lower())
                renamed += rel != info.orig_filename
                target = (root / rel).resolve()
                if not target.is_relative_to(root):
                    return "unsafe path in zip", renamed
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, open(target, "xb") as dst:
                    while chunk := src.read(1 << 20):
                        total += len(chunk)
                        if total > MAX_UNPACK_BYTES:
                            return "zip too large", renamed
                        dst.write(chunk)
    except (zipfile.BadZipFile, EOFError, zlib.error, RuntimeError, NotImplementedError, FileExistsError) as e:
        return f"unreadable zip: {type(e).__name__}", renamed
    return (None if (dest / "acquisition.json").is_file() else "no acquisition.json in zip"), renamed


def incomplete_modules(acq: Path) -> list[str]:
    """acquisition.json(1.8.4)의 module_results에서 끝나지 않은 모듈 이름."""
    try:
        rows = json.loads((acq / "acquisition.json").read_text("utf-8")).get("module_results") or []
        return [str(m["name"])[:40] for m in rows if m.get("status") not in ("completed", "skipped")]
    except (OSError, ValueError, AttributeError, TypeError, KeyError, RecursionError):
        return ["acquisition.json을 읽지 못함"]  # 모든 모듈이 끝났는지 알 수 없다
