#!/usr/bin/env python3
"""합성 테스트용 가짜 AndroidQF 1.8.3 (실제 엔진 아님). promptui Select의 화면·키 처리를 흉내 낸다.

FAKE_AQF_SCENARIO:
  normal      Backup → Download → finish
  with_il     Backup → Intrusion Logs → Download → finish
  remove      Backup → Download → (예상 밖) Remove
  hang        아무 출력 없이 대기
  exit_fail   Backup 후 exit 1
  no_finish   질문 후 finish 없이 exit 0
"""
import os
import sys
import termios
import time
import tty

ITEMS = {
    "Backup": ["Only SMS", "Everything", "No backup"],
    "Intrusion Logs": ["Yes", "No"],
    "Download": ["All", "Only non-system packages", "Do not download any"],
    "Remove": ["Yes", "No"],
}


def out(s):
    os.write(1, s.encode())


def ask(label):
    items = ITEMS[label]
    idx = 0
    out(f"Would you like ...?\r\n\x1b[34m?\x1b[0m {label}: \r\n")
    out("\x1b[2mUse the arrow keys to navigate: ↓ ↑ → ←\x1b[0m\r\n")
    while True:
        ch = os.read(0, 1)
        if ch == b"\x0e":
            idx = min(idx + 1, len(items) - 1)
            out(f"\r\x1b[2K\x1b[34m?\x1b[0m {label}: \r\n▸ {items[idx]}\r\n")  # 재그리기
        elif ch == b"\r":
            out(f"\x1b[32m✔\x1b[0m \x1b[2m{items[idx]}\x1b[0m\r\n")
            return items[idx]


def write_output():
    """-output 폴더에 합성 수집물(dryrun-synthetic/acquisition)을 복사."""
    if "-output" in sys.argv:
        import shutil
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dryrun-synthetic", "acquisition")
        shutil.copytree(src, sys.argv[sys.argv.index("-output") + 1], dirs_exist_ok=True)


def main():
    if "-version" in sys.argv:
        print("AndroidQF version: 0.0.0-fake")
        return 0
    sc = os.environ.get("FAKE_AQF_SCENARIO", "normal")
    if sc == "normal":
        write_output()
    old = termios.tcgetattr(0)
    tty.setraw(0)
    try:
        out("androidqf - Android Quick Forensics\r\nStarted new acquisition in /x\r\n")
        if sc == "hang":
            time.sleep(60)
            return 0
        ask("Backup")
        if sc == "exit_fail":
            return 1
        if sc == "with_il":
            ask("Intrusion Logs")
        ask("Download")
        if sc == "remove":
            ask("Remove")
        if sc == "no_finish":
            return 0
        out("Acquisition completed.\r\nPress Enter to finish ...\r\n")
        os.read(0, 1)
        return 0
    finally:
        termios.tcsetattr(0, termios.TCSADRAIN, old)


if __name__ == "__main__":
    sys.exit(main())
