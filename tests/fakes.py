"""가짜 엔진 실행 파일 경로. Windows는 .py를 직접 실행할 수 없어 .cmd로 감싼다."""
import sys
import tempfile
from pathlib import Path

FIX = Path(__file__).parent / "fixtures"
WINDOWS = sys.platform == "win32"


def fake_exe(name: str) -> str:
    if not WINDOWS:
        return str(FIX / f"fake_{name}.py")
    script = FIX / ("fake_androidqf184.py" if name == "androidqf" else f"fake_{name}.py")  # 1.8.3은 pty라 POSIX 전용
    cmd = Path(tempfile.mkdtemp(prefix="mfc-fake-")) / f"{name}.cmd"
    cmd.write_text(f'@"{sys.executable}" "{script}" %*\n', "utf-8")
    return str(cmd)


def assert_private(p: Path, mode: int) -> None:
    """소유자 전용인지. Windows는 케이스 폴더 ACL로 막으며 test_windows_port의 ACL 시험이 확인한다."""
    if not WINDOWS:
        assert p.stat().st_mode & 0o777 == mode
