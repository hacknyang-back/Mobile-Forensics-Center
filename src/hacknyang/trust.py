"""`hacknyang trust verify`: 대표 보안 검사 10종(02 문서 Phase 2)을 다시 실행해 docs/security/trust.yaml을 자동 생성한다.
손으로 고치지 않는다: trust.yaml의 digest가 checks 내용과 맞지 않으면 테스트가 실패하고 Trust Center가 경고한다.

원본 출력은 ~/HackNyangLab/security/trust-<UTC>/ (저장소 밖, 700)에 두고, 화면·저장소에는 값을 가린 증거만
docs/security/evidence/에 쓴다(홈 경로·사용자·호스트 이름·사설 IP·MAC·세션 토큰). 모든 외부 명령은 인자 리스트 + timeout.
"""

from __future__ import annotations

import getpass
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET  # nosec B405: 우리가 방금 만든 pytest junit 파일만 읽는다
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import osplat

REPO = Path(__file__).resolve().parents[2]  # shortcut: 저장소 루트 직접 참조(개발 도구), 패키지 배포 시 제외
# Windows판은 할 수 있는 검사와 결과가 달라 기록을 따로 둔다(Linux 기록을 Windows 결과처럼 보여 주지 않는다)
TRUST_PATH = REPO / "docs" / "security" / ("trust.windows.yaml" if osplat.IS_WINDOWS else "trust.yaml")
EVIDENCE_DIR = REPO / "docs" / "security" / ("windows" if osplat.IS_WINDOWS else "evidence")
RAW_ROOT = osplat.data_root() / "security"
TOOLS = osplat.data_root() / "tools"
VENV_BIN = Path(sys.executable).parent
EVIDENCE_RE = re.compile(r"^[a-z0-9-]+\.(json|html|txt|xml|log|yaml)$")
ADB_WRITE = ("install", "uninstall", "reboot", "push", "root", "remount", "disable-verity")
SHELL_WRITE = (("settings", "put"), ("pm", "grant"), ("pm", "revoke"), ("pm", "disable"), ("pm", "enable"),
               ("pm", "clear"), ("pm", "uninstall"), ("pm", "install"), ("am", "force-stop"))

# 표준 매핑은 HackNyang의 자체 해석이다(각 표준 기관의 검토·인증 아님). 해당 없음은 '-'.
# 조항 번호의 원문 대조 근거: docs/security/standards-mapping.md (고치면 그 표도 함께, 테스트가 대조)
CHECKS = [
    {"id": "sast", "area": "정적 분석(SAST)", "tool": "Bandit",
     "asvs": "V5.3.8 OS 명령 삽입 방지", "iso27037": "-", "nist": "-"},
    {"id": "sca", "area": "의존성 취약점(SCA)", "tool": "pip-audit",
     "asvs": "V14.2.1 구성요소 최신 유지(의존성 검사)", "iso27037": "-", "nist": "-"},
    {"id": "secret", "area": "비밀정보·원본 유출", "tool": "gitleaks",
     "asvs": "V2.10.4 비밀정보를 소스에 두지 않음", "iso27037": "-", "nist": "-"},
    {"id": "dast", "area": "웹 취약점(DAST)", "tool": "ZAP",
     "asvs": "V4.2.2 CSRF · V5.3.3 XSS · V14.4.1 Content-Type · V14.4.3 CSP · V14.4.4 nosniff · V14.4.7 프레임 삽입 차단",
     "iso27037": "-", "nist": "-"},
    {"id": "malware", "area": "엔진 악성코드", "tool": "ClamAV",
     "asvs": "V10.2.5 제3자 구성요소의 악성 코드", "iso27037": "-", "nist": "-"},
    {"id": "network", "area": "외부 통신", "tool": "TShark",
     "asvs": "V10.2.1 무단 외부 통신 없음", "iso27037": "-", "nist": "-"},
    {"id": "behavior", "area": "프로세스 행위", "tool": "strace",
     "asvs": "V10.2.1 무단 외부 통신 없음", "iso27037": "5.4.4 획득",
     "nist": "3.4 포렌식 도구 기능(기기 쓰기 차단) · 5.3 메모리 획득(기기 상태 변경 주의)"},
    {"id": "integrity", "area": "원본 무결성", "tool": "sha256sum + hashes.csv",
     "asvs": "-", "iso27037": "5.4.5 보존", "nist": "3.4 포렌식 도구 기능(해시 무결성 검증)"},
    {"id": "input", "area": "입력 검증", "tool": "pytest",
     "asvs": "V5.1.3 허용 목록 검증 · V5.1.4 구조 검증 · V5.3.3 XSS · V5.3.8 OS 명령 삽입 · V12.3.1 경로 이탈",
     "iso27037": "-", "nist": "-"},
    {"id": "access", "area": "접근 통제", "tool": "pytest + ss/stat",
     "asvs": "V4.1.1 서버 측 접근 통제 · V4.2.2 CSRF · V3.4.2 HttpOnly · V3.4.3 SameSite",
     "iso27037": "5.4.5 보존", "nist": "4.4 포장·운송·보관(접근 통제)"},
]
CHECK_IDS = [c["id"] for c in CHECKS]
# Windows판이 할 수 없는 검사와 이유. 화면에 '지원하지 않음'으로 나오고 통과로 세지 않는다
UNSUPPORTED = {
    "dast": "Windows판은 지원하지 않습니다. ZAP 공격 검사는 같은 웹 화면 코드로 Linux판에서 합니다(Windows에만 있는 화면은 아직 받지 않음).",
    "network": "Windows판은 지원하지 않습니다. 패킷을 잡으려면 드라이버 설치와 관리자 권한이 필요합니다.",
    "behavior": "Windows판은 지원하지 않습니다. strace는 Linux 전용이고, 비슷한 Windows 도구는 관리자 권한이 필요합니다.",
}
WINDOWS_TOOLS = {"malware": "Microsoft Defender", "integrity": "SHA-256 + hashes.csv(합성 자료)", "access": "pytest + netstat + 폴더 권한(ACL)"}
if osplat.IS_WINDOWS:
    CHECKS = [{**c, "tool": WINDOWS_TOOLS.get(c["id"], c["tool"])} for c in CHECKS]
DETECTION = [  # 탐지 실증(단계 5) 결과. 근거: docs/security/verification.md E절
    {"id": "TC-DET-01", "name": "기준 상태", "avd": "PASS", "device": "대기"},
    {"id": "TC-DET-02", "name": "신규 앱 탐지", "avd": "대기", "device": "대기"},
    {"id": "TC-DET-03", "name": "권한 변경 탐지", "avd": "대기", "device": "대기"},
    {"id": "TC-DET-04", "name": "테스트 IOC 양성·음성", "avd": "PASS", "device": "대기"},
]
LIMITS = [
    "공기계(실기기) 검증 전입니다. 결과는 AVD(에뮬레이터)와 합성 자료 기준입니다.",
    "외부 검증(제3자 인증·침투 테스트·표준 기관 심사)은 받지 않았습니다. 표의 '외부 검증' 칸은 모두 비어 있습니다.",
    "표준 매핑은 HackNyang의 자체 해석입니다. 해당 표준을 충족한다는 인증이 아닙니다. 조항 번호는 원문과 대조했고"
    " (ISO/IEC 27037은 공개 미리보기의 목차까지만), 근거는 docs/security/standards-mapping.md에 있습니다.",
    "검사 결과는 감염되지 않았음을 보증하지 않습니다(IOC에 없는 위협은 찾지 못할 수 있음).",
]
if osplat.IS_WINDOWS:
    DETECTION = [{**d, "avd": "시험 안 함"} for d in DETECTION]
    LIMITS = ["실제 휴대폰에서는 아직 확인하지 않았습니다. 결과는 합성 자료 기준입니다.",
              "Windows판은 웹 공격 검사, 패킷 측정, 프로세스 추적을 지원하지 않습니다. Linux판 기록은 저장소의 docs/security/trust.yaml에 있습니다.",
              *LIMITS[1:]]


# ---------------------------------------------------------------- 가리기

def _private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (a.is_private or a.is_link_local) and not a.is_loopback and not a.is_unspecified


IP_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
MAC_RE = re.compile(r"\b[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}\b")
WIN_HOME_RE = re.compile(r"""(?:\b[A-Za-z]:|/[a-z])(\\\\|\\|/)Users\1[^\\/"'\s;,)]+""")  # JSON 안의 겹친 역슬래시까지
SID_RE = re.compile(r"S-1-5-21(?:-\d+){3,}")  # Windows 계정 번호


NAME_FLAGS = re.IGNORECASE if osplat.IS_WINDOWS else 0  # Windows는 계정 이름과 경로의 대소문자를 구분하지 않는다


def _home_forms() -> list[str]:
    """Windows 홈 경로의 세 가지 모양(JSON의 겹친 역슬래시, 보통, 빗금). 이름에 빈칸이 있어도 통째로 찾게. Linux는 비어 있다."""
    if not osplat.IS_WINDOWS:
        return []
    h = str(Path.home())
    return [re.escape(x) for x in (h.replace("\\", "\\\\"), h, h.replace("\\", "/"))]


class Masker:
    """증거 파일의 개인·환경 값을 가린다. 같은 사설 IP는 같은 이름(<lan-1>…)으로 바꿔 읽을 수 있게 둔다."""

    def __init__(self, secrets: list[str] | None = None):
        self.secrets = [s for s in (secrets or []) if s]
        self.lan: dict[str, str] = {}
        self.user, self.host = getpass.getuser(), socket.gethostname()

    def _ip(self, m: re.Match) -> str:
        ip = m.group(1)
        if not _private(ip):
            return ip
        return self.lan.setdefault(ip, f"<lan-{len(self.lan) + 1}>")

    def __call__(self, s: str) -> str:
        for x in self.secrets:
            s = s.replace(x, "<token>")
        for h in _home_forms():
            s = re.sub(h, "~", s, flags=re.IGNORECASE)
        s = s.replace(str(Path.home()), "~")
        s = re.sub(r"/home/[^/\s\"',;)]+", "~", s)
        s = SID_RE.sub("<sid>", WIN_HOME_RE.sub("~", s))
        s = IP_RE.sub(self._ip, s)
        s = MAC_RE.sub("<mac>", s)
        for word, tag in ((self.host, "<host>"), (self.user, "<user>")):
            if word and len(word) >= 3:
                s = re.sub(rf"(?<![A-Za-z0-9]){re.escape(word)}(?![A-Za-z0-9])", tag, s, flags=NAME_FLAGS)
        return s


def leaks(s: str, names: bool = True) -> list[str]:
    """가려지지 않은 값 종류. 비어 있어야 공개(화면·저장소)할 수 있다. names=False면 이 PC의 계정·호스트 이름은 보지 않는다."""
    out = []
    s = s.replace("<user>", "").replace("<host>", "")  # Masker가 넣은 표시. 계정 이름이 'user'면 노출로 잘못 걸린다
    if "/home/" in s or str(Path.home()) in s or WIN_HOME_RE.search(s) or any(re.search(h, s, re.IGNORECASE) for h in _home_forms()):
        out.append("홈 경로")
    if SID_RE.search(s):
        out.append("계정 SID")
    if any(_private(m.group(1)) for m in IP_RE.finditer(s)):
        out.append("사설 IP")
    if MAC_RE.search(s):
        out.append("MAC 주소")
    for word, name in ((socket.gethostname(), "호스트 이름"), (getpass.getuser(), "사용자 이름")) if names else ():
        if word and len(word) >= 3 and re.search(rf"(?<![A-Za-z0-9]){re.escape(word)}(?![A-Za-z0-9])", s, NAME_FLAGS):
            out.append(name)
    return out


# ---------------------------------------------------------------- 실행 도우미

def run(args: list[str], timeout: float, **kw) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout, **kw)
    except FileNotFoundError:
        return subprocess.CompletedProcess(args, 127, "", f"실행 파일 없음: {Path(args[0]).name}")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", f"시간 초과({int(timeout)}초)")


def first_line(args: list[str]) -> str | None:
    r = run(args, 60)
    text = (r.stdout or r.stderr).strip()
    return text.splitlines()[0][:80] if r.returncode == 0 and text else None


class Ctx:
    def __init__(self, raw: Path, cases_root: Path | None, connect: str | None):
        self.raw, self.cases_root, self.connect = raw, cases_root, connect
        self.mask = Masker()
        self.live: dict | None = None  # 실제 AVD 검사(strace·캡처) 결과, network·behavior·integrity가 공유
        self.evidence: dict[str, list[str]] = {}

    def save(self, check: str, name: str, text: str) -> None:
        """원본은 raw에, 가린 사본은 증거 폴더에. 가린 뒤에도 값이 남으면 공개하지 않는다."""
        if not EVIDENCE_RE.fullmatch(name):
            raise ValueError(f"증거 파일 이름 형식 아님: {name}")
        (self.raw / name).write_text(text, "utf-8", newline="\n")
        masked = self.mask(text)
        if leaks(masked):
            raise RuntimeError(f"{name}: 가리지 못한 값 {leaks(masked)}")
        (EVIDENCE_DIR / name).write_text(masked, "utf-8", newline="\n")  # Git이 줄 끝을 바꾸면 해시가 달라진다
        self.evidence.setdefault(check, []).append(name)


def result(version, ok, text, status=None, **data) -> dict:
    return {"version": version or "확인 불가", "ok": bool(ok), "status": status or ("PASS" if ok else "FAIL"),
            "result": text, "data": data}


def blocked(version, why: str) -> dict:
    return result(version, False, why, status="BLOCKED")


# ---------------------------------------------------------------- 1~3, 5, 9: 저장소·도구만으로 실행

def c_sast(cx: Ctx) -> dict:
    ver = first_line([str(VENV_BIN / "bandit"), "--version"])
    out = cx.raw / "bandit-out.json"
    r = run([str(VENV_BIN / "bandit"), "-r", "src", "-f", "json", "-o", str(out), "-q"], 600, cwd=REPO)
    if not out.is_file():
        return blocked(ver, f"Bandit 실행 실패(rc {r.returncode})")
    d = json.loads(out.read_text("utf-8"))
    sev = {k: sum(1 for i in d["results"] if i["issue_severity"] == k) for k in ("HIGH", "MEDIUM", "LOW")}
    ids = sorted({i["test_id"] for i in d["results"] if i["issue_severity"] == "LOW"})
    cx.save("sast", "bandit.json", json.dumps(d, ensure_ascii=False, indent=1))
    return result(ver, sev["HIGH"] == 0 and sev["MEDIUM"] == 0,
                  f"HIGH {sev['HIGH']}, MEDIUM {sev['MEDIUM']}, LOW {sev['LOW']}"
                  + (f"({', '.join(ids)}: subprocess 인자 리스트·shell=False, 개발 도구의 PATH 실행 — 검토 후 수용)"
                     if ids else ""), **sev)


def c_sca(cx: Ctx) -> dict:
    ver = first_line([str(VENV_BIN / "pip-audit"), "--version"])
    req = cx.raw / "requirements.txt"
    e = run(["uv", "export", "--frozen", "--no-hashes", "--no-emit-project", "--format", "requirements.txt",
             "-o", str(req)], 120, cwd=REPO)
    if e.returncode != 0:
        return blocked(ver, "uv export 실패")
    out = cx.raw / "pip-audit-out.json"
    r = run([str(VENV_BIN / "pip-audit"), "-r", str(req), "--no-deps", "--disable-pip", "--progress-spinner", "off",
             "-f", "json", "-o", str(out)], 600)
    if not out.is_file():
        return blocked(ver, f"pip-audit 실행 실패(rc {r.returncode}, 네트워크 필요)")
    d = json.loads(out.read_text("utf-8"))
    deps = d.get("dependencies", [])
    vulns = sum(len(x.get("vulns", [])) for x in deps)
    skipped = sum(1 for x in deps if x.get("skip_reason"))
    cx.save("sca", "pip-audit.json", json.dumps(d, ensure_ascii=False, indent=1))
    return result(ver, vulns == 0 and skipped == 0,
                  f"의존성 {len(deps)}개(개발 도구 포함) 중 알려진 취약점 {vulns}" + (f", 확인 못 함 {skipped}" if skipped else ""),
                  deps=len(deps), vulns=vulns)


RAW_TRACKED = re.compile(r"\.(pcapng|pcap|apk|ab|zip|tar|gz|tgz|db|sqlite|img)$|(^|/)(acquisition|cases|keys)/")


def c_secret(cx: Ctx) -> dict:
    exe = str(TOOLS / "gitleaks")
    ver = first_line([exe, "version"])
    counts = {}
    for mode in ("git", "dir"):
        out = cx.raw / f"gitleaks-{mode}-out.json"
        run([exe, mode, "--redact", "--no-banner", "-f", "json", "-r", str(out), str(REPO)], 600)
        if not out.is_file():
            return blocked(ver, f"gitleaks {mode} 실행 실패")
        d = json.loads(out.read_text("utf-8") or "[]")
        counts[mode] = len(d)
        cx.save("secret", f"gitleaks-{mode}.json", json.dumps(d, ensure_ascii=False, indent=1))
    files = run(["git", "ls-files"], 60, cwd=REPO).stdout.splitlines()
    raw = [f for f in files if RAW_TRACKED.search(f) and not f.startswith("tests/fixtures/")]
    cx.save("secret", "tracked-raw.txt", "\n".join(raw) + ("\n" if raw else "(없음)\n"))
    ok = counts["git"] == 0 and counts["dir"] == 0 and not raw
    return result(ver, ok, f"Git 이력 {counts['git']}건, 작업 폴더 {counts['dir']}건, 추적 원본 {len(raw)}개",
                  **counts, tracked_raw=len(raw))


def c_malware(cx: Ctx) -> dict:
    ver = first_line(["clamscan", "--version"])
    log = cx.raw / "clamav-out.log"
    mvt_env = Path.home() / ".local" / "share" / "uv" / "tools" / "mvt"
    r = run(["clamscan", "-r", "-i", "-l", str(log), str(TOOLS), str(mvt_env)], 7200)
    text = log.read_text("utf-8", "replace") if log.is_file() else ""
    m = {k: re.search(rf"{k}: (\d+)", text) for k in ("Scanned files", "Infected files", "Scanned directories")}
    if r.returncode not in (0, 1) or not all(m.values()):
        return blocked(ver, f"clamscan 실행 실패(rc {r.returncode})")
    n = {k: int(v.group(1)) for k, v in m.items()}
    cx.save("malware", "clamav.log", text)
    return result(ver, n["Infected files"] == 0 and r.returncode == 0,
                  f"엔진·도구 파일 {n['Scanned files']}개(폴더 {n['Scanned directories']}), 감염 {n['Infected files']}",
                  files=n["Scanned files"], infected=n["Infected files"])


def _junit(path: Path) -> dict:
    root = ET.parse(path).getroot()  # nosec B314: 방금 pytest가 쓴 파일
    s = root if root.tag == "testsuite" else root.find("testsuite")
    a = {k: int(s.get(k, 0)) for k in ("tests", "failures", "errors", "skipped")}
    a["passed"] = a["tests"] - a["failures"] - a["errors"] - a["skipped"]
    return a


SELF_TESTS = ("tests/security/test_trust.py::test_repo_trust_yaml_is_generated_and_untampered",
              "tests/security/test_trust_windows.py::test_repo_record_exists_and_every_result_is_explained")


def _pytest(cx: Ctx, name: str, extra: list[str]) -> dict | None:
    xml = cx.raw / name
    run([str(VENV_BIN / "pytest"), "-q", "-p", "no:cacheprovider", f"--junitxml={xml}", *extra], 1800, cwd=REPO)
    return _junit(xml) if xml.is_file() else None


def c_input(cx: Ctx) -> dict:
    ver = first_line([str(VENV_BIN / "pytest"), "--version"])
    # 저장소 trust.yaml 검사는 이 명령이 만드는 결과물을 보므로 제외(순환)
    a = _pytest(cx, "pytest-out.xml", [x for t in SELF_TESTS for x in ("--deselect", t)])
    if a is None:
        return blocked(ver, "pytest 실행 실패")
    cx.save("input", "pytest.xml", (cx.raw / "pytest-out.xml").read_text("utf-8"))
    ok = a["failures"] == 0 and a["errors"] == 0
    return result(ver, ok, f"전체 테스트 {a['passed']}개 통과, 실패 {a['failures'] + a['errors']}"
                  " (명령 삽입·손상 입력·XSS·경로 이탈·조작된 MVT 결과 포함)", **a)


# ---------------------------------------------------------------- 4, 10: 로컬 대시보드 대상

@contextmanager
def dashboard(cases_root: Path):
    """합성 케이스 루트로 대시보드를 띄운다. ADB 경로는 없는 파일로 막아 기기에 닿지 않게 한다."""
    port = _free_port()
    env = {**os.environ, "HACKNYANG_ADB": "/nonexistent/adb", "HACKNYANG_ANDROIDQF": "/nonexistent/androidqf"}
    p = subprocess.Popen([sys.executable, "-m", "hacknyang.scan", "serve", "--port", str(port),
                          "--cases-root", str(cases_root)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, env=env, start_new_session=True)
    try:
        token = None
        for ln in p.stdout:
            m = re.search(r"\?token=([A-Za-z0-9_-]+)", ln)
            if m:
                token = m.group(1)
                break
        for _ in range(50):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.2)
        yield port, token
    finally:
        if osplat.IS_WINDOWS:
            p.terminate()
        else:
            os.killpg(p.pid, signal.SIGTERM)
        p.wait(10)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _synthetic_root(raw: Path) -> Path:
    root = raw / "synthetic-cases"
    run([sys.executable, "-m", "hacknyang.scan", "scan", "--dry-run", "--fixture",
         str(REPO / "tests" / "fixtures" / "dryrun-synthetic"), "--consent", "--cases-root", str(root), "--quiet"], 300)
    return root


ZAP_PLAN = """env:
  contexts:
  - name: hacknyang
    urls: ["{base}/"]
    includePaths: ["{base}/.*"]
    excludePaths: ["{base}/scan.*", "{base}/progress.*"]
  parameters: {{failOnError: true, progressToStdout: true}}
jobs:
- type: replacer
  rules:
  - {{description: session, matchType: req_header, matchString: Cookie, replacementString: "hn_session={token}"}}
- type: spider
  parameters: {{context: hacknyang, maxDuration: 2, processForm: false, postForm: false}}
- type: passiveScan-wait
  parameters: {{maxDuration: 5}}
- type: activeScan
  parameters: {{context: hacknyang, maxRuleDurationInMins: 2, maxScanDurationInMins: 20}}
- type: passiveScan-wait
  parameters: {{maxDuration: 5}}
- type: report
  parameters: {{template: traditional-html, reportDir: "{out}", reportFile: zap-out}}
- type: report
  parameters: {{template: traditional-json, reportDir: "{out}", reportFile: zap-out}}
"""


def c_dast(cx: Ctx) -> dict:
    zap = TOOLS / "ZAP_2.17.1" / "zap.sh"
    env = {**os.environ, "JAVA_HOME": str(TOOLS / "jre21"), "PATH": f"{TOOLS / 'jre21' / 'bin'}:{os.environ['PATH']}"}
    home = cx.raw / "zap-home"
    ver = (run([str(zap), "-cmd", "-dir", str(home), "-version"], 300, env=env).stdout.strip().splitlines() or [None])[-1]
    root = _synthetic_root(cx.raw)
    with dashboard(root) as (port, token):
        if not token:
            return blocked(ver, "대시보드 시작 실패")
        cx.mask.secrets.append(token)
        plan = cx.raw / "zap-plan.yaml"
        plan.write_text(ZAP_PLAN.format(base=f"http://127.0.0.1:{port}", token=token, out=cx.raw))
        r = run([str(zap), "-cmd", "-dir", str(home), "-autorun", str(plan)], 3600, env=env)
    (cx.raw / "zap-console.txt").write_text(r.stdout + r.stderr)
    out = cx.raw / "zap-out.json"
    if not out.is_file():
        return blocked(ver, f"ZAP 실행 실패(rc {r.returncode})")
    d = json.loads(out.read_text("utf-8"))
    alerts = [a for s in d.get("site", []) for a in s.get("alerts", [])]
    risk = {k: sum(1 for a in alerts if a.get("riskcode") == c) for k, c in
            (("high", "3"), ("medium", "2"), ("low", "1"), ("info", "0"))}
    urls = re.findall(r"found (\d+) URLs", r.stdout)
    cx.save("dast", "zap-report.html", (cx.raw / "zap-out.html").read_text("utf-8", "replace"))
    cx.save("dast", "zap-report.json", json.dumps(d, ensure_ascii=False, indent=1))
    cx.save("dast", "zap-plan.yaml", plan.read_text())
    names = sorted({a.get("name", "") for a in alerts if a.get("riskcode") in ("1", "0")})
    return result(ver, risk["high"] == 0 and risk["medium"] == 0,
                  f"합성 케이스 대시보드(로그인 상태) spider {urls[0] if urls else '?'}개 URL + active scan: "
                  f"High {risk['high']}, Medium {risk['medium']}, Low {risk['low']}, 정보 {risk['info']}"
                  + (f" ({'; '.join(names)[:200]})" if names else ""), **risk)


def _modes(case: Path) -> dict[str, int]:
    out: dict[str, int] = {}
    for p in [case, *case.rglob("*")]:
        if p.is_symlink():
            continue
        k = f"{'d' if p.is_dir() else 'f'} {oct(p.stat().st_mode & 0o777)[2:]}"
        out[k] = out.get(k, 0) + 1
    return out


def c_access(cx: Ctx) -> dict:
    ver = "pytest " + (first_line([str(VENV_BIN / "pytest"), "--version"]) or "?").split()[-1] \
        + ", " + (first_line(["ss", "-V"]) or "ss ?") + ", " + (first_line(["stat", "--version"]) or "stat ?")
    a = _pytest(cx, "pytest-access-out.xml", ["tests/security", "tests/test_web.py", "-k",
                                              "token or host or origin or csrf or traversal or get_does_not or listen"])
    if a is None:
        return blocked(ver, "pytest 실행 실패")
    cx.save("access", "pytest-access.xml", (cx.raw / "pytest-access-out.xml").read_text("utf-8"))
    with dashboard(_synthetic_root(cx.raw)) as (port, token):
        cx.mask.secrets.append(token or "")
        ss = run(["ss", "-ltnH"], 30).stdout
    mine = [ln for ln in ss.splitlines() if re.search(rf":{port}\s", ln)]
    local_only = bool(mine) and all(re.search(rf"\s127\.0\.0\.1:{port}\s", ln) for ln in mine)
    cx.save("access", "ss-dashboard.txt", "\n".join(mine) + "\n")
    case = _newest_case(cx.cases_root)
    if case is None:
        return blocked(ver, "권한을 확인할 케이스 없음(--cases-root)")
    modes = _modes(case)
    open_bits = sum(n for k, n in modes.items() if int(k.split()[1], 8) & 0o077)
    cx.save("access", "case-perms.txt", f"케이스 {case.name}\n" + "".join(f"{k}: {n}\n" for k, n in sorted(modes.items())))
    ok = a["failures"] == 0 and a["errors"] == 0 and local_only and open_bits == 0
    return result(ver, ok, f"토큰·Host·Origin·CSRF·경로 이탈 테스트 {a['passed']}개 통과, 대시보드 "
                  f"{'127.0.0.1만' if local_only else '127.0.0.1 외 주소'} 수신, 케이스 {case.name} "
                  f"그룹·기타 권한 {open_bits}개", passed=a["passed"], local_only=local_only, open_bits=open_bits)


def _newest_case(root: Path | None) -> Path | None:
    from .case import CASE_ID_RE
    if root is None or not root.is_dir():
        return None
    cases = sorted(p for p in root.iterdir() if CASE_ID_RE.fullmatch(p.name) and (p / "summary.json").is_file())
    device = [p for p in cases if json.loads((p / "summary.json").read_text()).get("mode") == "device"]
    return (device or cases or [None])[-1]


# ---------------------------------------------------------------- 6~8: 실제 AVD 검사(strace + 패킷 캡처)

CONNECT_RE = re.compile(r'connect\(\d+, \{sa_family=AF_INET6?, sin6?_port=htons\((\d+)\), '
                        r'(?:sin_addr=inet_addr\("([^"]+)"\)|.*?inet_pton\(AF_INET6, "([^"]+)")')
BIND_RE = re.compile(r'bind\(\d+, \{sa_family=AF_INET6?, sin6?_port=htons\((\d+)\), '
                     r'(?:sin_addr=inet_addr\("([^"]+)"\)|.*?inet_pton\(AF_INET6, "([^"]+)")')
EXEC_RE = re.compile(r'execve\("([^"]+)", \[(.*?)\]')


def adb_writes(argv: list[str]) -> bool:
    """adb 인자 → 기기 상태를 바꾸는 명령인가. 전역 옵션(-s X, -t X, -H X, -P X, -d, -e)을 건너뛴 첫 단어가 명령."""
    w, i = argv[1:], 0
    while i < len(w) and w[i].startswith("-"):
        i += 2 if w[i] in ("-s", "-t", "-H", "-P", "-L") else 1
    if i >= len(w):
        return False
    if w[i] in ADB_WRITE:
        return True
    sh = " ".join(w[i + 1:]).split() if w[i] == "shell" else []  # adb shell "pm grant …"처럼 한 인자로 와도
    return any(tuple(sh[k:k + 2]) in SHELL_WRITE for k in range(len(sh)))


def parse_strace(text: str, target_host: str) -> dict:
    """strace -f 출력 → 실행 파일, 외부 connect(루프백·검사 대상 제외), 루프백 외 bind, 상태 변경 adb 명령."""
    exe, ext, binds, writes = {}, set(), set(), []
    for ln in text.splitlines():
        if " = -1 ENOENT" in ln:  # PATH 탐색 실패는 실행이 아님
            continue
        m = EXEC_RE.search(ln)
        if m:
            name = Path(m.group(1)).name
            exe[name] = exe.get(name, 0) + 1
            argv = re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(2))
            if name == "adb" and adb_writes(argv):
                writes.append(" ".join(argv)[:200])
            continue
        for rx, bucket in ((CONNECT_RE, "c"), (BIND_RE, "b")):
            m = rx.search(ln)
            if m:
                ip = m.group(2) or m.group(3)
                a = ipaddress.ip_address(ip.split("%")[0]) if ip else None
                if a is None:
                    continue
                if getattr(a, "ipv4_mapped", None):
                    a = a.ipv4_mapped
                if bucket == "c" and not a.is_loopback and not a.is_unspecified and str(a) != target_host:
                    ext.add(f"{a}:{m.group(1)}")
                if bucket == "b" and not a.is_loopback:
                    binds.add(f"{a}:{m.group(1)}")
    return {"executables": exe, "external_connect": sorted(ext), "non_loopback_bind": sorted(binds),
            "state_changing_adb": writes}


def conv_ips(text: str) -> set[str]:
    ips = set()
    for ln in text.splitlines():
        m = re.match(r"^\s*(\S+)\s+<->\s+(\S+)\s", ln)
        if m:
            ips.update(m.groups())
    return ips


def _external(ips: set[str], local: set[str], target: str) -> set[str]:
    out = set()
    for ip in ips:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not (a.is_loopback or a.is_multicast or a.is_unspecified or ip in local or ip == target
                or ip.endswith(".255")):
            out.add(ip)
    return out


def _capture(path: Path, seconds: int | None = None) -> subprocess.Popen:
    args = ["dumpcap", "-q", "-i", "any", "-w", str(path)] + (["-a", f"duration:{seconds}"] if seconds else [])
    try:
        gid = __import__("grp").getgrnam("wireshark").gr_gid
    except KeyError:
        gid = None
    if gid is not None and gid not in os.getgroups():  # 로그인 뒤 그룹에 추가된 경우: sg로 그룹만 바꿔 실행
        args = ["sg", "wireshark", "-c", " ".join(shlex.quote(a) for a in args)]
    return subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True)


def live_scan(cx: Ctx) -> dict:
    """AVD 전체 검사를 strace 아래에서 실행하면서 패킷 캡처, 끝나면 같은 길이의 기준 캡처."""
    if cx.live is not None:
        return cx.live
    cx.live = {"error": None}
    if not cx.connect or cx.cases_root is None:
        cx.live["error"] = "실제 기기 검사 필요(--connect, --cases-root)"
        return cx.live
    scan_pcap, base_pcap, st = cx.raw / "scan.pcapng", cx.raw / "baseline.pcapng", cx.raw / "strace-scan.txt"
    cap = _capture(scan_pcap)
    time.sleep(3)
    if cap.poll() is not None:
        cx.live["error"] = "패킷 캡처 시작 실패(dumpcap 권한)"
        return cx.live
    try:
        cx.live.update(_traced_scan(cx, cap, scan_pcap, st))
    except Exception as e:  # 실패는 network·integrity도 BLOCKED로(이전: KeyError로 연쇄 실패)
        cx.live["error"] = f"실제 검사 실행 오류({type(e).__name__})"
        return cx.live
    finally:
        _stop(cap, signal.SIGINT)  # 어떤 경우에도 캡처를 남겨 두지 않는다
    base = _capture(base_pcap, cx.live["seconds"])
    try:
        base.wait(cx.live["seconds"] + 60)
    finally:
        _stop(base, signal.SIGINT)
    cx.live.update(strace=st, scan_pcap=scan_pcap, base_pcap=base_pcap)
    return cx.live


def _stop(p: subprocess.Popen, sig: int, grace: float = 20) -> None:
    """프로세스 그룹에 sig → grace초 안에 안 끝나면 SIGKILL."""
    if p.poll() is not None:
        return
    for s_ in (sig, signal.SIGKILL):
        try:
            os.killpg(p.pid, s_)
        except ProcessLookupError:
            return
        try:
            p.wait(grace)
            return
        except subprocess.TimeoutExpired:
            continue


def _traced_scan(cx: Ctx, cap: subprocess.Popen, scan_pcap: Path, st: Path) -> dict:
    t0 = time.monotonic()
    # -I2: strace는 '-o FILE PROG' 형태에서 기본으로 SIGTERM을 막는다(-I3). 끝낼 수 있게 풀어 둔다
    p = subprocess.Popen(["strace", "-I2", "-f", "-qq", "-e", "trace=execve,connect,bind", "-o", str(st),
                          sys.executable, "-m", "hacknyang.scan", "scan", "--consent", "--connect", cx.connect,
                          "--cases-root", str(cx.cases_root)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, start_new_session=True)
    lines: list[str] = []
    # 검사 중 다시 뜬 adb 서버 데몬이 stdout 파이프를 물고 strace도 그 데몬을 기다리므로, EOF가 아니라
    # 검사의 마지막 줄("요약: …")로 끝을 안다. 그 뒤 adb 서버를 멈춰(kill-server, 기기 상태 변경 아님) strace가 끝나게 한다.
    threading.Thread(target=lambda: [lines.append(ln.rstrip()) for ln in p.stdout], daemon=True).start()
    deadline = t0 + 5400
    try:
        while time.monotonic() < deadline and p.poll() is None and not any(
                ln.startswith("요약: ") or "summary.json을 쓰지 못했습니다" in ln for ln in lines):
            time.sleep(2)
        dur = int(time.monotonic() - t0)
        if p.poll() is None:
            from .engines import engine_paths
            run([str(engine_paths()["adb"]), "kill-server"], 30)
            try:
                p.wait(30)
            except subprocess.TimeoutExpired:
                pass
    finally:
        _stop(p, signal.SIGTERM)
    (cx.raw / "scan-console.txt").write_text("\n".join(lines) + "\n")
    case_id = next((ln.rsplit(" ", 1)[-1] for ln in lines if ln.startswith("HackNyang MFC — 케이스 ")), None)
    return {"case_id": case_id, "seconds": dur}


def c_behavior(cx: Ctx) -> dict:
    ver = first_line(["strace", "-V"])
    lv = live_scan(cx)
    if lv["error"]:
        return blocked(ver, lv["error"])
    host = cx.connect.rsplit(":", 1)[0]
    s = parse_strace(lv["strace"].read_text("utf-8", "replace"), host)
    lv["strace_parsed"] = s
    cx.save("behavior", "strace-summary.json", json.dumps({"case_id": lv["case_id"], "target": "<검사 대상 기기>",
                                                           **s}, ensure_ascii=False, indent=1))
    ok = not s["external_connect"] and not s["state_changing_adb"] and not s["non_loopback_bind"]
    return result(ver, ok, f"AVD 검사 {lv['case_id']}({lv['seconds']}초): 실행 파일 "
                  f"{', '.join(sorted(s['executables']))}; 외부 connect {len(s['external_connect'])}, "
                  f"루프백 외 bind {len(s['non_loopback_bind'])}, 기기 상태 변경 adb 명령 {len(s['state_changing_adb'])}",
                  external=len(s["external_connect"]), writes=len(s["state_changing_adb"]))


def c_network(cx: Ctx) -> dict:
    ver = first_line(["tshark", "--version"])
    lv = live_scan(cx)
    if lv["error"]:
        return blocked(ver, lv["error"])
    host = cx.connect.rsplit(":", 1)[0]
    if "strace_parsed" not in lv:
        lv["strace_parsed"] = parse_strace(lv["strace"].read_text("utf-8", "replace"), host)
    with tempfile.TemporaryDirectory() as empty:  # extcap(androiddump)이 adb 서버에 붙지 않게(ISSUE-10)
        env = {**os.environ, "WIRESHARK_EXTCAP_DIR": empty}
        conv = {k: run(["tshark", "-r", str(p), "-q", "-z", "conv,ip"], 600, env=env).stdout
                for k, p in (("scan", lv["scan_pcap"]), ("baseline", lv["base_pcap"]))}
    local = set(re.findall(r"inet6? ([0-9a-f.:]+)/", run(["ip", "-o", "addr"], 30).stdout))
    ext = {k: _external(conv_ips(v), local, host) for k, v in conv.items()}
    new = sorted(ext["scan"] - ext["baseline"])
    by_scan = {c.rsplit(":", 1)[0] for c in lv["strace_parsed"]["external_connect"]}
    ours = sorted(set(new) & by_scan)
    cx.save("network", "tshark-conv-scan.txt", conv["scan"])
    cx.save("network", "tshark-conv-baseline.txt", conv["baseline"])
    cx.save("network", "tshark-compare.json", json.dumps({
        "case_id": lv["case_id"], "seconds": lv["seconds"], "target_contacted": host in conv_ips(conv["scan"]),
        "external_scan": sorted(ext["scan"]), "external_baseline": sorted(ext["baseline"]),
        "new_during_scan": new, "new_by_hacknyang_processes": ours,
        "note": "new_during_scan 중 HackNyang 프로세스(strace connect)와 맞는 주소만 검사로 생긴 통신으로 본다. "
                "나머지는 같은 PC의 다른 프로그램(배경 통신)"}, ensure_ascii=False, indent=1))
    return result(ver, not ours and host in conv_ips(conv["scan"]),
                  f"검사 중 캡처({lv['seconds']}초) vs 같은 길이 기준 캡처: 검사로 생긴 외부 통신 {len(ours)}건"
                  f"(검사 대상 기기 연결만), 기준선에 없던 배경 통신 {len(new) - len(ours)}건(다른 프로세스)",
                  ours=len(ours), new=len(new))


def c_integrity(cx: Ctx) -> dict:
    ver = first_line(["sha256sum", "--version"])
    lv = live_scan(cx)
    if lv["error"] or not lv.get("case_id"):
        return blocked(ver, lv["error"] or "검사 케이스 ID 없음")
    s = json.loads((cx.cases_root / lv["case_id"] / "summary.json").read_text())
    st = s.get("stages", {})
    i, after = st.get("integrity") or {}, st.get("integrity_after_mvt") or {}
    h = i.get("hashes_csv") or {}
    ev = {"case_id": lv["case_id"], "overall": s.get("overall"), "integrity": i.get("status"), "files": i.get("files"),
          "hashes_csv": {k: h.get(k) for k in ("present", "match", "mismatch", "unparsed_rows")},
          "not_listed": len(h.get("not_listed") or []), "after_mvt": after.get("status"),
          "after_mvt_mismatch": after.get("mismatch")}
    cx.save("integrity", "integrity.json", json.dumps(ev, ensure_ascii=False, indent=1))
    ok = (i.get("status") == "ok" and after.get("status") == "ok" and after.get("mismatch") == 0
          and h.get("mismatch") == 0)
    return result(ver, ok, f"AVD 검사 {lv['case_id']}: 수집물 {i.get('files')}개 SHA-256 고정, hashes.csv 일치 "
                  f"{h.get('match')}/불일치 {h.get('mismatch')}, MVT 후 재확인 불일치 {after.get('mismatch')}",
                  files=i.get("files"))


# ---------------------------------------------------------------- Windows판 검사

POWERSHELL = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")
SDDL_OK = {"OW", "SY", "BA", "CO"}  # 소유자, SYSTEM, 관리자, 만든 사람


def _powershell(script: str, path: Path | None = None) -> str:
    """고정 스크립트만 실행한다. 경로는 명령에 섞지 않고 환경변수로 넘긴다."""
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"} | {"HN_PATH": str(path or "")}  # PowerShell 7의 모듈이 섞이지 않게
    r = run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script],
            300, env=env, encoding="utf-8")
    return r.stdout if r.returncode == 0 else ""


def other_readers(sddl: str) -> list[str]:
    """권한 목록(SDDL)에서 본인·SYSTEM·관리자가 아닌데 허용된 대상."""
    m = re.match(r"O:(S-[\d-]+|[A-Z]{2})", sddl)
    if "D:" not in sddl or "NO_ACCESS_CONTROL" in sddl:
        return ["모두(권한 목록 없음)"]
    allowed = SDDL_OK | ({m.group(1)} if m else set())
    return [w for kind, w in re.findall(r"\(([A-Z]+);[^;]*;[^;]*;[^;]*;[^;]*;([^);]+)", sddl.split("D:", 1)[1]) if kind == "A" and w not in allowed]


def folder_readers(folder: Path) -> dict[str, int]:
    """폴더와 그 안의 모든 파일에서 남이 볼 수 있는 항목 수. 비어 있으면 본인만 볼 수 있다."""
    out: dict[str, int] = {}
    text = _powershell("$p=$env:HN_PATH; @(Get-Item -LiteralPath $p -Force) + @(Get-ChildItem -LiteralPath $p -Recurse -Force) | "
                       "ForEach-Object { (Get-Acl -LiteralPath $_.FullName).Sddl -replace '\\s','' }", folder)
    lines = text.split()
    if len(lines) != 1 + sum(1 for _ in folder.rglob("*")):
        raise RuntimeError("폴더 권한을 모두 읽지 못함")
    for ln in lines:
        for w in other_readers(ln):
            out[w] = out.get(w, 0) + 1
    return out


def _engine_targets() -> tuple[dict[str, Path], list[str]]:
    """있는 엔진의 검사 위치와 없는 엔진 이름."""
    from . import engines
    p = engines.engine_paths()
    env = osplat.mvt_site_packages(p["mvt-android"])
    want = {"ADB": p["adb"].parent if p["adb"].is_file() else None, "AndroidQF": p["androidqf"] if p["androidqf"].is_file() else None,
            "MVT": env[0] if env else None}
    return {k: v for k, v in want.items() if v}, [k for k, v in want.items() if not v]


def _defender() -> dict:
    text = _powershell("Get-MpComputerStatus | Select-Object AntivirusEnabled,AMProductVersion,AntivirusSignatureVersion,"
                       "@{n='Updated';e={$_.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd')}} | ConvertTo-Json")
    d = json.loads(text) if text.strip() else {}
    base = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft" / "Windows Defender" / "Platform"
    exe = max(base.glob("*/MpCmdRun.exe"), key=lambda p: p.stat().st_mtime, default=None) or \
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Windows Defender" / "MpCmdRun.exe"
    return {"on": bool(d.get("AntivirusEnabled")) and exe.is_file(), "exe": str(exe), "engine": d.get("AMProductVersion"),
            "signatures": d.get("AntivirusSignatureVersion"), "updated": d.get("Updated")}


def w_malware(cx: Ctx) -> dict:
    """엔진 폴더만 Defender로 검사. -DisableRemediation: 찾아도 지우지 않고 알리기만 한다.
    이 PC에 없는 엔진이 있으면 통과가 아니라 일부만 검사(PARTIAL)다."""
    targets, missing = _engine_targets()
    if not targets:
        return blocked(None, "이 PC에 검사할 엔진이 없습니다")
    d = _defender()
    if not d["on"]:
        return blocked(None, "Microsoft Defender가 꺼져 있거나 다른 백신을 쓰는 PC입니다")
    ver, rows, files = f"Defender {d['engine']}, 정의 {d['signatures']}({d['updated']})", [], 0
    for name, path in targets.items():
        rc = run([d["exe"], "-Scan", "-ScanType", "3", "-File", str(path), "-DisableRemediation"], 3600).returncode
        n = sum(1 for p in path.rglob("*") if p.is_file()) if path.is_dir() else 1
        files += n
        rows.append({"engine": name, "files": n, "exit_code": rc})
    cx.save("malware", "defender.json", json.dumps({"version": ver, "scans": rows, "not_installed": missing}, ensure_ascii=False, indent=1))
    skipped = f" 이 PC에 없어 검사하지 못한 엔진: {', '.join(missing)}." if missing else ""
    if any(r["exit_code"] not in (0, 2) for r in rows):
        return blocked(ver, "Defender 검사가 끝나지 않았습니다." + skipped)
    bad = [r["engine"] for r in rows if r["exit_code"]]  # 2: 위협이 있거나 검사 오류. 어느 쪽이든 깨끗하다고 하지 않는다
    return result(ver, not bad and not missing, f"엔진 파일 {files}개({', '.join(targets)}): " + (f"확인 필요 {', '.join(bad)}." if bad else "위협 없음.") + skipped,
                  status="PARTIAL" if missing and not bad else None, files=files, infected=len(bad), scanned=len(targets), engines=len(targets) + len(missing))


def tamper_is_caught(acq: Path, manifest: Path) -> bool:
    """수집물 사본의 한 파일에 한 글자를 더하면 그 파일만 불일치로 나오는지. 원본은 건드리지 않는다."""
    from . import case as casemod
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        copy = Path(td) / "a"
        shutil.copytree(acq, copy, copy_function=shutil.copyfile)
        rel = manifest.read_text("utf-8").splitlines()[0].partition("  ")[2]
        with (copy / rel).open("ab") as f:
            f.write(b"x")
        return casemod.verify_manifest(copy, manifest) == [rel]


def w_integrity(cx: Ctx) -> dict:
    root = _synthetic_root(cx.raw)
    case = next((p for p in sorted(root.iterdir()) if (p / "summary.json").is_file()), None) if root.is_dir() else None
    if case is None:
        return blocked(None, "합성 자료 검사를 실행하지 못함")
    st = json.loads((case / "summary.json").read_text("utf-8")).get("stages", {})
    i, after = st.get("integrity") or {}, st.get("integrity_after_mvt") or {}
    ver = "MVT " + str(((st.get("engines") or {}).get("versions") or {}).get("mvt") or "없음")
    if (st.get("mvt") or {}).get("status") != "ok":
        return blocked(ver, "MVT가 없거나 실패해, 분석 뒤에도 원본이 그대로인지 확인하지 못함")
    manifest = case / "integrity" / "acquisition.sha256"
    acq = next((p for p in (case / "acquisition", *sorted((case / "acquisition").glob("*"))) if (p / "hashes.csv").is_file()), case / "acquisition")
    caught, h = tamper_is_caught(acq, manifest), i.get("hashes_csv") or {}
    cx.save("integrity", "integrity.json", json.dumps({
        "data": "synthetic", "files": i.get("files"), "hashes_csv": {k: h.get(k) for k in ("match", "mismatch")},
        "after_mvt_mismatch": after.get("mismatch"), "one_byte_change_detected": caught}, ensure_ascii=False, indent=1))
    ok = i.get("status") == "ok" and h.get("mismatch") == 0 and after.get("status") == "ok" and after.get("mismatch") == 0 and caught
    return result(ver, ok, f"합성 수집물 {i.get('files')}개 SHA-256 고정, hashes.csv 일치 {h.get('match')}/불일치 {h.get('mismatch')}, MVT 뒤 불일치 "
                  f"{after.get('mismatch')}, 한 글자 바꾼 사본 {'찾아냄' if caught else '찾지 못함'}. 실제 휴대폰 자료로는 확인하지 않음", files=i.get("files"))


def listeners(netstat: str, port: int) -> list[str]:
    """netstat -ano 출력에서 이 포트를 기다리는 TCP 줄(IPv4와 IPv6)."""
    rows = [ln.split()[:4] for ln in netstat.splitlines() if ln.split()[:1] == ["TCP"]]
    return [" ".join(r) for r in rows if len(r) == 4 and r[1].endswith(f":{port}") and r[2].endswith(":0")]


def w_access(cx: Ctx) -> dict:
    ver = first_line([str(VENV_BIN / "pytest"), "--version"])
    a = _pytest(cx, "pytest-access-out.xml", ["tests/security", "tests/test_web.py", "tests/test_winapp.py", "-k",
                                              "token or host or origin or csrf or traversal or get_does_not or listen"])
    if a is None:
        return blocked(ver, "pytest 실행 실패")
    cx.save("access", "pytest-access.xml", (cx.raw / "pytest-access-out.xml").read_text("utf-8"))
    root = _synthetic_root(cx.raw)
    with dashboard(root) as (port, token):
        cx.mask.secrets.append(token or "")
        net = run([str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "netstat.exe"), "-ano"], 60).stdout
    mine = listeners(net, port)
    local_only = bool(mine) and all(ln.split()[1] == f"127.0.0.1:{port}" for ln in mine)
    case = next((p for p in sorted(root.iterdir()) if (p / "summary.json").is_file()), None) if root.is_dir() else None
    if case is None:
        return blocked(ver, "권한을 확인할 합성 케이스를 만들지 못함")
    others = folder_readers(case)
    cx.save("access", "windows-access.json", json.dumps({"listening": mine, "case_other_readers": others}, ensure_ascii=False, indent=1))
    ok = a["failures"] == 0 and a["errors"] == 0 and local_only and not others
    return result(ver, ok, f"토큰·Host·Origin·CSRF·경로 이탈 테스트 {a['passed']}개 통과, 대시보드 {'127.0.0.1만' if local_only else '127.0.0.1 외 주소'} 수신, "
                  f"합성 케이스를 볼 수 있는 다른 계정 {sum(others.values())}개", passed=a["passed"], local_only=local_only, open_bits=sum(others.values()))


def w_sca(cx: Ctx) -> dict:
    """MFC 의존성에 더해, 엔진 화면이 설치하라고 안내하는 MVT 목록도 본다."""
    r = c_sca(cx)
    out = cx.raw / "pip-audit-mvt-out.json"
    run([str(VENV_BIN / "pip-audit"), "-r", str(REPO / "engines.windows.mvt-requirements.txt"), "--no-deps", "--disable-pip", "--progress-spinner", "off",
         "-f", "json", "-o", str(out)], 600)
    if r["status"] == "BLOCKED" or not out.is_file():
        return blocked(r["version"], "pip-audit 실행 실패(네트워크 필요)")
    d = json.loads(out.read_text("utf-8"))
    deps = d.get("dependencies", [])
    vulns, skipped = sum(len(x.get("vulns", [])) for x in deps), sum(1 for x in deps if x.get("skip_reason"))
    cx.save("sca", "pip-audit-mvt.json", json.dumps(d, ensure_ascii=False, indent=1))
    return result(r["version"], r["ok"] and vulns == 0 and skipped == 0,
                  f"MFC {r['result']}. MVT 설치 목록 {len(deps)}개 중 알려진 취약점 {vulns}" + (f", 확인 못 함 {skipped}" if skipped else ""),
                  **{**r["data"], "mvt_deps": len(deps), "mvt_vulns": vulns})


RUNNERS = {"sast": c_sast, "sca": c_sca, "secret": c_secret, "dast": c_dast, "malware": c_malware,
           "behavior": c_behavior, "network": c_network, "integrity": c_integrity, "input": c_input, "access": c_access}
if osplat.IS_WINDOWS:
    RUNNERS |= {"malware": w_malware, "integrity": w_integrity, "access": w_access, "sca": w_sca}
    RUNNERS |= {k: (lambda cx, why=why: result("해당 없음", False, why, status="N/A")) for k, why in UNSUPPORTED.items()}


# ---------------------------------------------------------------- trust.yaml

def digest(checks: list[dict]) -> str:
    return hashlib.sha256(json.dumps(checks, ensure_ascii=False, sort_keys=True).encode()).hexdigest()


def load() -> dict:
    return yaml.safe_load(TRUST_PATH.read_text("utf-8"))


def _commit() -> str:
    head = run(["git", "rev-parse", "--short", "HEAD"], 30, cwd=REPO).stdout.strip()
    dirty = run(["git", "status", "--porcelain", "--untracked-files=no", "--", "src", "tests"], 30, cwd=REPO).stdout.strip()
    return head + ("+수정 중" if dirty else "")


def write(checks: list[dict], path: Path | None = None) -> None:
    tests = next((c for c in checks if c["id"] == "input"), {}).get("data", {})
    failed = (tests.get("failures") or 0) + (tests.get("errors") or 0) if tests or not osplat.IS_WINDOWS else None  # 안 돌린 것은 '실패 0'이 아니다
    doc = {"generator": "hacknyang trust verify", "updated": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M"),
           "commit": _commit(), "tests": {"passed": tests.get("passed"), "failed": failed},
           "checks": checks, "digest": digest(checks), "detection": DETECTION, "limits": LIMITS}
    head = ("# 자동 생성: hacknyang trust verify. 손으로 고치지 않는다(digest가 checks와 맞지 않으면 테스트 실패).\n"
            "# 원본 출력: ~/HackNyangLab/security/trust-<UTC>/, 가린 증거: docs/security/evidence/\n")
    if osplat.IS_WINDOWS:
        head = ("# 자동 생성: Windows에서 실행한 hacknyang trust verify. 손으로 고치지 않는다(digest가 checks와 맞지 않으면 테스트 실패).\n"
                "# 원본 출력은 만든 PC에만 있고, 가린 증거는 docs/security/windows/에 있다. Linux판 기록은 trust.yaml.\n")
    (path or TRUST_PATH).write_text(head + yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=200), "utf-8", newline="\n")


def cmd_verify(cases_root: Path | None, connect: str | None, only: list[str] | None = None) -> int:
    only = only or CHECK_IDS
    raw = RAW_ROOT / ("trust-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(2))
    raw.mkdir(mode=0o700, parents=True)
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    prev = {c["id"]: c for c in (load().get("checks", []) if TRUST_PATH.is_file() else [])
            if isinstance(c, dict) and "id" in c}
    cx = Ctx(raw, cases_root, connect)
    order = ["behavior", "network", "integrity"]  # 실제 검사 한 번을 셋이 공유, behavior가 먼저
    out = []
    for meta in sorted(CHECKS, key=lambda m: (m["id"] not in order, order.index(m["id"]) if m["id"] in order else 0)):
        cid = meta["id"]
        if cid not in only:
            if cid in prev:
                out.append({**prev[cid], **meta})  # 결과·날짜는 유지, 표준 매핑은 현재 정의로
                continue
            if not osplat.IS_WINDOWS:
                continue
            if cid not in UNSUPPORTED:  # 빠진 검사를 말없이 숨기지 않는다
                out.append({**meta, **result(None, False, "아직 실행하지 않았습니다.", status="NOT RUN"), "date": "-", "evidence": [], "external": None})
                continue
        print(f"[{cid}] {meta['tool']} 실행 중…", flush=True)
        for old in prev.get(cid, {}).get("evidence", []):
            (EVIDENCE_DIR / old["file"]).unlink(missing_ok=True)
        try:
            r = RUNNERS[cid](cx)
        except Exception as e:  # 한 검사의 실패가 나머지를 막지 않게: 실패로 기록
            r = blocked(None, f"실행 오류({type(e).__name__}: {str(e)[:120]})")
        files = [{"file": f, "sha256": hashlib.sha256((EVIDENCE_DIR / f).read_bytes()).hexdigest()}
                 for f in cx.evidence.get(cid, [])]
        row = {**meta, **r, "result": cx.mask(r["result"]), "date": datetime.now().strftime("%Y-%m-%d"),
               "evidence": files, "external": None}
        print(f"  → {row['status']}: {row['result']}", flush=True)
        out.append(row)
    out.sort(key=lambda c: CHECK_IDS.index(c["id"]))
    write(out)
    out = [c for c in out if c["status"] != "N/A"]
    print(f"{TRUST_PATH.name} 갱신 ({sum(c['ok'] for c in out)}/{len(out)} 통과). 원본: {cx.mask(str(raw))}")
    return 0 if all(c["ok"] for c in out) else 1


# ---------------------------------------------------------------- 화면용

def evidence_file(name: str, t: dict | None = None) -> tuple[Path, str] | None:
    """trust.yaml에 기록된 증거 파일만, 해시가 같고 가리지 못한 값이 없을 때만 돌려준다."""
    if not EVIDENCE_RE.fullmatch(name):
        return None
    t = t if t is not None else load()
    rec = next((e for c in t.get("checks", []) for e in c.get("evidence", []) if e.get("file") == name), None)
    p = EVIDENCE_DIR / name
    if rec is None or not p.is_file() or p.stat().st_size > 8 * 1024 * 1024:
        return None
    data = p.read_bytes()
    if hashlib.sha256(data).hexdigest() != rec.get("sha256"):
        return None
    text = data.decode("utf-8", "replace")
    # Windows판은 다른 PC에서 만든 증거를 함께 배포한다. 이름 검사는 만들 때(Ctx.save) 이미 했고, 보는 사람의 계정 이름과는 무관하다
    if leaks(text, names=not osplat.IS_WINDOWS):
        return None
    return p, text
