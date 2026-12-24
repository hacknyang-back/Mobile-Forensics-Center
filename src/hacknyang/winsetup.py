"""Windows의 엔진 준비 상태와 안내. 상태만 보여 주고 내려받거나 설치하지 않는다.

"공식 파일과 같음", "버전이 같음", "검증됨"은 서로 다르다. 앞의 것은 engines.windows.sources.yaml(공식 배포처에서 받아 적은 버전·해시)과
같다는 뜻, 둘째는 버전만 같다는 뜻(MVT는 설치된 파일을 배포처와 대조하지 않는다),
마지막은 회귀 시험을 통과해 engines.windows.lock에 적혔다는 뜻이다."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import yaml

from . import androidqf as aqf
from . import enginelock, engines, osplat

ROOT = Path(__file__).resolve().parents[2]  # 저장소 또는 설치 폴더(engines.windows.lock과 같은 곳)
SOURCES = ROOT / "engines.windows.sources.yaml"
LABEL = {"verified": "검증됨", "official": "공식 파일과 같음 · 회귀 시험 전", "same_version": "버전이 같음 · 회귀 시험 전", "unverified": "미검증 버전", "changed": "기록과 다름",
         "too_old": "버전이 낮음", "broken": "실행되지 않음", "missing": "없음"}
USABLE = ("verified", "official", "same_version", "unverified")
NAME = {"adb": "ADB (Android Platform-Tools)", "androidqf": "AndroidQF", "mvt": "MVT"}


def show(p: Path) -> str:
    """화면에 쓸 경로. 계정 이름이 든 앞부분은 환경변수 이름으로 바꾼다(명령 프롬프트에 그대로 붙여 넣을 수 있다)."""
    s = str(osplat.plain_path(p))
    for var in ("LOCALAPPDATA", "USERPROFILE"):
        base = os.environ.get(var)
        if base and s.lower().startswith(base.lower() + "\\"):
            return f"%{var}%" + s[len(base):]
    return s.replace(str(Path.home()), "%USERPROFILE%")


def _pinned(src: dict) -> dict[str, str]:
    """안내하는 MVT 설치 목록의 꾸러미 이름과 버전."""
    return dict(re.findall(r"^([a-z0-9-]+)==(\S+)", (ROOT / src["requirements"]).read_text("utf-8"), re.M))


def installed(paths: dict[str, Path] | None = None) -> dict[str, dict]:
    """enginelock.installed에 adb.exe 옆 파일의 해시를 더한다(adb.exe가 실행될 때 함께 불려 온다)."""
    inst = enginelock.installed(paths)
    here = (paths or engines.engine_paths())["adb"].parent
    names = yaml.safe_load(SOURCES.read_text("utf-8"))["adb"]["beside"]
    inst["adb"]["beside"] = {n: enginelock.sha256(here / n) for n in names}
    return inst


def _state(key: str, got: dict, src: dict, verified: bool) -> str:
    if key == "mvt":
        if got["version"] is None:
            return "missing" if not got.get("packages") else "broken"
        if got.get("files_bad"):
            return "changed"
        if verified:
            return "verified"
        have = {n: p.get("version") for n, p in (got.get("packages") or {}).items() if not n.startswith("_") and n not in ("pip", "setuptools", "wheel")}
        return "same_version" if have == _pinned(src) else "unverified"
    if not got["sha256"]:
        return "missing"
    if got["version"] is None:
        return "broken"
    if key == "androidqf" and not aqf.supports_unattended(got["version"]):
        return "too_old"
    if verified:
        return "verified"
    if src.get("sha256") and got["version"] == src["version"]:
        return "official" if got["sha256"] == src["sha256"] and got.get("beside") == src["beside"] else "changed"
    return "unverified"


def _steps(src: dict, tools: str, checked: str) -> dict[str, list[str]]:
    a, q, py = src["adb"], src["androidqf"], show(Path(sys.base_prefix) / "python.exe")
    return {
        "adb": [f"Google 공식 주소에서 zip을 받습니다: {a['url']}",
                f"받은 파일의 SHA-256이 {a['zip_sha256']} 인지 확인합니다(명령 프롬프트: certutil -hashfile 파일이름 SHA256).",
                f"압축을 풀어 adb.exe가 {tools}\\platform-tools\\adb.exe 에 오게 둡니다."],
        "androidqf": [f"Windows에서는 {q['minimum']} 이상이 필요한데, {checked}에 확인했을 때 가장 새 정식판은 {q['latest_release']}입니다. "
                      f"{q['minimum']} 정식판이 나올 때까지 Windows에서는 실제 휴대폰 검사를 끝까지 할 수 없습니다. "
                      "화면은 예제 검사로 볼 수 있습니다.",
                      f"정식판이 나오면 {q['page']} 에서 이름에 windows_amd64가 든 파일을 받고, 같은 곳의 checksums.txt와 SHA-256을 비교합니다.",
                      f"이름을 androidqf.exe로 바꿔 {tools}\\androidqf.exe 에 둡니다."],
        "mvt": ["명령 프롬프트를 열고 아래 두 줄을 차례로 실행합니다(인터넷 필요, 관리자 권한 필요 없음).",
                f'"{py}" -m venv "{tools}\\mvt"',
                f'"{tools}\\mvt\\Scripts\\python.exe" -m pip install --require-hashes --only-binary :all: '
                f'-r "{show(ROOT / src["mvt"]["requirements"])}"',
                "파일 하나하나의 SHA-256을 확인하며 설치하고, 하나라도 다르면 설치되지 않습니다.",
                "그다음 아래 '침해 지표'도 받아야 준비가 끝납니다."],
        "ioc": ["MVT는 알려진 스파이웨어의 흔적 목록(침해 지표, IOC)과 비교해 찾습니다. 목록이 없으면 아무것도 찾지 못합니다.",
                "검사할 때 자동으로 받지 않습니다. MVT를 설치한 뒤 명령 프롬프트에서 실행합니다(인터넷 필요).",
                f'"{tools}\\mvt\\Scripts\\mvt-android.exe" download-iocs'],
    }


def readiness(inst: dict[str, dict], lock: dict, ioc: dict) -> dict:
    """설치된 엔진과 침해 지표의 상태, 없거나 문제일 때 할 일. ioc는 enginelock.ioc_info()."""
    src = yaml.safe_load(SOURCES.read_text("utf-8"))
    ok = enginelock.check(inst, lock)["engines"]
    tools = show(osplat.data_root() / "tools")
    steps = _steps(src, tools, src["checked_at"])
    where = {"adb": r"\platform-tools\adb.exe", "androidqf": r"\androidqf.exe", "mvt": r"\mvt\Scripts\mvt-android.exe"}
    rows = []
    for k in enginelock.LOCKED:
        st = _state(k, inst[k], src[k], ok[k]["ok"])
        rows.append({"key": k, "name": NAME[k], "state": st, "label": LABEL[st], "usable": st in USABLE,
                     "version": inst[k]["version"], "want": src[k].get("version") or f"{src[k]['minimum']} 이상",
                     "where": tools + where[k], "url": src[k].get("url") or src[k]["page"],
                     "bad": [str(x)[:60] for x in inst[k].get("files_bad", [])][:5] if st == "changed" else [],
                     "steps": [] if st in USABLE else steps[k]})
    has = bool(ioc.get("indicators"))
    return {"engines": rows, "ready": has and all(r["usable"] for r in rows), "checked_at": src["checked_at"],
            "ioc": {"ok": has, "count": ioc.get("indicators") or 0, "updated": ioc.get("updated"), "steps": [] if has else steps["ioc"]}}


# ---------------------------------------------------------------- 다른 프로그램의 adb

def other_adb() -> str | None:
    """기본 포트 5037에서 기다리는 프로그램 이름. 그 adb에 접속하거나 끄지 않고 Windows의 연결 목록만 읽는다."""
    sys32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    out = engines.run([str(sys32 / "NETSTAT.EXE"), "-ano", "-p", "TCP"], 20).out.decode("utf-8", "replace")
    m = re.search(r"^\s*TCP\s+\S+:5037\s+\S+:0\s+\S+\s+(\d+)\s*$", out, re.M)
    if not m:
        return None
    row = engines.run([str(sys32 / "tasklist.exe"), "/FI", f"PID eq {int(m.group(1))}", "/FO", "CSV", "/NH"], 20)
    name = re.match(r'\s*"([^"]{1,64})"', row.out.decode("utf-8", "replace"))
    return name.group(1) if name else "알 수 없는 프로그램"


def device_hint(adb_missing: bool) -> str | None:
    """휴대폰이 안 보일 때의 도움말."""
    if adb_missing:
        return "왼쪽 메뉴의 '엔진'에서 무엇을 어디서 받는지 확인하세요."
    name = other_adb()
    if not name:
        return None
    return (f"다른 프로그램의 adb({name})가 켜져 있습니다. 그 프로그램이 휴대폰을 먼저 잡으면 여기에는 보이지 않을 수 있습니다. "
            "Android Studio, 에뮬레이터, 휴대폰 관리 프로그램을 닫고 케이블을 다시 연결해 보세요. MFC가 대신 끄지는 않습니다.")
