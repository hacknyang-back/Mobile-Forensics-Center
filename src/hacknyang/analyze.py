"""HackNyang 자체 분석: 케이스 → report/normalized.json (01 문서 Phase 3, 12장).

입력은 모두 신뢰할 수 없는 엔진·기기 출력이다. 섹션별로 예외를 잡아 해당 항목만 "검사 실패"로 남긴다.
모든 항목은 케이스 디렉터리 기준 근거 위치(evidence)를 가진다.
"""

from __future__ import annotations

import json
import re
from datetime import date, datetime, timezone
from pathlib import Path

import yaml

from . import case as casemod
from .engines import ADB_QUERIES, MAX_JSON, PACKAGE_RE, mvt_failed_modules, reply_problem
from .models import STATUSES, Action, Device, Evidence, Finding, Normalized, Verdict, redact  # noqa: F401 (redact 재노출)

# shortcut: 저장소의 rules/를 직접 읽음(개발 실행 전제), 패키지 배포 시 패키지 데이터로 옮길 것
RULES_PATH = Path(__file__).resolve().parents[2] / "rules" / "analysis.yaml"
MAX_TEXT = 8 * 1024 * 1024
# 되돌아가며 찾지 않게 쓴다(소유 수량자). 일부러 길게 만든 글에서도 시간이 길이에 비례한다
COMPONENT_RE = re.compile(r"(?<![A-Za-z0-9_.])[0-9_.]*+([A-Za-z][A-Za-z0-9_]*+(?:\.[A-Za-z0-9_]++)++)/[A-Za-z0-9_.$]+")
# 기기 관리자 목록에서 "앱/받는 곳"만 적힌 줄. 어느 앱 목록에도 없는 이름은 이 모양일 때만 믿는다(긴 답에는 비슷하게 생긴 글이 많다)
ADMIN_RE = re.compile(r"(?<!mValue= )(?<!mValue=)ComponentInfo\{([A-Za-z][\w.]*+)/|^[ \t]++([A-Za-z][\w.]*+)/[^\s/:]++:?[ \t\r]*$", re.M)
PERM_RE = re.compile(r"^[ \t]+(android\.permission\.[A-Z_]+): granted=true", re.M)
OLD_PERM_RE = re.compile(r"^[ \t]+grantedPermissions:[ \t\r]*\n((?:[ \t]*+(?:[A-Za-z][\w.]*+)?[ \t\r]*+\n)*+)", re.M)  # Android 5까지의 모양
GETPROP_RE = re.compile(r"^\[([\w.]+)\]: \[(.*)\]$", re.M)
MENU_RE = re.compile(r"\{menu:(\w+)\}")


def load_rules(path: Path = RULES_PATH) -> dict:
    return yaml.safe_load(path.read_text("utf-8"))


class Ctx:
    def __init__(self, case: Path, rules: dict):
        self.case, self.rules, self.findings = case, rules, []
        self.vendor, self.device = "default", Device()
        self.third: dict[str, str] = {}  # 읽은 사용자 앱
        self.third_ok = False            # 사용자 앱 목록을 끝까지 읽었는가
        self.scanned_apps = False        # 앱마다 권한을 읽었다고 적힌 검사인가
        self.system: set[str] | None = None  # 처음부터 들어 있던 앱. 목록을 읽지 못했으면 None

    def user_app(self, pkg: str) -> bool | None:
        """사용자가 깐 앱인가. 어느 목록으로도 알 수 없으면 None(모르는 것을 시스템 앱이라고 하지 않는다)."""
        if pkg in self.third:
            return True
        if self.system is None:
            return False if self.third_ok else None  # 시스템 앱 목록을 못 읽은 것은 따로 말한다
        if pkg in self.system:
            return False
        return None if self.third_ok else True  # 두 목록을 다 읽었는데 어느 쪽에도 없으면 다른 공간(업무 프로필 등)의 앱이다

    def menu(self, text: str | None) -> str | None:
        """{menu:키} → 제조사별 메뉴 경로(rules.menus)."""
        if text is None:
            return None
        menus = self.rules["menus"]
        return MENU_RE.sub(lambda m: menus[m[1]].get(self.vendor) or menus[m[1]]["default"], text)

    def add(self, id, category, title, status, detail, evidence, remediation=None, test_ioc=False,
            context_only=False):
        f = Finding(id=id, category=category, title=title, status=status, detail=self.menu(detail),
                    remediation=self.menu(remediation), evidence=evidence, test_ioc=test_ioc,
                    context_only=context_only)
        self.findings.append(f)
        return f

    def get(self, id: str) -> Finding | None:
        return next((f for f in self.findings if f.id == id), None)

    def value(self, rel: str) -> str | None:
        """한 줄 값 파일. 없음·빈 값·settings의 "null"은 None(값을 모름)."""
        t = self.text(rel)
        v = t.strip() if t is not None else ""
        return None if v in ("", "null") else v

    def text(self, rel: str) -> str | None:
        """케이스 내부 텍스트 파일. 없으면 None (빈 문자열과 구분)."""
        p = casemod.safe_join(self.case, *rel.split("/"))
        if not p.is_file() or p.stat().st_size > MAX_TEXT:
            return None
        return p.read_text("utf-8", "replace")

    def json(self, rel: str):
        p = casemod.safe_join(self.case, *rel.split("/"))
        if not p.is_file() or p.stat().st_size > MAX_JSON:
            return None
        return json.loads(p.read_bytes())

    def fail(self, section: str, rel: str, why: str):
        self.add(f"FAIL-{section}", "검사", f"{section} 분석 실패", "검사 실패",
                 f"{why}. 이 항목은 결과가 없는 것이지 문제가 없다는 뜻이 아닙니다.",
                 [Evidence(source="hacknyang", path=rel)])


# ---------------------------------------------------------------- 섹션

STAGE_KO = {"engines": "엔진 확인", "device": "기기 연결", "adb": "ADB 조회", "androidqf": "AndroidQF 수집",
            "collector_residue": "collector 잔존 확인", "integrity": "수집물 무결성", "mvt": "MVT 분석",
            "integrity_after_mvt": "MVT 후 원본 재확인", "storage": "결과 저장"}
QUERY_KO = {"packages_third_party": "사용자 앱 목록", "packages_system": "시스템 앱 목록", "packages_paths": "앱 파일 위치",
            "accessibility_services": "접근성 서비스", "notification_listeners": "알림 접근", "adb_enabled": "USB 디버깅",
            "development_settings_enabled": "개발자 옵션", "device_policy": "기기 관리자", "processes": "실행 중인 프로세스",
            "tmp_listing": "휴대폰 임시 폴더", "package_dump": "앱 상세(권한)"}


def _names(failed) -> str:
    """실패한 조회의 이름을 읽을 수 있는 말로. 원래 이름도 함께 남긴다."""
    if not isinstance(failed, list):
        return str(failed)
    return ", ".join(f"{QUERY_KO[x]}({x})" if x in QUERY_KO else str(x)[:100] for x in failed)


def recheck_replies(c: Ctx, summary: dict) -> None:
    """ADB 답을 다시 읽어, 성공이라고 적혔지만 오류 문장이거나 끊긴 답을 실패로 바꾼다(v0.2.4까지는 종료 코드만 보았다)."""
    adb = summary["stages"].get("adb")
    if adb is None:
        return
    failed = [str(x) for x in adb.get("failed") or ()] if isinstance(adb.get("failed") or (), (list, tuple)) else []
    bad = [q for q in ADB_QUERIES if q not in failed and (t := c.text(f"adb/{q}.txt")) is not None and reply_problem(q, t)]
    if bad:
        adb["failed"] = sorted({*failed, *bad})
        adb["status"] = "partial" if adb.get("status") == "ok" else adb.get("status")
        if summary.get("overall") == "completed":
            summary["overall"] = "partial"


def recheck_mvt(c: Ctx, summary: dict) -> None:
    """v0.2.4까지는 멈춘 앱의 기록이 하나도 없는 휴대폰을 'MVT 일부 실패'로 적었다. MVT의 기록을 지금 기준으로 다시 읽는다."""
    st = summary["stages"]
    m = st.get("mvt")
    noted = m.get("failed") if m is not None and m.get("status") == "warning" else None
    if not isinstance(noted, list) or not noted or not all("tombstone" in str(x).lower() for x in noted):
        return
    if mvt_failed_modules(casemod.safe_join(c.case, "mvt")):
        return
    m.update(status="ok", failed=[])
    if summary.get("overall") == "partial" and all(v.get("status") in ("ok", "skipped") for v in st.values()):
        summary["overall"] = "completed"


# 휴대폰 검사라면 모두 해야 하는 단계. MVT는 mvt()가 따로 말한다
WHOLE_SCAN = ("engines", "device", "adb", "androidqf", "collector_residue", "integrity", "integrity_after_mvt")


def not_done(c: Ctx, summary: dict) -> None:
    """기록이 없거나 건너뛴 단계. 실패라고 적히지 않았다고 해서 한 것은 아니다."""
    if not summary["stages"] or summary.get("mode") in ("dry-run", "example"):
        return
    left = [STAGE_KO[n] for n in WHOLE_SCAN if summary["stages"].get(n, {}).get("status") in (None, "skipped")]
    if left:
        c.add("STAGE-not-done", "검사", f"하지 않은 검사 단계 {len(left)}개", "검사 실패",
              f"하지 않은 단계: {', '.join(left)}. 이 단계는 결과가 없는 것이지 문제가 없다는 뜻이 아닙니다.",
              [Evidence(source="hacknyang", path="summary.json", locator="stages")])
        if summary.get("overall") == "completed":
            summary["overall"] = "partial"


def stages(c: Ctx, summary: dict) -> None:
    not_done(c, summary)
    for name, info in summary.get("stages", {}).items():
        st = info.get("status")
        if name == "acquisition_files":
            continue  # acquisition_gaps()가 원본을 다시 보고 어떤 확인을 못 했는지까지 알린다
        ev = [Evidence(source="hacknyang", path="summary.json", locator=f"stages.{name}")]
        if st == "failed":
            c.add(f"STAGE-{name}", "검사", f"{STAGE_KO.get(name, name)} 실패", "검사 실패",
                  f"사유: {redact(str(info.get('reason') or info.get('missing') or _names(info.get('failed') or '기록 없음')))}", ev)
        elif st == "partial" and info.get("package_dumps_capped") is True and not info.get("failed") and unread_apps(c):
            continue  # 실패한 조회는 없고 앱이 많아 다 못 봤을 뿐이다 → permission_limit()이 알린다
        elif st not in ("ok", "skipped", None):  # 일부 실패, 또는 모르는 상태. 모르면 다 했다고 하지 않는다
            c.add(f"STAGE-{name}", "검사", f"{STAGE_KO.get(name, name)} 일부 실패", "검사 실패",
                  f"실패 항목: {_names(info.get('failed') or info.get('hashes_csv') or '기록 없음')}. "
                  "이 항목은 결과가 없는 것이지 문제가 없다는 뜻이 아닙니다.", ev)
    if summary.get("mode") == "dry-run":
        c.add("STAGE-dry-run", "검사", "합성 픽스처 실행(dry-run)", "검사 미지원",
              "이 결과는 합성 자료로 만든 것이며 실제 기기 검사 결과가 아닙니다.",
              [Evidence(source="hacknyang", path="summary.json", locator="mode")])


    if summary.get("mode") == "example":
        c.add("STAGE-example", "검사", "예제 검사", "검사 미지원",
              "화면을 익히기 위한 합성 자료입니다. 실제 휴대폰을 검사한 결과가 아닙니다.",
              [Evidence(source="hacknyang", path="summary.json", locator="mode")])


def _vendor(d: Device) -> str:
    man = (d.manufacturer or "").lower()
    return "samsung" if "samsung" in man else "google" if "google" in man else "default"


def device(c: Ctx) -> Device:
    def prop(p):
        t = c.text(f"adb/prop_{p}.txt")
        return t.strip() or None if t is not None else None
    props = dict(GETPROP_RE.findall(c.text("acquisition/getprop.txt") or ""))
    emulator = (props.get("ro.kernel.qemu") == "1" or props.get("ro.boot.qemu") == "1"
                or props.get("ro.hardware") in ("ranchu", "goldfish"))
    d = Device(manufacturer=prop("ro.product.manufacturer"), model=prop("ro.product.model"),
               android=prop("ro.build.version.release"), sdk=prop("ro.build.version.sdk"),
               security_patch=prop("ro.build.version.security_patch"), build_type=prop("ro.build.type"),
               emulator=emulator)
    c.vendor = _vendor(d)
    c.device = d
    if d.build_type and d.build_type != "user":
        c.add("SYS-BUILD", "시스템", f"개발용 빌드({d.build_type})", "확인 필요",
              "일반 판매 기기는 user 빌드입니다. " + ("에뮬레이터에서는 정상입니다." if emulator else
              "개발용으로 산 기기가 아니라면 다른 사람이 시스템을 바꿔 놓은 것일 수 있습니다."),
              [Evidence(source="adb", path="adb/prop_ro.build.type.txt", value=d.build_type)],
              context_only=emulator)
    ev = [Evidence(source="adb", path="adb/prop_ro.build.version.security_patch.txt", value=d.security_patch)]
    try:
        patch = date.fromisoformat(d.security_patch or "")
    except ValueError:
        c.add("SYS-PATCH", "시스템", "보안 패치 수준 확인 불가", "검사 실패",
              "보안 패치 날짜를 읽지 못했습니다(빈 출력 또는 형식 오류).", ev)
        return d
    age = (datetime.now(timezone.utc).date() - patch).days
    limit = c.rules["security_patch_max_age_days"]
    if age < -c.rules["security_patch_max_future_days"]:
        c.add("SYS-PATCH", "시스템", "보안 패치 수준 확인 불가", "검사 실패",
              f"보안 패치 날짜가 {patch}로 적혀 있어 오늘보다 {-age}일 앞섭니다. 휴대폰이나 이 컴퓨터의 날짜가 틀렸을 수 있어 최신인지 알 수 없습니다.", ev)
    elif age > limit:
        c.add("SYS-PATCH", "시스템", f"보안 패치가 {age}일 지남", "보안 설정 개선 권장",
              f"보안 패치 수준 {patch} (기준 {limit}일).", ev,
              "{menu:update}에서 최신 업데이트를 설치하세요.")
    else:
        c.add("SYS-PATCH", "시스템", "보안 패치 최신", "특이사항 없음", f"보안 패치 수준 {patch}.", ev)
    return d


def settings(c: Ctx) -> None:
    for r in c.rules["settings"]:
        rel = f"adb/{r['file']}"
        t = c.text(rel)
        val = c.value(rel)
        raw = "파일 없음" if t is None else (redact(t.strip())[:50] or "빈 출력")
        ev = [Evidence(source="adb", path=rel, value=raw)]
        imp = r.get("implied_by")
        implied = imp is not None and c.value(f"adb/{imp['file']}") == imp["value"]
        if val == r["bad_value"]:
            c.add(r["id"], "보안", r["title"], r["status"], r["detail"], ev, r["remediation"])
        elif implied:  # 값이 null/0/없음이어도 다른 설정과 모순되면 켜진 것으로 추론
            c.add(r["id"], "보안", r["title"] + " (추론)", r["status"],
                  f"설정 값은 '{raw}'이지만 {imp['file'].removesuffix('.txt')}={imp['value']}이므로 켜진 것으로 판단했습니다. "
                  + r["detail"], ev + [Evidence(source="adb", path=f"adb/{imp['file']}", locator="추론 근거",
                                                value=imp["value"])], r["remediation"])
        elif val != "0":  # 값이 없거나, 켜짐(1)도 꺼짐(0)도 아닌 글이 왔다
            c.add(r["id"], "보안", f"{r['title'].split('이 ')[0].split('가 ')[0]} — 확인 불가", "검사 실패",
                  f"조회 값이 '{raw}'라서 켜짐·꺼짐을 판단할 수 없습니다. 꺼져 있다는 뜻이 아닙니다.", ev)
        else:
            c.add(r["id"], "보안", r["ok_title"], "특이사항 없음", f"설정 값 {val}.", ev)


def _third_party(c: Ctx) -> dict[str, str]:
    """{사용자 앱: installer}. 정규식 밖 이름은 버린다(TC-SEC-03)."""
    third: dict[str, str] = {}
    lines = (c.text("adb/packages_third_party.txt") or "").split("\n")
    for ln in lines[:-1]:  # 줄 바꿈으로 끝나지 않은 마지막 줄은 끊긴 이름일 수 있다
        m = re.match(r"package:(\S+)(?:\s+installer=(\S+))?", ln.strip())
        if m and PACKAGE_RE.fullmatch(m.group(1)):
            third[m.group(1)] = redact(m.group(2) or "null")[:200]
    return third


def app_lists(c: Ctx, summary: dict) -> None:
    """누가 깐 앱인지 가리는 두 목록을 먼저 읽는다. 읽지 못한 목록은 '없음'이 아니라 '모름'이다."""
    raw = c.text("adb/packages_third_party.txt")
    c.third = _third_party(c)
    c.third_ok = raw is not None and not app_list_unknown(summary, c.third)
    t = c.text("adb/packages_system.txt")
    if t is not None and "packages_system" not in (failed_queries(summary) or ()) and not reply_problem("packages_system", t):
        c.system = set(re.findall(r"^package:(\S+)", t, re.M))
    n = (summary.get("stages", {}).get("adb") or {}).get("third_party_packages")
    c.scanned_apps = isinstance(n, int) and n > 0


def failed_queries(summary) -> set[str] | None:
    """실패한 ADB 조회 이름. 성공했는지 알 수 없으면(ADB 단계 기록이 없음) None.
    실패한 조회도 빈 결과 파일을 남기므로, 파일만 보면 '없음'으로 읽힌다."""
    try:
        adb = summary["stages"]["adb"]
        failed = set(adb.get("failed") or ())
        return failed if failed or adb["status"] == "ok" or adb.get("package_dumps_capped") is True else None
    except (KeyError, TypeError, AttributeError):
        return None


def app_list_unknown(summary, third) -> bool:
    """앱 목록 조회가 실패했거나, 성공했는지 알 수 없는데 비어 있다."""
    failed = failed_queries(summary)
    return "packages_third_party" in (failed or ()) or (failed is None and not third)


def _fail_app_list(c: Ctx) -> None:
    c.fail("앱 목록", "adb/packages_third_party.txt", "앱 목록 조회가 실패해 확인하지 못했습니다. 앱이 없다는 뜻이 아닙니다")


def claims(fname: str, text: str) -> tuple[set[str], set[str], set[str]]:
    """권한을 가졌다고 적힌 앱: (모양이 분명한 것, 비슷하게 생긴 것까지, 앱인지 알 수 없는 글)."""
    if fname == "device_policy":
        return ({a or b for a, b in ADMIN_RE.findall(text) if PACKAGE_RE.fullmatch(a or b)}, {m.group(1) for m in COMPONENT_RE.finditer(text)}, set())
    text = re.sub(r"^WARNING: linker: .*$", "", text, flags=re.M)  # 옛 안드로이드가 답에 섞어 보내는 줄
    parts = [x for x in re.split(r"[:\s]+", text) if x and x != "null"]  # 앱/서비스:앱/서비스. 서비스 이름은 한글일 수도 있다
    clear = {n for x in parts if "/" in x and PACKAGE_RE.fullmatch(n := x.split("/")[0])}
    bare = {x for x in parts if "/" not in x}
    return clear, clear | {x for x in bare if PACKAGE_RE.fullmatch(x)}, bare | {n for x in parts if "/" in x and (n := x.split("/")[0]) not in clear | {"android"}}


NOWHERE = " 이 앱은 사용자 앱 목록에도, 처음부터 있던 앱 목록에도 없습니다. 업무 프로필이나 보안 폴더처럼 다른 공간에 깐 앱이거나, 지운 앱의 기록이 남은 것일 수 있습니다."
UNSURE = " 앱 목록을 다 읽지 못해 처음부터 들어 있던 앱인지 직접 설치한 앱인지는 확인하지 못했습니다."


def apps(c: Ctx, summary: dict) -> None:
    raw = c.text("adb/packages_third_party.txt")
    third = c.third
    if raw is None:
        c.fail("앱 목록", "adb/packages_third_party.txt", "사용자 앱 목록이 없습니다")
    elif not c.third_ok and third:
        c.fail("앱 목록", "adb/packages_third_party.txt",
               f"앱 목록을 끝까지 읽지 못했습니다. 앱 {len(third)}개까지만 읽었고 나머지는 확인하지 못했습니다")
    elif not c.third_ok:
        _fail_app_list(c)
    else:
        # 01 문서 616행 "전체·사용자 설치 앱, 설치 주체" — 변화 탐지(TC-DET-02)의 기준 목록
        c.add("APP-LIST", "앱", f"사용자 설치 앱 {len(third)}개", "특이사항 없음",
              "사용자가 설치한 앱과 설치 주체입니다. 목록에 있다는 것만으로 문제가 있는 앱은 아닙니다.",
              [Evidence(source="adb", path="adb/packages_third_party.txt", value=f"{p} installer={i}")
               for p, i in sorted(third.items())]
              or [Evidence(source="adb", path="adb/packages_third_party.txt", value="사용자 설치 앱 없음")])
    trusted = set(c.rules["trusted_installers"])
    at = {}
    for i, x in enumerate((raw or "").splitlines(), 1):
        if x.startswith("package:"):
            at.setdefault(x[len("package:"):].split(" ")[0].strip(), i)
    for pkg, inst in sorted(third.items()):
        if inst not in trusted:
            c.add(f"APP-SRC-{pkg}", "앱", f"공식 스토어 외 설치: {pkg}", "확인 필요",
                  f"설치 주체가 {inst}입니다. 직접 설치(APK)·기업 배포 앱일 수 있으며 그 자체로 악성은 아닙니다.",
                  [Evidence(source="adb", path="adb/packages_third_party.txt", locator=f"line {at.get(pkg)}",
                            value=f"{pkg} installer={inst}")],
                  "본인이 설치한 앱인지 확인하고, 모르는 앱이면 삭제 전에 이 보고서를 보존하세요.")

    # 접근성·알림 접근·기기 관리자: 사용자 앱만 확인 필요, 사전 설치 앱은 표시하지 않는다(12장)
    failed = failed_queries(summary) or set()
    for fname, key, what, menu in (
            ("accessibility_services", "accessibility_services", "접근성 서비스", "accessibility"),
            ("notification_listeners", "notification_listeners", "알림 접근", "notification_access"),
            ("device_policy", "admin", "기기 관리자", "device_admin")):
        rel = f"adb/{fname}.txt"
        t = c.text(rel)
        if t is None or reply_problem(fname, t) or fname in failed:  # 일부만 온 답이면 읽은 데까지는 아래에서 말한다
            c.fail(what, rel, f"{what} 조회가 실패했거나 답이 없거나 비어 있습니다")
            t = "" if t is None or fname != "device_policy" and reply_problem(fname, t) else t
        clear, alike, odd = claims(fname, t)
        if odd - set(c.third) and c.get(f"FAIL-{what}") is None:
            c.fail(what, rel, f"{what}을 쓰는 앱 가운데 이름을 읽지 못한 것이 있습니다")
        for pkg in sorted(clear | alike):
            mine = c.user_app(pkg)
            if mine is False or mine is None and pkg not in clear:
                continue
            unsure = "" if mine else NOWHERE if c.third_ok else UNSURE
            ev = [Evidence(source="adb", path=rel, value=pkg)]
            if key == "admin":
                c.add(f"PERM-admin-{pkg}", "권한", f"기기 관리자 앱: {pkg}", "확인 필요",
                      "기기 관리자 권한은 잠금·초기화 등 기기를 제어할 수 있습니다. 회사 관리·분실 방지 앱은 정상적으로 사용합니다." + unsure,
                      ev, "{menu:device_admin}에서 본인이 허용한 앱인지 확인하세요.")
            else:
                c.add(f"PERM-{key}-{pkg}", "권한", f"{what} 사용 중: {pkg}", "확인 필요",
                      f"{what}은 화면 내용·알림을 읽을 수 있는 강한 권한입니다. 보안·보조 앱은 정상적으로 사용합니다." + unsure,
                      ev, f"{{menu:{menu}}}에서 본인이 켠 앱인지 확인하세요.")


def unread_apps(c: Ctx) -> list[str]:
    """권한을 보지 않은 앱. 앱이 많으면 앞의 일부만 상세 조회하므로(scan.MAX_PACKAGE_DUMPS) 색인에 없다."""
    idx = c.text("adb/packages/index.tsv")
    if idx is None:
        return []
    return sorted(set(_third_party(c)) - {ln.split("\t")[1] for ln in idx.splitlines() if "\t" in ln})


def permission_limit(c: Ctx) -> None:
    left = unread_apps(c)
    if left:
        c.add("PERM-LIMIT", "권한", f"앱 {len(left)}개의 권한은 확인하지 못함", "검사 실패",
              f"설치된 앱이 많아 일부 앱의 권한만 읽었습니다. 아래 {len(left)}개에 문제가 없다는 뜻이 아닙니다.",
              [Evidence(source="adb", path="adb/packages_third_party.txt", value=p) for p in left],
              "{menu:apps}에서 아래 앱의 권한을 직접 확인하세요.")


def permissions(c: Ctx) -> None:
    permission_limit(c)
    idx = c.text("adb/packages/index.tsv")
    if idx is None:
        if c.third and c.scanned_apps:
            c.fail("권한", "adb/packages/index.tsv", f"앱 {len(c.third)}개의 권한을 읽은 기록이 없습니다")
        return
    sens = c.rules["sensitive_permissions"]
    for ln in idx.splitlines():
        parts = ln.split("\t")
        if len(parts) < 2 or not re.fullmatch(r"\d{4}", parts[0]) or not PACKAGE_RE.fullmatch(parts[1]):
            continue
        rel = f"adb/packages/{parts[0]}.txt"
        dump = c.text(rel)
        problem = "앱 상세 조회 결과가 없습니다" if dump is None or not dump.strip() else reply_problem("package_dump", dump)
        if problem is None and f"[{parts[1]}]" not in dump:
            problem = "이 앱의 정보가 답에 없습니다"
        if problem:
            c.fail(f"권한({parts[1]})", rel, f"앱의 권한을 읽지 못했습니다({problem})")
            if not dump:
                continue
        old = [p for block in OLD_PERM_RE.findall(dump) for p in block.split()]
        granted = sorted({p for p in PERM_RE.findall(dump) + old if p in sens})
        if granted:
            c.add(f"PERM-runtime-{parts[1]}", "권한", f"민감 권한 허용: {parts[1]}", "확인 필요",
                  "허용된 권한: " + ", ".join(sens[p] for p in granted)
                  + ". 권한이 있다는 것만으로 악성 앱은 아닙니다.",
                  [Evidence(source="adb", path=rel, value=", ".join(granted))],
                  "앱 기능에 필요한 권한인지 확인하고, 필요 없으면 {menu:apps} > (앱 선택) > 권한에서 거부하세요.")


def _ioc_file(mi) -> str:
    if isinstance(mi, dict):
        inner = mi.get("ioc") if isinstance(mi.get("ioc"), dict) else mi
        return str(inner.get("stix2_file_name") or "")
    return ""


def mvt(c: Ctx, summary: dict) -> None:
    indicators(c, summary)
    st = summary.get("stages", {}).get("mvt", {}).get("status")
    if st in (None, "skipped") and summary.get("stages"):
        return c.fail("침해 지표 대조(MVT)", "summary.json", "수집한 자료가 없어 알려진 침해 지표와 대조하지 못했습니다")
    if st not in ("ok", "warning"):
        return  # stages()가 실패로 기록
    gaps = acquisition_gaps(c, summary)
    alerts = c.json("mvt/alerts.json") if casemod.safe_join(c.case, "mvt", "alerts.json").exists() else []
    if not isinstance(alerts, list):
        return c.fail("MVT 결과", "mvt/alerts.json", "alerts.json 형식이 올바르지 않습니다")
    levels = c.rules["mvt_levels"]
    prefix = c.rules["test_ioc_file_prefix"]
    real_ioc, broken = 0, False
    seen: dict[tuple[str, str], Finding] = {}
    iocs: dict[tuple[str, str], Finding] = {}
    for i, a in enumerate(alerts):
        if not isinstance(a, dict):
            broken = True
            c.fail(f"MVT 경고 #{i}", "mvt/alerts.json", "항목 형식 오류")
            continue
        mi = a.get("matched_indicator")
        module, level = str(a.get("module", "?"))[:80], str(a.get("level", "?"))[:20]
        ev = [Evidence(source="mvt", path="mvt/alerts.json", locator=f"[{i}]",
                       value=redact(str(a.get("message", ""))))]
        if mi:
            test = Path(_ioc_file(mi)).name.startswith(prefix)
            key = (str(mi.get("value") if isinstance(mi, dict) else mi), _ioc_file(mi))
            if key in iocs:  # 같은 지표가 여러 모듈에서 일치 → 한 항목에 근거만 추가
                iocs[key].evidence.extend(ev)
                iocs[key].title = iocs[key].title.split(" (")[0] + " (여러 모듈)"
                continue
            real_ioc += not test
            iocs[key] = c.add(f"IOC-{i}", "포렌식", f"{'[테스트 IOC] ' if test else ''}IOC 일치 ({module})", "침해 지표 일치",
                  "알려진 침해 지표와 일치했습니다. 감염 확정은 아니며 전문가 확인이 필요합니다."
                  if not test else "교육용 테스트 IOC와 일치했습니다. 실제 탐지 결과가 아닙니다.",
                  ev, None if test else "기기를 초기화하거나 앱을 지우기 전에 증거를 보존하고 전문 기관에 문의하세요.",
                  test_ioc=test)
        else:
            mvt_alert(c, i, module, level, str(a.get("message", "")), ev, seen)
    if real_ioc == 0 and st == "ok" and not gaps and not broken and c.get("IOC-EMPTY") is None:  # 읽지 못한 모듈이나 파일이 있으면 '일치 없음'이라고 말하지 않는다
        c.add("IOC-NONE", "포렌식", "알려진 IOC와 일치한 항목 없음", "특이사항 없음",
              "현재 IOC 목록 기준 일치 없음. 감염되지 않았다는 보증은 아닙니다.",
              [Evidence(source="mvt", path="mvt/info.json")])


def indicators(c: Ctx, summary: dict) -> None:
    """비교할 침해 지표가 없었거나 낡았으면, 대조가 끝났어도 못 본 것이 있다."""
    ioc = (summary.get("stages", {}).get("engines") or {}).get("ioc")
    if not isinstance(ioc, dict):
        return
    ev = [Evidence(source="hacknyang", path="summary.json", locator="stages.engines.ioc")]
    if ioc.get("indicators") == 0:
        c.add("IOC-EMPTY", "포렌식", "침해 지표(IOC)와 대조하지 못함", "검사 실패",
              "이 컴퓨터에 침해 지표가 하나도 없어 비교할 것이 없었습니다. 위협이 없다는 뜻이 아닙니다. 지표를 받은 뒤(mvt-android download-iocs) 다시 검사하세요.", ev)
    elif ioc.get("stale") is True:
        age = ioc.get("age_days")
        c.add("IOC-OLD", "포렌식", "최신 침해 지표와 대조하지 못함", "검사 실패",
              (f"이 컴퓨터의 침해 지표를 받은 지 {age}일 지났습니다." if isinstance(age, int) else "이 컴퓨터의 침해 지표를 언제 받았는지 알 수 없습니다.")
              + " 그 뒤에 알려진 위협은 찾지 못합니다. 지표를 받은 뒤(mvt-android download-iocs) 다시 검사하세요.", ev)


def acquisition_gaps(c: Ctx, summary: dict) -> dict[str, str]:
    """수집 파일이 없거나 비었거나 끊겼는데 MVT가 말없이 넘긴 것을 알린다. 예제 자료는 화면용이라 파일이 다 있지 않다."""
    acq = casemod.find_acquisition(casemod.safe_join(c.case, "acquisition"))
    if acq is None or summary.get("mode") == "example":
        return {}
    gaps = casemod.acquisition_gaps(acq)
    if gaps:
        c.add("FAIL-수집 파일", "검사", f"수집한 파일 {len(gaps)}개를 읽지 못함", "검사 실패",
              "MVT가 볼 자료가 없거나 온전하지 않아 다음을 확인하지 못했습니다: "
              + ", ".join(f"{casemod.ACQUIRED[n]}({n}, {why})" for n, why in gaps.items()) + ". 문제가 없다는 뜻이 아닙니다.",
              [Evidence(source="androidqf", path=f"acquisition/{n}", locator=why) for n, why in gaps.items()])
    return gaps


def _rule_for(c: Ctx, module: str, message: str) -> dict:
    for r in c.rules["mvt_rules"]:
        if module in r["module"] and re.search(r["message"], message):
            return r
    return {"id": f"module:{module}"}


def mvt_alert(c: Ctx, i: int, module: str, level: str, message: str, ev: list[Evidence],
              seen: dict[tuple[str, str], Finding]) -> None:
    """MVT 경고 1건 → 규칙별 설명. 같은 사실(규칙+문구)은 한 항목에 근거만 추가한다."""
    r = _rule_for(c, module, message)
    target = c.get(r["merge_into"]) if r.get("merge_into") else None
    if target is not None and target.status in ("검사 실패", "특이사항 없음"):
        target = None  # 확인하지 못했거나 괜찮다고 한 항목에 붙이면 경고가 사라진다
    if r["id"] == "setting-accessibility":
        return _accessibility_on(c, i, r, ev, level)
    key = (r["id"], redact(message))
    target = target or seen.get(key)
    if target is not None:
        target.evidence.extend(ev)
        return
    status = r.get("status") or c.rules["mvt_levels"].get(level, "확인 필요")
    title = r.get("title") or f"MVT 경고: {module}"
    detail = r.get("detail") or "MVT가 표시한 경고입니다. IOC 일치가 아니므로 침해를 뜻하지 않으며, 원인 확인이 필요합니다."
    em = r.get("emulator")
    d = c.device
    ctx = False
    if em and d.emulator and d.build_type in em["build_types"] and em["message_has"] in message:
        status, title, ctx = em["status"], title + " — 에뮬레이터·시스템 구성 가능성", True
        detail = em["note"] + " 실제 기기에서 같은 경고가 나오면 그대로 확인이 필요합니다. " + detail
        ev = ev + [Evidence(source="androidqf", path="acquisition/getprop.txt", locator="ro.kernel.qemu/ro.boot.qemu/ro.hardware",
                            value="emulator")]
    if r.get("system_app") and level not in ("HIGH", "CRITICAL") and (pkg := _app_of(message)) and c.user_app(pkg) is False:
        status, title = "특이사항 없음", r["system_app"]
        detail = "휴대폰에 처음부터 들어 있던 앱이라 그 자체로는 이상하지 않습니다. " + detail
    detail += f" (MVT 모듈 {module}, 레벨 {level})"
    seen[key] = c.add(f"MVT-{r['id']}-{i}", "포렌식", title, status, detail, ev, r.get("remediation"),
                      context_only=ctx)


def _app_of(message: str) -> str | None:
    """MVT 문구에서 따옴표 안의 앱 이름. "앱/서비스" 모양이면 앱만."""
    m = re.search(r"""["']([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*)(?:/[\w.$]+)?["']""", message[:2000])
    return m[1] if m else None


def _accessibility_on(c: Ctx, i: int, r: dict, ev: list[Evidence], level: str) -> None:
    """접근성이 켜져 있다는 설정 값 하나로는 누가 켰는지 모른다. 켠 앱을 이미 말했으면 그 항목의 근거로 붙인다."""
    user = next((f for f in c.findings if f.id.startswith("PERM-accessibility_services-")), None)
    if user is not None:
        user.evidence.extend(ev)
        return
    known = c.get("FAIL-접근성 서비스") is None
    c.add(f"MVT-{r['id']}-{i}", "포렌식", r["title"] if known else "접근성 기능은 켜져 있지만 켠 앱은 확인하지 못함",
          "특이사항 없음" if known else "검사 실패",
          r["detail"] + (" 켜져 있는 것은 처음부터 들어 있던 접근성 기능뿐입니다." if known else " 접근성 조회가 실패해 어느 앱이 쓰는지 알 수 없습니다."),
          ev, r["remediation"])


def originals(c: Ctx) -> None:
    changed = casemod.changed_originals(c.case)
    if changed:
        c.add("INT-CHANGED", "검사", "검사한 뒤 원본이 바뀜", "검사 실패",
              "수집한 원본이 검사할 때의 해시 기록과 다릅니다. 이 결과를 그대로 믿을 수 없으니 다시 검사하세요: "
              + ", ".join(f"{k} 폴더의 파일 {v}개" for k, v in changed.items()),
              [Evidence(source="hacknyang", path=f"integrity/{casemod.MANIFESTS[k]}", value=f"달라진 파일 {v}개") for k, v in changed.items()],
              "케이스 폴더를 고치지 말고 보존하고, 휴대폰을 다시 검사하세요.")


def with_originals_checked(case: Path, n: Normalized) -> Normalized:
    """저장된 결과를 보여 주기 전에 원본이 그대로인지 다시 본다. 바뀌었으면 그 사실을 결과에 넣는다."""
    if any(f.id == "INT-CHANGED" for f in n.findings):
        return n
    c = Ctx(case, load_rules())
    c.vendor = _vendor(n.device)
    try:
        originals(c)
    except (OSError, ValueError) as e:
        c.fail("원본 재확인", "integrity", f"원본을 다시 확인하지 못했습니다({type(e).__name__})")
    if not c.findings:
        return n
    c.findings += [f for f in n.findings if f.id != "INT-OK"]
    return n.model_copy(update={"findings": c.findings, "counts": _counts(c.findings), "verdict": make_verdict(c)})


def integrity(c: Ctx, summary: dict) -> None:
    originals(c)
    if c.get("INT-CHANGED"):
        return
    info = summary.get("stages", {}).get("integrity", {})
    if info.get("status") == "ok":
        c.add("INT-OK", "검사", "수집물 무결성 확인", "특이사항 없음",
              f"파일 {info.get('files')}개 SHA-256 기록, AndroidQF hashes.csv 대조 불일치 0, MVT 후 재확인 "
              + ("일치." if summary.get("stages", {}).get("integrity_after_mvt", {}).get("status") == "ok" else "하지 않음."),
              [Evidence(source="hacknyang", path="integrity/acquisition.sha256"),
               Evidence(source="hacknyang", path="summary.json", locator="stages.integrity")])


def fixed(c: Ctx) -> None:
    for m in c.rules["manual_checks"]:
        c.add(m["id"], "계정", m["title"], "수동 확인 필요", m["steps"],  # steps의 {menu:}는 add에서 치환
              [Evidence(source="rules", path="rules/analysis.yaml", locator=m["id"])])
    c.add("UNSUP-BACKUP", "포렌식", "SMS·백업 데이터 분석", "검사 미지원",
          "기본 수집 프로필은 백업(SMS 포함)과 APK 사본을 수집하지 않으므로 이 항목은 분석하지 않았습니다.",
          [Evidence(source="hacknyang", path="summary.json", locator="stages.androidqf.answered")])


# ---------------------------------------------------------------- 진입점

def analyze(case: Path, rules: dict | None = None) -> Normalized:
    rules = rules or load_rules()
    c = Ctx(case, rules)
    try:
        summary = c.json("summary.json")
        if not isinstance(summary, dict):
            raise ValueError
    except ValueError:
        summary = {}
        c.fail("검사 요약", "summary.json", "summary.json이 없거나 손상되었습니다")
    summary = _sane_summary(c, summary)
    dev = [Device()]
    for name, fn in (("ADB 답 확인", lambda: recheck_replies(c, summary)), ("MVT 기록 확인", lambda: recheck_mvt(c, summary)),
                     ("앱 목록 읽기", lambda: app_lists(c, summary)),
                     ("검사 단계", lambda: stages(c, summary)), ("기기 정보", lambda: dev.append(device(c))),
                     ("설정", lambda: settings(c)),
                     ("앱", lambda: apps(c, summary)), ("권한", lambda: permissions(c)), ("MVT", lambda: mvt(c, summary)),
                     ("무결성", lambda: integrity(c, summary)), ("고정 항목", lambda: fixed(c))):
        try:
            fn()
        except Exception as e:  # 파서 예외가 전체를 멈추지 않게(13.3). 예외 문구에는 기기 값이 섞일 수 있어 종류만 남김
            c.fail(name, "summary.json", f"분석 중 오류({type(e).__name__})")
    counts = _counts(c.findings)
    st = summary.get("stages", {})
    try:
        verdict = make_verdict(c)
    except Exception as e:  # 규칙 오류도 전체를 멈추지 않게. 판정 없이 상세만 표시
        verdict = None
        c.fail("요약 판정", "rules/analysis.yaml", f"요약 판정 오류({type(e).__name__})")
    return Normalized(app_version=app_version(), verdict=verdict, case_id=summary.get("case_id", case.name), generated=datetime.now(timezone.utc).isoformat(
        timespec="seconds"), mode=summary.get("mode", "?"), overall=summary.get("overall", "failed"), device=dev[-1],
        engines=st.get("engines", {}).get("versions", {}), stages={k: v.get("status") for k, v in st.items()},
        findings=c.findings, counts=counts, limitations=rules["limitations"], engine_check=_engine_check(st))


def app_version() -> str:
    try:
        m = re.search(r'^version = "([^"]+)"', (RULES_PATH.parents[1] / "pyproject.toml").read_text("utf-8"), re.M)
    except OSError:
        m = None
    return m[1] if m else "?"


def _counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in STATUSES}
    for f in findings:
        if not f.test_ioc:
            counts[f.status] += 1
    return counts


def correct_saved(case: Path, n: Normalized) -> Normalized:
    """예전 버전이 저장한 결과를 보여 줄 때 고친다. 파일은 바꾸지 않는다.
    v0.2.2까지는 실패한 앱 조회를 '앱 0개'로, v0.2.3까지는 권한을 보지 않은 앱을, v0.2.4까지는 답 대신 온 오류 문장을 말없이 넘겼다."""
    saved = {f.id: f for f in n.findings}
    if "APP-LIST" not in saved:
        return n
    c = Ctx(case, {})
    try:
        summary = c.json("summary.json")
    except (ValueError, RecursionError, OSError):
        summary = None
    misread: list[str] = []
    if isinstance(summary, dict) and isinstance(summary.get("stages"), dict) and isinstance(summary["stages"].get("adb"), dict):
        before = failed_queries(summary) or set()
        recheck_replies(c, summary)
        misread = sorted((failed_queries(summary) or set()) - before - {"packages_third_party"}) if n.app_version is None else []
    lost = app_list_unknown(summary, saved["APP-LIST"].title != "사용자 설치 앱 0개")
    try:
        if not lost and not misread and ("PERM-LIMIT" in saved or not unread_apps(c)):
            return n
    except OSError:  # 원본을 읽지 못하면 고칠 근거가 없다. 한 건 때문에 목록 전체가 막히지 않게 한다
        return n
    c.rules, c.vendor = load_rules(), _vendor(n.device)
    if lost:
        _fail_app_list(c)
    elif "PERM-LIMIT" not in saved:
        permission_limit(c)
    if misread:
        c.fail("ADB 답", "summary.json", f"조회 {len(misread)}개의 답이 비었거나 오류 문장이었습니다: {_names(misread)}")
    c.findings += [f for f in n.findings if not (lost and f.id == "APP-LIST")]
    same = {} if lost or n.overall != "completed" else {"overall": "partial", "stages": {**n.stages, "adb": "partial"}}
    return n.model_copy(update={**same, "findings": c.findings, "counts": _counts(c.findings), "verdict": make_verdict(c)})


def _engine_check(st: dict) -> dict | None:
    """summary.json stages.engines의 lock·ioc → 표시용(타입이 틀린 값은 버림, TC-SEC-09)."""
    e = st.get("engines", {})
    lock, ioc = e.get("lock"), e.get("ioc")
    if not isinstance(lock, dict):
        return None
    bad = lock.get("unverified")
    ioc = ioc if isinstance(ioc, dict) else {}
    age = ioc.get("age_days")
    return {"verified": lock.get("verified") is True,
            "unverified": [str(x)[:20] for x in bad][:5] if isinstance(bad, list) else [],
            "lock_verified_at": str(lock.get("lock_verified_at", ""))[:10],
            "ioc_updated": str(ioc.get("updated") or "")[:10] or None,
            "ioc_age_days": age if isinstance(age, int) else None,
            "ioc_stale": ioc.get("stale") is not False,
            "ioc_indicators": ioc.get("indicators") if isinstance(ioc.get("indicators"), int) else None,
            "ioc_unique": ioc.get("unique") if isinstance(ioc.get("unique"), int) else None}


def _sane_summary(c: Ctx, summary: dict) -> dict:
    """summary.json 형식 검증(TC-SEC-09): 잘못된 타입의 값은 버리고 '검사 실패'로 기록."""
    st = summary.get("stages", {})
    good = {k: v for k, v in st.items() if isinstance(k, str) and isinstance(v, dict)} if isinstance(st, dict) else {}
    bad_meta = [k for k in ("case_id", "mode", "overall") if k in summary and not isinstance(summary[k], str)]
    if summary and (not isinstance(st, dict) or len(good) != len(st) or bad_meta):
        c.fail("검사 요약", "summary.json", "summary.json 형식이 올바르지 않아 일부 단계 정보를 버렸습니다")
    return {**{k: v for k, v in summary.items() if k not in bad_meta}, "stages": good}


def make_verdict(c: Ctx) -> Verdict:
    """요약 판정·지금 할 일(rules.verdict/actions). 테스트 IOC와 context_only 항목은 제외한다."""
    pool = [f for f in c.findings if not f.test_ioc and not f.context_only]
    present = {f.status for f in pool}
    unseen = [f.id for f in pool if f.status == "검사 실패"]
    unread_only = unseen == ["PERM-LIMIT"]
    lv = next(v for v in c.rules["verdict"] if not v["statuses"] or present & set(v["statuses"]))
    actions = []
    for a in c.rules["actions"]:
        hits = [f.id for f in pool if f.status in a["statuses"] and re.search(a["id"], f.id)]
        hits = [h for h in hits if all(h not in x.findings for x in actions)]  # 한 항목은 가장 중요한 할 일에만
        if hits:
            actions.append(Action(text=a["text"], steps=[c.menu(s) for s in a["steps"]], findings=hits))
        if len(actions) == 5:
            break
    sentence = lv["sentence"]
    if lv["level"] == "orange" and unseen:
        sentence = "검사하지 못한 부분이 있어 위협이 없다고 말할 수 없습니다. " + (
            "앱이 많아 확인하지 못한 앱을 휴대폰에서 직접 확인하세요." if unread_only else "실패한 항목을 확인하고 다시 검사하세요.")
    return Verdict(level=lv["level"], label=lv["label"], sentence=sentence, actions=actions)


def write(case: Path, n: Normalized) -> Path:
    out = casemod.safe_join(case, "report", "normalized.json")
    casemod.replace_private(out, n.model_dump_json(indent=1).encode())
    return out
