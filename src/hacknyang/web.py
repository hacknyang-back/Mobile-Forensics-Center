"""127.0.0.1 대시보드 (01 문서 13.4, 19장). 세션 토큰 쿠키, Host 검증, POST Origin 검증, CORS 없음.
검사 시작은 고정 인자로만 `hacknyang scan`을 실행한다(사용자 입력을 명령·경로로 쓰지 않음).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import mimetypes
import re
import secrets
import subprocess
import sys
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, PackageLoader

from . import analyze, androidqf, console
from . import case as casemod
from . import compare as comparemod
from . import engines, example, osplat
from . import trust as trustmod
from . import winsetup
from .models import STATUSES, Normalized
from .scan import CONSENT_TEXT

STATIC = Path(__file__).parent / "static"
COOKIE = "hn_session"
CSP = ("default-src 'none'; img-src 'self'; style-src 'self'; script-src 'self'; font-src 'self'; connect-src 'self'; "
       "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
# 보고서: 스크립트 없음, 인라인 <style> 하나만 해시로 허용('unsafe-inline' 대신, ZAP 10055), 프레임 삽입 금지
REPORT_CSP = ("default-src 'none'; img-src data:; style-src '{style}'; base-uri 'none'; form-action 'none'; "
              "frame-ancestors 'none'")
EVIDENCE_CSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
SCAN_TIMEOUT = 3600 + 1800 + 900  # androidqf + mvt 기본 timeout + 여유
ENGINE_ROLE = {"adb": "ADB — Google 공식 Android 도구", "androidqf": "AndroidQF — MVT 프로젝트 수집 도구",
               "mvt": "MVT — 모바일 침해 흔적 분석 도구"}

env = Environment(loader=PackageLoader("hacknyang", "templates"), autoescape=True)  # 13.5
env.globals.update(STATUSES=STATUSES, status_class=lambda s: f"s{STATUSES.index(s)}", ENGINE_ROLE=ENGINE_ROLE)
NAV = [{"href": h, "key": k, "label": label, "icon": icon, "group_no": no, "group": ("점검", "탐지 기준", "신뢰")[no]} for h, k, label, icon, no in (
    ("/", "overview", "개요", "layout-dashboard", 0), ("/devices", "devices", "기기", "smartphone", 0),
    ("/new", "new", "새 검사", "radar", 0), ("/cases", "cases", "검사 기록", "history", 0),
    ("/reports", "reports", "보고서", "file-text", 0), ("/rules", "rules", "탐지 규칙·IOC", "shield-alert", 1),
    ("/engines", "engines", "엔진", "cpu", 1), ("/trust", "trust", "Trust Center", "shield-check", 2),
    ("/audit", "audit", "감사 로그", "scroll-text", 2))]
if osplat.IS_WINDOWS:
    NAV.insert(0, {"href": "/guide", "key": "guide", "label": "처음 시작", "icon": "circle-help", "group_no": 0, "group": "점검"})
THEMES = ("auto", "light", "dark")
OVERALL = {"completed": "완료", "partial": "일부 실패", "failed": "실패"}
LEVELS = {"green": "알려진 위협 없음", "orange": "확인할 것 있음", "red": "즉시 조치 필요", "none": "분석 결과 없음"}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
THEME_BACK_RE = re.compile(r"^/(?:cases/\d{8}-\d{6}-[0-9a-f]{6}|cases/compare|progress|" + "|".join(m["href"][1:] for m in NAV) + r")$")
env.globals.update(NAV=NAV, LEVELS=LEVELS, OVERALL=OVERALL, MODE_LABEL=console.MODE_LABEL)
env.filters["num"] = lambda v: f"{v:,}" if isinstance(v, int) else v


# Windows는 파일 형식을 레지스트리에서 읽어 PC마다 다르다 → nosniff 아래에서 글꼴·스크립트가 막히지 않게 고정
for _ext, _mime in ((".woff2", "font/woff2"), (".js", "text/javascript"), (".css", "text/css"), (".png", "image/png")):
    mimetypes.add_type(_mime, _ext)


class ScanJob:
    """동시에 하나만. ADB와 AndroidQF를 병렬로 돌리지 않기 위해 검사 중에는 기기 조회도 하지 않는다."""

    def __init__(self, on_case=None):
        self.on_case = on_case  # 검사가 케이스 ID를 알리면 한 번 호출(감사 로그). 알리지 못하고 끝나면 None으로 호출
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.lines: list[str] = []
        self.exit: int | None = None

    @property
    def running(self) -> bool:
        return self.proc is not None and self.exit is None

    def start(self, args: list[str]) -> bool:
        with self.lock:
            if self.running:
                return False
            self.lines, self.exit = [], None
            self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
        threading.Thread(target=self._pump, daemon=True).start()
        return True

    def _pump(self):
        p = self.proc
        # Windows는 부모만 끝내면 AndroidQF·adb가 남는다
        timer = threading.Timer(SCAN_TIMEOUT, (lambda: osplat.kill_tree(p)) if osplat.IS_WINDOWS else p.kill)
        timer.start()
        told = False
        for ln in p.stdout:
            self.lines.append(ln.rstrip()[:300])
            if not told and self.on_case and self.case_id():
                told = True
                self.on_case(self.case_id())
        self.exit = p.wait()
        timer.cancel()
        if not told and self.on_case:
            self.on_case(None)

    def case_id(self) -> str | None:
        for ln in self.lines:
            if ln.startswith("HackNyang MFC — 케이스 "):
                cid = ln.rsplit(" ", 1)[-1]
                return cid if casemod.CASE_ID_RE.fullmatch(cid) else None
        return None


STEP_KEYS = ("[엔진]", "[기기]", "[ADB", "[AndroidQF", "[무결성]", "[MVT", "[HackNyang")  # progress.html의 단계 순서
# "ok — 경고 {개수}"는 단계 실패가 아니다. "경고:"(쌍점)만 확인할 것이 있다는 뜻
STEP_BAD = re.compile(r"실패|누락|미완료|판정 불가|불일치 [1-9]|경고: |^\[[^\]]*\] (?:failed|partial|warning)\b")


def step_states(lines: list[str], running: bool) -> dict[str, str]:
    """검사 출력 → 단계별 "done"·"now"·"fail"·"notrun"(하지 않음)·""(아직). 끝나지 않았거나 하지 않은 단계를 완료라고 하지 않는다."""
    seen, bad, last, finished = set(), set(), -1, False
    for ln in lines:
        i = next((i for i, k in enumerate(STEP_KEYS) if ln.startswith(k)), None)
        if i is not None:
            seen.add(i)
            last = max(last, i)
            # 마지막 단계의 "검사 실패 2"는 결과의 개수다
            if ("분석 실패(" in ln) if STEP_KEYS[i] == "[HackNyang" else STEP_BAD.search(ln):
                bad.add(i)
        elif ln.startswith("[IOC] 경고"):
            bad.add(0)
        elif ln.startswith("[저장]") and last >= 0:
            bad.add(last)
        elif ln.startswith("결과: "):
            finished = True
    if not running and not finished:
        bad.add(last)  # 끝맺지 못하고 멈춤

    def state(i: int) -> str:
        if not lines or (running and i > last):
            return ""  # 검사를 시작하지 않았거나 아직 차례가 아니다
        if running and i == last:
            return "now"
        return "notrun" if i not in seen else "fail" if i in bad else "done"
    return {k: state(i) for i, k in enumerate(STEP_KEYS)}


def load_normalized(case: Path) -> Normalized | None:
    p = casemod.safe_join(case, "report", "normalized.json")
    if not p.is_file() or p.stat().st_size > engines.MAX_JSON:
        return None
    try:
        return analyze.correct_saved(case, Normalized.model_validate_json(p.read_bytes()))
    except ValueError:
        return None


def checked(case: Path) -> Normalized | None:
    """결과 한 건을 보여 주거나 보고서로 저장할 때: 원본이 검사할 때 그대로인지도 다시 본다(목록에서는 하지 않는다)."""
    n = load_normalized(case)
    return analyze.with_originals_checked(case, n) if n else None


def list_cases(root: Path, limit: int = 200) -> list[dict]:
    out = []
    for p in sorted(root.iterdir(), reverse=True) if root.is_dir() else []:
        if casemod.CASE_ID_RE.fullmatch(p.name) and p.is_dir():
            n = load_normalized(p)
            out.append({"id": p.name, "overall": n.overall if n else "분석 결과 없음", "mode": n.mode if n else "",
                        "label": (n.verdict.label + (" (예전 버전의 결과)" if n.app_version is None else "")) if n and n.verdict else "-", "analyzed": n is not None,
                        "level": n.verdict.level if n and n.verdict else None, "time": console.case_time(p.name),
                        "report_saved": casemod.safe_join(p, "report", "report.html").is_file(),
                        "counts": {k: v for k, v in n.counts.items() if v} if n else {}})
    return out[:limit]


def device_status(connect: str | None, props: bool = False) -> dict:
    """연결 방식은 adb devices -l의 실제 연결로 판단(예전: serve --connect 여부로 표시하던 버그)."""
    return console.devices(connect, props)


def how_collected(n: Normalized) -> str:
    """보고서의 AndroidQF 수집 방식. 실제로 한 일만 적는다."""
    if n.mode in ("example", "dry-run"):
        return "실행하지 않음(합성 자료)"
    st, version = n.stages.get("androidqf"), n.engines.get("androidqf")
    if st is None and n.stages.get("device") == "ok":
        return "기록이 없어 알 수 없음"  # 저장 오류로 멈추면 수집을 했어도 기록이 남지 않는다
    if st in (None, "skipped"):
        return "실행하지 않음"
    if st == "failed":
        return "수집하지 못했거나 끝내지 못함(까닭은 실패 항목에 있음)"
    how = ("버전을 확인하지 못함" if not isinstance(version, str) else
           f"{version}의 질문 없는 실행 옵션" if androidqf.supports_unattended(version) else f"{version} 대화형 질문에 자동 응답")
    return f"백업 없음, APK 사본 없음 ({how})"


def render_report(n: Normalized) -> str:
    css = (STATIC / "app.css").read_text("utf-8")
    logo = base64.b64encode((STATIC / "trace-mark.png").read_bytes()).decode()
    return env.get_template("report.html").render(n=n, collected=how_collected(n), css=css, logo=logo, csp=report_csp(css).replace("; frame-ancestors 'none'", ""))  # meta에서는 frame-ancestors 무시됨(헤더에만)


def report_csp(css: str | None = None) -> str:
    """보고서 CSP: 보고서에 넣는 CSS(<style> 내용)의 SHA-256만 허용."""
    css = css if css is not None else (STATIC / "app.css").read_text("utf-8")
    h = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    return REPORT_CSP.format(style=f"sha256-{h}")


def create_app(root: Path, port: int, token: str, connect: str | None = None) -> FastAPI:
    root = osplat.long_path(root)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    started = {"event": "scan_start"}  # 예제는 감사 로그에 검사로 적지 않는다
    job = ScanJob(on_case=lambda cid: console.audit(root, started["event"], cid))
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    origins = {f"http://{h}" for h in hosts}
    # 폼 CSRF 토큰: 세션 토큰에서 파생(쿠키 값 자체를 HTML에 넣지 않음)
    csrf = hmac.new(token.encode(), b"hacknyang-csrf", hashlib.sha256).hexdigest()
    prefs = {"theme": "auto"}  # shortcut: 사용자 한 명의 로컬 세션이라 메모리에만 둔다(재시작하면 자동), 여러 명이 쓰면 쿠키로

    async def form_of(request: Request) -> dict[str, list[str]] | None:
        """POST 본문 → 폼. CSRF 토큰이 맞지 않으면 None. 모든 POST 라우트가 호출한다."""
        form = parse_qs((await request.body()).decode("utf-8", "replace")[:2000])
        sent = form.get("csrf", [""])[0]
        return form if hmac.compare_digest(sent, csrf) else None

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.headers.get("host") not in hosts:  # DNS rebinding
            return PlainTextResponse("bad host", status_code=400)
        if request.method not in ("GET", "POST"):
            return PlainTextResponse("method not allowed", status_code=405)
        if request.method == "POST":  # CSRF 1차: Origin. 2차: 각 라우트의 폼 CSRF 토큰(form_of)
            origin = request.headers.get("origin")
            # 브라우저는 Referrer-Policy가 no-referrer면 폼 POST에 "Origin: null"을 보낸다(Fetch 표준).
            # null/누락은 Sec-Fetch-Site: same-origin일 때만 통과시키고, 이 경우도 CSRF 토큰이 필수다.
            same_site = request.headers.get("sec-fetch-site") == "same-origin"
            if origin not in origins and not (origin in (None, "null") and same_site):
                return PlainTextResponse("bad origin", status_code=403)
        if request.url.path == "/" and "token" in request.query_params:
            if not secrets.compare_digest(request.query_params["token"], token):
                return PlainTextResponse("invalid token", status_code=403)
            resp = RedirectResponse("/", status_code=303)
            resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", path="/")
        elif not secrets.compare_digest(request.cookies.get(COOKIE, ""), token):
            return PlainTextResponse("시작 시 터미널에 표시된 주소로 접속하세요", status_code=401)
        else:
            resp = await call_next(request)
        resp.headers.setdefault("Content-Security-Policy", CSP)  # 보고서·증거는 라우트가 정한 더 좁은 CSP 유지
        resp.headers.update({"X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin",
                             "Cache-Control": "private, max-age=86400" if request.url.path.startswith("/static/fonts/")
                             else "no-store", "X-Frame-Options": "DENY"})  # 글꼴(2 MB)만 캐시, 나머지는 저장 안 함
        return resp

    def page(name: str, **kw) -> HTMLResponse:
        return HTMLResponse(env.get_template(name).render(csrf=csrf, theme=prefs["theme"], running=job.running, **kw))

    def case_or_404(case_id: str) -> Path | None:
        try:
            p = casemod.resolve_case(root, case_id)
        except ValueError:
            return None
        return p if p.is_dir() else None

    engine_cache = console.Cached(console.engine_status)
    # Windows는 백신이 파일을 열 때마다 검사해 엔진 확인이 20초쯤 걸린다 → 기다리는 동안 '확인하는 중'을 보여 준다
    engine_now = engine_cache.soon if osplat.IS_WINDOWS else engine_cache.get
    idle = {"ok": None, "text": "검사 중에는 기기를 조회하지 않습니다(ADB·AndroidQF 병렬 금지)", "devices": [], "target": None}

    def nav_page(name: str, nav: str, **kw) -> HTMLResponse:
        return page(name, nav=nav, **kw)

    @app.get("/")
    def index():
        dev = idle if job.running else device_status(connect)
        every = list_cases(root)
        cases = [c for c in every if c["mode"] in ("device", "", "?")]  # "?"는 기록을 남기지 못한 검사를 다시 분석한 것. 검증용 복사본·합성은 통계 제외
        demo = osplat.IS_WINDOWS and not cases and any(c["mode"] == "example" for c in every)
        if demo:  # 아직 실제 검사가 없으면 예제로 화면을 보여 준다(화면 맨 위에 표시)
            cases = [c for c in every if c["mode"] == "example"]
        analyzed = [c for c in cases if c["analyzed"]]
        latest = load_normalized(casemod.resolve_case(root, analyzed[0]["id"])) if analyzed else None
        stale = cases[0]["time"] if latest and not cases[0]["analyzed"] else None  # 더 새로운 검사가 결과를 남기지 못함
        eng = engine_now()
        return nav_page("overview.html", "overview", stale=stale, latest_time=analyzed[0]["time"] if analyzed else None, device=dev, cases=cases[:5], latest=latest, demo=demo, guide=osplat.IS_WINDOWS,
                        total=len(cases), last=cases[0]["time"] if cases else None,
                        ioc=console.ioc_status(), eng=eng, trend=console.trend(cases))

    @app.get("/new")
    def new_scan():
        dev = idle if job.running else device_status(connect)
        return nav_page("new.html", "new", device=dev, consent=CONSENT_TEXT)

    if osplat.IS_WINDOWS:
        @app.get("/guide")
        def guide():
            eng = engine_now()
            cases = list_cases(root)
            return nav_page("guide.html", "guide", eng=eng, examples=[c["id"] for c in cases if c["mode"] == "example"][::-1])

        @app.post("/example")
        async def make_example(request: Request):
            """예제 검사 만들기: 고정 인자로만 실행하고 실제 검사와 같은 진행 화면을 쓴다."""
            if await form_of(request) is None:
                return PlainTextResponse("bad csrf token", status_code=403)
            if not job.running:
                started["event"] = "example_start"
            if not job.start([sys.executable, "-m", "hacknyang.scan", "example", "--cases-root", str(root)]):
                return nav_page("message.html", "guide", title="이미 검사 중입니다", text="진행 중인 검사가 끝난 뒤 다시 누르세요.",
                                back="/guide")
            return RedirectResponse("/progress", status_code=303)

        @app.post("/example/remove")
        async def remove_example(request: Request):
            """예제로 표시된 케이스만 지운다(실제 검사 기록은 지우지 않는다)."""
            if await form_of(request) is None:
                return PlainTextResponse("bad csrf token", status_code=403)
            if job.running:
                return nav_page("message.html", "guide", title="검사 중입니다", text="끝난 뒤 다시 누르세요.", back="/guide")
            example.remove(root)
            console.audit(root, "example_remove")
            return RedirectResponse("/guide", status_code=303)

    @app.get("/devices")
    def devices_page():
        dev = idle if job.running else device_status(connect, props=True)
        return nav_page("devices.html", "devices", device=dev, connect_mode="네트워크 ADB 연결 사용(--connect)" if connect
                        else "--connect 없음(USB 또는 이미 연결된 기기)")

    @app.get("/cases")
    def history(verdict: str = "", date_from: str = "", date_to: str = ""):
        bad = (verdict and verdict not in LEVELS) or any(d and not DATE_RE.fullmatch(d) for d in (date_from, date_to))
        if bad:
            return PlainTextResponse("bad filter", status_code=400)
        cases = list_cases(root)
        shown = console.filter_cases(cases, verdict or None, date_from or None, date_to or None)
        return nav_page("cases.html", "cases", cases=shown, total=len(cases),
                        f={"verdict": verdict, "date_from": date_from, "date_to": date_to})

    @app.get("/cases/compare")
    def compare_cases(a: str = "", b: str = ""):
        ca, cb = case_or_404(a), case_or_404(b)
        if ca is None or cb is None or a == b:
            return PlainTextResponse("두 개의 서로 다른 케이스를 고르세요", status_code=400)
        return nav_page("compare.html", "cases", a=a, b=b, r=comparemod.compare(ca, cb),
                        examples=[c.name for c in (ca, cb) if example.is_example(c)])

    @app.get("/reports")
    def reports():
        return nav_page("reports.html", "reports", cases=[c for c in list_cases(root) if c["analyzed"]])

    @app.get("/rules")
    def rules():
        return nav_page("rules.html", "rules", ioc=console.ioc_status(), rules=console.rules_view())

    @app.get("/engines")
    def engines_page():
        return nav_page("engines.html", "engines", eng=engine_now(),
                        other_adb=winsetup.other_adb() if osplat.IS_WINDOWS else None)

    if osplat.IS_WINDOWS:
        @app.post("/engines/refresh")
        async def engines_refresh(request: Request):
            """설치 직후 바로 다시 확인(평소에는 10분마다). 입력을 쓰지 않는다."""
            if await form_of(request) is None:
                return PlainTextResponse("bad csrf token", status_code=403)
            engine_cache.value = None
            return RedirectResponse("/engines", status_code=303)

    @app.get("/trust")
    def trust_page():
        return nav_page("trust.html", "trust", t=console.trust(), eng=engine_now(), ioc=console.ioc_status())

    @app.get("/trust/evidence/{name}")
    def trust_evidence(name: str):
        """trust.yaml에 기록된 가린 증거만(파일 이름 allowlist·해시 일치·가리지 못한 값 없음). HTML은 sandbox CSP."""
        found = trustmod.evidence_file(name)
        if found is None:
            return PlainTextResponse("not found", status_code=404)
        path, text = found
        if path.suffix == ".html":
            resp = HTMLResponse(text)
            resp.headers["Content-Security-Policy"] = EVIDENCE_CSP
            return resp
        return Response(text, media_type="text/plain; charset=utf-8")

    @app.get("/audit")
    def audit_page():
        return nav_page("audit.html", "audit", rows=console.read_audit(root))

    @app.post("/scan")
    async def start_scan(request: Request):
        form = await form_of(request)
        if form is None:
            return PlainTextResponse("bad csrf token", status_code=403)
        if form.get("consent") != ["yes"]:
            return nav_page("message.html", "new", title="동의가 필요합니다", text="동의 항목을 확인해야 검사를 시작합니다.")
        console.audit(root, "consent")
        args = [sys.executable, "-m", "hacknyang.scan", "scan", "--consent", "--cases-root", str(root)]
        if connect:
            args += ["--connect", connect]
        if not job.running:
            started["event"] = "scan_start"
        if not job.start(args):
            console.audit(root, "scan_refused")
            return nav_page("message.html", "new", title="이미 검사 중입니다", text="진행 중인 검사가 끝난 뒤 다시 시작하세요.")
        return RedirectResponse("/progress", status_code=303)

    @app.post("/theme")
    async def set_theme(request: Request):
        form = await form_of(request)
        if form is None:
            return PlainTextResponse("bad csrf token", status_code=403)
        theme = form.get("theme", [""])[0]
        if theme not in THEMES:
            return PlainTextResponse("bad theme", status_code=400)
        prefs["theme"] = theme
        ref = urlsplit(request.headers.get("referer", ""))  # 보던 화면으로. 아는 GET 화면이 아니면 개요로(열린 리다이렉트 방지)
        ok = ref.netloc in hosts and THEME_BACK_RE.fullmatch(ref.path)
        return RedirectResponse(ref.path + (f"?{ref.query}" if ref.query else "") if ok else "/", status_code=303)

    @app.get("/progress")
    def progress():
        return nav_page("progress.html", "new")

    @app.get("/api/status")
    def status():
        running, lines = job.running, list(job.lines)  # 이 차례여야 끝난 검사의 마지막 줄을 놓치지 않는다
        code = job.exit
        if code == 1 and not any(ln.startswith("결과: ") for ln in lines):
            code = 2  # 강제로 끝난 검사도 1이다. '일부 실패로 끝남'(1)은 결과 줄이 있을 때만
        return JSONResponse({"running": running, "exit": code, "lines": lines[-40:],
                             "case_id": job.case_id(), "steps": step_states(lines, running)})

    @app.get("/cases/{case_id}")
    def show_case(case_id: str):
        case = case_or_404(case_id)
        n = checked(case) if case else None
        if n is None:
            return nav_page("message.html", "cases", title="분석 결과 없음",
                        text="이 케이스는 아직 분석되지 않았습니다(예전 버전으로 검사한 케이스).",
                        analyze_id=case_id if case else None)
        return nav_page("case.html", "cases", n=n)

    @app.post("/cases/{case_id}/analyze")
    async def run_analyze(case_id: str, request: Request):
        """기존 케이스 재분석: 고정 코드(analyze)만 실행, 입력은 검증된 케이스 ID뿐."""
        if await form_of(request) is None:
            return PlainTextResponse("bad csrf token", status_code=403)
        case = case_or_404(case_id)
        if case is None:
            return PlainTextResponse("not found", status_code=404)
        if job.running and job.case_id() == case_id:
            return nav_page("message.html", "cases", title="검사 중", text="검사가 끝난 뒤 결과가 자동으로 분석됩니다.")
        analyze.write(case, analyze.analyze(case))
        console.audit(root, "analyze", case_id)
        return RedirectResponse(f"/cases/{case_id}", status_code=303)

    @app.get("/cases/{case_id}/report")
    def view_report(case_id: str):
        case = case_or_404(case_id)
        n = checked(case) if case else None
        if n is None:
            return PlainTextResponse("not found", status_code=404)
        resp = HTMLResponse(render_report(n))
        resp.headers["Content-Security-Policy"] = report_csp()
        return resp

    @app.post("/cases/{case_id}/report")
    async def save_report(case_id: str, request: Request):
        if await form_of(request) is None:
            return PlainTextResponse("bad csrf token", status_code=403)
        case = case_or_404(case_id)
        n = checked(case) if case else None
        if n is None:
            return PlainTextResponse("not found", status_code=404)
        out = casemod.safe_join(case, "report", "report.html")
        casemod.replace_private(out, render_report(n).encode())
        console.audit(root, "report_save", n.case_id)
        return nav_page("message.html", "reports", title="보고서 저장됨", text=f"케이스 {n.case_id}의 report/report.html에 저장했습니다.",
                    back=f"/cases/{n.case_id}")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app


def serve(root: Path, port: int, connect: str | None) -> int:
    import uvicorn
    token = secrets.token_urlsafe(32)
    osplat.long_path(root).mkdir(mode=0o700, parents=True, exist_ok=True)
    print(f"HackNyang MFC 대시보드: http://127.0.0.1:{port}/?token={token}\n(이 주소는 이 세션에서만 유효합니다. Ctrl+C로 종료)",
          flush=True)
    uvicorn.run(create_app(root, port, token, connect), host="127.0.0.1", port=port,
                access_log=False, log_level="warning")  # 접근 로그에 토큰 URL이 남지 않게
    return 0
