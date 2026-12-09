# HackNyang MFC 위협 모델 (02 문서 Phase 2-1)

작성 2026-12-09, 커밋 `d89a802` 기준 실제 코드·구조로 02 문서 2~5장을 확정한다.

## 1. 실제 구조와 데이터 흐름

```
[Android 기기/AVD] --USB 또는 네트워크 ADB(AVD: Windows portproxy, VM 주소만 허용)-->
[Ubuntu VM]
  hacknyang scan (CLI, 또는 대시보드가 고정 인자로 실행하는 하위 프로세스)
    1 엔진 확인: adb/androidqf/mvt-android 고정 경로 + 버전
    2 adb devices / connect → ADB 읽기 조회 17종(allowlist) + 사용자 앱별 dumpsys package
    3 adb kill-server → AndroidQF 1.8.3 (pty 자동 응답 래퍼, 백업·APK 없음) → collector 잔존 확인
    4 수집 폴더 SHA-256 매니페스트(파일 0400) + AndroidQF hashes.csv 대조
    5 MVT check-androidqf (업데이트 확인 끔) → MVT 후 원본 재확인
    6 summary.json(비식별) → analyze → report/normalized.json
  cases/<id>/ (700, 파일 600/400): adb/ acquisition/ mvt/ integrity/ report/ consent.json commands.jsonl
  hacknyang serve: 127.0.0.1 FastAPI(쿠키 토큰, Host·Origin·CSRF, CSP) → 화면 / report.html(자체 포함)
```

ZIP: AndroidQF 1.8.3 산출물은 폴더다(ISSUE-06). HackNyang은 ZIP을 열거나 풀지 않는다. 수집 폴더 안의 `bugreport.zip`은 MVT가 직접 읽는다.

## 2. 보호 자산 (실제 위치)

| 자산 | 실제 위치·보호 | 비고 |
|---|---|---|
| 수집 원본(AndroidQF 폴더) | `cases/<id>/acquisition/`, 파일 0400, 매니페스트 | 02 문서의 "원본 ZIP"은 폴더로 대체 |
| ADB 원본 출력 | `cases/<id>/adb/` 600, 패키지별 파일은 번호 이름 | |
| MVT 결과 | `cases/<id>/mvt/` | MVT가 생성(권한은 umask 077) |
| 무결성 기록 | `cases/<id>/integrity/acquisition.sha256` 0400 | |
| 분석·보고서 | `cases/<id>/report/normalized.json`, `report.html` 600 | 근거 값 마스킹 |
| 대시보드 세션 토큰 | 메모리, 시작 시 터미널 출력 1회, 쿠키(HttpOnly, SameSite=Strict) | 접근 로그 끔 |
| 엔진 바이너리 | `~/HackNyangLab/tools/`(platform-tools, androidqf), `~/.local/share/uv/tools/mvt` | 체크섬 기록: docs/phase0/environment.md |
| IOC | MVT 데이터 디렉터리(MVT 관리) | 테스트 IOC는 접두사로 분리 |
| ADB 호스트 키 | `~/.android/adbkey` | HackNyang은 읽지 않음 |
| 소스·Git | `~/HackNyang-MFC`(사양의 경로와 다름, ISSUE 기록), 원격 push 금지(settings deny) | |
| age 개인키 | `~/HackNyangLab/keys/` — 현재 사용 안 함(빈 디렉터리) | N/A |

## 3. 공격자 모델 (현재 구조 적용)

| 공격자 | 현재 구조에서의 경로 | 주 통제 |
|---|---|---|
| 감염된 스마트폰 | getprop·pm·settings·dumpsys 출력, AndroidQF 수집물, MVT 경고 문구 | 정규식 검증, 인자 리스트, 크기 상한, 자동 이스케이프, 마스킹, 섹션별 예외 격리 |
| 같은 PC의 악성 웹페이지 | 브라우저 → 127.0.0.1:8765 | 토큰 쿠키, Host 검증, Origin+CSRF, CORS 없음, GET 부작용 없음 |
| 같은 VM의 다른 사용자·프로세스 | 127.0.0.1 포트, 파일 | 토큰, 700/600 권한. 같은 사용자 권한 프로세스는 막지 못함(잔여 위험) |
| 공급망 | 엔진·PyPI 의존성·IOC | 공식 출처 + SHA-256, uv.lock, pip-audit. 서명 검증은 범위 밖 |
| AI 코딩 에이전트 | 세션이 cases/를 읽거나 기기 문자열을 지시로 오인 | Read deny, 샌드박스 denyRead, 실제 검사는 세션 밖, 합성 픽스처, 비식별 요약만 회신 |
| 악성 USB | 호스트 USB 스택 | 범위 밖(안내만), 고위험 기기는 별도 장비 |
| 실수 | 원본 커밋, 0.0.0.0, 디버그 로그 | .gitignore, security_check.sh(원본 확장자 추적 검사, gitleaks), 바인딩 테스트 |

## 4. 신뢰 경계 (현재)

| # | 경계 | 현재 상태 |
|---|---|---|
| 1 | 기기 ↔ Windows USB | 단계 5(DEVICE)에서 사용. AVD는 USB 미사용 |
| 2 | Windows ↔ Ubuntu | 실기기 USB Passthrough(단계 5). AVD는 portproxy + VM 주소 한정 방화벽 |
| 3 | 기기 데이터 ↔ 파서 | `analyze.py`, `engines.third_party_packages`, `case.check_hashes_csv` |
| 4 | AndroidQF/MVT 출력 ↔ HackNyang | `find_acquisition`, `mvt_alerts`, `analyze.mvt` |
| 5 | 원본 ↔ 화면·보고서 | Evidence 마스킹, Jinja2 autoescape, CSP, textContent |
| 6 | 브라우저 ↔ API | web.py guard 미들웨어 + 라우트 CSRF |
| 7 | Ubuntu ↔ 인터넷 | 설치·IOC 갱신만. 검사 중 MVT 업데이트 확인 끔. 실측은 Phase 2-4(TShark) |
| 8 | 로컬 ↔ Claude Code | 5장 통제. 확인된 한계: 샌드박스 밖에서 도는 명령(adb, 엔진 실행)에는 denyRead가 적용되지 않음 |
| 9 | 로컬 ↔ 원격 Git | 원격 push 하지 않음(settings deny) |

## 5. 공격 표면 확정 (02 문서 3장)

| ID | 공격 표면 | 실제 해당 코드 | 우선순위(확정) | 검증 |
|---|---|---|---|---|
| AS-01 | subprocess | `engines.run`, `androidqf.run_androidqf`, `web.ScanJob.start` | MUST | TC-SEC-01·02·04·05, shell=True 금지 테스트, Bandit |
| AS-02 | adb shell 문자열 | `Adb.query`(고정), `Adb.package_dump`(정규식 + 단일 인자) | MUST | TC-SEC-03 |
| AS-03 | 기기 유래 문자열 | getprop, 패키지명, MVT 메시지 | MUST | TC-SEC-11·12, 마스킹 테스트 |
| AS-04 | ZIP 처리 | 없음(폴더, MVT가 bugreport.zip 처리) | **N/A**(자체 처리 없음), MVT 책임으로 기록 | TC-SEC-06·07 N/A, 08은 엔진 실패 경로로 검증 |
| AS-05 | JSON·텍스트 파싱 | `mvt_alerts`, `analyze`(alerts.json, summary.json, getprop.txt) | MUST | TC-SEC-09·10 |
| AS-06 | 127.0.0.1 API | `web.py` | MUST | TC-SEC-13~16, ZAP(Phase 2-4) |
| AS-07 | HTML 보고서 | `report.html` 템플릿 | MUST | TC-SEC-11, 외부 리소스·스크립트 없음 테스트 |
| AS-08 | 케이스 저장 | `case.py` | MUST | TC-SEC-17·19·21, 권한 테스트 |
| AS-09 | 로그·예외 | `commands.jsonl`, 터미널, 진행 로그 | MUST | TC-SEC-22, 예외는 종류명만 기록 |
| AS-10 | AI 에이전트 | 개발 세션 | MUST | Phase 0 차단 시험, 운영 규칙 |
| AS-11 | 엔진·의존성 | tools/, uv.lock | MUST(출처·해시) | pip-audit, ClamAV(Phase 2-5) |
| AS-12 | IOC | MVT 관리 IOC, 테스트 IOC 접두사 | MUST | TC-SEC-18, TC-DET(단계 5) |
| AS-13 | ADB 서버·키 | adb 5037 로컬 포트, kill-server 순서 | SHOULD | 순서 테스트, `ss`(Phase 2-4) |
| AS-14 | USB Passthrough | 실기기만 | SHOULD(안내) | 단계 5 |
| AS-15 | Git | 로컬 저장소 | MUST | gitleaks, 원본 확장자 추적 검사 |
| AS-16 | CI | 없음 | **N/A**(범위 밖) | |
| AS-17 | 업데이트 | 없음(수동) | **N/A** | |
| AS-18(추가) | 대시보드 검사 시작 하위 프로세스 | `ScanJob`: 고정 인자, 동시 1개, 전체 timeout | MUST | 검사 시작 API 입력 무시 테스트 |

## 6. AI 에이전트 경계 통제 확인 (02 문서 5장)

| 통제 | 상태 | 근거 |
|---|---|---|
| 원본은 저장소 밖 cases/ | VERIFIED | 경로 구조, .gitignore |
| Read/Edit deny | VERIFIED | docs/phase0/access-block-test.md |
| 샌드박스 denyRead | VERIFIED (빈 tmpfs로 덮음) | 같은 문서. 한계: 샌드박스 밖 명령에는 미적용 |
| 실제 검사는 세션 밖 | 운영 중 | 단계 3에서 cases/를 직접 읽는 확인 스크립트가 auto mode에 의해 거부됨 → 사용자 실행으로 전환(이 통제가 실제로 동작한 사례) |
| 비식별 요약만 회신 | 운영 중 | summarize_structure.py, check_report_consistency.py는 숫자·구조만 출력 |
| 합성 픽스처로 개발 | VERIFIED | tests/fixtures/ |
| 위험 Bash deny | VERIFIED | .claude/settings.json(sudo, adb install/uninstall, pm uninstall, git push) |
| 기기 문자열 사용자 선검토 | 운영 규칙 | 에이전트에 회신된 기기 문자열 없음 |

한계(결과표에도 기록): Claude 세션이 샌드박스를 끄고 실행한 명령(adb, 실제 scan·serve)은 cases/에 쓸 수 있고, 그 명령의 출력은 세션에 들어온다. 그래서 scan·serve의 터미널 출력은 비식별 요약만 내도록 설계·테스트했다(TC-SEC-12·22).
