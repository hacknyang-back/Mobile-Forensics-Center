# 단계 3 (01 Phase 3~4) — 분석 엔진 · 대시보드 · 보고서

실행일 2026-12-09.

## 구현

| 파일 | 내용 |
|---|---|
| `src/hacknyang/models.py` | `normalized.json` 스키마(pydantic): Finding(id, category, title, status, detail, remediation, evidence[], test_ioc), Device, counts, limitations |
| `rules/analysis.yaml` | 12장 상태 규칙: 보안 패치 90일, 공식 설치 주체, USB 디버깅·개발자 옵션, MVT 레벨→상태, 민감 권한 목록, 수동 확인 6항목, 테스트 IOC 접두사 `hacknyang-test-`, 탐지 한계 문구 |
| `src/hacknyang/analyze.py` | 케이스 → `report/normalized.json`. 섹션별 예외 격리(13.3), 모든 항목에 근거 위치, 메시지의 긴 숫자열·이메일 가림 |
| `src/hacknyang/web.py` + `templates/`, `static/` | 127.0.0.1 FastAPI 대시보드(기기 상태, 동의, 진행, 결과, 엔진, 보고서 보기·저장). Sentinel 브랜드(남색 헤더·보라 강조, `sentinel-mark.png`는 assets/sentinel.png에서 잘라낸 것) |
| `src/hacknyang/scan.py` | 검사 끝에 자체 분석 실행, `hacknyang analyze <case_id>`, `hacknyang serve [--connect ip:port] [--port]` |
| `scripts/check_report_consistency.py` | 사용자 실행용: normalized ↔ 화면 ↔ 보고서 개수 일치 확인(숫자만 출력) |

추가 의존성(사양 17장 범위): fastapi, uvicorn, jinja2, pyyaml (pydantic은 fastapi 경유). dev: bandit, pip-audit, httpx(TestClient). python-multipart는 넣지 않고 폼은 `parse_qs`로 처리.

## 분류 원칙 반영

- 위험 권한·접근성·기기 관리자·스토어 외 설치는 모두 "확인 필요"까지만. 사전 설치(시스템) 앱의 접근성·관리자는 표시하지 않음
- "침해 지표 일치"는 MVT `matched_indicator`가 있을 때만, 감염 확정 아님을 문구에 명시. 일치 없으면 "특이사항 없음 + 보증 아님"
- 테스트 IOC(STIX2 파일명 `hacknyang-test-*`)는 별도 섹션, 상태 집계 제외
- 빈 출력·파일 없음·손상 JSON·단계 실패는 "검사 실패". 점수·확률 없음
- dry-run 결과는 "검사 미지원: 합성 픽스처 실행"과 화면 안내로 구분

## 검증

| 항목 | 결과 | 상태 |
|---|---|---|
| 분석 규칙 테스트 19개: 근거 추적(모든 항목의 evidence 파일 존재), 정상 접근성·기기 관리자 앱 비악성, 민감 권한=확인 필요, 빈 출력·누락 파일=검사 실패, 비정상 패키지명 제거, IOC/테스트 IOC 분리, 손상 alerts.json 부분 실패, 마스킹 | 통과 | VERIFIED (synthetic) |
| 13.4·13.5 테스트 25개: 토큰 필수, HttpOnly·SameSite=Strict 쿠키, Host 거부(DNS rebinding), POST Origin 검증(CSRF), GET으로 검사 시작 불가, 검사 API가 명령·경로 입력 무시, CORS 없음·CSP·X-Frame-Options, 경로 이탈, 엔진 문자열 XSS 이스케이프, 보고서 외부 리소스·스크립트 없음, 보고서 파일 0600, progress.js textContent만 | 통과 | VERIFIED (synthetic) |
| 전체 pytest | 106 passed | VERIFIED (synthetic) |
| 대시보드 실서버 E2E(합성 dry-run 케이스, 샌드박스 내 127.0.0.1) | 화면·보고서 상태별 개수 = normalized, 항목 13/13/13, 보고서 저장 | VERIFIED (synthetic) |
| AVD 검사를 대시보드에서 시작해 화면·보고서 일치 확인 | 세션에서 cases/를 직접 읽는 확인 스크립트가 auto mode에서 거부됨(규칙상 정당) → 사용자 실행 대기 | UNVERIFIED |
| 브랜드 화면 육안 확인 | Playwright용 Chrome 미설치로 스크린샷 불가 → 사용자 브라우저 확인 대기 | UNVERIFIED |

## 알려진 한계

- 토큰 쿠키는 포트 구분이 없어 같은 PC의 다른 localhost 서비스로도 전송된다(브라우저 쿠키 규칙). 쿠키는 대시보드 재시작마다 바뀐다
- `rules/analysis.yaml`은 저장소 경로에서 읽는다(개발 실행 전제)
- Phase 5(엔진 버전 관리)는 이번 범위(단계 3 = Phase 3~4) 밖

## 수정: Firefox 폼 POST가 "bad origin"으로 거부됨 (2026-12-09, 사용자 보고)

- 원인(DOC-CONFIRMED, Fetch 표준 "serializing a request origin"): CORS가 아닌 GET/HEAD 외 요청은 Referrer-Policy가 `no-referrer`면 Origin을 `null`로 보냄 → 우리가 응답 헤더로 지정한 `no-referrer` 때문에 브라우저 폼 POST가 항상 `Origin: null`. 127.0.0.1/localhost 표기 차이는 원인 아님(둘 다 허용 목록, 보낸 값 자체가 null)
- 수정:
  1. `Referrer-Policy: same-origin` → 같은 출처 폼 POST에 실제 Origin이 실림(다른 출처로는 여전히 Referer 미전송)
  2. 모든 POST에 폼 CSRF 토큰 필수(세션 토큰의 HMAC 파생값, 세션 토큰 자체는 HTML에 넣지 않음)
  3. `Origin: null`/누락은 `Sec-Fetch-Site: same-origin`일 때만 통과하고, 이 경우도 CSRF 토큰이 맞아야 함. 다른 Origin은 계속 거부
- 테스트 14개 추가(Origin null + Sec-Fetch-Site same-origin 재현, cross-site/same-site/none/누락 거부, 잘못된·빈 CSRF 거부, 정상 Origin이어도 CSRF 없으면 거부, localhost 표기, 보고서 저장). pytest 120 passed — VERIFIED (synthetic). 실제 Firefox 재확인은 사용자 실행 대기(UNVERIFIED)

## 수정: AVD 실사용 피드백(케이스 20261209-052524-af0f9e) 반영 (2026-12-09)

사용자 일관성 검사 출력은 회신에 포함되지 않음(자리표시 문구만) → 실제 AVD 화면·보고서 일치는 계속 UNVERIFIED.

| # | 문제 | 수정 | 상태 |
|---|---|---|---|
| 1 | `development_settings_enabled=null`을 "꺼짐"으로 판정 | `null`/빈 값/파일 없음은 "검사 실패(확인 불가)". `implied_by` 규칙: `adb_enabled=1`이면 개발자 옵션 켜짐으로 추론(근거 2개 연결) | VERIFIED (synthetic) |
| 2 | ADB 호스트 키 지문 원문 노출 | `Evidence.value` 검증기에서 일괄 마스킹: 콜론 지문, 16자 이상 hex, 32자 이상 base64 키, `serial=`, 이메일·`user@host`, 긴 숫자열 | VERIFIED (synthetic) |
| 3 | 보안 패치 소견 3중복 | MVT 규칙 `merge_into: SYS-PATCH`로 근거만 추가. 그 외 같은 규칙+같은 문구(aqf_settings/settings 등)도 한 항목으로 묶음 | VERIFIED (synthetic) |
| 4 | MVT 경고 설명이 모두 같음 | `mvt_rules`(MVT 2026.11.30 소스 문구 기준) 규칙별 제목·설명·대응. 에뮬레이터(getprop의 `ro.kernel.qemu`/`ro.boot.qemu`/`ro.hardware=ranchu·goldfish`)에서만 su·privatespace·verifier_verify_adb_installs를 "에뮬레이터·시스템 구성 가능성"으로 표시, 실기기는 그대로 경고 | VERIFIED (synthetic). AVD의 getprop.txt에서 에뮬레이터 판정이 실제로 되는지 UNVERIFIED |
| 5 | 메뉴 경로 단일 | `menus` × `{menu:키}`를 제조사(samsung/google/default)별로 치환 | VERIFIED (synthetic). 메뉴 경로 자체의 실기기 화면 대조는 단계 5(DEVICE) |

## 추가: 일반 사용자용 요약 판정

- `rules/analysis.yaml`의 `verdict`(초록 알려진 위협 없음 / 주황 확인할 것 있음 / 빨강 즉시 조치 필요)와 `actions`(중요도 순, 최대 5개, 쉬운 문장 + 단계 안내, 제조사별 메뉴)
- 빨강: 침해 지표 일치·의심 흔적 발견(실기기 su 포함). 주황: 보안 설정 개선 권장·확인 필요·검사 실패. 테스트 IOC와 `context_only`(에뮬레이터 구성 경고, 개발 빌드) 항목은 판정·할 일에서 제외하고 상세에만 표시
- 대시보드 첫 화면(최근 케이스)과 결과 화면 맨 위, 보고서 첫 장에 요약. 결과 화면의 상세는 "자세히 보기"로 접힘. 보고서는 인쇄를 위해 상세를 펼친 채 다음 쪽부터 둠
- "안전", "감염 아님" 같은 보장 표현 금지 테스트 포함
- 테스트 25개 추가(1~5 재현, 초록·주황·빨강, 할 일 5개 상한·순서, 화면 순서). 전체 pytest 145 passed, bandit 지적 없음

## 수정: 요약 화면 다듬기 (2차 피드백)

- USB 디버깅·개발자 옵션 할 일을 한 항목으로 합침(근거 SET-USB-DEBUG, SET-DEV-OPTIONS 둘 다 연결)
- 막연한 할 일("확인 필요 항목을 살펴보세요") 규칙 삭제. 구체적 행동이 없는 확인 필요 항목은 주황 판정에는 반영하되 할 일에는 넣지 않음
- 요약 화면·보고서 첫 장에서 상세 항목 코드 숨김(모델의 actions[].findings와 상세 화면·보고서 상세에는 유지)
- 분석 결과가 없는 케이스에 [분석하기] 버튼: POST `/cases/{id}/analyze`, Origin·CSRF 검증, 케이스 ID 형식·경로 검증, 진행 중인 검사 케이스는 거부
- 테스트 11개 추가, pytest 156 passed — VERIFIED (synthetic)

## AVD 결과 판정 (케이스 20261209-052524-af0f9e)

| 항목 | 근거 | 상태 |
|---|---|---|
| 요약 색 주황, 에뮬레이터 안내 문구 표시, 할 일 4개 | 사용자 대시보드 관찰(회신 문장) | VERIFIED (AVD) — 사용자 관찰 |
| normalized ↔ 화면 ↔ 보고서 상태별 개수·항목 수 일치 | `avd-consistency.json`: screen/report counts match true, 항목 19/19/19, 검사 상태 completed(mode device) | VERIFIED (AVD) |
| 보고서 외부 리소스·스크립트 없음 | 같은 파일: no_external_refs true, no_script true | VERIFIED (AVD) |
| 저장된 report.html 일치 | `saved_report_counts_match: null` — 재분석 뒤 보고서를 다시 저장하지 않아 파일 없음. 저장 기능 자체는 합성으로 검증 | UNVERIFIED (AVD), VERIFIED (synthetic) |
| 결과 파일의 값 노출 여부 | 두 파일은 상태명·개수·참거짓만 포함. 지문·계정·패키지명·긴 숫자·시리얼·IP 패턴 검색 결과 없음 | VERIFIED |

재분석 결과(새 규칙): 특이사항 없음 3, 보안 설정 개선 권장 3, 확인 필요 6, 수동 확인 필요 6, 검사 미지원 1, 검사 실패 0.

**단계 3 종료 기준 판정:** 13.4·13.5 테스트 통과(VERIFIED (synthetic)) + AVD 검사 결과가 화면·보고서에 일치(VERIFIED (AVD)) → **단계 3 완료 (AVD 기준)**. 실기기 표시 일치는 단계 5(DEVICE)에서 다시 확인한다.
