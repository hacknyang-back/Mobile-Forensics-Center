# Run Summary — HackNyang MFC (Mobile Forensics Center) 보안 검증 요약

02 문서 Phase 2-7 산출물. 기준일 2026-12-09. 상세 근거는 `verification.md`, 위험은 `risk-register.md`, 엔진은 `docs/versions.md`.

**현재 상태: 단계 5 진행 중 — 공기계(DEVICE) 검증 전.** Kickoff v1.3에 따라 공기계 결과 없이 단계 5 완료나 Internal Validation 통과를 주장하지 않는다.

## 어디까지 구현·검증했나

| 범위 | 내용 | 검증 수준 |
|---|---|---|
| 제품 (01 단계 1~3) | `hacknyang scan`(ADB → AndroidQF 무인 래퍼 → 무결성 → MVT → 분석), 127.0.0.1 대시보드, 자체 완결 HTML 보고서, 요약 판정(초록·주황·빨강) | AVD 전체 흐름 VERIFIED (AVD). 공기계 미검증 |
| A. 보안 검사 10종 | Bandit, pip-audit, gitleaks, ZAP, ClamAV, TShark, strace, sha256sum+hashes.csv, pytest 입력 검증, 접근 통제 | 10종 모두 실행 (아래) |
| B. 핵심 방어 테스트 | TC-SEC-01~05, 08~22 | PASS (synthetic) 위주, 일부 PASS (AVD). 06·07 N/A, 23·24 실기기 대기 |
| C. 탐지 실증 | TC-DET-01~04 | 01·04 PASS (AVD), 02·03 기기 조작 대기. DEVICE 전부 대기 |

## A. 대표 보안 검사 10종

| # | 도구 | 결과 |
|---|---|---|
| 1 | Bandit 1.9.4 | HIGH·MEDIUM 0, LOW 6 오탐/수용 |
| 2 | pip-audit 2.10.1 | 49개 중 취약점 0 |
| 3 | gitleaks 8.30.1 + 원본 추적 | 이력·작업 트리 0, 추적 원본 0 |
| 4 | ZAP 2.17.1 | 인증 상태 URL 10개, 경고 0 |
| 5 | ClamAV 1.5.4 (DB 28206) | tools 전체 + MVT 환경 파일 3008개, 감염 0 |
| 6 | TShark 3.6.2 | 검사로 새로 생긴 외부 연결 = AVD뿐 (기준선 비교) |
| 7 | strace | 외부 통신 2건 발견(MVT 버전 조회의 업데이트 확인, adb mDNS 0.0.0.0:5353) → 수정 → 0 |
| 8 | sha256sum + hashes.csv | 매 검사 MVT 전후 일치, hashes.csv 불일치 0 (AVD) |
| 9 | pytest | 231 passed |
| 10 | 접근 통제 | Host·Origin·CSRF·토큰 테스트, 127.0.0.1만 리스닝, 케이스 700/600/400 |

## 검증 과정에서 발견·수정한 결함

| 발견 경로 | 결함 | 수정 |
|---|---|---|
| Firefox 실사용 | Referrer-Policy no-referrer로 POST가 "bad origin" | same-origin + CSRF 토큰 + Sec-Fetch-Site 조건 |
| TC-SEC-09 | 조작된 summary.json 타입으로 분석 예외 | `_sane_summary` |
| TC-SEC-21 | 디스크 부족 시 트레이스백 종료 | storage 단계 실패로 기록 |
| strace | `mvt-android version`이 PyPI(Fastly)에 접속 | `--disable-update-check` |
| strace | adb 서버가 0.0.0.0:5353 mDNS 수신 | `ADB_MDNS=0` |
| TC-DET-02 준비 | 사용자 설치 앱 목록이 결과에 없음(01 문서 616행) | `APP-LIST` |
| TC-DET-04 | 한 지표가 모듈 수만큼 중복 표시 | 지표별 한 항목으로 병합 |
| TShark | extcap androiddump가 기기에 `ps` 조회 | extcap 끄고 dumpcap으로 캡처(ISSUE-10) |

## 15.2 차단 조건 해당 여부

| 조건 | 현재 판단 | 근거 |
|---|---|---|
| 개인정보 무단 외부 전송 | 해당 없음 (AVD) | strace·TShark: 검사의 외부 연결은 기기뿐. 실기기 오프라인 TC-SEC-23 대기 |
| 명령 삽입·임의 코드 실행 | 해당 없음 | 인자 리스트, allowlist, 정규식, TC-SEC-01~03, Bandit |
| 인증 우회·DNS Rebinding·CSRF | 해당 없음 | TC-SEC-13~16, ZAP, Firefox 실사용 |
| 실행 가능한 XSS | 해당 없음 | autoescape, textContent, CSP, TC-SEC-11 |
| 기기 데이터·설정 무단 변경 | 해당 없음 (AVD) | strace: 상태 변경 adb 명령 0, collector 잔존 없음. 실기기 대기 |
| 원본 증거 변조 | 해당 없음 | 0400, 매니페스트, MVT 전후 재확인, TC-SEC-19·20 |
| 엔진 출처·무결성 미확인 | **부분** | AndroidQF·gitleaks·ZAP·JRE 공식 체크섬 대조. Platform-Tools는 Google 공식 체크섬이 없어 최초 해시만(R-12 수용). ClamAV 감염 0 |
| 검사 실패를 정상으로 표시 | 해당 없음 | 단계별 status, MVT info.json 판정, TC-SEC-04·05·08·10 |
| 원본이 Git·AI 에이전트에 노출 | 해당 없음 | gitleaks 0, 실기기 경로 deny+샌드박스 재시험 PASS. AVD 경로는 사용자 결정(D-AVD-ACCESS)으로 의도적 허용 |

## 남은 위험 (요약)

- R-05 토큰 쿠키가 포트를 구분하지 않음(같은 PC의 다른 localhost 서비스) — 수용, 재시작마다 토큰 교체.
- R-10 hashes.csv 불일치 시 summary.json에 수집물 파일 이름이 남음 — 낮음, 실기기에서 재확인.
- R-12 엔진 체크섬이 배포처와 같은 출처(독립 아님) — 수용.
- R-18 에뮬레이터 판정 오류 시 실기기 경고 약화 — getprop qemu/ranchu 표지만 사용, 실기기에서 확인.
- 메뉴 경로(Samsung/Google)와 설정 화면 대조는 실기기 미확인.

## 남은 작업 (단계 5, 공기계 — 테스트 기기 확보까지 보류)

미션 정의와 완료 조건은 [PROJECT_STATUS.md](../../PROJECT_STATUS.md#3-보류--실기기-미션-ad).

1. 미션 A: TC-DET-01~03 DEVICE(앱 설치·권한 변경 → 승인된 대응 → 재검사), AVD 02·03
2. 미션 B: AndroidQF + MVT + 테스트 IOC 양성·음성, TC-DET-04 DEVICE
3. 미션 C: 실기기 수집본 복사본 변조를 무결성 검사로 탐지(TC-SEC-19)
4. 미션 D: 자체 방어는 TC-SEC-08~11·17 PASS (synthetic)로 연결, Zip Slip(06)은 ZIP을 풀지 않아 N/A
5. 실기기 공통 점검: `hacknyang scan` 전체 흐름(USB)·collector 잔존, TC-SEC-23 오프라인, TC-SEC-24 검사 중 분리, 메뉴 경로 대조, R-10
6. 이 문서의 결론 확정
