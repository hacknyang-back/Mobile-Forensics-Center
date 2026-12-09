# 위험 등록부 (02 문서 Phase 2-1)

작성 2026-12-09. 등급: 높음/중간/낮음 (영향 × 가능성의 정성 판단, 점수 아님). 상태: 완화됨 / 수용 / 진행 중 / 미검증.

| ID | 위험 | 관련 AS | 등급 | 현재 통제 | 상태 | 남은 일 |
|---|---|---|---|---|---|---|
| R-01 | 기기 값이 명령 인자로 들어가 명령·인자 삽입 | AS-01/02 | 높음 | 인자 리스트, allowlist, 정규식, 단일 인자 | 완화됨 (synthetic) | Bandit 결과 판정(2-2) |
| R-02 | 엔진 무한 대기·비정상 종료가 정상으로 표시 | AS-01 | 높음 | 모든 명령 timeout, rc·alerts 판정, ScanJob 전체 timeout | 완화됨 (synthetic, AVD 실패 주입) | |
| R-03 | 기기 문자열로 화면·보고서 XSS | AS-03/07 | 높음 | autoescape, textContent, CSP(보고서 meta CSP 포함) | 완화됨 (synthetic) | ZAP(2-4) |
| R-04 | 악성 웹페이지의 로컬 API 호출·DNS Rebinding·CSRF | AS-06 | 높음 | 토큰 쿠키, Host, Origin+CSRF, Sec-Fetch-Site | 완화됨 (synthetic) + Firefox 실사용 | ZAP(2-4) |
| R-05 | 토큰 쿠키가 포트 구분 없이 같은 PC의 다른 localhost 서비스로 전송 | AS-06 | 중간 | 재시작마다 새 토큰, HttpOnly, SameSite=Strict | 수용 | 다른 localhost 서비스가 악성이면 탈취 가능함을 문서화 |
| R-06 | 손상·조작 입력으로 분석 중단 또는 "특이사항 없음" 오판 | AS-05 | 높음 | 크기 상한, 섹션별 예외 격리, 형식 검증(_sane_summary), 판정 불가=검사 실패 | 완화됨 (synthetic) — Phase 2-3에서 2건 발견·수정 | |
| R-07 | 디스크 부족·권한 오류 시 트레이스백 종료, 결과 없음 | AS-08 | 중간 | OSError → storage 단계 실패 기록 | 완화됨 (synthetic) — Phase 2-3에서 발견·수정 | consent.json 이전 단계 실패는 main에서 메시지만(트레이스백 가능) |
| R-08 | 원본 변조가 감지되지 않음 | AS-08 | 높음 | 매니페스트 + 0400 + MVT 후 재확인 + hashes.csv 대조 | 완화됨 (AVD) | |
| R-09 | 시리얼·키 지문·계정 노출(로그·화면·보고서) | AS-09 | 높음 | 시리얼 마스킹, Evidence 일괄 마스킹, summary 비식별 | 완화됨 (synthetic, AVD 피드백 반영) | 개인정보 감사(2-5) |
| R-10 | summary.json의 hashes.csv `mismatch_entries`·`not_listed`에 수집물 파일 이름 포함 | AS-09 | 낮음 | AndroidQF 고정 모듈 이름이 대부분 | 미검증 | 2-5 개인정보 감사에서 파일 이름이 기기 유래일 수 있는지 확인 |
| R-11 | Claude 세션이 원본 읽음·기기 문자열 프롬프트 인젝션 | AS-10 | 높음 | deny, 샌드박스, 세션 밖 실행, 비식별 출력 | 완화됨(부분) | 한계: 샌드박스 밖 명령에는 denyRead 미적용 |
| R-12 | 엔진·의존성 변조·취약 버전 | AS-11 | 중간 | 공식 출처, SHA-256, uv.lock, pip-audit 0건 | 진행 중 | 엔진 해시 docs/versions.md 기록. ClamAV 감염 0(3008 파일). 체크섬이 모두 GitHub 출처(독립 아님) — 수용 |
| R-13 | 테스트 IOC가 실제 결과로 혼입 | AS-12 | 중간 | 파일명 접두사, 판정·집계 제외, 별도 섹션 | 완화됨 (synthetic) | TC-DET(단계 5) |
| R-14 | ADB 서버 충돌로 수집 실패·오판 | AS-13 | 중간 | kill-server 순서, 병렬 금지, 순서 테스트 | 완화됨 (AVD) | `ss`로 5037이 127.0.0.1만인지(2-4) |
| R-15 | 검사 중 외부 통신(MVT 업데이트 등) | 경계 7 | 중간 | MVT 업데이트 확인 끔(검사·버전 조회 모두), `ADB_MDNS=0` | 완화됨 (AVD, strace) | strace가 `mvt-android version`의 443 접속과 adb 0.0.0.0:5353 바인드를 발견 → 수정 후 0. TShark 패킷 확인(sudo 대기), 오프라인 TC-SEC-23(단계 5) |
| R-16 | 원본이 Git에 커밋 | AS-15 | 높음 | .gitignore, 이름 지정 add, security_check 확장자 검사 | 완화됨 | gitleaks 8.30.1 이력·작업 트리 0건, 추적 원본 0 |
| R-17 | [분석하기]가 이전 판정을 덮어씀 | AS-08 | 낮음 | 원본은 그대로, 언제든 재분석 가능 | 수용 | |
| R-18 | 에뮬레이터 판정 오류로 실기기 경고가 약화 | AS-03 | 중간 | getprop qemu/ranchu 표지만 사용, 실기기는 그대로 경고 테스트 | 완화됨 (synthetic) | 실기기에서 emulator=false 확인(단계 5) |
| R-19 | 분석 규칙 파일(rules/analysis.yaml) 변조로 판정 약화 | AS-11 | 낮음 | Git 관리, 로컬 사용자만 쓰기 | 수용 | |
| R-20 | AndroidQF collector가 기기에 잔존 | 기기 | 중간 | 실행 후 /data/local/tmp 조회 | 완화됨 (AVD) | 실기기(단계 5) |
