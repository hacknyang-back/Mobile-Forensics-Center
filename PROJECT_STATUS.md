# 프로젝트 상태 — HackNyang MFC v0.1.0

기준일 2026-12-09. 상세 근거: [보안 검증 결과표](docs/security/verification.md) · [검증 요약](docs/security/run-summary.md) · [엔진 버전](docs/versions.md) · [변경 이력](CHANGELOG.md)

## 1. 완료

| 범위 | 내용 | 검증 |
|---|---|---|
| 단계 1 | 환경 구성, ADB·AndroidQF·MVT 개별 실행과 출력 구조 확인 | VERIFIED (AVD) |
| 단계 2 | `hacknyang scan` 오케스트레이션, AndroidQF 무인 래퍼, 무결성(SHA-256·hashes.csv), 실패 주입 | VERIFIED (AVD) + synthetic |
| 단계 3 | 분석 엔진·요약 판정, 127.0.0.1 콘솔, 자체 완결 보고서, 화면·보고서 일치 | VERIFIED (AVD) |
| 단계 4 | 보안 검사 10종, TC-SEC 01~22(06·07 N/A), 외부 통신 2건 발견·수정 | PASS (synthetic / AVD) |
| 단계 5 (AVD 부분) | TC-DET-01·04, 비교·테스트 IOC 도구 | PASS (AVD) |
| 콘솔 확장 | 9개 메뉴, 엔진 lock·engines check/verify, Trust Center | PASS (AVD + synthetic) |
| 신뢰 근거 | MVT 환경 무결성(RECORD + PyPI wheel 해시), `trust verify` 자동 생성, 증거 링크·표준 매핑, SBOM·체크섬 | PASS (AVD + synthetic) |

## 2. 진행 중

| 항목 | 상태 | 남은 것 |
|---|---|---|
| TC-DET-02 신규 앱 / 03 권한 변경 (AVD) | 도구·합성 검증 완료 | AVD에서 앱 설치·접근성 켜기/끄기(사용자 조작) 후 비교 |
| Platform-Tools 37.0.4 | 공개 확인(`engines check`) | 공식 배포본 설치 → `engines verify` (현재 37.0.3 유지) |
| Trust Center 근거(`trust verify`) | 코드·테스트 완료. 첫 실제 실행(AVD 검사 + strace + 캡처)이 adb 서버 데몬의 파이프 점유로 멈춰 중단 → 원인 수정·회귀 테스트 추가. `docs/security/trust.yaml`은 아직 예전 수동 형식이라 테스트 1건(`test_repo_trust_yaml_is_generated_and_untampered`)이 실패한다 | **내일 trust verify로 갱신**(`hacknyang trust verify --cases-root <AVD 루트> --connect <avd-host>:15555`), 이어서 화면 스크린샷 촬영(`docs/screenshots/`, README 갤러리) 후 v0.1.0 태그 |
| 표준 매핑 | 자체 해석으로 표기 | 각 조항 원문 대조(OWASP ASVS 4.0.3, ISO/IEC 27037:2012, NIST SP 800-101 Rev.1) |

## 3. 내일 할 일

### UI 리디자인
- 콘솔 9개 화면의 시각 디자인 정리(정보 밀도, 다크 테마, 모바일 폭), 개요·Trust Center 우선.
- 리디자인 후 `tests/security/test_console.py`(CSP·외부 리소스·이스케이프) 그대로 통과해야 함.

### 실기기 미션 A~D (공기계, USB — 사용자가 세션 밖에서 실행)

| 미션 | 내용 | 완료 조건 |
|---|---|---|
| A. 전체 흐름 | 공기계 `hacknyang scan`(USB), collector 잔존 확인, 화면·보고서 일치 | `overall=completed`, 잔존 0 → VERIFIED (DEVICE) |
| B. 탐지 실증 | TC-DET-01~04 실기기(02·03은 설정 화면에서 앱 설치·접근성 켜기/끄기) | 4건 PASS (DEVICE) |
| C. 장애 상황 | TC-SEC-23 오프라인 실행, TC-SEC-24 검사 중 케이블 분리 | 외부 통신 0, 실패로 정직하게 기록 |
| D. 개인정보·메뉴 | R-10 hashes.csv 파일 이름 잔존 재확인, Samsung 메뉴 경로와 안내 문구 대조 | 산출물 감사 PASS, 안내 수정 |

> 미션 구분(A~D)은 docs/security/run-summary.md의 "남은 작업"을 묶은 것으로, 2026-12-09 확정했습니다.

## 4. 검증하지 않은 것
- 실제 기기 전체(위 미션 A~D).
- 외부 인증·제3자 침투 테스트·표준 기관 심사.
- Platform-Tools 공식 체크섬(Google이 배포하지 않음 — 최초 해시만 고정).
