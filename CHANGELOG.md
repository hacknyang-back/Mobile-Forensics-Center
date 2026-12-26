# 변경 이력

형식은 [Keep a Changelog](https://keepachangelog.com/ko/1.1.0/)를 따릅니다. 검증 표기: VERIFIED (AVD) = Android 에뮬레이터 실측, (synthetic) = 합성 자료 테스트, (DEVICE) = 실제 기기(아직 없음).

## [Unreleased]

## [0.2.3] — 2026-12-26

> **실제 휴대폰에서는 아직 확인하지 않았습니다.** 합성 자료로만 확인했습니다.

### 보안 (자세한 내용은 `docs/security/vulnerabilities.md`)
- **지우지 않은 앱을 "제거"라고 하던 문제**(v0.2.2까지): 앱 목록이나 권한 조회가 실패한 검사와 비교하면, 앱과 접근성·알림 접근·기기 관리자 권한이 지워진 것처럼 보일 수 있었음. 이제 "확인하지 못함"으로 보임. 검사 결과 화면도 "앱 0개"라고 하지 않음. 비교 화면은 예전 검사 기록도 새 방식으로 읽지만, 예전에 저장한 검사 결과 화면과 보고서의 글은 바뀌지 않음. 검사가 "완료"가 아니었다면 다시 검사하세요.

## [0.2.2] — 2026-12-26

> **실제 휴대폰에서는 아직 확인하지 않았습니다.** 검사하는 코드와 판정은 0.2.1과 같습니다.

### 변경
- 마스코트를 [홈페이지](https://hacknyang-back.github.io/) 카드의 둥근 냥이 그림으로 바꾸고, 이름을 **트레이스(Trace)**로 바꿈. 옆 메뉴, 보고서, 브라우저 탭 아이콘, 설치 파일과 바로 가기 아이콘, README. 48px까지는 귀까지 머리 전체가 보이게 얼굴을 가까이 잡음.
- 판정 패널에서 옛 고양이의 얼굴(눈 모양 바이저)을 없앰. 판정의 색, 낱말, 문장, 뜻은 그대로. '처음 시작'의 '결과 읽기' 그림도 색과 낱말만 남음.
- README의 화면 사진을 새 모습으로 바꿈(4장은 예제 자료로 다시 찍고, 8장은 옆 메뉴를 잘라 냄). 그림의 출처와 SHA-256은 `docs/brand/PROVENANCE.md`.
- 라이선스를 **Apache-2.0**으로 정함(`LICENSE`, `NOTICE`). HackNyang 이름과 고양이 그림은 이 라이선스에 들어 있지 않음(`BRAND.md`). 설치 폴더에도 함께 놓임.
- 버전 태그를 올리기 전에 기록, 시험, 보안 점검을 확인하는 문을 추가함([HackNyang Dev Kit](https://github.com/hacknyang-back/HackNyang-Dev-Kit) v0.1.0). 검사 기능은 바뀌지 않음. 자세한 내용은 `docs/devlog/license-and-gate.md`.

## [0.2.1] — 2026-12-25

> **실제 휴대폰에서는 아직 확인하지 않았습니다.** 에뮬레이터(Linux판, v0.1.0)와 합성 자료로만 확인했습니다.

### 보안 (자세한 내용은 `docs/security/vulnerabilities.md`)
- **Linux판의 거짓 안심 3가지**(v0.1.0, v0.2.0): MVT 모듈이 실패해도 "완료, 경고 0건", 침해 지표가 0개여도 "일치한 항목 없음", 검사 단계가 실패해도 "알려진 위협은 발견되지 않았지만"이라고 나오던 문제. Windows판은 v0.2.0에서 고쳤고, 이제 두 판이 같은 판정 코드를 씀.
- Linux판이 MVT가 실제로 읽는 폴더가 아니라 다른 폴더의 침해 지표를 셀 수 있던 문제(`MVT_DATA_FOLDER`나 `XDG_DATA_HOME`을 쓸 때).
- 예전 버전으로 한 검사는 결과가 저절로 바뀌지 않음. 새 버전으로 다시 검사해야 함.

### 변경
- `engines verify`: 실패한 MVT 모듈이 있으면 Linux에서도 lock을 갱신하지 않음.
- `trust verify`: 돌리지 않은 시험을 Linux에서도 "실패 0"이 아니라 "미실행"으로 적음.

### 시험
- 판정 시험을 Linux와 Windows 조건으로 두 번 실행. 판정 코드가 운영체제에 따라 갈라지면 실패(`tests/test_verdict.py`).

## [0.2.0] — 2026-12-25

> **실제 휴대폰에서는 아직 확인하지 않았습니다.** 에뮬레이터(Linux판)와 합성 자료로만 확인했습니다.

### Windows판
- 저장소 하나로 통합: OS마다 다른 일은 `osplat.py`에 모으고 분석·규칙·화면·보고서는 공통. 자세한 내용은 `docs/windows/PORTING.md`.
- 설치 프로그램: 관리자 권한 없이 설치, 시작 메뉴 바로가기, 제거할 때 검사 기록을 남길지 물음(기본은 남기기). 검사 도구는 라이선스 때문에 넣지 않음. 서명 없음.
- 처음 시작 화면(그림 있는 7단계)과 예제 검사 2건. 예제는 모든 화면과 보고서에 "예제"로 표시하고 검사 횟수에 넣지 않음.
- 엔진 준비 화면: 세 도구가 있는지, 버전과 해시가 공식 파일과 같은지, 어디서 받는지, 다른 adb가 켜져 있는지. "공식 파일과 같음"과 "검증됨"을 따로 표시. Windows 엔진은 아직 모두 "미검증 버전".
- 260자가 넘는 폴더에서도 저장, 해시 대조, 분석, 화면이 됨.
- Windows용 Trust Center 기록(`docs/security/trust.windows.yaml`). 7가지를 실행하고, 못 하는 3가지는 "지원하지 않음"으로 표시.
- AndroidQF 1.8.4 이상을 무인 플래그로 실행(Linux·Windows 공통). zip 원본을 보존하고, 끝나지 않은 모듈이 있으면 "일부 실패"로 표시. 1.8.3은 기존 방식 그대로.
- Windows 전용 adb 포트, 시간 초과 시 정리, 수집 경과 시간 표시, 별도 `engines.windows.lock`.

### 보안 (자세한 내용은 `docs/security/vulnerabilities.md`)
- 긴 경로에서 MVT 모듈이 모두 실패해도 "경고 0건"으로 보이던 문제.
- 다른 프로그램이 바꾼 `TMPDIR` 때문에 앱 목록이 공용 폴더에 잠깐 저장되던 문제.
- 지금 폴더에 있는 가짜 실행 파일이 먼저 실행될 수 있던 문제.
- 다른 프로그램의 `PYTHONPATH`와 사용자 꾸러미가 검사에 섞일 수 있던 문제.
- Windows에서 다른 프로그램이 같은 포트를 겹쳐 열 수 있던 문제.
- 증거와 설치 묶음에 만든 사람의 폴더 이름이 남을 수 있던 문제.
- 릴리스 소스 묶음에 Git이 모르는 파일까지 들어가던 문제(올리기 전에 찾음). 이제 커밋된 파일만 묶음. 혼자서는 돌지 않는 wheel은 만들지 않음.

### 시험
- GitHub의 Ubuntu와 Windows에서 자동 시험. Windows에서는 설치 파일을 만들어 설치, 실행, 업데이트, 제거까지 시험.
- 같은 합성 자료를 두 운영체제에서 진짜 MVT로 분석해 같은 기록과 비교(`scripts/compare_synthetic.py`).

### 변경
- 콘솔 9개 화면과 보고서 전면 리디자인: 아이콘·묶음이 있는 사이드바(모든 화면에서 현재 위치 표시), 판정에 따라 눈이 바뀌는 Sentinel 판정 패널, 카드 3단계 위계, 상태 색 4가지(초록·주황·빨강·회색)로 통일, 화면별 빈 상태 안내. Trust Center 표는 8열 → 5열로 묶어 "외부 검증" 열이 세로로 쪼개지던 문제 해결.
- 다크 모드(자동·밝게·어둡게, 재시작하면 자동으로 돌아감)와 420px 모바일(접는 메뉴, 표를 행별 묶음으로). 보고서는 항상 밝은 문서.
- 글꼴 Pretendard(OFL 1.1)와 Lucide 아이콘(ISC)을 저장소에 내장. 외부 요청 없음. 콘솔 CSP에 `font-src 'self'`만 추가, 보고서 CSP는 그대로.

### 수정
- Trust Center 표준 매핑을 원문과 대조해 정정: ISO/IEC 27037 조항 번호 오류(5.3.2·5.3.3·5.3.4), 내용이 맞지 않던 NIST SP 800-101 3장·4.3 매핑 제거, 해시 검증을 3.4로, OWASP ASVS는 확인한 조항만. 근거는 `docs/security/standards-mapping.md`(ISO는 공개 목차까지만 확인).
- `trust verify --only`: 다시 실행하지 않은 검사도 현재 표준 매핑을 반영(결과·날짜는 유지).

### 문서
- 실기기 미션 A~D를 가이드 03 기준으로 정정, 오프라인·케이블 분리·메뉴 경로는 "실기기 공통 점검"으로 분리.

## [0.1.0] — 2026-12-10

첫 공개 버전. AVD(Android 에뮬레이터)와 합성 자료로 검증했습니다. **실제 기기(공기계) 검증 전**입니다.

### 추가
- `hacknyang scan`: ADB 조회 → AndroidQF 무인 수집 → SHA-256 고정·hashes.csv 대조 → MVT 검사 → MVT 후 재대조 → HackNyang 분석을 한 번에 실행. 검사마다 케이스 폴더(700/600/400)와 `summary.json`(단계별 상태) 생성.
- 분석 엔진: MVT 경고·ADB 설정을 규칙(`rules/analysis.yaml`)으로 8단계 상태와 초록·주황·빨강 요약 판정, 쉬운 할 일로 정리. 테스트 IOC는 실제 탐지와 분리.
- 127.0.0.1 관리 콘솔(9개 메뉴): 개요, 기기, 새 검사, 검사 기록·비교, 보고서, 탐지 규칙·IOC, 엔진, Trust Center, 감사 로그. 세션 토큰 쿠키, Host·Origin·CSRF 검사, CSP `default-src 'none'`.
- 외부 리소스 없는 한 파일 HTML 보고서(시리얼·키 지문·계정 가림).
- 엔진 버전 관리: `engines.lock`(버전·SHA-256·검증일), `hacknyang engines check`(새 버전 확인만), `hacknyang engines verify`(골든 케이스 + 테스트 IOC 회귀 시험 후에만 lock 갱신).
- MVT 무결성 고정: uv 도구 환경의 패키지 34개 + 인터프리터를 설치 기록(RECORD) 해시로 묶은 환경 지문, 의존성마다 PyPI wheel SHA-256을 lock에 기록. 검사할 때마다 RECORD의 모든 파일을 다시 해시해 대조.
- `hacknyang trust verify`: 보안 검사 10종(Bandit, pip-audit, gitleaks, ZAP baseline+active, ClamAV, TShark, strace, sha256sum+hashes.csv, pytest, 접근 통제)을 다시 실행해 `docs/security/trust.yaml`을 자동 생성. 값을 가린 원본 증거를 `docs/security/evidence/`에 두고 Trust Center에서 링크(해시 일치·가리기 확인 후에만 열림). 각 검사를 OWASP ASVS / ISO/IEC 27037 / NIST SP 800-101 항목에 매핑(자체 해석), 외부 검증 칸은 비어 있음으로 표시.
- 릴리스 도구 `scripts/release.py`: wheel·sdist, CycloneDX 1.5 SBOM(파이썬 의존성 + 검사 엔진), `SHA256SUMS`.
- 탐지 실증 도구: `scripts/compare_cases.py`, `scripts/make_test_ioc.py`.

### 변경
- IOC 수를 고유/전체로 함께 표기(고유 = MVT가 검사 시작 때 알리는 수와 같은 계산).
- IOC 목록을 캠페인·출처 기관·날짜로 표시, 파일 이름은 작게.
- 개요 판정 추이를 항목 상태별 누적 막대그래프로 교체. 검사 횟수 타일에 "기기 검사만 셈(검증 복사본·합성 제외)" 설명.
- 감사 로그: 검사 시작에 케이스 ID 기록, 시각을 로컬 형식으로 표시.
- 보고서 목록의 "미리 보기"를 보조 버튼 스타일로.

### 수정
- 보안 검증 중 발견: MVT 버전 조회가 업데이트 서버에 접속(→ `--disable-update-check`), adb 서버가 0.0.0.0:5353 mDNS 수신(→ `ADB_MDNS=0`), 조작된 summary.json 타입으로 분석 예외, 디스크 부족 시 트레이스백 종료.
- 연결 방식(USB/네트워크)을 `adb devices -l` 실제 연결로 판정.
- 보고서 미리 보기·증거 화면에 라우트별 CSP가 적용되지 않던 문제(미들웨어가 대시보드 CSP로 덮어씀).
- ZAP active scan 발견: 보고서 CSP `style-src 'unsafe-inline'` → `<style>` SHA-256 해시 + `frame-ancestors 'none'`(헤더에만, meta에서는 무효라 제외), 오류 응답에 Content-Type(text/plain).
- `trust verify` 실검사: strace가 SIGTERM을 막아(`-o FILE PROG`의 기본 -I3) 끝나지 않던 문제 → `-I2`, 검사 후 adb 서버 정지, SIGTERM→SIGKILL, 패킷 캡처는 항상 정지. 실검사 실패 시 network·integrity도 BLOCKED로 기록. 입력 처리 검사에서 trust.yaml 자기 검사 테스트 제외(순환).

### 문서
- README 화면 갤러리 8장(AVD 케이스, 헤드리스 Firefox, 토큰·시리얼·IP 가림 확인, PNG 메타데이터 제거).
- 엔진 lock에 해시가 없는 엔진을 "해당 없음"으로 통과시키던 동작 → 해시 없으면 미검증.

### 알려진 제한
- 실제 기기(USB) 전체 흐름, TC-DET 실기기, 오프라인(TC-SEC-23)·검사 중 분리(TC-SEC-24) 미검증.
- 외부 인증·침투 테스트 없음. 검사 결과는 감염되지 않았음을 보장하지 않습니다.
