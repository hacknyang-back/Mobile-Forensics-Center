# 프로젝트 상태 — HackNyang MFC v0.3.0

기준일 2026-12-27. 상세 근거: [보안 검증 결과표](docs/security/verification.md) · [검증 요약](docs/security/run-summary.md) · [엔진 버전](docs/versions.md) · [변경 이력](CHANGELOG.md)

**요약:** v0.3.0은 새 기능 없이 결과의 정확함만 다룹니다. 가짜 휴대폰 자료에 위험을 심고, 심은 목록에만 견주어 채점하고, 틀린 것을 고쳤습니다. 두 판(Linux, Windows)은 같은 판정 코드를 씁니다. **실제 휴대폰에서는 아직 확인하지 않았습니다.** Linux판은 에뮬레이터(AVD, v0.1.0)와 합성 자료로, Windows판은 합성 자료로만 확인했습니다. 실기기 미션 A~D는 테스트 기기를 확보할 때까지 보류합니다. 다음에 할 일은 [로드맵](ROADMAP.md), 휴대폰이 생기면 할 일은 [TO_VERIFY](docs/TO_VERIFY.md)에 있습니다.

## 0. Windows판 (v0.2.0)

| 범위 | 확인한 것 | 상태 |
|---|---|---|
| 긴 경로(260자 초과) | 진짜 MVT로 짧은 폴더와 긴 폴더의 결과가 같음 | VERIFIED (synthetic) |
| 엔진 준비 화면 | 진짜 Platform-Tools 37.0.3과 MVT 2026.11.30을 알아보고 해시를 대조함. AndroidQF는 공식 정식판에 1.8.4가 없어 확인 못 함 | VERIFIED (synthetic) |
| 처음 시작 안내, 예제 검사 | 브라우저에서 화면마다 확인 | VERIFIED (synthetic) |
| 설치 프로그램 | GitHub의 Windows에서 설치, 실행, 업데이트, 제거, 기록 남기기 | VERIFIED (GitHub Windows, 2026-12-25). 사람이 쓰는 다른 PC에서는 아직 |
| Windows용 Trust Center | 7가지 중 통과 5. 악성코드 검사는 AndroidQF가 없어 일부만, 비밀 검사는 이 PC에 gitleaks가 없어 GitHub에서 대신 실행. 3가지는 지원하지 않음 | [기록](docs/security/trust.windows.yaml) |
| 전체 자동 시험 | Windows PC에서 실패 0(개수는 Trust Center 기록에 있음). GitHub의 Ubuntu와 Windows에서도 실패 0([자동 시험](https://github.com/hacknyang-back/Mobile-Forensics-Center/actions/workflows/tests.yml)) | VERIFIED (synthetic) |
| Linux와 결과 비교 | 같은 합성 자료를 진짜 MVT로 분석해 같은 기록과 비교 | VERIFIED (synthetic) |
| 실제 휴대폰 | 없음 | UNVERIFIED |

## 1. 완료

| 범위 | 내용 | 검증 |
|---|---|---|
| 단계 1 | 환경 구성, ADB·AndroidQF·MVT 개별 실행과 출력 구조 확인 | VERIFIED (AVD) |
| 단계 2 | `hacknyang scan` 오케스트레이션, AndroidQF 무인 래퍼, 무결성(SHA-256·hashes.csv), 실패 주입 | VERIFIED (AVD) + synthetic |
| 단계 3 | 분석 엔진·요약 판정, 127.0.0.1 콘솔, 자체 완결 보고서, 화면·보고서 일치 | VERIFIED (AVD) |
| 단계 4 | 보안 검사 10종, TC-SEC 01~22(06·07 N/A), 외부 통신 2건 발견·수정 | PASS (synthetic / AVD) |
| 탐지 증명 (단계 5 AVD 부분) | TC-DET-01 기준 상태, TC-DET-04 테스트 IOC(양성 30건·음성 0건) | PASS (AVD) |
| 탐지 증명 도구 | 비교·테스트 IOC 스크립트, TC-DET-02 신규 앱·03 권한 변경 로직 | PASS (synthetic). 02·03의 AVD 실행은 2장 |
| 콘솔 확장 | 9개 메뉴, 엔진 lock·engines check/verify, Trust Center | PASS (AVD + synthetic) |
| 신뢰 근거 | MVT 환경 무결성(RECORD + PyPI wheel 해시), `trust verify` 자동 생성, 증거 링크·표준 매핑, SBOM·체크섬 | PASS (AVD + synthetic) |
| Trust Center 근거 | `trust verify` 10/10 PASS(2026-12-10, 커밋 `3602037`, 실제 AVD 검사 포함), UI 리디자인 커밋 `bac74db`에서 ZAP 등 5종 재실행 PASS, 테스트 265개 통과, 화면 스크린샷 8장(`docs/screenshots/`) | VERIFIED (AVD) |
| 표준 매핑 정정 | OWASP ASVS 4.0.3·NIST SP 800-101 Rev.1 원문 대조, ISO/IEC 27037:2012 공개 목차 대조, 틀린 매핑 수정([근거](docs/security/standards-mapping.md)) | DOC-CONFIRMED (ISO 본문은 2장) |
| UI 리디자인 | 9개 화면·보고서, 다크 모드, 420px 모바일, 글꼴·아이콘 내장. 기존 보안 테스트는 고치지 않고 통과. 전후 캡처 [`docs/ui/`](docs/ui/README.md) | VERIFIED (AVD 자료, 헤드리스 Firefox) |
| v0.1.0 | 첫 버전 태그, wheel·sdist·SBOM·체크섬 빌드 스크립트. 표준 매핑 정정과 UI 리디자인은 태그 이후 변경([Unreleased](CHANGELOG.md)) | VERIFIED (AVD) + synthetic |
| v0.2.1 | Linux판의 거짓 안심 3가지 수정, 두 판의 판정 코드 통합([기록](docs/devlog/v0.2.1-shared-verdict.md)) | VERIFIED (synthetic, Ubuntu와 Windows) |
| 라이선스와 발행 문(v0.2.2에 함께) | Apache-2.0, 섞인 부품 확인, `git gate`([기록](docs/devlog/license-and-gate.md)) | 문은 임시 저장소에서 확인 |
| v0.2.2 | 마스코트 트레이스(그림, 이름, 아이콘, 화면 사진). 판정 패널의 옛 얼굴을 없앰([기록](docs/devlog/v0.2.2-trace.md)) | VERIFIED (synthetic: 예제 화면을 Edge로 보고 확인, 자동 시험). 아이콘을 설치한 PC에서 보는 것은 UNVERIFIED |
| v0.2.3 | 조회가 실패한 검사와의 비교, 검사 결과의 앱 목록을 "확인하지 못함"으로([기록](docs/devlog/v0.2.3-failed-query.md)) | VERIFIED (synthetic). 실제 연결 끊김은 UNVERIFIED |
| v0.2.4 | 앱이 많을 때, 진행 화면, 최근 판정, 보고서의 수집 방식, 예전 결과를 사실대로 표시([기록](docs/devlog/v0.2.4-honest-screens.md)) | VERIFIED (synthetic: 자동 시험, 예제 화면을 Chromium으로 보고 확인). 실제 휴대폰은 UNVERIFIED |
| v0.3.0 | 정답지 채점과 고침, 앱 300개 한도 없앰, 규칙 일곱 가지([기록](docs/devlog/v0.3.0-answer-key.md)). 가짜 휴대폰 1,515대에서 놓침 938 → 0, 잘못 위험 3,139 → 3, 못 봤는데 괜찮다 737 → 0 | VERIFIED (synthetic: 만든 자료, GitHub의 Ubuntu와 Windows). 실제 휴대폰, 진짜 adb와 AndroidQF는 NOT RUN |

## 2. 남은 일 (실기기 없이 가능)

| 항목 | 상태 | 남은 것 |
|---|---|---|
| TC-DET-02 신규 앱 / 03 권한 변경 (AVD) | **대기** — 합성 자료로만 PASS. 지금까지의 AVD 검사는 모두 사용자 앱 0개라 근거가 되지 않음 | AVD에서 앱 설치·접근성 켜기/끄기(사용자 조작) 후 비교 |
| v0.3.0으로 AVD 재검사 | **대기** | 판정이 엄격해져 예전의 "완료"가 "일부 실패"로 나올 수 있음. 정답지의 가짜 답이 에뮬레이터의 진짜 답과 같은 모양인지도 봄 |
| Platform-Tools 37.0.4 | 공개 확인(`engines check`) | 공식 배포본 설치 → `engines verify` (현재 37.0.3 유지) |
| ISO/IEC 27037:2012 본문 대조 | 공개 목차로 번호·제목만 확인 | 5장 이후 본문(유료) 대조 |

## 3. 보류 — 실기기 미션 A~D

**보류(2026-12-10): 테스트 기기 확보 후 진행.** 기기가 생기면 공기계를 USB로 연결해 사용자가 세션 밖에서 실행합니다. 미션 D는 합성 자료로 확인한 결과가 이미 있고, 실기기에서 더 볼 것만 보류입니다.

| 미션 | 내용 | 연결 시험 | 완료 조건 | 현재 |
|---|---|---|---|---|
| A. 변화 탐지와 대응 | 실기기에 앱 설치·권한 변경 → 탐지 → **사용자가 승인한 대응**(앱 삭제·권한 회수, 설정 화면에서 직접) → 재검사 | TC-DET-01~03 (대응 후 재검사는 02 문서의 선택 항목 TC-DET-05) | 설치한 앱·켠 권한이 정확히 식별되고 근거 없이 악성으로 분류되지 않음. 재검사에서 현재 목록에 없고 이전 검사 기록은 보존 | **보류**. AVD는 01 PASS, 02·03 대기 |
| B. 수집·분석·테스트 IOC | AndroidQF 수집 + MVT 분석 + 교육용 테스트 IOC 양성·음성 대조 | TC-DET-04 | 양성 일치, 음성 0건, 실제 탐지와 분리 | **보류**. AVD PASS |
| C. 변조 탐지 | 수집본의 **복사본**을 변조하고 무결성 검사(SHA-256 목록)로 탐지. 원본은 건드리지 않음 | TC-SEC-19 | 바꾼 파일만 불일치, 원본은 전부 일치 | **보류**(실기기 수집본 필요). PASS (synthetic), 아래 명령은 AVD 복사본에서 PASS (AVD) |
| D. 자체 방어 | Zip Slip·앱 이름 XSS·비정상 입력 방어 | TC-SEC-06, 08~11, 17 | 이미 나온 TC-SEC 결과를 연결 | **보류**(실기기). XSS(11)·비정상 입력(08~10)·경로 이탈(17) PASS (synthetic). **Zip Slip(06)은 N/A** — 제품이 ZIP을 풀지 않음 |

미션 C 명령(실기기 케이스는 사용자가 실행):

```bash
CASE=~/HackNyangLab/cases/<케이스 ID>; COPY=$(mktemp -d)
cp -a "$CASE/acquisition" "$CASE/integrity" "$COPY"/
(cd "$COPY/acquisition" && sha256sum -c --quiet ../integrity/acquisition.sha256 && echo "변조 전: 일치")
chmod u+w "$COPY/acquisition/getprop.txt" && echo tampered >> "$COPY/acquisition/getprop.txt"
(cd "$COPY/acquisition" && sha256sum -c --quiet ../integrity/acquisition.sha256)   # getprop.txt만 실패(FAILED)여야 함
(cd "$CASE/acquisition" && sha256sum -c --quiet ../integrity/acquisition.sha256 && echo "원본: 일치")
rm -rf "$COPY"   # 복사본에도 원본 자료가 들어 있음
```

이 검사는 바뀌거나 없어진 파일을 찾습니다. 나중에 추가된 파일은 목록에 없어 찾지 못합니다.

### 실기기 공통 점검 (미션과 별도, 함께 보류)

| 항목 | 시험 | 완료 조건 |
|---|---|---|
| 전체 흐름 | `hacknyang scan`(USB), collector 잔존 확인, 화면·보고서 일치 | `overall=completed`, 잔존 0 → VERIFIED (DEVICE) |
| 오프라인 검사 | TC-SEC-23 | 네트워크 없이 검사 완료 |
| 케이블 분리 | TC-SEC-24 | 검사 중 분리를 실패 또는 부분 결과로 정직하게 기록 |
| 메뉴 경로 대조 | Samsung 설정 메뉴와 안내 문구 | 다른 안내 수정 |
| 개인정보 산출물 | R-10 hashes.csv 불일치 시 파일 이름 잔존 | 산출물 감사 PASS |

> 미션 A~D는 2026-12-10 가이드 03 기준으로 정정했습니다(사용자가 전달한 정의. 가이드 03 문서는 저장소에 없음). 2026-12-09의 이전 구분(전체 흐름·탐지 실증·장애 상황·개인정보/메뉴)을 대체합니다.

## 4. 검증하지 않은 것
- TC-DET-02·03의 AVD 실행(합성 자료로만 확인).
- 실제 기기 전체(위 미션 A~C와 실기기 공통 점검. D는 합성 자료로 검증).
- ISO/IEC 27037:2012 5장 이후 본문(유료, 목차만 대조).
- 외부 인증·제3자 침투 테스트·표준 기관 심사.
- Platform-Tools 공식 체크섬(Google이 배포하지 않음 — 최초 해시만 고정).
