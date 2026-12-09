# HackNyang Mobile Security & Forensics Center
## 1차 개발 마스터 프롬프트 v1.2
### 실행 환경: VMware Workstation + Ubuntu 22.04 LTS + Claude Code CLI

---

# ★ 이번 실행의 범위 (가장 먼저 읽을 것)

- **목적:** 상용 제품 출시가 아니다. 기획한 프로젝트를 Claude Code로 직접 수행해 보고, 실제로 어디까지 구현·검증할 수 있는지 확인하는 **개인 사전 실행(feasibility run)**이다.
- **5단계 구성 (두 문서 공통):**

| 단계 | 문서 | 포함 Phase | 내용 |
|---|---|---|---|
| 1 | 01 | Phase 0, 1 | 환경 구성, 엔진 개별 실기기 검증 |
| 2 | 01 | Phase 2 | 오케스트레이션 자동 실행 |
| 3 | 01 | Phase 3, 4 (+5 기록만) | 분석 엔진, 대시보드, 보고서 |
| 4 | 02 | Phase 2-1~2-5 | 대표 보안 검사 10종, 핵심 방어 테스트, 수정·재검사 |
| 5 | 02 | Phase 2-6, 2-7 | 실기기 탐지 실증(TC-DET), 재검사, 결과 요약 |

- **순서:** 01(단계 1~3)이 실제 기기에서 동작한 뒤에 02(단계 4~5)를 시작한다. 02의 보안 검사를 미리 끌어오지 않는다. 단, 13장 보안 코딩 규칙은 01에서부터 지킨다.
- **멈춤 지점:** 단계가 끝날 때만 멈추고 결과를 보고한다. 단계 안의 Phase 경계에서는 멈추지 않고 이어서 진행한다. 예외는 sudo 명령, 실제 기기 연결·조작, 이 문서에 없는 기능 추가다.
- **기능 추가 금지:** MVP에 없는 기능, 기업 수준 통제, 추가 엔진, 클라우드 연동, AI 분석 기능을 넣지 않는다.
- **범위 밖:** CI/CD 파이프라인, CycloneDX 등 표준 SBOM, 코드 서명, SLSA, 자동 업데이트·롤백, Windows 설치 프로그램, 장시간 퍼징, 외부 침투 테스트, 제품 출시·홈페이지.
- **성공 판정:** dry-run, mock, 합성 픽스처 테스트가 통과해도 실제 엔진 연동이나 실제 기기 검사가 성공한 것으로 보지 않는다. 실제 성공은 실제 기기와 실제 엔진으로 실행한 증거가 있을 때만 VERIFIED다.
- **이번 실행 전체의 핵심 성공 기준 (01 + 02):**
  1. 실제 기기를 연결하고 한 번의 명령으로 ADB → AndroidQF → MVT가 순차 실행되어 근거가 연결된 결과가 나온다(01).
  2. 기기에 정상 테스트 앱 설치·권한 변경을 하면 HackNyang이 그 변화를 찾아낸다(02 TC-DET).
  3. 교육용 테스트 IOC의 양성·음성 대조가 실제 MVT에서 동작하거나, 동작하지 않는 이유가 기록된다(02 TC-DET).
  4. 명령어 삽입, XSS, 손상 JSON/MVT 결과, 로컬 API 무단 호출, 경로 이탈 입력이 차단된다(02 핵심 테스트).

---

# 0. 이 문서를 읽는 Claude Code에게

## 0.1 문서의 성격

이 문서는 Claude Code CLI가 VMware Workstation 위의 Ubuntu 22.04 LTS 가상머신에서 HackNyang 1차 개발을 수행하기 위한 마스터 프롬프트다.

v1.0과 제품 철학은 같다. 바뀐 것은 실행 환경, 데이터 경계, 에이전트 작업 규칙, 그리고 2026-12-08 기준으로 공식 문서에서 확인한 도구 사실이다.

### v1.0 → v1.1 주요 변경

| 영역 | v1.0 | v1.1 |
|---|---|---|
| 실행 환경 | Windows + WSL2 혼합 | Windows는 VMware 호스트만 담당. 모든 도구와 코드는 Ubuntu 22.04 VM 안에서 실행 |
| 기기 연결 | Windows USB | VMware USB Passthrough로 Ubuntu에 연결 |
| Python | 미지정 | MVT가 Python 3.11 이상을 요구하므로 Ubuntu 22.04 기본 Python 3.10 대신 uv로 Python 3.12 사용 |
| ADB | 단일 ADB 가정 | AndroidQF가 자체 adb를 내장하므로 ADB 단일 서버 규칙 추가 |
| AndroidQF | 대화형 실행 위주 | `-non-interactive`와 질문별 플래그로 무인 실행 |
| MVT 입력 | 미정 | `check-androidqf`가 AndroidQF ZIP을 직접 입력으로 받음. 자체 압축 해제 불필요 |
| 데이터 경계 | 원칙만 기술 | 원본 수집 자료를 Git과 Claude Code의 읽기 범위 밖에 두는 구체적 설정 추가 |
| 코드 보안 | 2차 문서에서 다룸 | 명령어 삽입, 경로, ZIP, XSS, 로컬 API 보호를 1차 개발부터 설계 규칙으로 적용 |
| 작업 방식 | 단계 설명 | Phase별 산출물, 종료 기준, 사용자 확인이 필요한 정지 지점 명시 |
| 제외 | — | Windows 설치 프로그램, WSL2, PowerShell은 현재 범위에서 제외 |

### v1.1 → v1.2 변경

| 영역 | v1.2 |
|---|---|
| 실행 범위 | 문서 맨 앞에 "이번 실행의 범위" 추가. 개인 사전 실행, 5단계 구성(01 = 1~3, 02 = 4~5), 단계 끝에서만 멈춤, 범위 밖 목록, 핵심 성공 기준 |
| 기기 상태 규칙 | "완전 읽기 전용" 표현 수정. 공식 AndroidQF collector의 일시적 기기 내 실행은 동의 범위에서 허용 |
| 소스 공개 | 자체 코드 공개는 미정. 외부 엔진 라이선스 의무와 출처 공개는 유지 |
| 성공 판정 | dry-run·mock·합성 테스트 통과는 실제 엔진·기기 성공이 아님 |
| 원본 차단 | 권한 규칙과 샌드박스는 보장 수단이 아님. 더미 파일로 확인하고 실제 검사는 Claude Code 세션 밖에서 실행 |
| 실데이터 기반 픽스처 | 개인정보 없는 공기계 수집본을 사람이 검토·정리해서 픽스처로 쓰는 절차 추가 |

## 0.2 에이전트 작업 규칙

다음 규칙은 이 문서의 다른 모든 내용보다 우선한다.

1. **사실 확인 우선.** 도구의 명령어, 옵션, 출력 형식은 설치된 버전의 `--help`, `-h`, 공식 문서로 확인한 뒤 사용한다. 이 문서에 적힌 명령도 실행 전에 다시 확인한다.
2. **존재하지 않는 옵션을 만들지 않는다.** 확인하지 못한 옵션은 `UNVERIFIED`로 표시하고 대안을 제시한다.
3. **원본 수집 자료를 읽지 않는다.** `~/HackNyangLab/cases/` 아래의 AndroidQF ZIP, MVT 결과 원본, 기기 로그를 직접 열거나 출력하지 않는다. 파서 개발과 테스트는 `tests/fixtures/`의 합성 또는 비식별 자료로 한다. 실제 결과가 필요하면 사용자에게 요약 스크립트를 실행하도록 요청하고 그 요약만 받는다.
4. **sudo를 직접 실행하지 않는다.** 관리자 권한이 필요한 명령은 목적과 함께 사용자에게 제시하고, 사용자가 직접 실행한다(Claude Code에서는 `!` 접두사로 실행 가능).
5. **기기의 사용자 데이터와 보안 설정을 바꾸지 않는다.** 앱 삭제·설치, 보안 설정 변경, 권한 변경, 재부팅, 루팅, `adb install`, `adb uninstall`, `pm`의 쓰기 계열 명령, `settings put`은 실행하지 않는다. HackNyang이 직접 보내는 ADB 명령은 조회 명령만 사용한다.
   - **허용되는 예외:** 공식 AndroidQF는 수집을 위해 기기의 임시 디렉터리에 collector를 올려 일시적으로 실행한다. 이것은 사용자가 동의한 수집 범위 안의 정상 동작이므로 허용한다. 이 때문에 AndroidQF 실행을 거부하지 않는다. 대신 Phase 1에서 collector가 어디에 올라가고 실행 후 남는지 확인해 기록한다.
   - 테스트를 위한 기기 상태 변경(정상 테스트 앱 설치, 권한 변경)은 02 문서의 탐지 실증에서 **사용자가 직접** 수행한다.
6. **단계(Stage) 끝에서만 멈춘다.** 각 단계가 끝나면 산출물과 각 Phase의 종료 기준 충족 여부를 보고하고, 사용자 확인을 받은 후 다음 단계로 간다. 단계 안에서는 묻지 않고 진행한다(예외: sudo, 실제 기기 조작, 범위 밖 기능).
7. **검증 상태를 정직하게 표기한다.** 실제 실행 증거가 없는 기능을 완료로 표현하지 않는다(0.4 참고). dry-run·mock·합성 픽스처 결과로 실제 엔진이나 기기 기능을 VERIFIED로 올리지 않는다.
8. **범위를 넓히지 않는다.** 이 문서의 MVP에 없는 기능, 클라우드 연동, 추가 엔진, AI 분석 기능은 제안만 하고 구현하지 않는다.
9. **비밀값을 만들거나 커밋하지 않는다.** 토큰, 키, 기기 시리얼 원문을 코드나 Git에 넣지 않는다.
10. **실패를 숨기지 않는다.** 오류는 원문 메시지, 시도한 해결 방법, 남은 문제를 기록한다.

## 0.3 사용자가 직접 해야 하는 일

에이전트는 다음 작업을 대신할 수 없다. 해당 시점에 정확한 명령과 확인 방법을 사용자에게 안내한다.

- VMware에서 스마트폰을 VM으로 연결(Removable Devices → Connect)
- 스마트폰의 개발자 옵션, USB 디버깅 활성화, RSA 지문 승인
- `sudo`가 필요한 패키지 설치와 그룹 변경, 재로그인
- 실제 기기 검사의 최종 실행 승인
- 검사 종료 후 USB 디버깅 승인 취소 및 비활성화

## 0.4 검증 상태 표기

모든 산출물에서 기능, 명령어, 검사 항목에 다음 상태 중 하나를 붙인다.

| 상태 | 의미 |
|---|---|
| VERIFIED | 이 VM과 실제 기기·실제 엔진으로 실행했고 증거(로그, 출력 요약, 테스트 결과)가 있다. 기기와 무관한 자체 코드 기능은 실제 테스트 실행이 증거다 |
| VERIFIED (synthetic) | 합성 픽스처·dry-run·mock으로만 확인했다. 실제 엔진·기기 연동의 성공 근거로 쓰지 않는다 |
| DOC-CONFIRMED | 공식 문서나 `--help`로 존재를 확인했지만 아직 실행하지 않았다 |
| UNVERIFIED | 추정이거나 확인하지 못했다 |
| BLOCKED | 환경, 기기, 권한 문제로 확인할 수 없다. 원인을 함께 적는다 |
| N/A | 현재 범위에 해당하지 않는다. 이유를 함께 적는다 |

## 0.5 권장 Claude Code 운영 방식

- 프로젝트 루트에 `CLAUDE.md`를 두고 0.2의 규칙과 7장의 데이터 경계를 요약해 넣는다(7.4 템플릿).
- 프로젝트의 `.claude/settings.json`에 원본 자료 읽기 차단 규칙을 둔다(7.3 템플릿).
- 큰 작업은 Plan 모드로 계획을 먼저 받고 승인한 뒤 실행한다.
- Phase마다 새 세션 또는 `/clear`로 컨텍스트를 정리하고, 이전 Phase 산출물 파일을 읽게 한다.

---

# 1. 프로젝트 개요

**프로젝트명:** HackNyang Mobile Security & Forensics Center

**제품 유형:** 모바일 보안 감사 및 디지털 포렌식 통합 자동화 플랫폼

**현재 개발 환경:**

- 호스트: Windows 10/11 + VMware Workstation (VM 실행과 USB 전달만 담당)
- 게스트: Ubuntu 22.04 LTS Desktop 64-bit (모든 도구, 코드, 데이터)
- 대상 기기: Android 스마트폰, Samsung Galaxy 우선
- 연결: USB, VMware USB Passthrough
- 비루팅 환경
- 개발 도구: Claude Code CLI

**핵심 슬로건:** 검증된 보안 기술을 누구나 사용할 수 있도록.

**핵심 목표:**

일반 사용자가 전문적인 모바일 보안 지식이나 명령어 사용 능력이 없어도 자신의 스마트폰을 연결하고 검사 버튼을 누르는 것만으로 보안 설정, 위험 권한, 악성 앱 의심 요소, 스파이웨어 침해 흔적 등을 종합적으로 검사할 수 있는 프로그램을 개발한다.

전문 보안기관과 글로벌 기술기업에서 개발한 기존 도구를 활용하고, 각 도구의 출처와 기능을 투명하게 공개한다.

**최종 배포 형태에 대한 주의:** 현재의 VMware + Ubuntu 구성은 개발과 기술 검증을 위한 환경이다. 일반 사용자용 최종 배포 형태(네이티브 Linux 패키지, Windows 프로그램 등)는 Phase 1~3의 검증 결과를 보고 별도로 결정한다. 지금은 결정하지 않는다.

---

# 2. 프로젝트 개발 배경

일반 사용자가 메신저나 문자로 지속적인 스캠 메시지를 받거나 스마트폰 감염을 의심하는 경우, 다음 가능성을 구분하기 어렵다.

1. 개인정보 또는 전화번호 유출
2. 스캠 조직의 무작위 대량 메시지 발송
3. 메신저 계정 침해 및 외부 기기 연결
4. 스마트폰 내부의 스파이웨어 또는 스토커웨어 설치

사용자가 직접 확인하려면 다음을 하나씩 살펴봐야 한다.

- 메신저(WhatsApp, 카카오톡 등)의 연결된 기기·로그인 기기
- 접근성, 알림 접근, 기기 관리자, 다른 앱 위에 표시 권한
- 외부 APK 설치 권한
- VPN 설정과 사용자 설치 인증서
- 설치 앱과 설치 출처
- 백신 검사
- ADB를 이용한 시스템 분석
- 전문 포렌식 도구를 이용한 침해 흔적 분석

HackNyang은 이 과정을 하나의 워크플로로 자동화한다.

단, 스마트폰 검사만으로 전화번호의 유출 경로, 스캠 조직의 발송 방식, 공격자의 신원을 확정할 수 없다는 점을 사용자에게 명확히 안내한다.

---

# 3. 제품의 핵심 철학

## 3.1 기존 기술을 재발명하지 않는다

ADB, AndroidQF, MVT처럼 전문 기관이 개발하고 유지보수하는 기술을 대체하는 자체 엔진을 만들지 않는다.

HackNyang은 다음 영역에 집중한다.

- Orchestration: 도구 통합 및 자동 실행
- Security Audit: 보안 설정 및 권한 검사
- Data Normalization: 결과 표준화
- Result Interpretation: 이해하기 쉬운 해석
- Remediation: 대응 방법 안내
- Visualization / Reporting: 시각화와 보고서
- Version Management: 외부 엔진과 규칙의 버전 관리

## 3.2 사용 기술의 출처를 숨기지 않는다

제품 화면과 보고서에 다음 정보를 공개한다.

- 도구의 공식 명칭과 원래 개발 주체
- 공식 홈페이지와 저장소
- 현재 사용 중인 버전과 라이선스
- 실제 실행 명령어
- 수집하는 데이터의 종류
- 탐지 범위와 한계

외부 개발기관과 공식 제휴 관계가 없음을 명시한다.

## 3.3 일반인에게는 간편함, 전문가에게는 검증 가능성

일반 사용자는 명령어를 몰라도 사용할 수 있어야 한다. 전문가는 실행 명령어, 사용 엔진, 원본 로그, JSON, IOC 매칭 근거를 직접 확인할 수 있어야 한다.

---

# 4. HackNyang 보안 제품의 원칙

| 원칙 | 설명 |
|---|---|
| Provenance Transparency | 외부 엔진의 출처·버전·라이선스와 검사 근거를 공개한다. 외부 엔진의 라이선스 의무는 지킨다. 자체 개발 코드의 공개 여부는 미정이며 추후 결정한다 |
| Transparency | 사용 기술, 출처, 수집 정보, 검사 과정을 공개한다 |
| Local First | 개인정보와 포렌식 데이터를 사용자 PC에서 로컬 처리한다 |
| Trusted Tools | 공식 배포처의 검증 가능한 도구를 사용한다 |
| User Consent | 데이터 소유자의 명시적 동의를 기반으로 검사한다 |
| Verifiable | 모든 결과에 확인 가능한 기술적 근거를 제공한다 |
| No False Claims | 탐지 범위와 한계를 공개하고 완벽한 보안을 주장하지 않는다 |
| Non-Destructive | 기본 검사는 사용자 데이터·앱·보안 설정을 바꾸지 않는다. 공식 수집 도구의 일시적 기기 내 실행은 동의 범위에서 허용 |

---

# 5. 핵심 기술 및 외부 엔진

아래 "확인된 사실"은 2026-12-08 공식 문서 기준이다. 설치 시 다시 확인한다.

## 5.1 ADB — Android Debug Bridge

- **개발 주체:** Google / Android
- **공식 문서:** https://developer.android.com/tools/adb
- **공식 배포처:** https://developer.android.com/tools/releases/platform-tools

**역할:** Android 기기와 PC 사이의 통신과 시스템 정보 조회.

**주요 활용:** 기기 식별, 모델·OS·보안 패치 조회, 설치 앱과 설치 출처, 접근성·알림 접근·기기 관리자 상태, 앱 권한, 네트워크 관련 정보, 프로세스 목록.

**대표 조회 명령 (실행 전 실제 기기에서 검증):**

```bash
adb devices -l
adb -s "$SERIAL" shell getprop ro.product.model
adb -s "$SERIAL" shell getprop ro.build.version.release
adb -s "$SERIAL" shell getprop ro.build.version.security_patch
adb -s "$SERIAL" shell pm list packages -3 -i
adb -s "$SERIAL" shell pm list packages -f
adb -s "$SERIAL" shell settings get secure enabled_accessibility_services
adb -s "$SERIAL" shell settings get secure enabled_notification_listeners
adb -s "$SERIAL" shell dumpsys device_policy
adb -s "$SERIAL" shell dumpsys package <package>
adb -s "$SERIAL" shell ps -A
```

명령의 지원 여부와 출력 형식은 Android 버전, 사용자 프로필, 제조사에 따라 다르다. 빈 값과 오류를 정상으로 처리하지 않는다.

ADB는 백신이나 스파이웨어 탐지 엔진이 아니다. 수집한 데이터의 해석은 HackNyang 분석 규칙이 담당한다.

**Ubuntu 22.04 주의:** apt의 `adb` 패키지는 오래된 버전이다. Google 공식 Platform-Tools를 사용한다. udev 규칙을 위해 `android-sdk-platform-tools-common` 패키지는 설치해도 된다.

## 5.2 AndroidQF — Android Quick Forensics

- **개발 및 유지보수:** MVT 프로젝트
- **공식 저장소:** https://github.com/mvt-project/androidqf
- **라이선스:** MVT License 1.1 (데이터 소유자의 명시적 동의가 있는 경우에만 사용 허용)

**역할:** 포렌식 분석에 필요한 자료를 기기에서 수집한다. 수집 자체는 감염 판정이 아니다.

**확인된 사실 (DOC-CONFIRMED):**

- Linux용 실행 파일을 공식 Releases로 배포한다.
- 기본 배포본은 **자체 adb와 기기용 collector 바이너리를 내장**한다. collector는 수집 중 대상 기기의 임시 디렉터리에서 일시적으로 실행된다(0.2 규칙 5의 허용 예외). 실행 후 잔존 여부는 Phase 1에서 확인한다.
- 출력은 항상 ZIP 아카이브다. `-output` 디렉터리(생략 시 현재 디렉터리)에 `<UUID>.zip`으로 쓴다.
- 현재 디렉터리 또는 실행 파일 옆에 `key.txt`(age 수신자 공개키)가 있으면 `<UUID>.zip.age`로 암호화해서 쓴다. 현재 디렉터리가 우선한다.
- 아카이브에는 `acquisition.json`, `command.log`, `hashes.csv`(각 엔트리의 SHA-256) 등이 포함된다.
- 모든 대화형 질문을 플래그로 미리 지정할 수 있고, `-non-interactive`(`-n`)를 주면 질문 없이 실행한다. 이때 플래그가 빠져 있거나 기기가 여러 대인데 `-serial`이 없으면 수집 전에 실패한다.

| 플래그 | 값 | 의미 |
|---|---|---|
| `-backup` / `-b` | `sms`, `all`, `none` | adb backup 수행 여부. `none`만 완전 무인 |
| `-download` / `-d` | `all`, `non-system`, `none` | APK 사본 다운로드 범위 |
| `-remove-trusted` / `-r` | `yes`, `no` | 신뢰 인증서로 서명된 APK 제외 |
| `-intrusion-logs` / `-i` | `yes`, `no` | Intrusion Logs 수집. `yes`는 기기 조작 필요 |
| `-hash-files` / `-H` | `yes`, `no` | 기기에서 파일 해시 계산. 부하 큼 |
| `-browser-history` | `yes`, `no` | 루트가 있는 기기에서만 의미 있음 |
| `-magisk-modules` | `yes`, `no` | 루트가 있는 기기에서만 의미 있음 |
| `-serial` | 시리얼 | 대상 기기 지정 |
| `-output` | 경로 | 출력 디렉터리 |

**HackNyang 기본 수집 프로필 (초기값, Phase 1에서 검증 후 확정):**

```bash
androidqf -serial "$SERIAL" -output "$CASE_DIR/acquisition" \
  -backup none -download none -intrusion-logs no -hash-files no \
  -browser-history no -magisk-modules no -non-interactive
```

- SMS 백업은 기본으로 수집하지 않는다(민감정보 최소화).
- APK 다운로드는 기본 `none`. 해시 기반 IOC 분석이 필요할 때 `non-system`을 별도 프로필로 검증한다.
- `-download none`이면 `-remove-trusted`는 무시된다.
- 오케스트레이터는 AndroidQF를 **케이스 디렉터리를 작업 디렉터리로 하여** 실행한다. 의도하지 않은 `key.txt`가 적용되지 않게 하고, 암호화를 쓸 때는 명시적으로 배치한다.

## 5.3 MVT — Mobile Verification Toolkit

- **개발 배경:** Amnesty International Security Lab에서 시작한 모바일 포렌식 프로젝트
- **공식 저장소:** https://github.com/mvt-project/mvt
- **공식 문서:** https://docs.mvt.re/en/latest/
- **라이선스:** https://license.mvt.re/ (MVT License 1.1)

**확인된 사실 (DOC-CONFIRMED):**

- PyPI 최신 버전 2026.11.30, **Python 3.11 이상 필요**. Ubuntu 22.04 기본 Python 3.10으로는 설치할 수 없다.
- MVT의 **ADB 직접 분석 기능은 제거**되었다. AndroidQF 수집 → MVT 분석 흐름을 사용한다.
- `mvt-android check-androidqf`는 **AndroidQF ZIP 파일을 직접 입력**으로 받는다. 디렉터리도 받는다. HackNyang이 ZIP을 직접 풀 필요가 없다.
- 주요 옵션: `--iocs/-i`(STIX2 파일, 여러 번 지정 가능), `--output/-o`, `--module/-m`, `--list-modules/-l`, `--hashes/-H`, `--virustotal/-V`, `--non-interactive/-n`, `--backup-password/-p`.
- `mvt download-iocs`로 받은 공개 IOC는 자동으로 로드된다. 환경변수 `MVT_STIX2`로 추가 지정할 수 있다.
- 지원 IOC 유형에 `app:id`(패키지명)가 포함된다. 각 유형은 해당 데이터를 다루는 모듈에서만 검사된다.

**대표 명령:**

```bash
mvt download-iocs
mvt-android check-androidqf --help
mvt-android check-androidqf -n --output "$CASE_DIR/mvt" "$CASE_DIR/acquisition/<UUID>.zip"
```

**금지:** `--virustotal`은 해시를 외부로 전송하므로 기본 검사에서 사용하지 않는다.

MVT는 범용 백신이 아니다. IOC 미발견이 무감염을 뜻하지 않고, IOC 일치가 현재 감염 확정을 뜻하지 않는다. 공식 문서도 Android에서 포렌식에 유용한 데이터가 iOS보다 적어 분석 능력이 제한적이라고 밝힌다.

## 5.4 IOC Database

- MVT가 공식적으로 내려받는 공개 IOC를 기본으로 사용한다.
- 검사마다 사용한 IOC 출처, 파일 해시, 갱신 일시를 기록한다.
- 출처를 검증할 수 없는 IOC를 추가하지 않는다.
- 테스트용 IOC(예: 정상 앱의 `app:id`)는 별도 파일과 별도 출력 디렉터리로 관리하고, 결과에 `TEST IOC`로 표시하여 실제 탐지와 섞지 않는다.

## 5.5 HackNyang Security Engine

자체 개발 계층이다.

- 엔진 설치 상태와 버전 확인
- 기기 연결 상태 확인
- 검사 순서 제어, 타임아웃, 오류 처리
- ADB 읽기 명령 실행과 결과 수집
- 위험 권한 및 보안 설정 감사
- 외부 엔진 결과 파싱과 표준화
- 검사 상태 분류와 근거 연결
- 한글 설명과 대응 안내
- 대시보드와 보고서 생성

---

# 6. 실행 환경 — VMware + Ubuntu 22.04

## 6.1 구성

| 구성 요소 | 권장 설정 | 비고 |
|---|---|---|
| Host | Windows 10/11, 최신 보안 업데이트 | 호스트에 adb, Samsung Smart Switch 등 기기를 잡는 프로그램을 실행하지 않는다 |
| Hypervisor | VMware Workstation | VM 설정에 USB Controller(USB 3.1 우선, 문제 시 2.0) |
| Guest | Ubuntu 22.04 LTS Desktop 64-bit | 4 vCPU / 8 GB / 80 GB 이상 권장(실측 아님) |
| Network | NAT. 도구·IOC 설치 시에만 사용 | 실기기 검사 중에는 필요 시 어댑터 연결 해제 |
| 공유 기능 | 공유 폴더, 클립보드, Drag & Drop 비활성화 | 원본 자료가 호스트로 새지 않게 함 |
| Snapshot | 도구 설치 직후 기준 스냅샷 | 스마트폰 상태는 스냅샷으로 복원되지 않는다 |

## 6.2 VMware USB Passthrough 절차

1. VM 설정에서 USB Controller가 있는지 확인한다.
2. 스마트폰에서 개발자 옵션과 USB 디버깅을 켜고 데이터 케이블로 연결한다.
3. VMware 메뉴에서 VM → Removable Devices → 해당 기기 → Connect (Disconnect from Host).
4. Ubuntu에서 `lsusb`로 장치를 확인하고, `adb devices -l`로 연결 상태를 확인한다.
5. 기기에 표시된 RSA 지문 승인 요청이 이 VM의 요청인지 확인하고 승인한다. "항상 허용"은 필요할 때만 사용한다.

USB Passthrough는 장치를 VM에 전달하는 기능일 뿐, 호스트를 악성 USB 장치로부터 완전히 보호하지 않는다. 장치는 VM으로 넘어가기 전에 호스트와 상호작용할 수 있다. 실제 고위험 감염 의심 기기는 이 환경에 연결하지 않는다(2차 문서 참고).

| `adb devices` 상태 | 조치 |
|---|---|
| device | 정상 연결. 대상 기기가 맞는지 확인 |
| unauthorized | 기기 화면의 승인 요청 확인 |
| offline / 목록 없음 | VMware 연결, 케이블, `lsusb`, 화면 잠금 해제 확인 |
| no permissions | plugdev 그룹, udev 규칙, 재로그인, 재연결 확인 |

## 6.3 Ubuntu 22.04 고유 주의사항

| 문제 | 원인 | 해결 |
|---|---|---|
| MVT 설치 실패 | 22.04 기본 Python 3.10, MVT는 3.11 이상 필요 | uv로 Python 3.12 설치 후 `uv tool install --python 3.12 mvt` |
| 오래된 adb | apt `adb`가 구버전 | Google 공식 Platform-Tools 사용 |
| USB 권한 | udev 규칙과 plugdev 그룹 | `android-sdk-platform-tools-common` 설치, `usermod -aG plugdev`, 재로그인 |
| 자체 백엔드 Python | 시스템 Python 3.10 | 백엔드도 uv 프로젝트로 Python 3.12 고정 |

**초기 설치 명령 (사용자가 직접 실행, 실행 전 각 명령의 공식 문서 재확인):**

```bash
# 시스템 패키지 (sudo)
sudo apt update
sudo apt install -y git curl unzip usbutils sqlite3 libusb-1.0-0 \
  android-sdk-platform-tools-common bubblewrap socat
sudo usermod -aG plugdev "$USER"
# 로그아웃 후 재로그인, id -nG 로 확인

# uv (공식 설치 스크립트, 실행 전 내용 확인 권장)
curl -LsSf https://astral.sh/uv/install.sh | sh
uv python install 3.12

# Google Platform-Tools
mkdir -p ~/HackNyangLab/tools && cd ~/HackNyangLab/tools
curl -LO https://dl.google.com/android/repository/platform-tools-latest-linux.zip
sha256sum platform-tools-latest-linux.zip   # 결과를 versions 기록에 남김
unzip -q platform-tools-latest-linux.zip
export PATH="$HOME/HackNyangLab/tools/platform-tools:$PATH"   # ~/.bashrc에도 추가
command -v adb && adb version

# MVT
uv tool install --python 3.12 mvt
mvt-android --help
mvt download-iocs

# AndroidQF: 공식 Releases에서 Linux amd64 실행 파일을 받아 tools/androidqf 로 저장
chmod u+x ~/HackNyangLab/tools/androidqf
~/HackNyangLab/tools/androidqf -h
```

`bubblewrap`, `socat`은 Claude Code 샌드박스를 Linux에서 쓰기 위한 패키지다(7.3).

## 6.4 디렉터리 레이아웃

```
~/HackNyangLab/
├── tools/                  # platform-tools, androidqf 실행 파일 (Git 밖)
├── hacknyang/              # 프로젝트 Git 저장소 = Claude Code 작업 디렉터리
│   ├── CLAUDE.md
│   ├── .claude/settings.json
│   ├── src/hacknyang/
│   ├── rules/              # 분석 규칙 (YAML/JSON)
│   ├── tests/
│   │   └── fixtures/       # 합성·비식별 테스트 자료만
│   ├── docs/               # Phase 산출물
│   └── scripts/
├── cases/                  # 실제 검사 케이스 (Git 밖, 에이전트 읽기 금지)
│   └── <case-id>/
│       ├── acquisition/    # AndroidQF 원본 ZIP (불변)
│       ├── adb/            # ADB 원본 출력
│       ├── mvt/            # MVT 결과
│       ├── integrity/      # SHA-256, 메타데이터
│       └── report/         # 생성된 보고서
└── keys/                   # age 개인키 등 (선택, 에이전트 읽기 금지)
```

- `cases/`는 `umask 077`로 생성하고 권한을 700으로 유지한다.
- 케이스 ID는 시각 + 무작위 값으로 만들고, 기기 시리얼을 경로에 넣지 않는다.

## 6.5 ADB 단일 서버 규칙

AndroidQF는 자체 adb를 내장한다. 서로 다른 버전의 adb 클라이언트가 같은 서버 포트(기본 5037)를 쓰면 서로의 서버를 종료시키며 연결이 끊길 수 있다.

1. 시스템에는 Google Platform-Tools의 adb 하나만 PATH에 둔다. apt `adb` 패키지는 설치하지 않는다.
2. 오케스트레이터는 ADB 단계와 AndroidQF 단계를 **절대 병렬로 실행하지 않는다.**
3. AndroidQF 실행 직전에 `adb kill-server`를 실행하고, AndroidQF 종료 후 ADB 단계를 다시 시작할 때도 서버를 새로 띄운다.
4. Phase 1에서 AndroidQF가 내장 adb와 시스템 adb 중 무엇을 쓰는지, 버전 충돌 메시지가 나오는지 확인하고 기록한다.
5. 호스트(Windows)에서 adb 서버나 기기 관리 프로그램이 장치를 잡고 있지 않은지 확인한다.

---

# 7. 데이터 경계와 에이전트 경계

## 7.1 원칙

- 실제 기기에서 수집한 원본은 `~/HackNyangLab/cases/`에만 저장한다.
- 원본은 Git 저장소 밖에 있다. 저장소에는 합성·비식별 자료만 들어간다.
- Claude Code는 원본을 읽지 않는다. 클라우드 모델로 전송될 수 있기 때문이다.
- 원본을 외부 AI API, 외부 분석 서비스, 클라우드 저장소로 보내지 않는다.

## 7.2 .gitignore 템플릿

```gitignore
# 수집 원본 및 결과 (저장소 밖에 두지만 실수 방지)
*.zip
*.zip.age
*.ab
*.pcap
*.pcapng
cases/
acquisition/
mvt-results/
reports/output/
*.sqlite
*.db
key.txt
*.key
.env
.env.*
!tests/fixtures/**
```

`tests/fixtures/`에 ZIP 픽스처가 필요하면 합성 자료임을 파일명과 README에 명시한다.

## 7.3 Claude Code 설정 템플릿 (`.claude/settings.json`)

```json
{
  "permissions": {
    "deny": [
      "Read(~/HackNyangLab/cases/**)",
      "Edit(~/HackNyangLab/cases/**)",
      "Read(~/HackNyangLab/keys/**)",
      "Edit(~/HackNyangLab/keys/**)",
      "Read(./.env)",
      "Read(./.env.*)",
      "Bash(sudo *)",
      "Bash(adb install *)",
      "Bash(adb uninstall *)",
      "Bash(adb shell pm uninstall *)",
      "Bash(git push *)"
    ],
    "ask": [
      "Bash(adb *)",
      "Bash(*androidqf *)",
      "Bash(mvt-android *)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "filesystem": {
      "denyRead": ["~/HackNyangLab/cases/", "~/HackNyangLab/keys/"]
    },
    "excludedCommands": ["adb *"]
  }
}
```

주의:

- `Read`/`Edit` deny 규칙은 Claude의 파일 도구와 일부 Bash 명령에만 적용된다. 스크립트가 파일을 직접 열면 막지 못한다. OS 수준 차단은 샌드박스(`sandbox.filesystem.denyRead`)가 담당한다.
- 샌드박스는 Linux에서 `bubblewrap`, `socat`이 필요하다.
- adb는 USB 장치와 로컬 서버 소켓이 필요해 샌드박스에서 동작하지 않을 수 있다. 이 경우 `excludedCommands`로 빼되, 제외된 명령은 일반 권한 확인 절차를 거친다.
- `excludedCommands`는 명령 텍스트로 매칭한다. `hacknyang scan`처럼 내부에서 adb를 부르는 스크립트는 여전히 샌드박스 안에서 돌아 USB 접근과 `cases/` 쓰기가 막힐 수 있다. **실제 기기 전체 검사는 사용자가 별도 터미널에서 직접 실행하는 것을 기본으로 한다.** 에이전트는 합성 픽스처와 `--dry-run`으로 개발·테스트한다.
- 실제 기기 검사의 터미널 출력은 비식별 요약만 나오도록 오케스트레이터를 설계한다.
- **이 설정은 보장 수단이 아니다.** 샌드박스를 쓸 수 없는 환경에서는 일반 실행으로 바뀔 수 있고, 제외된 명령이나 스크립트는 차단 범위 밖에서 동작할 수 있다. 그래서 (1) Phase 0에서 더미 파일로 차단이 실제로 동작하는지 확인하고, (2) 개인정보가 담길 수 있는 실제 검사는 Claude Code 세션과 분리된 터미널에서 사용자가 직접 실행한다. 복잡한 별도 차단 시스템은 만들지 않는다.
- 위 규칙 문법은 설치된 Claude Code 버전의 공식 문서(permissions, sandboxing)로 확인한 뒤 적용한다. 적용 후 `/permissions`로 실제 반영을 확인한다.

## 7.4 CLAUDE.md 템플릿

```markdown
# HackNyang — Claude Code 작업 규칙

- 사양: docs/spec/HackNyang_Mobile_01_Product_Development_v1.2.md (+ 02 v1.2)
- 진행: 5단계(01 = 단계 1~3, 02 = 단계 4~5). 단계 끝에서만 멈추고 보고.
- 환경: VMware Ubuntu 22.04, Python 3.12 (uv), Google Platform-Tools adb
- ~/HackNyangLab/cases/, ~/HackNyangLab/keys/ 는 절대 읽지 않는다. 테스트는 tests/fixtures/ 합성 자료만.
- sudo 명령은 직접 실행하지 말고 사용자에게 제시한다.
- 기기 상태를 바꾸는 adb 명령(install, uninstall, pm 쓰기, settings put, reboot)은 금지.
- ADB 단계와 AndroidQF 단계는 병렬 실행 금지. AndroidQF 전 adb kill-server.
- subprocess는 인자 리스트로만 호출, shell=True 금지, 모든 외부 명령에 timeout.
- 검증 상태 표기: VERIFIED / DOC-CONFIRMED / UNVERIFIED / BLOCKED / N/A.
- Phase가 끝나면 멈추고 산출물과 종료 기준을 보고한다.
- 커밋 전 scripts/security_check.sh 실행.
```

## 7.5 사람이 실제 결과를 에이전트에게 전달하는 방법

1. 사용자가 실제 검사를 실행한다(또는 에이전트가 `ask` 승인을 받아 실행).
2. 오케스트레이터가 `cases/<id>/summary.json`에 비식별 요약을 만든다. 요약에는 검사 상태, 항목 수, 오류 종류, 필드 구조만 들어가고 패키지명, 시리얼, 전화번호, 계정, 로그 원문은 들어가지 않는다.
3. 사용자가 요약 내용을 확인한 뒤 필요한 부분만 저장소의 `docs/`로 옮긴다.
4. 실제 출력 형식이 필요하면 구조만 남긴 합성 픽스처를 만든다.

## 7.6 실제 구조 기반 픽스처 만들기 (권장 절차)

비식별화 엔진을 따로 개발하지 않는다. 다음의 단순한 절차를 쓴다.

1. **개인 계정·SIM·개인 데이터가 없는 공기계**로 실제 AndroidQF 수집과 MVT 분석을 한 번 실행한다(사용자가 세션 밖에서).
2. 사용자가 ZIP 엔트리 목록과 MVT 출력 파일을 직접 열어 본다.
3. 시리얼, IMEI, 계정, Wi-Fi 이름, 위치처럼 공기계에도 남을 수 있는 값을 사용자가 가짜 값으로 바꾸고, 파서 개발에 필요한 파일만 골라 `tests/fixtures/real-structure/`에 넣는다.
4. 이 디렉터리의 README에 "공기계 수집본을 사람이 검토·정리한 자료"라고 적는다.
5. 에이전트는 이 픽스처로 실제 구조에 맞는 파서를 만든다. 개인 폰 수집본은 이 절차에 쓰지 않는다.

---

# 8. 시스템 아키텍처

**Layer 1 — Device:** Android 스마트폰, USB, USB 디버깅 승인

**Layer 2 — Host Boundary:** Windows + VMware USB Passthrough (전달만)

**Layer 3 — Orchestration (Ubuntu):** 기기 확인, 동의 기록, 단계 실행, 타임아웃, 오류 관리, 버전 기록

**Layer 4 — Engines (Ubuntu):** ADB(읽기 조회), AndroidQF(수집), MVT(분석), IOC

**Layer 5 — Analysis:** 규칙 기반 권한·설정 분석, 정규화, 근거 연결, 누락·미지원 확인

**Layer 6 — Presentation:** 127.0.0.1 로컬 대시보드, HTML 보고서

**데이터 흐름:**

```
Android (USB 디버깅 승인)
 → VMware USB Passthrough
 → Orchestrator: 기기 확인 → 동의 기록 → 케이스 생성
 → [순차] ADB 읽기 조회 → cases/<id>/adb/
 → adb kill-server
 → [순차] AndroidQF -non-interactive → cases/<id>/acquisition/<UUID>.zip
 → SHA-256 기록 (integrity/), hashes.csv 검증
 → MVT check-androidqf (ZIP 직접 입력) → cases/<id>/mvt/
 → HackNyang 분석 → normalized.json
 → 대시보드 / HTML 보고서 / 비식별 summary.json
```

모든 엔진은 독립 모듈로 감싸고, 엔진 버전과 결과 파서 버전의 호환성을 기록한다.

---

# 9. 원클릭 보안 검사 범위

실제 자동화 가능 여부는 Phase 1에서 기기로 확인하고 각 항목에 0.4의 상태를 붙인다.

| 분류 | 검사 항목 | 담당 |
|---|---|---|
| 시스템 | 제조사, 모델, OS 버전, 보안 패치 날짜 | ADB |
| 시스템 | 루팅 관련 흔적 | ADB / AndroidQF |
| 시스템 | 개발자 옵션, USB 디버깅 등 보안 설정 | ADB |
| 앱 | 전체·사용자 설치 앱, 설치 주체, APK 경로 | ADB / AndroidQF packages.json |
| 앱 | APK 해시 및 서명 | AndroidQF(`-download` 프로필) / 선택 |
| 앱 | 런처에 표시되지 않는 앱 후보 | 자체 분석 |
| 권한 | 접근성, 알림 접근, 기기 관리자 | ADB |
| 권한 | 다른 앱 위에 표시, 외부 APK 설치, 사용정보 접근, 모든 파일 접근 | ADB(지원 범위) / 수동 |
| 네트워크 | VPN 설정·상태, 네트워크 사용 통계 | ADB(지원 범위) |
| 인증서 | 사용자 설치 인증서 | 지원 범위 / 수동 |
| 포렌식 | 시스템 로그, 진단 자료, 프로세스, 패키지 | AndroidQF |
| 포렌식 | IOC 대조, 알려진 스파이웨어 흔적 | MVT |
| 계정 | WhatsApp 연결된 기기, 2단계 인증 | 수동 확인 안내 |
| 계정 | 카카오톡 로그인 기기 관리, 2단계 인증 | 수동 확인 안내 |
| 보안 | Google Play Protect 상태 | 지원 범위 / 수동 |

자동화가 불가능한 항목은 보안 정책을 우회하지 않는다. 정확한 설정 경로를 안내한다.

---

# 10. 사용자 검사 워크플로

1. **프로그램 실행:** 엔진 설치 상태와 버전 확인, 사용 기술 표시
2. **기기 연결:** USB 연결, USB 디버깅, RSA 승인 안내, 연결 자동 확인, 기기가 1대인지 확인
3. **검사 동의:** 목적, 수집 데이터, 저장 위치, 외부 통신 없음 안내, 데이터 소유자 동의 기록
4. **원클릭 검사:** 기기 정보 → 보안 설정 → 앱 → 권한 → 네트워크 → (adb kill-server) → AndroidQF 수집 → 무결성 기록 → MVT 분석 → 자체 분석 → 통합
5. **결과 제공:** 상태별 결과, 근거, 대응 방법, 실패·미지원·수동 확인 항목
6. **종료:** 보고서 저장, 원본 보관/삭제 선택, 임시 파일 정리, USB 디버깅 승인 취소와 비활성화 안내, AndroidQF collector가 기기에 남았는지 확인 결과 기록

---

# 11. 일반 사용자 모드와 전문가 모드

| 구분 | 일반 사용자 모드 | 전문가 모드 |
|---|---|---|
| 검사 | 원클릭 | 개별 엔진과 항목 실행 |
| 결과 | 쉬운 설명 | 상세 기술 정보 |
| 앱 | 앱 이름과 주의사항 | 패키지명, 경로, 설치 주체 |
| 권한 | 위험성 설명 | 실제 설정값 |
| 포렌식 | 지표 발견 여부 | IOC, 원본 아티팩트 위치 |
| 실행 과정 | 진행 상태 | 실제 실행 명령어 |
| 로그 | 요약 | 원본 로그, JSON |

MVP에서는 일반 모드와 "실행 명령어 보기" 정도만 구현한다.

---

# 12. 결과 분류 원칙

| 상태 | 의미 |
|---|---|
| 특이사항 없음 | 실제로 완료된 검사 범위에서 위험 요소 미발견 |
| 보안 설정 개선 권장 | 침해 증거는 없지만 강화가 필요한 설정 |
| 확인 필요 | 추가 조사가 필요한 앱 또는 권한 |
| 의심 흔적 발견 | 침해와 관련될 가능성이 있는 기술적 지표 |
| 침해 지표 일치 | 알려진 IOC와 일치. 감염 확정과 구분 |
| 수동 확인 필요 | 자동 검사 불가 |
| 검사 미지원 | OS 또는 기기 제약 |
| 검사 실패 | 오류 또는 연결 문제 |

필수 규칙:

- 위험 권한만으로 악성 앱으로 분류하지 않는다.
- 시스템 앱과 정상 보안 앱을 무분별하게 위험으로 분류하지 않는다.
- 앱 이름만으로 정상 여부를 확정하지 않는다.
- IOC 일치를 감염 확정으로, IOC 미발견을 무감염으로 표현하지 않는다.
- 근거 없는 감염 확률이나 보안 점수를 만들지 않는다.
- 검사 실패, 빈 출력, 타임아웃을 정상으로 처리하지 않는다.
- 사용자 승인 없이 앱 삭제나 설정 변경을 하지 않는다.
- 침해가 의심되면 증거 보존을 우선한다.
- 테스트 IOC 결과는 실제 탐지 결과와 분리한다.

---

# 13. Secure-by-Design 코딩 규칙

2차 개발에서 검증할 핵심 위험을 1차 개발부터 막는다. 각 규칙에는 최소 한 개의 자동 테스트를 둔다.

## 13.1 외부 명령 실행

- `subprocess.run([...], shell=False, timeout=..., check=False)` 형태만 사용한다. `shell=True`, `os.system`, 문자열 명령 조합을 금지한다.
- 실행 파일은 절대 경로 또는 설정 파일에 고정된 경로로 지정하고, 시작 시 존재와 버전을 확인한다.
- 허용된 하위 명령 목록(allowlist)만 실행한다. ADB는 읽기 전용 명령만 등록한다.
- 기기에서 온 값(패키지명 등)을 다음 명령의 인자로 쓸 때는 정규식으로 검증한다. 예: 패키지명 `^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`, 시리얼 `^[A-Za-z0-9._:-]{1,64}$`.
- `adb shell` 뒤에 오는 문자열은 기기 셸에서 다시 해석된다. 기기에서 온 값을 셸 문자열에 넣지 않는다. 불가피하면 검증 후 단일 인자로 전달하고 테스트로 증명한다.
- 모든 외부 명령의 종료 코드, 실행 시간, stderr 요약을 기록한다. 로그에는 시리얼을 마스킹한다.

## 13.2 파일과 경로

- 모든 쓰기 경로는 케이스 디렉터리 하위인지 `Path.resolve()`로 검증한다.
- 기기에서 온 이름을 파일명으로 쓰지 않는다. 필요하면 해시나 안전한 슬러그로 바꾼다.
- 원본 ZIP은 읽기 전용(`chmod 400`)으로 두고 분석은 MVT의 ZIP 직접 입력으로 한다. HackNyang에 자체 압축 해제 기능을 만들지 않는다.
- HackNyang이 ZIP을 직접 열어야 하는 경우 `zipfile`로 엔트리를 메모리 또는 제한된 스트림으로 읽고, 디스크에 풀지 않는다. 풀어야 한다면 절대 경로, `..`, 심볼릭 링크 엔트리를 거부하고, 엔트리 수와 총 해제 크기에 상한을 둔다(Zip Slip, Zip Bomb 방지).
- 디스크 공간 부족, 권한 오류를 "검사 실패"로 표시한다.

## 13.3 파싱

- 엔진 출력은 신뢰할 수 없는 입력이다. JSON은 크기 상한을 두고 파싱하며, 스키마 검증(pydantic 등)으로 필드 누락과 타입 오류를 "부분 결과"로 처리한다.
- 파서 예외가 전체 검사를 중단시키지 않게 하되, 해당 항목은 "검사 실패"로 표시한다.
- XML을 다루게 되면 외부 엔티티를 비활성화한 파서(defusedxml)를 쓴다.

## 13.4 로컬 웹 대시보드와 API

- `127.0.0.1`에만 바인딩한다. `0.0.0.0` 금지.
- 시작 시 무작위 세션 토큰을 생성하고 모든 API 요청에 요구한다(브라우저는 시작 URL로 전달).
- `Host` 헤더가 `127.0.0.1:<port>` 또는 `localhost:<port>`가 아니면 거부한다(DNS Rebinding 방어).
- 상태를 바꾸는 요청은 POST만 허용하고 `Origin`을 검증한다(CSRF 방어). GET으로 검사 시작, 삭제를 하지 않는다.
- CORS를 열지 않는다.
- 검사 시작 API는 임의 명령이나 경로를 입력받지 않는다.

## 13.5 보고서와 화면 출력

- 앱 이름, 패키지명, 로그 문자열은 기기에서 온 신뢰할 수 없는 값이다. HTML에 넣을 때 반드시 이스케이프한다(Jinja2 `autoescape=True`, 프런트엔드에서는 `textContent` 사용, `innerHTML` 금지).
- 보고서 HTML에 외부 스크립트, 외부 폰트, 원격 이미지를 넣지 않는다. 가능하면 CSP를 지정한다.
- 기본 보고서는 시리얼, IMEI, 전화번호, 계정을 마스킹한다.

## 13.6 기록과 비밀값

- 애플리케이션 로그에 원본 로그 내용, 전화번호, 계정, 시리얼 원문을 쓰지 않는다.
- 예외 트레이스에 민감 값이 들어가지 않게 한다.
- 토큰과 키는 코드와 Git에 넣지 않는다.

---

# 14. 투명성 및 기술 공개

프로그램의 About 화면과 보고서에 다음을 표시한다.

| 항목 | 내용 |
|---|---|
| 개발 주체 | 각 도구의 원래 개발 주체 |
| 공식 출처 | 홈페이지와 저장소 |
| 엔진 버전 | 실제 실행된 버전(실행 시 조회한 값) |
| IOC | 출처, 파일 해시, 갱신 일시 |
| 실행 명령어 | 실제 실행한 명령(시리얼 마스킹) |
| 수집 데이터 | 실제 수집 항목과 프로필 |
| 저장 위치 | 케이스 경로 |
| 외부 통신 | 대상과 목적(설치·갱신 시에만) |
| 무결성 | 수집 원본 SHA-256, 배포 파일 SHA-256 |
| 라이선스 | 외부 도구와 자체 코드 |
| 검사 한계 | 탐지 범위와 미지원 항목 |

고지 문구: "HackNyang은 외부 보안 도구를 활용하는 독립적인 통합 보안 플랫폼이며, Google 및 Amnesty International, MVT 프로젝트의 공식 제휴 제품이 아닙니다."

홈페이지, Trust Center, 다운로드 페이지는 Phase 6 이후 범위다.

---

# 15. 개인정보 보호 및 보안 설계

- 검사와 분석은 모두 Ubuntu VM 내부에서 실행한다.
- 기본적으로 개인정보를 외부로 전송하지 않는다. 텔레메트리와 자동 업로드를 만들지 않는다.
- 원본 포렌식 데이터를 외부 AI API(Claude Code 포함)로 보내지 않는다(7장).
- 수집 범위를 최소화한다(SMS 백업 기본 제외, APK 다운로드 기본 제외).
- 케이스 디렉터리 권한 700, 파일 600(읽기 전용 원본 ZIP은 400).
- 사용자 선택에 따라 원본 보관 또는 삭제. SSD와 VM 디스크 특성상 물리적 복구 불가능 삭제를 보증하지 않는다고 안내한다.
- 선택 기능: AndroidQF의 age 암호화(`key.txt`). 공개키만 수집 환경에 두고 개인키는 분석 시에만 사용한다.

외부 통신은 다음에 한정한다.

- 공식 엔진 다운로드와 버전 확인
- 공식 IOC 갱신
- HackNyang 자체 업데이트(향후)

설치와 갱신을 마친 뒤에는 네트워크 없이 검사가 완료되어야 한다(오프라인 동작을 Phase 2에서 확인).

---

# 16. 버전 및 업데이트 관리

| 구성 요소 | 업데이트 주체 | 현재 방식 |
|---|---|---|
| ADB | Google | Platform-Tools 수동 갱신 |
| AndroidQF | MVT 프로젝트 | 공식 Releases 수동 갱신 |
| MVT | MVT 프로젝트 | `uv tool upgrade mvt` 수동 |
| IOC | MVT 및 연구기관 | `mvt download-iocs` 수동 |
| 규칙, 파서, UI | HackNyang | Git |

원칙:

- 무조건 최신 버전을 쓰지 않는다. 검증된 버전(Validated Version)을 `docs/versions.md`와 `config/engines.yaml`에 기록한다.
- 엔진 버전과 파서 버전의 호환성을 기록한다. 실행 시 버전이 다르면 경고한다.
- 다운로드 파일의 SHA-256을 기록하고, 공식 체크섬이나 서명이 있으면 검증한다.
- 검사 도중 엔진을 교체하지 않는다.
- 자동 업데이트와 롤백 시스템은 Phase 5 이후 범위다.

---

# 17. 기술 스택

| 계층 | 기술 |
|---|---|
| OS | Ubuntu 22.04 LTS (VMware 게스트) |
| Python | 3.12 (uv 관리) |
| 패키지 관리 | uv (`pyproject.toml`, `uv.lock`) |
| Backend | FastAPI |
| Orchestration | Python subprocess (인자 리스트, timeout) |
| Validation | pydantic |
| Frontend | HTML / CSS / JavaScript (프레임워크 없이 시작) |
| Template | Jinja2 (autoescape) |
| Device | Google Platform-Tools adb |
| Acquisition | AndroidQF (공식 Linux 바이너리) |
| Analysis | MVT (uv tool) |
| Rules | YAML |
| Data | JSON, 필요 시 SQLite |
| Report | HTML (PDF는 선택) |
| Test | pytest |
| Security check | Bandit, pip-audit, Gitleaks (2차 문서) |
| VCS | Git, 비공개 원격 저장소 |

처음에는 CLI(`hacknyang scan`)로 전체 흐름을 완성하고, 그 다음에 웹 화면을 붙인다.

---

# 18. 라이선스 및 법적 고려사항

검토 대상:

- Android SDK Platform-Tools 이용 약관(재배포 조건 포함)
- AndroidQF, MVT의 MVT License 1.1: MPL 2.0을 변형한 라이선스로, "Consensual Use Restriction" 조항에 따라 데이터 소유자의 명시적 동의가 있는 경우에만 사용할 수 있고, 이를 포함한 Larger Work에도 적용된다. 일반 오픈소스 라이선스와 같다고 가정하지 않는다.
- IOC 데이터 사용 조건
- 외부 엔진 재배포 가능 여부(현재는 재배포하지 않고 공식 배포본을 사용자가 설치)
- 자체 코드 라이선스와 MVT License의 관계
- 상표와 로고 사용

동의 없는 타인 기기 감시나 분석 기능은 개발하지 않는다. 동의 화면과 동의 기록은 라이선스 준수의 일부다.

---

# 19. 대시보드 설계 방향

메뉴 후보: Dashboard, Device, Quick Scan, Full Scan, Apps, Permissions, IOC Analysis, Recommendations, Reports, Engines, Settings, About & Technology.

MVP 화면은 다음만 구현한다.

- 기기 연결 상태와 기본 정보
- 동의 화면
- 검사 진행 상태(현재 엔진 이름과 역할 표시)
- 결과 요약(상태별 개수)과 항목별 근거
- 실패·미지원·수동 확인 목록
- 사용 엔진과 버전
- 보고서 저장

진행 표시 예:

- ADB — Google 공식 Android 도구: 시스템 검사 중
- AndroidQF — MVT 프로젝트 수집 도구: 데이터 수집 중
- MVT — 모바일 침해 흔적 분석 도구: IOC 분석 중
- HackNyang — 자체 분석: 결과 통합 중

---

# 20. 종합 보고서 구성

1. 검사 개요(케이스 ID, 일시, 목적, 동의 기록)
2. 대상 기기(모델, OS, 보안 패치, 시리얼 마스킹)
3. 사용 엔진과 버전, IOC 출처와 갱신 일시
4. 수집 프로필(AndroidQF 플래그)
5. 검사 범위
6. 종합 결과
7. 시스템 설정, 앱, 권한, 네트워크 분석
8. 포렌식 분석과 IOC 결과(근거 아티팩트 위치)
9. 보안 개선 권장사항
10. 수동 확인 항목
11. 실패와 미지원 항목
12. 무결성 정보(원본 ZIP SHA-256, hashes.csv 검증 결과)
13. 탐지 한계
14. 참고 자료

보고서는 무감염을 보증하지 않는다고 명시한다.

---

# 21. 단계별 개발 로드맵

각 Phase는 산출물과 종료 기준이 있다. 보고와 멈춤은 "이번 실행의 범위"의 5단계 경계에서 한다(단계 1 = Phase 0~1, 단계 2 = Phase 2, 단계 3 = Phase 3~4).

## Phase 0 — 작업 환경 준비

- Ubuntu 22.04 VM, 6.3의 설치 완료
- 프로젝트 저장소 생성, `CLAUDE.md`, `.claude/settings.json`, `.gitignore` 배치
- 이 문서와 2차 v1.2 문서를 `docs/spec/`에 복사
- `scripts/security_check.sh` 골격(2차 문서 기준)

**산출물:** `docs/phase0/environment.md`(OS, 커널, VMware 버전, Python, uv, adb, AndroidQF, MVT 버전과 경로, 다운로드 SHA-256)

**종료 기준:** 모든 도구가 `--help`/`version`으로 응답하고, 원본 읽기 차단 규칙이 실제로 동작하는지 더미 파일로 확인(Read 도구 거부, 샌드박스 상태에서 `cat` 거부). 차단이 일부만 동작하면 그 사실을 기록하고, 실제 검사를 세션 밖에서 실행하는 운영 규칙으로 보완한다.

## Phase 1 — Technical Verification

실제 기기로 각 도구를 개별 실행한다. UI 개발 금지.

- USB Passthrough 연결과 `adb devices -l`
- 5.1의 읽기 명령 실행, 각 결과를 설정 화면과 대조
- ADB 단일 서버 규칙 확인(AndroidQF 전후 충돌 여부)
- AndroidQF 기본 수집 프로필 무인 실행, ZIP 생성, `hashes.csv` 확인
- `mvt download-iocs`, `mvt-android check-androidqf`로 ZIP 직접 분석
- MVT 출력 파일 목록과 JSON 구조 확인
- AndroidQF collector가 기기의 어느 경로에 올라가고 실행 후 남는지 확인(사용자가 조회 명령으로 확인)
- 7.6 절차로 실제 구조 기반 픽스처 준비(사용자 수행)
- 오프라인 상태에서 수집과 분석이 되는지 확인

**산출물:**

- `docs/phase1/commands.md` — 아래 형식 표
- `docs/phase1/output-structure.md` — AndroidQF ZIP 엔트리 목록, MVT 출력 파일과 필드 구조(값 없이 구조만)
- `docs/phase1/coverage.md` — 9장 항목별 VERIFIED/BLOCKED/N/A
- `docs/phase1/issues.md` — 오류와 해결 기록
- `tests/fixtures/` — 실제 구조를 본뜬 합성 픽스처

| 단계 | 실행 명령어 | 의미 | 수집 데이터 | 검증 방법 | 결과 상태 | 주의사항 |
|---|---|---|---|---|---|---|

**종료 기준:** 세 엔진이 실제 기기에서 각각 한 번 이상 성공했고, 실패 항목은 원인과 함께 기록됨.

## Phase 2 — Orchestration Engine

- `hacknyang scan` CLI: 기기 확인 → 동의 기록 → 케이스 생성 → ADB → kill-server → AndroidQF → 무결성 → MVT → 저장
- 타임아웃, 재시도 없음 원칙(실패는 기록), 부분 결과 처리
- 실행 명령 기록(마스킹)
- 비식별 `summary.json`
- `--dry-run --fixture <path>` 옵션: 기기 없이 합성 픽스처로 전체 흐름을 실행(에이전트 개발·테스트와 2차 보안 검사용)
- 13장 규칙에 대한 단위 테스트(명령어 삽입, 경로, 타임아웃, 엔진 실패)

**종료 기준:** 실제 기기에서 한 번의 명령으로 전체 흐름 완료(사용자가 세션 밖에서 실행, 비식별 요약으로 확인). 엔진 하나를 일부러 실패시켰을 때 "검사 실패"로 표시됨. 테스트 통과. dry-run 통과만으로는 이 Phase를 완료하지 않는다.

## Phase 3 — Security Analysis Engine

- 결과 표준화 스키마(`normalized.json`)
- 앱·권한·설정 분석 규칙(YAML)
- IOC 결과 해석, 테스트 IOC 분리
- 12장 상태 분류, 근거 연결, 한글 설명, 대응 안내
- 합성 픽스처 기반 테스트: 정상 접근성 앱, 정상 기기 관리자 앱, 빈 출력, 누락 필드, 비정상 패키지명, HTML이 들어간 앱 이름

**종료 기준:** 모든 결과 항목이 원본 근거 위치로 추적 가능. 정상 앱 픽스처가 악성으로 분류되지 않음.

## Phase 4 — Dashboard & Reporting

- 127.0.0.1 FastAPI 대시보드, 토큰, Host/Origin 검증
- 원클릭 검사, 진행 상태, 결과, 엔진 정보
- HTML 보고서(이스케이프, 마스킹)

**종료 기준:** 13.4, 13.5 테스트 통과. 실제 기기 검사 결과가 화면과 보고서에 일치하게 표시됨.

## Phase 5 — Version Management

- `config/engines.yaml` 검증 버전 관리, 실행 시 버전 확인과 경고
- 수동 갱신 절차 문서화, IOC 갱신 기록

## Phase 6 — Product Release (현재 범위 밖, 계획만)

- 최종 배포 형태 결정, 설치 프로그램, 홈페이지, 개인정보 처리방침, 라이선스 안내, 취약점 신고 체계, 다양한 기기 호환성 테스트

---

# 22. 초기 MVP 범위

- Ubuntu VM에서 Android 기기 USB 연결
- ADB 기반 시스템·위험 권한 검사
- AndroidQF 무인 수집
- MVT 기반 IOC 분석
- 한 번의 명령으로 순차 자동 실행
- 결과 JSON 저장과 한글 요약
- 실패·미지원·수동 확인 표시
- 사용 기술과 버전 표시
- 모든 데이터 로컬 처리
- 13장 보안 규칙과 테스트

**핵심 성공 기준:** 승인된 기기를 연결하고 하나의 명령으로 ADB, AndroidQF, MVT를 순서대로 실행한 뒤, 근거가 연결된 종합 결과를 확인할 수 있는가?

이것이 검증되기 전에는 복잡한 디자인, 클라우드 연동, 추가 엔진, AI 분석 기능을 넣지 않는다.

---

# 23. 개발 에이전트 준수사항

1. 제품 철학과 목표를 유지한다.
2. 검증된 전문 도구를 우선 활용하고 자체 개발 기술처럼 표현하지 않는다.
3. 구현 전에 공식 최신 문서와 설치 버전의 도움말을 확인한다.
4. 존재하지 않는 명령어, API, 옵션을 만들지 않는다.
5. 검증되지 않은 기능을 완료로 표현하지 않는다(0.4).
6. Android 버전과 제조사별 제약을 확인한다.
7. 자동 검사와 수동 확인을 구분한다.
8. 원본 수집 자료를 읽거나 외부로 보내지 않는다(7장).
9. 기기의 사용자 데이터·앱·보안 설정을 바꾸는 명령을 실행하지 않는다. 공식 AndroidQF collector의 일시적 실행은 허용한다.
10. sudo는 사용자에게 맡긴다.
11. 13장 보안 규칙을 지키고 테스트로 증명한다.
12. 탐지 범위를 과장하지 않는다.
13. 기능을 계속 추가하지 않는다.
14. 한 Phase를 안정적으로 완성한 뒤 다음으로 간다.
15. 각 단계에서 실행, 검증, 오류 해결, 문서화를 수행한다.
16. 외부 엔진의 라이선스와 개발 주체를 존중한다.
17. 사용자 안전과 데이터 보존을 분석 기능보다 우선한다.

---

# 24. 최초 작업 지시

이 문서와 `CLAUDE.md`를 읽은 뒤 다음을 수행하라. 아직 프로그램이나 대시보드를 만들지 않는다.

1. 현재 VM 환경을 조사하라: OS 버전, 커널, Python 버전, uv 유무, adb 경로와 버전, AndroidQF와 MVT 설치 여부, plugdev 그룹, udev 규칙, bubblewrap/socat 설치 여부. 읽기 전용 명령만 사용한다.
2. 6.3 설치 절차 중 아직 안 된 것을 목록으로 만들고, sudo가 필요한 명령은 사용자가 실행할 수 있게 정확한 명령과 확인 방법을 제시하라. 직접 실행하지 마라.
3. 설치가 끝나면 각 도구의 실제 `--help`/`-h` 출력과 이 문서 5장의 내용을 대조하라. 다르면 차이를 보고하고 이 문서 대신 실제 도움말을 따르라.
4. 프로젝트 저장소 골격(6.4), `CLAUDE.md`, `.claude/settings.json`, `.gitignore`를 만들고, `cases/`에 더미 파일을 사용자가 만들게 한 뒤 읽기 차단이 동작하는지 확인하라.
5. `docs/phase0/environment.md`를 작성하라.
6. Phase 1 실습 계획을 21장의 표 형식으로 작성하라. 각 명령에 목적, 예상 출력, 검증 방법, 기기 영향("없음" 또는 "AndroidQF collector 일시 실행"), 상태(DOC-CONFIRMED/UNVERIFIED)를 붙여라. 사용자 데이터·앱·보안 설정을 바꾸는 명령은 계획에 넣지 마라.
7. 여기서 멈추고 사용자에게 보고하라. 실제 기기 명령은 사용자가 계획을 승인한 뒤 실행한다.

---

# 25. 최종 프로젝트 비전

HackNyang은 모든 보안 기술을 직접 개발하지 않는다. 전문 기관이 만든 기술을 존중하고, 출처를 공개하며, 복잡한 과정을 누구나 쓸 수 있게 통합하고 자동화한다.

**검증된 기술을 통합한다.**
**복잡한 과정을 자동화한다.**
**모든 기술의 출처를 공개한다.**
**개인정보를 보호한다.**
**모든 검사 결과에 근거를 제공한다.**

---

# 부록 A. 2026-12-08 확인 출처

| 항목 | 출처 |
|---|---|
| ADB 명령 | https://developer.android.com/tools/adb |
| Platform-Tools 배포 | https://developer.android.com/tools/releases/platform-tools |
| AndroidQF 플래그, 내장 adb·collector, ZIP 출력, age 암호화 | https://github.com/mvt-project/androidqf (README, docs/acquisition-archives.md) |
| MVT Python 3.11+ | https://docs.mvt.re/en/latest/install/ , PyPI `mvt` 2026.11.30 `requires_python >=3.11` |
| MVT ADB 분석 제거, Android 분석 한계 | https://docs.mvt.re/en/latest/android/methodology/ |
| MVT `check-androidqf` 옵션과 ZIP 입력 | mvt 저장소 `src/mvt/android/cli.py`, `cmd_check_androidqf.py` |
| MVT IOC 유형(`app:id`), `--iocs`, `MVT_STIX2` | https://docs.mvt.re/en/latest/iocs/ |
| MVT License 1.1 | https://license.mvt.re/1.1/ |
| Claude Code 권한·샌드박스 | https://code.claude.com/docs/en/permissions , https://code.claude.com/docs/en/sandboxing |

이 문서의 명령은 아직 이 VM과 실제 기기에서 실행되지 않았다. Phase 0~1에서 VERIFIED로 바꿔 나간다. 문서와 실제 도움말이 다르면 실제 도움말을 따르고 차이를 `docs/phase1/issues.md`에 기록한다. 이런 차이 때문에 이 문서를 다시 개정하지 않는다.
