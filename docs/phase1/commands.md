# Phase 1 실습 계획 — 엔진별 개별 실행 (01 문서 21장 표 형식)

- 대상: AVD(네트워크 ADB, `$S=<avd-host>:15555`)와 실제 Galaxy 공기계(USB, `$S`=시리얼). 결과는 기기별로 분리 기록.
- `ADB=~/HackNyangLab/tools/platform-tools/adb`, `AQF=~/HackNyangLab/tools/androidqf`, `CASE=~/HackNyangLab/cases/<case-id>` (case-id = 시각+무작위, 시리얼 미포함)
- 모든 명령은 조회 전용. 사용자 데이터·앱·보안 설정을 바꾸는 명령은 계획에 없음. 기기 영향은 "없음" 또는 "AndroidQF collector 일시 실행".
- 공기계 실행과 `cases/` 산출물 확인은 사용자가 세션 밖 터미널에서 하고 비식별 요약만 전달. AVD는 사용자 승인 후 에이전트가 실행 가능.

| 단계 | 실행 명령어 | 의미 | 수집 데이터 | 검증 방법 | 기기 영향 | 결과 상태 | 주의사항 |
|---|---|---|---|---|---|---|---|
| P1-01 | `lsusb` | USB Passthrough 확인(공기계만) | USB 장치 ID | Samsung(04e8) 장치 표시 | 없음 | DOC-CONFIRMED | AVD 해당 없음 |
| P1-02 | `$ADB devices -l` | 연결·승인 상태 | 시리얼, 모델 | 상태 `device` | 없음 | DOC-CONFIRMED | unauthorized면 기기 화면 승인 |
| P1-03 | `$ADB -s $S shell getprop ro.product.model` | 모델 | 모델명 | 설정 > 휴대전화 정보와 대조 | 없음 | DOC-CONFIRMED | |
| P1-04 | `$ADB -s $S shell getprop ro.build.version.release` | OS 버전 | 버전 | 설정 화면 대조 | 없음 | DOC-CONFIRMED | |
| P1-05 | `$ADB -s $S shell getprop ro.build.version.security_patch` | 보안 패치 | 날짜 | 설정 화면 대조 | 없음 | DOC-CONFIRMED | |
| P1-06 | `$ADB -s $S shell getprop ro.build.version.sdk` / `ro.product.cpu.abi` | API·CPU 아키텍처 | 숫자, ABI | AVD 이미지 기록(environment.md) | 없음 | DOC-CONFIRMED | AQF collector 호환성 판단 근거 |
| P1-07 | `$ADB -s $S shell pm list packages -3 -i` | 사용자 설치 앱과 설치 주체 | 패키지명, installer | 설정 > 애플리케이션 목록 대조 | 없음 | DOC-CONFIRMED | 출력 원문은 세션에 넣지 않음(개수만) |
| P1-08 | `$ADB -s $S shell pm list packages -f` | APK 경로 | 경로 | 줄 수, 형식 | 없음 | DOC-CONFIRMED | |
| P1-09 | `$ADB -s $S shell settings get secure enabled_accessibility_services` | 접근성 서비스 | 서비스 목록/null | 설정 > 접근성 대조 | 없음 | DOC-CONFIRMED | `null`과 빈 값 구분 기록 |
| P1-10 | `$ADB -s $S shell settings get secure enabled_notification_listeners` | 알림 접근 | 목록 | 설정 > 알림 접근 대조 | 없음 | DOC-CONFIRMED | `settings get`만 사용(put 금지) |
| P1-11 | `$ADB -s $S shell dumpsys device_policy` | 기기 관리자 | 정책 덤프 | 설정 > 기기 관리자 앱 대조 | 없음 | DOC-CONFIRMED | 출력 큼 |
| P1-12 | `$ADB -s $S shell dumpsys package <검증된 패키지명>` | 앱 권한 상세 | 권한 grant 상태 | 앱 정보 > 권한 대조 | 없음 | DOC-CONFIRMED | 패키지명 정규식 검증 후 사용 |
| P1-13 | `$ADB -s $S shell ps -A` | 프로세스 | 프로세스 목록 | 줄 수 | 없음 | DOC-CONFIRMED | |
| P1-14 | `$ADB -s $S shell ls -la /data/local/tmp` | AQF 실행 **전** 임시 디렉터리 기준 상태 | 파일 목록 | P1-19와 비교 | 없음 | UNVERIFIED | collector 경로 확인용 |
| P1-15 | `$ADB kill-server` (+ AVD는 `$ADB connect $S`) | ADB 단일 서버 규칙 | — | 5037 포트 닫힘(`ss -ltn`) | 없음 | VERIFIED (기기 없이 동작 확인) | 네트워크 기기 재연결 필요 여부 확인 |
| P1-16 | `cd $CASE && $AQF -serial $S -output $CASE/acquisition` (AVD는 `-connect $S` 비교) | AndroidQF 수집 (1.8.3, 대화형) | getprop, settings, processes, services, dumpsys, packages, logs, files, tmp, bugreport 등 | 종료 코드, 출력물 생성, 모듈별 결과 | **AndroidQF collector 일시 실행** | UNVERIFIED (ISSUE-01/02) | 질문에 답: Backup=No backup, Download=Do not download, Intrusion Logs=No. 실행 중 `adb` 충돌 메시지 기록. 작업 디렉터리에 `key.txt` 없음 확인 |
| P1-17 | `ls $CASE/acquisition` → ZIP이면 `sha256sum`, `chmod 400`; 엔트리 목록 `unzip -Z1` | 출력 형태·무결성 | 엔트리 이름(구조만) | `acquisition.json`, `command.log`, `hashes.csv` 존재 | 없음 | UNVERIFIED | 엔트리 이름만 전달, 내용 전달 금지. AVD는 `acquisition.json` 모듈별 결과로 전체/부분 실패 판정 |
| P1-18 | `mvt-android check-androidqf -n --output $CASE/mvt $CASE/acquisition/<UUID>.zip` | MVT 분석(ZIP 직접 입력) | MVT JSON 결과 | 종료 코드, 출력 파일 목록, detected 수 | 없음 | DOC-CONFIRMED (`--help`) | `--virustotal` 금지. 출력 파일명·필드 구조만 전달 |
| P1-19 | `$ADB -s $S shell ls -la /data/local/tmp` | AQF 실행 **후** collector 잔존 여부 | 파일 목록 | P1-14와 차이 | 없음 | UNVERIFIED | 남아 있어도 에이전트가 삭제하지 않음(기록만) |
| P1-20 | P1-16~18을 VM 네트워크 차단 상태에서 재실행(공기계만) | 오프라인 동작 | — | 수집·분석 완료 여부, MVT 갱신 경고 | 동일 | UNVERIFIED | AVD는 네트워크 ADB라 불가 |
| P1-21 | 7.6 절차로 공기계 수집본 정리 → `tests/fixtures/real-structure/` | 실제 구조 기반 픽스처 | 비식별 파일 | README 표기 | 없음 | — | 사용자 수행 |

## 기기별 실행 순서

1. **AVD 먼저:** avd-connection-plan.md 방법 A → P1-02~P1-19. AndroidQF collector가 x86_64 AVD에서 실패해도 우회 기능을 만들지 않고 `acquisition.json` 모듈별 결과로 판정. 쓸 만한 출력이 없으면 공기계 자료로 대체.
2. **공기계:** P1-01~P1-20을 사용자가 세션 밖 터미널에서 실행, 비식별 요약(명령별 종료 코드, 줄 수, 파일·필드 이름, 설정 화면 일치 여부)만 전달.
3. P1-21 픽스처 준비(사용자).

## 실행 상태 (2026-12-09)

| 단계 | AVD | DEVICE |
|---|---|---|
| P1-01 lsusb | N/A | → 단계 5 |
| P1-02 ~ P1-15 | VERIFIED (AVD) — results-avd.md | → 단계 5 |
| P1-16 AndroidQF | VERIFIED (AVD) — `-connect` 필요(kill-server 후 네트워크 기기 소실), 대화형, 산출물은 폴더, pull 실패 4건 | → 단계 5 |
| P1-17 무결성 | VERIFIED (AVD) — 폴더 SHA-256 목록. hashes.csv 대조는 수정 파서로 재확인 대기 | → 단계 5 |
| P1-18 MVT | VERIFIED (AVD) — 폴더 입력, exit 0 | → 단계 5 |
| P1-19 collector 잔존 | VERIFIED (AVD) — 없음 | → 단계 5 |
| P1-20 오프라인 | N/A (AVD 불가) | → 단계 5 |
| P1-21 실제 구조 픽스처 | — | → 단계 5 (사용자) |

계획 대비 변경: P1-16은 `-serial` 대신 `-connect`(AVD), P1-17은 ZIP 대신 폴더(ISSUE-06), 산출물 판정은 최상위 `acquisition.json` 기준.
DEVICE용 명령: `-connect` 대신 `-serial <시리얼>`(USB), 나머지는 AVD 2차 실행 명령과 동일.
