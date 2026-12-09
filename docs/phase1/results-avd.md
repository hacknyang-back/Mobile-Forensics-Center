# Phase 1 결과 — AVD (VERIFIED (AVD)는 이 AVD와 실제 엔진으로 실행한 결과)

실행일: 2026-12-09. 스냅샷: 기록 없음(사용자 확인 필요). 출력 원문은 세션에 남기지 않고 종료 코드·줄 수·형식만 기록.

## AVD 이미지 (getprop 직접 확인)

| 항목 | 값 |
|---|---|
| 사용자 설명 | Pixel 10 Pro 프로필, Android 16 (API 36.1), Google APIs x86_64 |
| ro.product.manufacturer / model | Google / sdk_gphone64_x86_64 (기기 프로필명 "Pixel 10 Pro"는 getprop에 나타나지 않음) |
| ro.build.version.release / sdk / sdk_full | 16 / 36 / 36.1 |
| ro.build.version.security_patch | 2026-01-05 |
| ro.product.cpu.abi / abilist | x86_64 / **x86_64,arm64-v8a** (ARM 번역 계층 존재 → AndroidQF ARM collector 실행 가능성, 미확인) |
| ro.build.flavor / type / tags | sdk_gphone64_x86_64-userdebug / userdebug / dev-keys |
| ro.debuggable / ro.secure / ro.kernel.qemu | 1 / 1 / 1 |
| 이미지 종류 | flavor 문자열로는 Google APIs/Play 구분 불가. userdebug+dev-keys는 Google APIs 이미지와 부합(Play 이미지는 user 빌드). 사용자 진술과 일치 |

## 연결 경로 (방법 A)

| 항목 | 결과 | 상태 |
|---|---|---|
| Windows portproxy `<avd-host>:15555` → 127.0.0.1:5555, 방화벽 원격 `<vm-ip>`만 허용 | 사용자 적용 | 사용자 보고 |
| `adb connect <avd-host>:15555` | `connected`, `adb devices -l` 상태 `device` | VERIFIED (AVD) |
| Claude Code 샌드박스 안에서 연결 | `Network is unreachable` — 샌드박스가 사설 IP 접속 차단. adb를 샌드박스 밖에서 실행해야 함(복합 명령은 `excludedCommands` `adb *`에 매칭되지 않음) | 기록 |
| Windows adb 서버와 동시 사용 | 이번 조회에서 끊김·offline 없음 | VERIFIED (AVD), 장시간 미확인 |
| `adb kill-server` 후 | 5037 닫힘 확인. 서버 재시작 시 **네트워크 기기가 목록에서 사라짐 → `adb connect` 재실행 필요** | VERIFIED (AVD) |

## P1-02 ~ P1-15

| 단계 | 결과 | 상태 |
|---|---|---|
| P1-02 `adb devices -l` | device, product sdk_gphone64_x86_64 | VERIFIED (AVD) |
| P1-03~06 getprop | 위 표 | VERIFIED (AVD) — 설정 화면 대조는 사용자 확인 대기 |
| P1-07 `pm list packages -3 -i` | rc=0, 빈 출력. 교차 확인: `-3` 0개, `-s` 256개, 전체 256개, 사용자 1명(user 0) → 빈 출력은 "사용자 앱 없음"이 맞음 | VERIFIED (AVD) — 설치 주체 형식은 사용자 앱이 없어 미확인 |
| P1-08 `pm list packages -f` | rc=0, 256줄, 형식 `package:<apk경로>=<pkg>` | VERIFIED (AVD) |
| P1-09 접근성 | `null` (서비스 없음과 같은 의미로 보이나, 빈 문자열과 구분해 기록) | VERIFIED (AVD) |
| P1-10 알림 접근 | 2개, 모두 시스템 구성요소(`com.google.android.as/...AiAiNotificationListenerService`, `com.google.android.apps.nexuslauncher/...NotificationListener`), `:` 구분 | VERIFIED (AVD) |
| P1-11 `dumpsys device_policy` | rc=0, 233줄, 활성 관리자 표시 줄 0 | VERIFIED (AVD) — 관리자 있는 경우의 형식 미확인 |
| P1-12 `dumpsys package com.google.android.as` | 정규식 검증 통과 후 실행. rc=0, 642줄, `granted=true` 71개, versionName·installerPackageName·firstInstallTime 필드 존재 | VERIFIED (AVD) |
| P1-13 `ps -A` | rc=0, 428줄, 헤더 `USER PID PPID VSZ RSS WCHAN ADDR S NAME` | VERIFIED (AVD) |
| P1-14 `ls -la /data/local/tmp` (AQF 전) | `.`, `..`만 있음 | VERIFIED (AVD) |
| P1-15 kill-server | 위 연결 경로 표 | VERIFIED (AVD) |

## P1-16 ~ P1-19

사용자가 세션 밖 터미널에서 실행 → 비식별 요약(`scripts/summarize_structure.py`)으로 기록 예정.

## P1-16 ~ P1-19 1차 실행 (2026-12-09, 사용자 세션 밖 실행, 스냅샷 없음)

| 단계 | 결과 (사용자 비식별 보고) | 상태 |
|---|---|---|
| P1-16 AndroidQF 1.8.3 `-connect <avd-host>:15555` | "Acquisition completed". 실패는 pull 4건: `/data/system/uiderrors.txt`, `/proc/kmsg`, `/proc/last_kmsg`, `/sys/fs/pstore/console-ramoops` (권한·부재로 추정, 원인 미확인). `-connect`로 kill-server 후 네트워크 기기 인식됨 | VERIFIED (AVD) — 부분 실패 4건 |
| 산출물 형태 | `acquisition/` 아래에 ZIP 없음, 폴더 구조로 보임(안에 `bugreport.zip` 포함). 정확한 경로(UUID 하위 폴더 여부)는 재실행 시 확정 | UNVERIFIED → 재확인 중 |
| P1-17 / P1-18 1차 | **무효.** 에이전트가 준 `acquisition/*.zip` 패턴이 내부 `bugreport.zip`을 수집물로 오인 → MVT가 bugreport.zip을 분석(mvt exit=0, IOC 11494개, 모듈 8개 로드, 대상 파일 0). `sha256sum -c` "성공"도 bugreport.zip 기준이라 무의미 | 무효 (성공으로 기록하지 않음) |
| P1-19 collector 잔존 | `/data/local/tmp` 비어 있음 (실행 전도 비어 있었음) | VERIFIED (AVD) |

수정: 대상은 최상위 `acquisition.json`이 있는 폴더로 판정. `summarize_structure.py`는 `acquisition.json`이 없으면 `is_androidqf_acquisition:false`와 exit 1(합성 자체 점검 통과 — VERIFIED (synthetic)). 무결성은 폴더 전체 파일의 SHA-256 목록(`integrity/acquisition.sha256`)으로 기록.

## P1-16 ~ P1-19 2차 실행 (폴더 대상, 2026-12-09, 스냅샷 없음)

| 단계 | 결과 (사용자 비식별 보고) | 상태 |
|---|---|---|
| 산출물 형태 | `acquisition.json`이 `acquisition/` 바로 아래 — UUID 하위 폴더 없음. 1.8.3 소스(`-output` 경로 = 저장 경로)와 일치 | VERIFIED (AVD) |
| P1-17 무결성 | 폴더 18개 파일 SHA-256 목록 기록, MVT 전후 `sha256sum -c` 모두 OK | VERIFIED (AVD) |
| P1-17 hashes.csv | 1차 파서 unparsed 17 (파서 오류, ISSUE-07). 수정 파서로 재확인 대기 | UNVERIFIED |
| P1-18 MVT `check-androidqf -n` 폴더 입력 | exit 0, IOC 11494개, 모듈 8개, 경고 8건(LOW 2 / MEDIUM 5 / HIGH 1) | VERIFIED (AVD) |
| 경고 분류 | 모듈별 집계 대기 — mvt-alerts-avd.md | UNVERIFIED |
| P1-19 collector 잔존 | 없음 | VERIFIED (AVD) |

## 최종 요약 (A 결과 반영)

| 항목 | 결과 | 상태 |
|---|---|---|
| 수집물 판정 | `is_androidqf_acquisition=true`, 18개 파일 | VERIFIED (AVD) |
| hashes.csv 형식 | 17행, 헤더 없음, `[abs_path, sha256]`, unparsed 0 | VERIFIED (AVD) |
| hashes.csv 대조 | match 15, mismatch 1(소스 기준 command.log 사후 기록 — ISSUE-09), 자기 행 제외, 미포함은 acquisition.json뿐(정상) | VERIFIED (AVD) — mismatch 파일 이름은 재실행으로 확인 예정 |
| MVT 경고 | 8건, IOC 일치 0. 분류는 mvt-alerts-avd.md | VERIFIED (AVD) |
