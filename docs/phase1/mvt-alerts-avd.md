# MVT 경고 분류 — AVD (값 없이 module·level·IOC 일치 여부만)

check-androidqf 모듈 8개 = `AQFFiles`, `AQFGetProp`, `AQFLogTimestamps`, `AQFPackages`, `AQFProcesses`, `AQFSettings`, `Mounts`, `RootBinaries` (사용자 보고 "모듈 8개"와 개수 일치). 또한 `check-androidqf`는 폴더 안에 `bugreport.zip`이 있으면 bugreport 하위 검사(`run_bugreport_cmd`)도 실행하므로 `DumpsysADBState` 등 bugreport 모듈 경고가 섞일 수 있다(cmd_check_androidqf.py 245행). (주의: 실제 alerts.json의 `module` 값은 snake_case — `aqf_get_prop`, `root_binaries` 등. 아래 규칙표의 클래스명과 같은 모듈이다.)

사용자 보고: 경고 8건 = LOW 2, MEDIUM 5, HIGH 1. CRITICAL 0으로 보고됨 → IOC 일치 없음으로 추정(모듈별 집계로 확정 필요).
**모듈 이름이 아직 없어 분류는 미확정.** 아래 규칙표는 설치된 MVT 2026.11.30 소스에서 각 (module, level)이 나오는 조건을 뽑은 것이다. 집계(`summarize_structure.py mvt`의 `alerts_tally`)를 받아 마지막 열을 채운다.

| 모듈(소스) | level | 발생 조건 (MVT 소스) | AVD 특성으로 설명되는가 |
|---|---|---|---|
| `RootBinaries` | HIGH | 기기에서 알려진 root 바이너리(`su` 등) 발견 | 예 — userdebug 에뮬레이터 이미지는 `su`를 포함 |
| `Mounts` | HIGH | `/system` 또는 시스템 파티션이 rw 마운트 | 예 가능 — 에뮬레이터·userdebug |
| `Mounts` | MEDIUM | 시스템 파티션에 의심 마운트 옵션(`rw`, `remount`, `noatime` 등) | 예 가능 — 에뮬레이터 |
| `AQFGetProp` | MEDIUM | `ro.build.version.security_patch`가 오래됨(`warn_android_patch_level`) | 예 — AVD 패치 2026-01-05, 검사일 2026-12-09 |
| `AQFSettings` | MEDIUM | 위험 설정값(패키지 검증·ADB 설치 검증 해제, 접근성 활성 등 `ANDROID_DANGEROUS_SETTINGS`) | 부분 — 에뮬레이터 기본값일 수 있음, 키별 확인 필요 |
| `AQFPackages` | MEDIUM | root 관리 패키지 설치 / 브라우저·installer 없음(비시스템) 설치 / 보안·시스템 업데이트 패키지 비활성 | 사용자 앱 0개라 앞 두 조건은 아님. 비활성 패키지 조건이면 에뮬레이터 구성 |
| dumpsys_accessibility | LOW/MEDIUM | 접근성 서비스 활성 | AVD 접근성 `null` → 해당 없을 것 |
| bugreport `dumpsys_adb_state` | LOW | ADB 신뢰 키 존재 등 | 예 — ADB 연결 자체가 원인 |
| 각 모듈 IOC 일치 | CRITICAL | `matched_indicator` 존재 | AVD 특성 아님 → 발견 시 별도 조사 |

판정 원칙(01 12장): 위 경고는 "보안 설정 개선 권장/확인 필요" 성격이며 침해 판정이 아니다. AVD 특성으로 설명되는 것은 실기기 결과와 분리하고, 실기기에서 같은 경고가 나오면 별도로 본다.

## 확정 집계 (AVD, 2026-12-09, 사용자 비식별 요약) — IOC 일치 0건

`aqf_*`는 AndroidQF 폴더의 파일을, `dumpsys_*`·`settings`는 `bugreport.zip` 하위 검사를 읽는다. 그래서 **같은 사실이 두 출처에서 두 번** 나온다(getprop 2건, settings 2건). 경고 8건 = 서로 다른 소견 6개.

| module | level | ioc | 건수 | 소스 규칙 (해당 level을 내는 경로) | 규칙 확정 | 분류 |
|---|---|---|---|---|---|---|
| root_binaries | HIGH | False | 1 | 알려진 root 바이너리 발견 (HIGH 경로는 이것뿐) | 확정 | **AVD 특성** — userdebug 이미지의 `su` |
| aqf_get_prop | MEDIUM | False | 1 | `ro.build.version.security_patch`가 오래됨 (GetProp의 MEDIUM 경로는 이것뿐) | 확정 | **AVD 특성** — 이미지 패치 2026-01-05 |
| dumpsys_get_prop | MEDIUM | False | 1 | 위와 동일 규칙, bugreport 출처 | 확정 | **AVD 특성** (위와 같은 소견) |
| aqf_settings | MEDIUM | False | 1 | `ANDROID_DANGEROUS_SETTINGS` 키가 안전값이 아님 (Settings의 MEDIUM 경로는 이것뿐) | 규칙 확정, **키 미확정** | **AVD 특성 추정** — Google APIs 이미지(Play Protect 없음)·개발용 기본값. 키는 rule 템플릿으로 확정 필요 |
| settings | MEDIUM | False | 1 | 위와 동일 규칙, bugreport 출처 | 규칙 확정, 키 미확정 | 위와 같음 |
| dumpsys_adb_state | LOW | False | 1 | 신뢰된 ADB 호스트 키 관련(무효 키 / 수집물에 호스트 키 없음 / **수집 호스트와 다른 키**). LOW 경로는 모두 ADB 키 | 범주 확정, 세부 미확정 | **ADB 특성** — Windows Android Studio adb와 Ubuntu adb 두 호스트가 같은 AVD에 연결됨(다른 키) 가능성이 가장 큼 |
| dumpsys_accessibility | LOW | False | 1 | (a) 설치됐지만 꺼진 접근성 서비스, 또는 (b) 덤프가 서비스 수만 말하고 이름을 안 밝힘 | 미확정 (2개 중 하나) | **그 외 — 일반 기기 구성**. AVD 접근성 `enabled` 값은 `null`(P1-09)이므로 켜진 서비스는 아님. 실기기에서도 나올 수 있음 |
| aqf_packages | MEDIUM | False | 1 | (a) root 관리 앱 설치 (b) 브라우저 설치 (c) installer 없는 비시스템 앱 (d) 보안·OTA 업데이트 패키지 비활성 | **미확정 (4개 후보)** | **그 외 — 미확정**. `pm list packages -3` 0개라 (b)(c)는 가능성 낮음. (d)면 AVD 구성 특성 |

### 요약

| 분류 | 건수 | 소견 |
|---|---|---|
| AVD 특성 (userdebug·su·오래된 패치·개발 기본 설정) | 5 | root 바이너리 1, 오래된 패치 2(중복), 위험 설정 2(중복, 키 미확정) |
| ADB 특성 | 1 | 신뢰 ADB 키 |
| 그 외 | 2 | 접근성(일반 구성, 위험 낮음), 패키지(규칙 미확정) |
| IOC 일치 | 0 | — |

판정: 이 AVD 경고들은 침해 지표가 아니며 01 12장 기준 "보안 설정 개선 권장/확인 필요" 성격. **실기기(단계 5)에서 같은 모듈이 경고하면 AVD 특성으로 넘기지 말고 다시 본다.**
미확정 3건(aqf_settings 키, aqf_packages 규칙, dumpsys_accessibility 세부)은 개선된 `summarize_structure.py mvt`의 `rule=` 템플릿으로 확정할 수 있다(값 미노출, VERIFIED (synthetic)). 단계 2 시작 시 같은 케이스로 한 번 실행하면 된다.
