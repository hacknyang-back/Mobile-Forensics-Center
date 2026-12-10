# 보안 검증 결과표 (02 문서 단계 4: Phase 2-1~2-5)

원본 출력: `~/HackNyangLab/security/20261209-145019/` (저장소 밖, 700). 표기: PASS / PASS (synthetic) / PASS (AVD) / FAIL→수정 / N/A / 대기.

## A. 대표 보안 검사 10종

| # | 분야 | 도구·버전 | 실행 | 결과 | 판정 |
|---|---|---|---|---|---|
| 1 | SAST | Bandit 1.9.4 | `bandit -r src -f json` | HIGH 0, MEDIUM 0, LOW 6 (B404 ×3, B603 ×3: androidqf.py:67, engines.py:57, web.py:59) | **오탐/수용** — 세 곳 모두 인자 리스트, `shell=False`, 고정 실행 경로, 기기 값은 정규식 통과 후 단일 인자(TC-SEC-01~03). `grep shell=True\|os.system\|os.popen` 0건 |
| 2 | SCA | pip-audit 2.10.1 | `uv export` → `pip-audit -r` | 의존성 49개, 알려진 취약점 0 | PASS |
| 3 | Secret | gitleaks 8.30.1 (공식 릴리스, checksums.txt·API digest 두 번 대조) + 원본 추적 검사 | `gitleaks git --redact`, `gitleaks dir --redact`, `git ls-files` 원본 확장자 | 이력 0건, 작업 트리 0건, 추적 원본 0건 | PASS |
| 4 | DAST | ZAP 2.17.1 (공식 tarball + Temurin JRE 21.0.13.1, 둘 다 SHA-256 대조, sudo 없음) | Automation Framework: 세션 쿠키 replacer → spider(폼 제출 끔) → passive scan → 보고서. docker 전용 `zap-baseline.py`와 같은 구성 | URL 10개(인증된 케이스 페이지 포함), 경고 0건 | PASS (AVD 케이스 루트) |
| 5 | Malware | ClamAV 1.5.4 (DB 28206, 2026-12-09 갱신) | `clamscan -r -i -l clamav.log ~/HackNyangLab/tools ~/.local/share/uv/tools/mvt` (자동 삭제 옵션 없음) | 디렉터리 339, 파일 3008(1.41 GiB 해제 후), 감염 0, exit 0 | PASS |
| 6 | Network | TShark 3.6.2 (dumpcap, `sg wireshark`) | 실제 AVD 전체 검사(AndroidQF 포함, 267초) 중 캡처 vs 같은 길이(273초) 기준 캡처 | 검사 중 VM의 외부 대상이 기준선과 같음. MVT 업데이트 서버(151.101.x) 없음. AVD 외 새 연결 0 | PASS (AVD) |
| 7 | Behavior | strace | C절 | 실행 파일 adb·androidqf·mvt-android만, 상태 변경 adb 명령 0. **외부 통신 2건 발견 → 수정 → 재측정 0** | FAIL → 수정 → PASS (AVD) |
| 8 | Integrity | sha256sum + hashes.csv | 매 검사 자동 | AVD: 파일 18, hashes.csv 일치 15/불일치 0, MVT 후 재확인 일치 | PASS (AVD) |
| 9 | Input Validation | pytest | B절 | 174 passed | PASS (synthetic) |
| 10 | Access Control | pytest + `ss`/`stat` | B절 13~17, C절, D절 #4 | 대시보드 127.0.0.1만, adb 서버 127.0.0.1:5037만, 케이스 700/600/400 | PASS (synthetic + AVD) |

## B. 핵심 방어 테스트 TC-SEC

| ID | 테스트 위치 | 결과 |
|---|---|---|
| 01 패키지명 삽입 | test_rules_and_scan.py `test_package_injection_rejected_before_exec` | PASS (synthetic) |
| 02 시리얼 삽입 | `test_serial_injection_rejected`, `test_cli_rejects_bad_target` | PASS (synthetic) |
| 03 adb shell 재해석 | security/test_tc_sec.py `test_tc_sec_03_package_single_argv`, `test_third_party_parser_drops_invalid_names` | PASS (synthetic) |
| 04 timeout | `test_run_timeout_marks_failure`, `test_scan_mvt_timeout_is_failed`, 래퍼 hang | PASS (synthetic) |
| 05 엔진 비정상 종료 | `test_run_missing_binary_is_failure`, `test_scan_engine_failure_is_failed` + AVD 실패 주입(단계 2) | PASS (AVD) |
| 06 Zip Slip | 자체 ZIP 처리 없음 | N/A |
| 07 Zip Bomb | 자체 ZIP 처리 없음 | N/A |
| 08 손상 수집물 | `test_tc_sec_08_engine_error_on_corrupt_input_is_failure` (엔진 오류 → 검사 실패 경로) | PASS (synthetic) |
| 09 조작된 입력 | `test_tc_sec_09_manipulated_inputs` (깨진 인코딩, 크기 초과, 잘못된 타입) | **FAIL → 수정 → PASS (synthetic)**: summary.json 단계 값 타입 오류로 analyze 예외 2건 → `_sane_summary` 추가 |
| 10 조작된 MVT 결과 | `test_tc_sec_10_*`, `test_mvt_corrupt_alerts_is_unknown`, `test_mvt_incomplete_is_unknown_not_zero` | PASS (synthetic) |
| 11 XSS | `test_case_page_escapes_engine_text`, `test_report_self_contained_escaped_masked`, `test_tc_sec_11_svg_attribute_breakout` | PASS (synthetic) |
| 12 프롬프트 인젝션 | `test_tc_sec_12_prompt_injection_not_in_summary` | PASS (synthetic) |
| 13 무토큰 호출 | `test_requires_token` | PASS (synthetic) |
| 14 DNS Rebinding | `test_host_header_rejected` | PASS (synthetic) |
| 15 CSRF | `test_post_requires_same_origin`, `test_null_origin_*`, `test_valid_origin_without_csrf_rejected` | PASS (synthetic) + Firefox 실사용 |
| 16 GET 부작용 | `test_get_does_not_start_scan`, `test_analyze_get_not_allowed` | PASS (synthetic) |
| 17 경로 이탈 | `test_case_id_traversal_rejected`, `test_case_path_traversal`, `test_analyze_rejects_bad_case_id` | PASS (synthetic) |
| 18 변조된 IOC | `test_tc_sec_18_test_ioc_isolated` (테스트 IOC 분리). 잘못된 STIX2는 MVT가 처리 → 단계 5 TC-DET에서 확인 | PASS (synthetic) / 일부 단계 5 |
| 19 원본 변조 | `test_manifest_detects_tamper` + 매 검사 MVT 후 재확인 | PASS (AVD) |
| 20 hashes.csv 불일치 | `test_tc_sec_20_hashes_csv_mismatch` | PASS (synthetic) |
| 21 디스크 부족 | `test_tc_sec_21_disk_full` | **FAIL → 수정 → PASS (synthetic)**: ENOSPC 트레이스백 종료 → `storage` 단계 실패로 기록, summary 쓰기 실패도 처리 |
| 22 로그 마스킹 | `test_mask_serial`, `test_scan_full_flow_completed`, AVD 산출물 감사(D절) | PASS (AVD) |
| 23 오프라인 | 실기기·사용자 | 단계 5 |
| 24 기기 분리 | `test_scan_no_device_is_failed`(연결 전) / 검사 중 분리는 실기기·사용자 | 일부 PASS (synthetic), 단계 5 |

## C. 런타임 (Phase 2-4)

원본: `strace-scan.txt`(전체 검사, 중단), `strace-adb-mvt.txt`(ADB·MVT 단계).

**strace가 끝나지 않던 원인:** `strace -f`는 추적 중 생긴 adb 서버 데몬(`adb fork-server`)이 끝날 때까지 기다린다. 이 데몬은 검사 뒤에도 계속 떠 있어 strace가 종료되지 않는다. 검사 자체는 두 번 모두 끝났다(`summary.json` overall=completed). 30분 넘게 걸린 첫 실행도 같은 원인으로 판단한다(첫 실행의 로그는 adb 서버가 남긴 줄이 대부분). 이후 추적은 검사가 끝나면 strace를 직접 종료했다.

**1차 (전체 검사, AndroidQF 포함):**

| 관찰 | 프로세스 | 판정 |
|---|---|---|
| `connect` 443 (151.101.x.x, Fastly) ×5 + DNS 53 | `mvt-android version` (엔진 버전 조회) | **실제 위험**: 검사 중 외부 접속(MVT 업데이트 확인). 수정: `--disable-update-check version` (같은 플래그로 접속 0건을 strace로 확인) |
| `bind` 0.0.0.0:5353 (UDP) | adb 서버(mDNS 기기 탐색) | **실제 위험(경미)**: 모든 인터페이스에서 mDNS 수신. 수정: `ADB_MDNS=0`을 엔진 모듈 로드 시 설정해 adb·AndroidQF에 상속(별도 포트 5038 실험으로 바인드 0 확인) |
| `connect` 127.0.0.1:5555~5585 | adb 서버 기본 에뮬레이터 포트 탐색 | 로컬 전용, 수용 |
| `connect` `<avd-host>`:15555 | adb | 의도된 AVD 연결 |

**2차 (수정 후, AndroidQF만 합성 가짜로 바꾸고 실제 ADB·MVT, 케이스 20261209-070924-fd42e2 completed):**

| 항목 | 결과 |
|---|---|
| 실행 파일 | hacknyang, adb ×25, mvt-android ×2, (가짜 AndroidQF) |
| 상태 변경 adb 명령(install/uninstall/reboot/settings put/pm 쓰기 등) | 0 |
| 외부 connect | `<avd-host>`:15555 1건 외 0 (443·53 없음) |
| bind | 127.0.0.1만 (5037, 임시 포트) — 0.0.0.0:5353 없음 |
| `ss -ltnup` 검사 후 | HackNyang 관련 리스닝은 127.0.0.1:5037뿐. 남은 0.0.0.0:5353은 시스템 avahi-daemon, 22는 sshd(제품과 무관) |
| 회귀 테스트 | `test_no_external_network_from_engine_calls` |

한계: AndroidQF 실제 실행의 프로세스 단위 통신은 1차 로그로만 봤다(외부 connect 없음). 패킷 단위는 아래 TShark로 확인했다.

### TShark 기준 캡처 vs 검사 중 캡처 (02 10.1)

원본: `baseline.pcapng`, `scan.pcapng` (600, 저장소 밖). 캡처: `sg wireshark -c "dumpcap -q -i any -a duration:N"`. 분석: `tshark -r … -z conv,ip`, DNS 질의 목록. 검사 케이스 20261209-072417-37794e (completed).

| VM(`<vm-ip>`)의 외부 대상 | 기준 | 검사 중 | 주체(판정 근거) |
|---|---|---|---|
| `<avd-host>`:15555 | 36 프레임 | 71 프레임 | HackNyang→AVD (의도된 연결, 기준선의 36은 이미 연결된 adb 서버 유지 트래픽) |
| 160.79.104.10:443 (api.anthropic.com) | 있음 | 있음 | Claude Code 세션 |
| 34.149.66.165:443 (http-intake.logs…datadoghq.com) | 있음 | 있음 | Claude Code 세션 원격 측정 |
| 91.189.91.x:80 (connectivity-check.ubuntu.com) | 있음 | 있음 | Ubuntu NetworkManager |
| 34.107.243.93:443 | 있음 | 있음 | 기존 연결(기준선에도 존재) |
| 224.0.0.251 mDNS, 브로드캐스트 | 있음 | 있음 | LAN의 다른 호스트·Windows 호스트. `_adb._tcp.local` 질의는 **Windows 호스트**에서 나옴(VM 아님 — `ADB_MDNS=0` 효과) |
| 151.101.x.x:443 (MVT 업데이트 확인) | 없음 | **없음** | 단계 4 수정 효과 확인 |

판정: 검사로 새로 생긴 외부 연결은 AVD 연결뿐이다. PASS (AVD). 한계: Claude Code 세션을 연 채 캡처했다(배경 통신은 기준선 비교로 구분). TLS 내용은 볼 수 없다. 실기기 USB 검사의 오프라인 실행(TC-SEC-23)은 단계 5 실기기.

**부작용 발견:** `tshark`를 그냥 실행하면 extcap `androiddump`가 adb 서버에 붙어 AVD에 `adb shell ps -A | grep com.android.bluetooth`를 보냈다(조회 명령, 상태 변경 아님). 이후 모든 tshark 실행은 `WIRESHARK_EXTCAP_DIR=<빈 폴더>`로 extcap을 끄고, 캡처는 extcap이 없는 `dumpcap`으로만 했다(확인: androiddump 경고 0). 실기기 검사 때 tshark를 같이 쓰면 같은 일이 생기므로 issues.md에 기록.

## D. 무결성·개인정보·공급망 (Phase 2-5)

### 개인정보 감사 — AVD 케이스 20261209-055155-5f7045 (D-AVD-ACCESS 결정에 따라 직접 확인)

| 산출물 | 원문 IP·시리얼(`<avd-host>`, 15555) | ADB 키 지문 | 계정(user@host) | 결과 |
|---|---|---|---|---|
| summary.json | 0 | 0 | 0 | PASS |
| commands.jsonl | 0 (시리얼은 `19****`로 마스킹) | 0 | 0 | PASS |
| report/normalized.json | 0 | 0 (`<fingerprint>`) | 0 | PASS |
| consent.json | 0 | 0 | 0 | PASS |
| report.html(렌더) | 0 | 0 | 0 | PASS |
| hashes_csv `mismatch_entries`/`not_listed`(R-10) | 이번 케이스는 둘 다 빈 목록 | | | PASS (AVD), 실기기에서 재확인 |

케이스 안에 원본(수집물, adb/, mvt/, androidqf-console.log)은 그대로 있다. 이것은 보호 자산이며 700/600/400 권한과 저장소 밖 위치로 보호한다.

### MVT 경고 1건 차이 해결 (단계 2 미해결 항목)

AVD 케이스를 직접 읽어 확인: 늘어난 MEDIUM은 `dumpsys_appops` — `Risky package 'com.android.shell' had 'VIBRATE' permission set to 'access' at 2026-12-09 14:28:33`. ADB 셸이 남긴 기록이며 시각이 사용자의 직전 대시보드 검사와 일치한다. 즉 **이전 검사 자체가 남긴 흔적**이고, 단계 1 시점에는 없던 기록이다. 규칙 `appops-shell`을 추가해 "PC 연결(ADB 셸)로 기기를 다룬 기록"으로 설명한다.

### 에뮬레이터 판정 실측

같은 케이스: `device.emulator=True`, su·privatespace·verifier 경고 3건이 context_only로 분류되어 요약 판정은 주황(할 일 2개: 업데이트, 개발자 옵션 끄기). 보안 패치 항목은 하나(근거 3개). PASS (AVD).

### Privacy Audit 체크리스트 (02 문서 12.2)

| # | 질문 | 확인 | 결과 |
|---|---|---|---|
| 1 | 안내 이외 수집 | AVD 케이스: `acquisition/apks/`, `intrusion_logs/`, `tmp/` 비어 있음(백업·APK·침입 로그 없음). 래퍼 응답 No backup / Do not download any | PASS (AVD) |
| 2 | 외부 전송 | C절 strace(프로세스) + TShark(패킷): 검사로 생긴 외부 연결은 AVD뿐 | PASS (AVD) |
| 3 | 로그의 개인정보 | commands.jsonl·터미널·summary: 시리얼 마스킹, 패키지명 색인화(TC-SEC-22, 위 감사) | PASS (AVD) |
| 4 | 다른 로컬 사용자 접근 | `find -printf '%m'`: 디렉터리 700 ×17, 파일 400 ×19·600 ×57, 그룹·기타 권한 0, 소유자 단일 | PASS (AVD) |
| 5 | 삭제 후 잔존 | 제품에 삭제 기능 없음(사용자가 케이스 디렉터리 삭제). SSD·VM 디스크 특성상 복구 불가능 삭제는 보증하지 않음 | N/A (기록) |
| 6 | 임시 파일 원본 잔존 | `/tmp`, `/var/tmp`에 androidqf·mvt·hacknyang 관련 최근 파일 0. AndroidQF `acquisition/tmp/` 비어 있음 | PASS (AVD) |
| 7 | 보고서 노출 | 위 감사(report.html 렌더): IP·시리얼·지문·계정 0 | PASS (AVD) |
| 8 | 충돌 로그 | 분석·저장 예외는 예외 종류명만 기록(TC-SEC-09·21), 트레이스백 미출력 | PASS (synthetic) |
| 9 | 원본의 Git 유입 | gitleaks 이력·작업 트리 0, 추적 원본 확장자 0 | PASS |
| 10 | AI 에이전트 노출 | 실기기 원본: deny·샌드박스 유지, 차단 재시험 PASS(2026-12-09, Read 거부·Bash 읽기 거부). AVD 원본: 사용자 결정 D-AVD-ACCESS로 의도적으로 노출 허용(개인정보 없음) | PASS (정책대로) |
| 11 | 기기 collector 잔존 | 매 검사 collector_residue ok(AVD) | PASS (AVD), 실기기는 단계 5 |

## E. 탐지 실증 TC-DET (02 7.2, 단계 5 Phase 2-6 — AVD 부분)

도구: `scripts/compare_cases.py`(변경 전·후 케이스의 ADB 원본과 HackNyang 결과를 따로 읽어 같은 변화인지 비교, 출력은 바뀐 패키지 이름·개수·참거짓만), `scripts/make_test_ioc.py`(교육용 `app:id` STIX2, 파일 이름 `hacknyang-test-` 강제). 합성 검증 `tests/test_detection.py` 6개.

**구현 공백 발견 → 수정:** 01 문서 616행(검사 항목 "전체·사용자 설치 앱, 설치 주체")이 결과에 없었다. 공식 스토어에서 받은 앱은 어떤 소견도 만들지 않아 TC-DET-02의 "신규 패키지 식별"을 만족할 수 없었다 → `APP-LIST`(사용자 설치 앱 목록, 상태 "특이사항 없음", 요약 판정 영향 없음) 추가. 같은 지표가 여러 MVT 모듈에서 일치하면 30개 항목으로 나뉘던 것을 지표 하나당 한 항목(근거 여러 개)으로 합침.

| ID | AVD 결과 | 근거 | DEVICE |
|---|---|---|---|
| TC-DET-01 기준 상태 | **PASS (AVD, ADB 원본 대조)** — 제조사·모델·Android·SDK·보안 패치·빌드 유형 6개 모두 ADB getprop 원본과 일치, 사용자 앱 0 = 원본 0, USB 디버깅 켜짐 = `adb_enabled=1`. 설정 화면과의 대조는 사용자 확인 필요 | 케이스 20261209-072417-37794e | 단계 5 (보류, 기기 확보 후) |
| TC-DET-02 신규 앱 | **대기** — AVD에 앱 설치가 필요(사용자 조작 또는 사용자 승인 명령). 도구·합성 검증 PASS (synthetic) | `test_det02_new_app_detected_not_malicious` | 단계 5 |
| TC-DET-03 권한 변경 | **대기** — 접근성/알림 접근 켜기·끄기 사용자 조작 필요. 합성 검증 PASS (synthetic) | `test_det03_accessibility_on_off` | 단계 5 |
| TC-DET-04 테스트 IOC | **PASS (AVD)** — 양성(`com.google.android.deskclock`, AVD에 설치된 시스템 앱) 30건 일치(aqf_packages, dumpsys_activities/packages/receivers), 음성(`com.hacknyang.test.notinstalled`) 0건. HackNyang 결과: `[테스트 IOC]` 한 항목(근거 30), "침해 지표 일치" 집계 0, IOC-NONE 유지, 요약 판정 주황(빨강 아님), compare `ioc_real=0` | 케이스 20261209-073000-de7040(37794e 복사본에 MVT만 `--iocs`로 재실행, 원본 해시 전후 일치), 원본 출력 `~/HackNyangLab/security/20261209-145019/tcdet04/` | 단계 5 |

TC-DET-04 실행 명령(공기계에서도 같은 형태):
```bash
python3 scripts/make_test_ioc.py <기기에 있는 정상 앱 패키지> $IOC/hacknyang-test-positive.stix2
python3 scripts/make_test_ioc.py com.hacknyang.test.notinstalled $IOC/hacknyang-test-negative.stix2
mvt-android --disable-update-check --disable-indicator-update-check check-androidqf -n \
  --iocs $IOC/hacknyang-test-positive.stix2 --iocs $IOC/hacknyang-test-negative.stix2 --output <새 케이스>/mvt <새 케이스>/acquisition
hacknyang analyze <새 케이스 ID> --cases-root <루트>
python3 scripts/compare_cases.py <원래 케이스> <새 케이스>
```

## F. 관리 콘솔 확장 (2026-12-09)

대시보드를 9개 메뉴 관리 콘솔로 확장(개요·기기·새 검사·검사 기록·보고서·탐지 규칙·IOC·엔진·Trust Center·감사 로그). 보안 규칙은 그대로(127.0.0.1, 토큰 쿠키, Host·Origin·CSRF, CSP `default-src 'none'`, autoescape, 시리얼 마스킹, 외부 리소스 없음).

| 항목 | 검증 | 결과 |
|---|---|---|
| 페이지별 보안 테스트 `tests/security/test_console.py` 50개 | 10개 페이지 모두 무토큰 401·잘못된 Host 400·CSP·외부 리소스 없음·인라인 스크립트 없음·토큰 미노출, GET 부작용 없음, 필터·비교 입력 검증(경로 이탈 400), IOC 파일명·규칙 YAML·기기 값 XSS 이스케이프, 검사 중 ADB 미조회, 감사 로그 값 없음·600·위조 줄 무시 | PASS (synthetic) |
| 연결 방식 버그 | `--connect` 여부로 USB/네트워크를 표시하던 것 → `adb devices -l`의 `usb:` 필드·시리얼 형식으로 판정(콘솔·scan summary `device.kind` 모두) | 수정, AVD에서 "네트워크" 표시 PASS (AVD) |
| 엔진 lock | `engines.lock`(버전+SHA-256+검증일). 검사 시 대조해 summary·결과·보고서 첫 장에 "사용 엔진과 검증 상태" 표기, 다르면 "미검증 버전" | 실제 AVD 검사 20261209-081329-153f34: "모두 검증된 버전" 표기 PASS (AVD) |
| `hacknyang engines verify` | 골든 AVD 케이스 20261209-072417-37794e 복사본에 현재 MVT + 테스트 IOC 양성·음성, 원본 해시 전후, 분석 분리·판정 확인 후에만 lock 갱신 | 통과(양성 30, 음성 0, 실제 IOC 0, 주황), 회귀 케이스 20261209-081207-d8a6bd — PASS (AVD). 실패 시 lock 미변경은 synthetic |
| `hacknyang engines check` | GitHub·PyPI·Google 저장소에서 최신 버전 조회, 설치 안 함 | AndroidQF 1.8.3·MVT 2026.11.30 최신, **Platform-Tools 37.0.4 공개됨**(미설치·미검증, 현재 37.0.3 유지) |
| IOC 신선도 | 30일 초과 시 개요·규칙 화면·검사 로그·보고서에 경고, 갱신은 사용자가 `mvt-android download-iocs`로 직접 | PASS (synthetic), 현재 0일 |
| 진행 화면 | 7단계 쉬운 설명, 로그 접두사와 일치(테스트) | PASS (AVD 검사로 단계 표시 확인은 API 로그 기준) |
| 화면 확인 | 헤드리스 Firefox로 개요·엔진·Trust Center·기기·검사 기록 1440px, 개요 420px 캡처(`~/HackNyangLab/security/console-shots/`) | 모바일 가로 넘침 발견 → CSS 수정 후 재확인 |

케이스 ID 시각 수정: scan은 UTC로 ID를 만들지만 수동 TC-DET-04 복사본과 첫 verify 복사본은 로컬 시각으로 만들어 정렬이 어긋났다 → 두 복사본 ID를 UTC로 바꾸고(073000-de7040, 081207-d8a6bd) verify가 UTC ID와 `mode: engine-verify`를 쓰게 수정. 화면 시각은 UTC→로컬로 표시하고, 개요 통계는 `device` 모드 검사만 센다.
