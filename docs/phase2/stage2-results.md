# 단계 2 (01 Phase 2) — 오케스트레이션 결과

실행일 2026-12-09. AVD 스냅샷 `clean-stage2`에서 시작(복원은 하지 않음). AVD 이미지: docs/phase0/environment.md.

## 구현

| 파일 | 내용 |
|---|---|
| `src/hacknyang/scan.py` | `hacknyang scan`: 엔진 확인 → 동의 기록 → 케이스 생성 → ADB 읽기 조회 → `adb kill-server` → AndroidQF(무인 래퍼) → ADB 재시작·collector 잔존 확인 → 폴더 SHA-256 + hashes.csv 대조 → MVT → 원본 재확인 → 비식별 `summary.json`. 재시도 없음, 실패는 기록 |
| `src/hacknyang/engines.py` | 인자 리스트·`shell=False`·timeout 실행, 고정 경로, 읽기 전용 ADB allowlist(17개 조회 + 검증된 패키지의 `dumpsys package`), 시리얼·패키지 정규식, 버전 조회, MVT 호출·alerts 집계 |
| `src/hacknyang/case.py` | 케이스 ID(시각+무작위), 700/600/400 권한, `resolve()` 경로 검증, 수집물 판정(최상위 acquisition.json), 매니페스트·검증, hashes.csv 대조(ISSUE-09) |
| `src/hacknyang/androidqf.py` | AndroidQF 1.8.3 자동 응답 래퍼 (docs/phase2/androidqf-wrapper.md) |
| `tests/` | 62개 테스트, 가짜 엔진(`fake_adb.py`, `fake_androidqf.py`, `fake_mvt.py`), 합성 픽스처 `dryrun-synthetic/` |

옵션(자체 CLI): `--serial`, `--connect ip:port`(AVD), `--consent`(동의 질문 대신 명시 동의, consent.json에 방식 기록), `--dry-run --fixture`, `--cases-root`, `--androidqf-timeout`, `--mvt-timeout`, `--quiet`.

엔진 옵션 사용 근거(설치 버전 `--help`/소스로 확인):
- AndroidQF 1.8.3: `-serial`, `-connect`, `-output`만 사용
- MVT 2026.11.30: `--disable-update-check --disable-indicator-update-check check-androidqf -n --output <dir> <폴더>` (`--virustotal` 미사용). 검사 중 외부 통신 여부의 실측은 단계 4(02 10.1)
- MVT는 경고가 없으면 `alerts.json`을 쓰지 않음(common/command.py `_store_alerts`) → `info.json`이 있을 때만 "경고 0건", 그 외 파일 없음·손상은 "판정 불가 = 실패"

## 검증

| 항목 | 방법 | 결과 | 상태 |
|---|---|---|---|
| 한 번의 명령으로 전체 흐름 | `hacknyang scan --connect <avd-host>:15555 --consent` (case 20261209-040741-77f36d, 20261209-041432-927d72) | 두 번 모두 `completed`, exit 0. ADB 17/17, AndroidQF 무인 완료, collector 잔존 ok, 무결성 ok(파일 18, hashes.csv 일치 15/불일치 0), MVT ok, MVT 후 원본 일치 | VERIFIED (AVD) |
| 엔진 하나 실패 시 "검사 실패" | `HACKNYANG_ANDROIDQF=/nonexistent/...` (case 20261209-041420-ef9b56) | `engines: failed`, `androidqf: failed`, 결과 `failed`, exit 2, 이후 단계 미실행 | VERIFIED (AVD) |
| MVT 경고 집계 | 2차 실행 터미널 | 9건 (MEDIUM 6, HIGH 1, LOW 2), IOC 일치 0 | VERIFIED (AVD) — 단계 1(8건, MEDIUM 5)과 **1건 차이, 원인 미확인** |
| hashes.csv command.log 예외(ISSUE-09) | 실제 수집물에서 불일치 0 (제외 대상은 hashes.csv·command.log뿐) | 단계 1 불일치 1건 = command.log 판단을 실제 자료로 뒷받침 | VERIFIED (AVD) |
| dry-run | 합성 픽스처 + 실제 MVT | `completed`, 경고 0 | VERIFIED (synthetic) |
| 13장 규칙 단위 테스트 | pytest 62개: shell=True 금지 검사, 인자 리스트 강제, timeout, 실행 파일 없음, 패키지명·시리얼 삽입(TC-SEC-01/02/03), allowlist, 상태 변경 명령 부재, 마스킹(TC-SEC-22), 경로 이탈(TC-SEC-17), 원본 변조(TC-SEC-19), MVT 결과 손상·미완료(TC-SEC-10), 엔진 실패·timeout(TC-SEC-04/05), 순서(ADB → kill-server → AndroidQF), 기기 0/2대, ADB 부분 실패 → partial, 비식별 출력 | 62 passed | VERIFIED (synthetic) |
| 오프라인 검사 | AVD는 네트워크 ADB라 불가 | — | → 단계 5 (DEVICE) |

## 발견하고 고친 것

- 명령 기록(`commands.jsonl`)에 `dumpsys package` 인자로 패키지명이 그대로 남음(테스트로 발견) → 색인 번호 `<pkg:NNNN>`로 기록, 원문은 케이스 내부 `adb/packages/index.tsv`에만
- stderr를 앞 300자만 남겨 Traceback 원인 줄이 잘림 → 끝 300자 기록
- `alerts.json` 부재를 실패로 오판 → 위 MVT 판정 규칙으로 수정

## 개발 환경 제약 (제품 문제 아님)

- Claude Code 샌드박스 안에서는 MVT가 `~/.config/mvt/config.yaml`을 쓸 수 없어 실패, AVD(사설 IP) 접속 불가, `cases/`는 빈 tmpfs로 덮임 → 실제 엔진 실행은 샌드박스 밖에서만 가능
- uv 캐시·PyPI 접근도 샌드박스에서 막힘 → `uv sync`만 샌드박스 밖에서 실행

## 남은 것

- 경고 1건 차이의 규칙 확인(사용자 `summarize_structure.py mvt`의 `rule=` 집계)
- IL 질문이 나오는 기기에서 래퍼 동작, 오프라인 검사, USB(`--serial`) 경로 → 단계 5 (DEVICE)

## 경고 1건 차이 판정 (2026-12-09)

- 사용자 회신에 `rule=` 집계 출력이 포함되지 않음(자리표시 문구만 수신) → **판정 보류, 원인 미확인**
- 확정에 필요한 자료: case 20261209-041432-927d72의 `summarize_structure.py mvt` `alerts_tally` (module|level|ioc|rule). 단계 1 집계와 module·rule 단위로 비교한다


## MVT MEDIUM 1건 차이 판정 (단계 4에서 확정, 2026-12-09)

AVD 케이스를 직접 읽어(D-AVD-ACCESS) rule 기준으로 판정: 늘어난 MEDIUM은 `dumpsys_appops` — `Risky package 'com.android.shell' had 'VIBRATE' permission set to 'access' at <검사 시각>`. ADB 셸 활동이 남긴 시각 의존 경고로, 단계 1 이후의 검사 자체가 만든 기록이다. 침해 지표 일치 아님. 규칙 `appops-shell`(rules/analysis.yaml)로 설명을 붙였다. VERIFIED (AVD).
