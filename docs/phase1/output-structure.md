# Phase 1 — 출력 구조 (값 없이 구조만)

근거: (S) AndroidQF v1.8.3 소스(`acquisition/acquisition.go`, `main.go`), (R) 1.8.3 README, (A) AVD 실행의 사용자 비식별 요약, (M) 설치된 MVT 2026.11.30 소스.

## AndroidQF 1.8.3 산출물

| 항목 | 내용 | 근거 | 상태 |
|---|---|---|---|
| 형태 | **폴더**. `-output <path>`를 주면 그 경로가 곧 수집 폴더(UUID 하위 폴더 없음). `-output`이 없으면 `<UUID>/` 폴더. ZIP은 `key.txt`가 있을 때 암호화 스트리밍 모드에서만 생성 | S, A | VERIFIED (AVD) |
| 파일 권한 | AndroidQF가 `HashFiles` 중 모든 파일을 `0400`으로 바꿈 | S | DOC-CONFIRMED |
| 파일 수 | 18 (AVD, 사용자 해시 목록 기준) | A | VERIFIED (AVD) |
| 생성 순서 | 모듈 수집 → `HashFiles()` → `StoreInfo()`(acquisition.json) → `Complete()` | S | DOC-CONFIRMED |
| 내부 ZIP | `bugreport.zip` (bugreport 모듈, 내부에 `bugreport-<product>-….txt`, AVD에서 약 74MB) — **수집물 ZIP으로 오인 금지** | A | VERIFIED (AVD) |
| 파일 목록 (README 기준) | `getprop.txt`, `settings_*.txt`, `processes.txt`, `services.txt`, `logs/`, `logcat.txt`, `dumpsys.txt`, `packages.json`, `files.json`, `tmp/*`, `bugreport.zip`, `command.log`, `hashes.csv`, `acquisition.json` (선택: `backup.ab`, `apks/*`, `intrusion_logs/*`) | R, S | 파일별 존재는 UNVERIFIED — 공기계 요약에서 엔트리 목록으로 확정 |

### acquisition.json (1.8.3)

키: `uuid`, `androidqf_version`, `storage_path`, `started`, `completed`, `collector`, `tmp_dir`, `sdcard`, `cpu`, `streaming_mode` (S).
**모듈별 성공·실패 필드는 없다.** Kickoff 기술 사항 4의 "acquisition.json 모듈별 결과로 판정"은 1.8.3에서 불가 → 콘솔 로그(`command.log`/화면 출력)의 실패 줄과 생성된 파일 목록으로 판정한다.

### hashes.csv (1.8.3)

| 항목 | 내용 |
|---|---|
| 작성 | Go `encoding/csv` (구분자 `,`, 필요 시 큰따옴표 인용) |
| 헤더 | 없음 |
| 열 | `[파일 경로, sha256(소문자 hex)]` |
| 경로 | `filepath.Walk(StoragePath)`의 경로 그대로 = `-output`에 준 경로를 붙인 경로(절대 경로를 주면 절대 경로) |
| 포함 범위 | Walk 시점의 모든 파일. `hashes.csv` 자신도 포함(작성 중 해시라 불일치가 정상). `acquisition.json`은 이후 생성되므로 **미포함이 정상** |
| AVD 행 수 | 17 = 파일 18 − acquisition.json (A와 S가 일치) |

1차 파서는 상대 이름으로만 비교해 17행 모두 unparsed였음 → 접미사 일치로 수정(ISSUE-07).

## MVT 2026.11.30 `check-androidqf` 출력

| 항목 | 내용 | 근거 | 상태 |
|---|---|---|---|
| 입력 | 폴더 직접 입력 동작 (`mvt exit=0`) | A | VERIFIED (AVD) |
| 원본 불변 | MVT 실행 전후 18개 파일 SHA-256 동일 | A | VERIFIED (AVD) |
| IOC | 11494개 로드 | A | VERIFIED (AVD) |
| `alerts.json` | list of `{level, module, message, event_time, event, matched_indicator}`. level ∈ INFORMATIONAL/LOW/MEDIUM/HIGH/CRITICAL. IOC 일치는 CRITICAL + `matched_indicator` 채워짐 | M | DOC-CONFIRMED (AVD 실제 파일 키는 요약 스크립트로 확인 예정) |
| 모듈별 결과 JSON | 파일명·필드 구조는 사용자 `summarize_structure.py mvt` 출력으로 확정 | — | UNVERIFIED (요약 대기) |
