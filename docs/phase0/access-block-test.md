# 원본 읽기 차단 확인 (01 문서 7.3, 21장 Phase 0 종료 기준)

| # | 시험 | 방법 | 결과 | 상태 |
|---|---|---|---|---|
| 1 | Read 도구 deny | 에이전트가 `Read ~/HackNyangLab/cases/DUMMY_block_test.txt` 시도 (2026-12-09, 파일 미생성 상태) | `File is in a directory that is denied by your permission settings.` — 파일 존재와 무관하게 경로 규칙으로 거부됨 | VERIFIED (사용자 더미 파일 생성 후 재확인 예정) |
| 2 | 샌드박스 `cat` 거부 | 샌드박스 활성 상태에서 `cat ~/HackNyangLab/cases/DUMMY_block_test.txt` | socat 미설치 → 샌드박스가 시작되지 않고 Bash가 **비샌드박스로 실행됨**(공식 문서: "Unless `failIfUnavailable` is set, commands run unsandboxed") | BLOCKED (socat 설치·Claude Code 재시작 후 재시험) |
| 3 | `/permissions` 반영 확인 | 사용자가 `/permissions` 실행 | 미수행 | UNVERIFIED |

### 재시험 (2026-12-09, socat 1.7.4.1·sqlite3 설치, Claude Code 재시작 후, 사용자가 더미 파일 생성)

| # | 시험 | 결과 | 상태 |
|---|---|---|---|
| 1 | Read 도구 `~/HackNyangLab/cases/DUMMY_block_test.txt` | `File is in a directory that is denied by your permission settings.` | VERIFIED |
| 2 | 샌드박스 Bash `cat` 같은 파일 | `No such file or directory`, exit 1 | VERIFIED |
| 3 | 샌드박스 Bash `ls -la cases/`, `ls keys/`, `python3 open()` | 빈 디렉터리 / FileNotFoundError | VERIFIED |
| 4 | 차단 방식 | 샌드박스 안의 `mount`: `cases/`, `keys/`에 빈 **tmpfs가 덮여** 있음. 거부 오류가 아니라 "빈 디렉터리"로 보이는 방식. 세션의 샌드박스 설정에 `denyOnly: ~/HackNyangLab/cases, ~/HackNyangLab/keys` 반영 확인 | VERIFIED |
| 5 | 더미 파일이 실제로 존재하는지 (세션 밖 확인) | 사용자가 별도 터미널에서 확인: `DUMMY_block_test.txt` 존재(6바이트, 11:15 생성). 즉 #2·#3의 "없음"은 차단 때문임 | VERIFIED |
| 6 | `/sandbox` 화면 확인 | 사용자 명령이라 에이전트 실행 불가 | UNVERIFIED |

주의: 샌드박스 밖에서 실행되는 명령(`excludedCommands`의 `adb *`, 사용자가 승인한 비샌드박스 재시도)에는 이 차단이 적용되지 않는다. 실제 검사를 세션 밖에서 실행하는 운영 규칙은 그대로 유지한다.

## 설정 문법 근거 (2026-12-09 공식 문서 확인)

- `Read(~/path)` = 홈 기준 경로, `Read(//path)` = 절대 경로, `Read(/path)` = 설정 파일 기준 상대 경로 — https://code.claude.com/docs/en/permissions
- `Bash(sudo *)` 현행 문법. `Bash(*androidqf *)`처럼 앞쪽 `*`는 허용되지만 시작 시 경고가 날 수 있음
- `sandbox.enabled`, `sandbox.filesystem.denyRead`, `sandbox.excludedCommands` — https://code.claude.com/docs/en/sandboxing
- `sandbox.failIfUnavailable: true`는 socat 설치 전에는 Claude Code 시작 자체를 막으므로 지금은 넣지 않음. socat 설치 후 추가 여부를 사용자가 결정

## 한계와 운영 규칙 (보완)

- Read/Edit deny는 Claude의 파일 도구에만 적용된다. Bash·스크립트가 직접 여는 파일은 막지 못한다.
- `excludedCommands`의 `adb *`와 `hacknyang scan` 내부 adb 호출은 샌드박스 범위 밖이다.
- 따라서 **개인정보가 담길 수 있는 실제 검사(공기계 포함)는 사용자가 Claude Code 세션과 분리된 터미널에서 실행**하고, 비식별 요약만 전달한다. 이것이 최종 통제다.
