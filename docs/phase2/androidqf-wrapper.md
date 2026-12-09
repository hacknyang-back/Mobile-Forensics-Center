# AndroidQF 1.8.3 자동 응답 래퍼 검토 결과 (ISSUE-01 결정 이행)

## 결론

공식 배포본 1.8.3을 그대로 쓰면서 무인 실행 가능 → main 브랜치 빌드(b) 불필요.

## 근거 (소스 확인, 2026-12-09)

| 항목 | 내용 | 출처 |
|---|---|---|
| 질문 방식 | `promptui.Select` (화살표 선택) | androidqf v1.8.3 modules/backup.go, packages.go, intrusion_logs.go |
| 질문 순서 | Backup → Intrusion Logs(**AAPM 호환 기기에서만**) → Download → (Download≠none일 때만) Remove → "Press Enter to finish" | 위 + main.go `systemPause` |
| 선택지 | Backup: Only SMS / Everything / **No backup**; Download: All / Only non-system packages / **Do not download any**; IL: Yes / **No** | 각 모듈 상수 |
| 화면 형식 | 질문 `? <Label>: `, 확정 `✔ <item>` | promptui v0.9.0 select.go |
| 키 | 다음 = Ctrl-N(0x0E), 확정 = CR(0x0D) | promptui v0.9.0 keycodes.go |

IL 질문이 조건부라 고정 키 순서를 stdin으로 흘리는 방식은 기기에 따라 어긋남 → 라벨을 보고 답하는 방식 채택. `expect` 패키지 대신 Python 표준 `pty` 사용(새 의존성 없음).

## 구현: `src/hacknyang/androidqf.py`

- 가상 터미널에서 실행, 라벨별 정해진 답 입력, `✔ <기대값>`으로 확정 확인
- 모르는 질문(예: Remove), 다른 값 확정, 확정 없음(15초), 전체 시간 초과, exit≠0, 종료 안내 없음 → 즉시 중단·실패(재시도 없음)
- 출력 원문은 케이스의 `androidqf-console.log`(600)에만 기록, 반환값은 상태 문자열만
- 대상 인자는 01 문서 13.1 시리얼 정규식으로 검증, 인자 리스트·`shell=False`

## 검증

| 시험 | 결과 | 상태 |
|---|---|---|
| 가짜 엔진 6개 시나리오(정상, IL 포함, 예상 밖 Remove, 무응답, exit 1, 종료 안내 없음) + 대상 인자 삽입 6종 + 인자 형식 | 13 passed | VERIFIED (synthetic) |
| 실제 AndroidQF 1.8.3 + AVD (`-connect <avd-host>:15555`, case `avd-wrap-20261209-125737-186007`) | ok, exit 0, `completed`, 193.4초, 답: Backup=No backup, Download=Do not download any. IL 질문 없음(AVD는 AAPM 비호환으로 추정 — 소스상 비호환이면 질문 생략) | VERIFIED (AVD) |
| 실행 후 collector 잔존 (`/data/local/tmp`) | 0개 | VERIFIED (AVD) |
| IL 질문이 나오는 실제 기기 | 미시험 — 공기계(단계 5)에서 확인 | UNVERIFIED |

스냅샷: clean-stage2 상태에서 실행(복원은 하지 않음).
