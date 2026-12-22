# Windows 이식 상태

저장소 하나에서 Linux와 Windows를 함께 개발합니다. 분석·판정·탐지 규칙·화면·보고서는 공통이고, OS마다 다른 일은 `src/hacknyang/osplat.py`에 모았습니다. 이식 전 조사는 [실행 가능성 검토 v0.1](MFC_Windows_Engine_Feasibility_v0.1.md)입니다.

> Windows판은 **실제 기기로 전체 검사를 돌려 보지 않았습니다.** 가짜 엔진을 쓰는 자동 시험(synthetic)까지만 확인했습니다.

## OS별로 다른 것

| 항목 | Linux (이식 전과 같음) | Windows |
|---|---|---|
| 작업 폴더 | `~/HackNyangLab/` | `%LOCALAPPDATA%\HackNyang\MFC\` (`cases`, `tools`) |
| 엔진 | `tools/platform-tools/adb`, `tools/androidqf` | `tools\platform-tools\adb.exe`, `tools\androidqf.exe` |
| 지표(IOC) | `~/.local/share/mvt/indicators` | MVT 기본값 `%LOCALAPPDATA%\mvt\mvt\indicators` 또는 `MVT_DATA_FOLDER` |
| 케이스 접근 권한 | 700/600 | Python `mkdir(0o700)`이 만드는 ACL(소유자·SYSTEM·관리자). **Python 3.12.4 이상 필수** |
| 수집물 잠금 | 0400 | 읽기 전용 속성. 소유자가 풀 수 있으므로 변조 탐지는 SHA-256 재대조가 맡음 |
| AndroidQF | 1.8.3(pty 응답) 또는 1.8.4 이상(무인 플래그) | **1.8.4 이상만** |
| adb 서버 포트 | 기본 5037 | MFC 전용 15037. `HACKNYANG_ADB_PORT`로 변경 |
| 검증 lock | `engines.lock` | `engines.windows.lock` (비어 있음 → 모두 "미검증 버전") |
| `hacknyang trust verify` | 지원 | 미지원(strace·TShark 등 Linux 도구 기반) |

## AndroidQF 1.8.4 이상

- `-non-interactive`와 답 플래그 6개(`-backup none -download none -intrusion-logs no -hash-files no -browser-history no -magisk-modules no`)로 실행합니다. 하나라도 빠지면 AndroidQF가 거부합니다(v1.8.4-rc.1 `modules/options.go`).
- 결과가 zip 하나라서 원본을 `acquisition-archive/`에 두고(SHA-256은 `integrity/archive.sha256`), `acquisition/`에 풀어 기존 단계에 넘깁니다.
- 모듈이 하나라도 덜 끝나면 종료 코드가 1입니다. 수집본이 있으면 "일부 실패"로 기록하고 분석을 계속하며, 전체 결과는 완료가 아니라 `partial`입니다.
- Windows가 쓸 수 없는 파일 이름은 바꿔 저장하고 개수를 "일부 실패"로 표시합니다.

## PC 시험(2026-12-13)에서 나온 문제

| 문제 | 처리 | 확인 |
|---|---|---|
| `pty` 때문에 시작 불가 | 1.8.3 경로 안에서만 import | PASS (synthetic) |
| 시간 초과 뒤 collector·adb 잔존 | 먼저 정상 종료를 요청해 AndroidQF가 collector를 지우게 하고, 30초 안에 안 끝나면 프로세스 트리 종료. 검사 뒤 MFC 전용 adb 서버 종료 | 종료 순서는 PASS (synthetic), 기기 잔존은 UNVERIFIED |
| 긴 수집 동안 멈춘 것처럼 보임 | 30초마다 경과 시간 출력 | PASS (synthetic) |
| 5037 포트 충돌 | MFC 전용 포트 | 포트 설정은 PASS (synthetic), 실제 adb는 UNVERIFIED |
| `/data/log` 경로 끝의 `\r`로 수집 실패 | AndroidQF 안의 버그라 MFC에서 고칠 수 없음 | BLOCKED (상위 프로젝트) |

기기 연결이 끊긴 채 끝나면 PC에서 collector를 지울 방법이 없습니다. MFC는 잔존 여부를 확인해 기록만 합니다.

## 남은 일

1. PC에서 실제 엔진으로 전체 검사(USB). 다른 adb 서버(5037)가 켜져 있으면 USB 기기를 먼저 잡아 MFC에 안 보일 수 있으니 이 경우도 확인
2. 같은 수집본의 Linux·Windows MVT 결과 대조(검토 문서 C-6)
3. AndroidQF 1.8.4 정식판이 나오면 `engines verify`로 회귀 시험 → `engines.windows.lock` 채우기
4. 설치 프로그램(엔진 동봉 여부, USB 드라이버 안내, 서명)
5. Windows용 Trust Center 검사 도구
6. 경로 260자 제한: 깊은 케이스 폴더에서 수집본 저장이 실패할 수 있음(실패로 기록됨)
