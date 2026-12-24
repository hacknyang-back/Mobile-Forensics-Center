# Windows 이식 상태

저장소 하나에서 Linux와 Windows를 함께 개발합니다. 분석·판정·탐지 규칙·화면·보고서는 공통이고, OS마다 다른 일은 `src/hacknyang/osplat.py`에 모았습니다. 이식 전 조사는 [실행 가능성 검토 v0.1](MFC_Windows_Engine_Feasibility_v0.1.md)입니다.

> Windows판은 **실제 기기로 전체 검사를 돌려 보지 않았습니다.** 가짜 엔진을 쓰는 자동 시험과, 합성 자료를 진짜 MVT로 분석한 것(synthetic)까지만 확인했습니다.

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
| `hacknyang trust verify` | 10가지 | 7가지. ZAP·TShark·strace가 필요한 3가지는 "지원하지 않음" |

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

## v0.2.0에서 끝낸 일

| 일 | 상태 | 어디에 있나 |
|---|---|---|
| 260자가 넘는 경로: 저장, 해시 대조, 분석, 화면 | 됨 (synthetic, 진짜 MVT) | `osplat.py`의 `long_path`, `short_case` |
| 엔진 준비 화면: 있고 없음, 버전, 해시, 받는 곳, 다른 adb 알림 | 됨 (synthetic) | `winsetup.py`, 엔진 화면 |
| 처음 시작 안내와 예제 검사 | 됨 (synthetic) | `/guide`, `example.py` |
| 설치 프로그램 | 아래 "설치 프로그램" 참고 | `installer/windows/`, `scripts/build_windows.py`, `scripts/check_installer.py` |
| Windows용 Trust Center: 7가지 실행, 3가지는 "지원하지 않음" | 됨 (synthetic) | `trust.py`, `docs/security/trust.windows.yaml` |
| 합성 자료를 진짜 MVT로 분석해 같은 기록과 비교 | 됨 (synthetic) | `scripts/compare_synthetic.py` |

### 260자가 넘는 경로

Windows의 `LongPathsEnabled` 설정은 관리자만 바꿀 수 있어서 쓰지 않습니다. MFC가 직접 파일을 다룰 때는 경로 앞에 `\\?\`를 붙입니다. 다른 프로그램(AndroidQF, MVT)에는 짧은 별명 폴더(폴더 연결)를 만들어 넘기고, 끝나면 지웁니다.

> MVT에 `\\?\` 경로를 그대로 넘기면 안 됩니다. 검사 모듈이 모두 실패하는데도 "경고 0건, 정상 종료"가 됩니다.

### 설치 프로그램

- 관리자 권한 없이 지금 사용자 폴더(`%LOCALAPPDATA%\Programs`)에만 설치합니다.
- 검사 도구(adb, AndroidQF, MVT)는 넣지 않습니다. Android SDK 약관이 재배포를 막는 것으로 읽히고, MVT License에는 사용 목적 조건이 있어서 사용자가 공식 배포처에서 직접 받습니다.
- 제거할 때 검사 기록을 지울지 묻습니다. 기본은 남기기이고, 조용히 제거(`/SILENT`)할 때도 남깁니다. 함께 지우려면 `/DELETEDATA`를 붙입니다.
- 서명이 없어서 "Windows의 PC 보호" 창이 나올 수 있습니다. 받은 파일의 SHA-256을 릴리스 화면의 값과 비교하세요.
- USB 드라이버는 설치하지 않습니다. 기기 화면에 휴대폰이 안 나오면 삼성은 [삼성 USB 드라이버](https://developer.samsung.com/android-usb-driver), 다른 회사는 [Google 안내](https://developer.android.com/studio/run/oem-usb)를 보고 직접 설치합니다. 관리자 권한이 필요합니다.

## 남은 일

휴대폰이 필요한 일은 [휴대폰이 생기면 할 일](../TO_VERIFY.md)에 순서대로 있습니다. 그 밖에 남은 일:

1. AndroidQF 1.8.4 정식판이 나오면 `engines verify`로 회귀 시험 → `engines.windows.lock` 채우기. 2026-12-25에는 1.8.3이 가장 새 정식판이라 **Windows에서는 실제 휴대폰 검사를 끝까지 할 수 없습니다.**
2. 설치 파일 서명(인증서 비용)
3. Windows에서만 나오는 화면(처음 시작, 엔진 준비)을 ZAP으로 검사
