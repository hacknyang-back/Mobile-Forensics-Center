# Phase 0 — 작업 환경 (HackNyang MFC)

조사 일시: 2026-12-09 (UTC 02:00 전후). 모든 값은 이 VM에서 실제 명령으로 확인한 결과다.

## 1. VM / OS

| 항목 | 값 | 확인 명령 |
|---|---|---|
| OS | Ubuntu 22.04.5 LTS | `lsb_release -ds` |
| 커널 | 6.8.0-149-generic x86_64 | `uname -r -m` |
| 하이퍼바이저 | VMware (VMware Virtual Platform) | `systemd-detect-virt`, DMI |
| VMware Tools | 12.3.5 (build-22544099) | `vmware-toolbox-cmd -v` |
| VMware Workstation 버전 | UNVERIFIED — 호스트에서만 확인 가능 (사용자 확인 필요) | — |
| 자원 | 4 vCPU / 7.7 GiB RAM / 루트 39 GB 중 20 GB 여유 | `nproc`, `free -h`, `df -h` |
| 네트워크 | NAT, ens32 `<vm-ip>/24`, 게이트웨이 `<gateway>`, 호스트 VMnet8 `<avd-host>` (ping 응답) | `ip -4 -br addr`, `ping` |
| 사용자 그룹 | plugdev 포함 (이미 소속) | `id -nG` |
| udev | `51-android.rules` 설치됨 | `ls /lib/udev/rules.d` |
| `lsusb` | 출력 없음 (현재 연결된 USB 장치 없음) | `lsusb` |
| 공유 폴더/클립보드/DnD | UNVERIFIED — VM 설정에서 사용자 확인 필요 | — |

## 2. 도구

| 도구 | 버전 | 경로 | 출처 / 무결성 | 상태 |
|---|---|---|---|---|
| 시스템 Python | 3.10.12 | /usr/bin/python3 | Ubuntu 기본 (MVT 불가) | VERIFIED |
| uv | 0.13.13 | ~/.local/bin/uv | astral.sh 공식 설치 스크립트(sha256 `6a1d7a83…0c4d`, 내용 확인 후 실행) | VERIFIED |
| Python (uv) | 3.12.16 | ~/.local/share/uv/python/cpython-3.12-linux-x86_64-gnu | `uv python install 3.12` | VERIFIED |
| adb (Platform-Tools) | 37.0.3-16887417 (adb 1.0.41) | ~/HackNyangLab/tools/platform-tools/adb | dl.google.com `platform-tools-latest-linux.zip` sha256 `214548146cadb2ca3508143d8a1d4be4c59de5bb837253e3ede89ed74cf450d1` (2026-12-09T02:04:04Z). Google 공식 체크섬 미대조 → 최초 해시 기록만 | VERIFIED (`adb version`, 서버 기동/종료) |
| AndroidQF | 1.8.3 (2026-05-12 릴리스) | ~/HackNyangLab/tools/androidqf | GitHub 공식 Releases `androidqf_linux_amd64_1.8.3`. 공식 `checksums.txt`와 대조 **성공**. sha256 `59e6071fd41c4cee71f31f9a179ac3ebf9e783cece8422d89a73452335369ebe` | VERIFIED (`-h`, `-version`, `-list`) |
| MVT | 2026.11.30 (Python 3.12.16) | ~/.local/bin/mvt, mvt-android (uv tool) | PyPI, `uv tool install --python 3.12 mvt` | VERIFIED (`--help`) |
| MVT IOC | 19 STIX2 파일 | ~/.local/share/mvt/indicators/ | `mvt download-iocs` 2026-12-09T02:04:41Z. 파일별 sha256 목록의 sha256 `17d8eb32…0a0d0a` | VERIFIED |
| git | 2.34.1 | /usr/bin/git | apt | VERIFIED |
| bubblewrap | 설치됨 | /usr/bin/bwrap | apt | VERIFIED |
| socat | 1.7.4.1 | /usr/bin/socat | apt (사용자 설치) | VERIFIED |
| sqlite3 | apt 3.37.2 (/usr/bin/sqlite3). 단 PATH상 먼저 잡히는 것은 platform-tools 내장 sqlite3 3.53.4 | /usr/bin/sqlite3 | apt (사용자 설치) | VERIFIED |
| android-sdk-platform-tools-common | 28.0.2+6 (`51-android.rules` 설치됨) | /lib/udev/rules.d | apt (사용자 설치) | VERIFIED |
| Claude Code | 2.1.340 | ~/.local/bin/claude | — | VERIFIED |

apt `adb` 패키지는 설치되어 있지 않다(6.5 단일 서버 규칙 충족). `~/.bashrc`에 platform-tools PATH 추가됨(121행). 오케스트레이터는 PATH에 의존하지 않고 절대 경로로 호출한다.

## 3. 디렉터리 레이아웃 (사양 6.4와의 차이)

- 프로젝트 저장소: `~/HackNyang-MFC/` (사양의 `~/HackNyangLab/hacknyang/` 대신 사용자가 만든 경로를 유지. 구조는 동일)
- `~/HackNyangLab/tools/` — platform-tools, androidqf
- `~/HackNyangLab/cases/`, `~/HackNyangLab/keys/` — `umask 077`로 생성, 권한 700 확인

## 4. AVD (Android Emulator)

Kickoff v1.3 7번 요구 항목. Windows 쪽에서 사용자가 확인해 채운다.

| 항목 | 값 |
|---|---|
| AVD 이름 | Pixel 10 Pro 프로필 (사용자 보고, getprop model은 sdk_gphone64_x86_64) |
| API 레벨 | 36 (sdk_full 36.1), Android 16, 보안 패치 2026-01-05 — getprop VERIFIED (AVD) |
| 이미지 종류 (Google APIs / Google Play) | Google APIs (사용자 보고). getprop: userdebug / dev-keys, flavor sdk_gphone64_x86_64-userdebug — 일치 |
| CPU 아키텍처 (x86_64 / arm64-v8a) | x86_64 (abilist: x86_64,arm64-v8a) — getprop VERIFIED (AVD) |
| 연결 경로 | VERIFIED (AVD): `adb connect <avd-host>:15555`. 계획 원문: Windows `netsh portproxy` `<avd-host>:15555` → 127.0.0.1:5555 (docs/phase1/avd-connection-plan.md) |

## 5. 원본 읽기 차단 확인

docs/phase0/access-block-test.md 참고.

- Windows 하이퍼바이저 플랫폼 활성화 후 재부팅(사용자 보고). AVD 스냅샷: 이번 단계에서는 사용하지 않음.
