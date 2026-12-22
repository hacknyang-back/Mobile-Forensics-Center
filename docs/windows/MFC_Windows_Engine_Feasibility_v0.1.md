# HackNyang MFC Sentinel — Windows 엔진 3종 실행 가능성 검토와 검증 절차 v0.1

> 2026-12-12 시점의 사전 조사입니다. 현재 상태는 [PORTING.md](PORTING.md)를 보세요.

- 작성일: 2026-12-12
- 대상: Mobile-Forensics-Center v0.1.0 (커밋 5830476), ADB Platform-Tools 37.0.3, AndroidQF 1.8.3, MVT 2026.11.30
- 범위: 코드 변경 없음. 근거 조사, Linux 의존 지점 목록, moon이 Windows PC에서 돌릴 검증 절차
- 원칙: 검사 자료는 PC 밖으로 보내지 않음(AI 탑승 없음)

---

## 1. 결론 요약

| 엔진 | Windows 네이티브 | 근거 | 판정 |
|---|---|---|---|
| ADB | 공식 지원 | Google이 `platform-tools-latest-windows.zip` 배포. AndroidQF도 이 zip의 `adb.exe`·`AdbWinApi.dll`·`AdbWinUsbApi.dll`을 그대로 내장 | 실행 문제 없음. **USB 드라이버**가 일반 사용자 최대 장벽 |
| AndroidQF 1.8.3 | 공식 배포 | 릴리스 `checksums.txt`에 `androidqf_windows_amd64_1.8.3.exe` (SHA-256 `2a5aa89b…4650`). 소스에 `adb_windows.go`, `assets_windows.go` 존재 | 실행은 될 것. **무인 실행 래퍼(pty)가 Windows에서 안 됨**이 핵심 문제 |
| MVT 2026.11.30 | 공식 미지원 | docs.mvt.re 설치 문서: "MVT does not currently officially support running natively on Windows… known issues especially with `mvt-android`", WSL 권장 | **`check-androidqf`만 쓰는 MFC 용도는 될 가능성이 높음**(아래 근거). 실측 필요 |

MVT에 대해 낙관하는 근거(소스 기준, 추정이며 실측으로 확정해야 함):

1. 이번 버전에는 `check-adb`(기기 직접 연결)가 없습니다. `mvt-android` 명령은 `check-androidqf`, `check-backup`, `check-bugreport`, `check-intrusion-logs`, `check-iocs`, `download-iocs`, `version`뿐이고, 의존성에 `adb-shell`·`libusb1`이 없습니다. 공식 문서가 말한 "mvt-android의 알려진 문제"는 대개 이 USB/libusb 계열이었습니다.
2. `check-androidqf` 코드가 Windows 경로를 직접 처리합니다. `cmd_check_androidqf.py`와 `modules/androidqf/base.py`가 `file_path.replace("\\", "/")`로 정규화한 뒤 패턴을 맞춥니다.
3. `common/password.py`는 `termios`가 없으면 `msvcrt`로 넘어갑니다. 결과 파일은 `encoding="utf-8"`로 씁니다.
4. 네이티브 확장을 쓰는 의존성 8종(pyahocorasick 2.3.1, cryptography 50.0.0, pydantic-core 2.46.4, simplejson 4.1.1, pyyaml 6.0.4, pycryptodome 4.7.0, cffi 2.1.1, charset-normalizer 3.5.3) 모두 PyPI에 `win_amd64` cp312(또는 abi3) wheel이 있습니다. 컴파일러 없이 설치됩니다.

남는 위험: 콘솔 인코딩(cp949)과 rich 출력, IOC 저장 위치 차이, 공식 미지원이라 버그가 나도 "WSL 쓰라"는 답을 받을 수 있다는 점. 그래서 **같은 수집본을 Linux MVT와 Windows MVT에 넣어 결과가 같은지 대조**하는 것이 검증의 중심입니다.

---

## 2. AndroidQF — Windows에서 꼭 알아야 할 동작 (소스 근거)

| 항목 | 내용 | 근거 |
|---|---|---|
| 내장 adb 배포 | 실행하면 **exe가 있는 폴더**에 `adb.exe`·DLL 2개를 풀어 놓음. 이미 있으면 건너뜀 | `assets/assets.go DeployAssets()` |
| adb 선택 순서 | PATH의 `adb.exe`를 먼저 찾고, 없으면 exe 폴더의 것 | `adb/adb_windows.go findExe()` |
| 설치 경로 함의 | `C:\Program Files\` 아래에 두면 일반 권한으로 DLL을 못 써서 PATH의 adb에 의존하게 됨. 설치 프로그램은 adb와 AndroidQF를 같은 폴더에 두고 버전을 맞추는 설계가 필요 | 위 두 항목 |
| adb 버전 충돌 | MFC의 adb(37.0.3)와 AndroidQF 내장 adb 버전이 다르면 "server version doesn't match" 후 서버 재시작. MFC는 이미 AndroidQF 전후로 `kill-server` 함 | `scan.py run_device_stages` |
| 자동 암호화 | exe 폴더에 `key.txt`가 있으면 수집본을 age로 암호화하고 원본 폴더를 지움 → MFC 무결성 단계가 깨짐 | `acquisition/secure.go` |
| 대화형 질문 | 1.8.3은 promptui로 Backup·Download·Intrusion Logs를 묻고 마지막에 "Press Enter" | `main.go systemPause`, `modules/*.go` |
| 무인 플래그 | **v1.8.4-rc.1(2026-11-27)부터** `-non-interactive(-n)`, `-backup none`, `-download none`, `-intrusion-logs no`, `-hash-files no` 추가 | rc 태그 `main.go` 340~353행 |

**핵심 쟁점:** MFC의 `androidqf.py`는 `pty.openpty()`, `select.select()`, `os.killpg()`, `start_new_session`으로 promptui에 키를 넣습니다. Windows에는 셋 다 없습니다. promptui(chzyer/readline)는 Windows에서 콘솔 API로 키를 읽기 때문에 stdin 파이프로 답을 넣는 방식도 안 될 가능성이 높습니다(추정, 3.3절에서 실측).

선택지:
- (A) **AndroidQF 1.8.4 정식판을 기다려 `-n -b none -d none -i no -H no`로 실행** → pty 래퍼 자체가 필요 없음. 가장 깔끔. 현재는 rc라 engines.lock 정책상 회귀 시험 후 채택.
- (B) 1.8.3 유지 + Windows ConPTY(pywinpty) 래퍼 → 재작성 범위 크고 백신 오탐 위험 증가.
- 권고: (A). 3.3절에서 rc의 Windows 바이너리가 있으면 같이 시험.

---

## 3. 현재 코드의 Linux 의존 지점 (이식 범위 판단용)

### 3.1 Windows에서 **아예 시작이 안 되는** 지점

| 위치 | 문제 | 영향 |
|---|---|---|
| `androidqf.py:15` `import pty` | Windows의 `pty`는 `tty`→`termios`를 import → ImportError | `scan.py`가 이것을 import하고 `web.py`가 `scan`을 import → **`hacknyang scan`·`serve`·dry-run 전부 기동 불가** |
| `androidqf.py` `select.select`, `os.killpg`, `signal.SIGKILL`, `start_new_session` | Windows의 `select`는 소켓 전용, `killpg`·`SIGKILL` 없음 | AndroidQF 단계 전체 재작성 필요(2절 A안이면 삭제) |

### 3.2 경로 (`~/HackNyangLab` 고정)

| 위치 | 현재 | Windows에서 |
|---|---|---|
| `engines.py:23` | `~/HackNyangLab/tools/platform-tools/adb` | `adb.exe` 확장자 없으면 못 찾음. 설치 폴더 기준으로 바꿔야 함 |
| `engines.py:24` | `~/.local/bin/mvt-android` | uv 도구면 `%USERPROFILE%\.local\bin\mvt-android.exe`(실측 확인). 번들 시 설치 폴더 |
| `case.py:20` | `~/HackNyangLab/cases` | `%LOCALAPPDATA%\HackNyang\MFC\cases` 권장 (OneDrive 동기화 폴더인 Documents 피하기) |
| `enginelock.py:27` `IOC_DIR` | `~/.local/share/mvt/indicators` | MVT는 `appdirs.user_data_dir("mvt")` = `%LOCALAPPDATA%\mvt\mvt` 사용 → **MFC가 IOC 신선도를 못 읽음**. `MVT_DATA_FOLDER` 환경변수로 두 쪽을 같은 폴더로 고정 권장 |
| `trust.py:36-37` | `~/HackNyangLab/security`, `tools` | 3.5절 |
| `scan.py:26` 동의 문구 | "~/HackNyangLab/cases/" | 문구 수정 |
| `scan.py:286 missing_of` | `st_mode & 0o111` | Windows는 확장자(.exe 등)로만 실행 비트를 줌 → `.exe` 경로면 통과 |

### 3.3 권한 (0400·0700·umask)

| 위치 | Windows 동작 |
|---|---|
| `case.py:25` `os.umask(0o077)`, `mkdir(mode=0o700)`, `os.open(..., 0o600)` | 무시됨. 다른 로컬 사용자 차단 효과 없음 → **ACL(icacls 또는 pywin32 SetSecurity)로 대체** 필요 |
| `case.py:82,84` `chmod(0o400)` | 읽기 전용 속성만 켬. 관리자·소유자는 해제 가능. 변조 탐지는 SHA-256 재대조가 담당하므로 기능은 유지됨 |
| 읽기 전용 파일 삭제 | `shutil.rmtree`가 Windows에서 읽기 전용 파일에 PermissionError → 케이스 삭제·정리 코드가 있으면 `onexc`로 속성 해제 필요 |
| `console.py:195`, `scan.py:84` 등 | 같은 패턴 |

### 3.4 프로세스·셸 호출

| 위치 | 확인할 점 |
|---|---|
| `engines.run()` | `shell=False` 인자 리스트라 이식 쉬움. 단 `timeout` 시 Windows는 자식만 죽이고 손자(adb 서버) 남음 |
| `adb devices`가 서버를 처음 띄울 때 | adb 서버 데몬이 출력 파이프를 물고 있으면 `capture_output=True`가 EOF를 못 받아 멈출 수 있음(Linux `trust.py`에도 같은 현상 주석 있음). Windows에서 실측(4.2절 B-6) |
| `engines.py:18` `ADB_MDNS=0` | Windows에서도 유효한지 실측(방화벽 팝업 여부로 확인) |
| 콘솔 인코딩 | 한국어 Windows는 파이프 출력이 cp949. MFC 한글 출력, MVT(rich) 출력이 깨지거나 UnicodeEncodeError 가능 → `PYTHONUTF8=1` 고정 검토 |
| `case.py:96` `manifest.read_text()` | 인코딩 미지정 → cp949. 경로가 ASCII라 당장은 무해, `encoding="utf-8"` 명시 권장 |
| 경로 길이 | 케이스 경로 + AndroidQF 하위 경로가 260자 넘으면 실패 가능. 짧은 루트 권장 |

### 3.5 엔진 무결성·보안 검증 (Windows용 재설계 필요)

| 위치 | 문제 |
|---|---|
| `enginelock.py mvt_env()` | `lib/python3*/site-packages`, `bin/python3` 가정. Windows venv는 `Lib\site-packages`, `Scripts\python.exe`. 또 uv의 `mvt-android.exe`는 심볼릭 링크가 아닌 실행 파일 사본이라 `resolve().parents[1]`로 환경을 못 찾음 |
| `engines.lock` | wheel 이름이 manylinux. Windows는 `win_amd64` wheel이라 해시가 다름 → **플랫폼별 lock 섹션** 필요 |
| `engines.lock` adb·androidqf 해시 | Linux 바이너리 해시. Windows 해시 별도 |
| `trust.py` 10종 | strace·TShark·clamscan·`zap.sh`·`getpass`·`killpg` 등 Linux 전용. Windows 대응: Procmon/ETW 또는 `pktmon`, Wireshark(Npcap), Defender `MpCmdRun -Scan`, ZAP Windows판. Bandit·pip-audit·gitleaks·pytest는 그대로 |

### 3.6 그대로 쓸 수 있는 것

`analyze.py`(규칙·판정), `models.py`, `compare.py`, `rules/analysis.yaml`, 템플릿·정적 파일(CSP·토큰 쿠키), `case.py`의 SHA-256·`hashes.csv` 대조(이미 `\\`→`/` 정규화), `engines.py`의 ADB allowlist·마스킹·정규식, `web.py`의 127.0.0.1 바인딩. 즉 판단 로직과 UI는 재사용, **엔진 실행·경로·권한·검증 도구 계층만 Windows용으로** 갈아 끼우는 구조입니다.

---

## 4. Windows PC 검증 절차 (moon 실행용)

### 4.0 준비

- Windows 10 22H2 또는 11, x64, 일반 사용자 계정(관리자 아님)으로 진행. 관리자 필요 단계만 따로 표시
- 공기계 1대(USB 디버깅 켬). 가능하면 Linux VM에서 같은 기기를 같은 날 검사한 케이스 1개
- PowerShell에서:

```powershell
$W = "C:\MFC-WinTest"
New-Item -ItemType Directory -Force "$W\tools","$W\cases","$W\mvtdata","$W\logs" | Out-Null
$PSVersionTable.PSVersion; [System.Environment]::OSVersion.Version; chcp
```

기록: OS 빌드, PowerShell 버전, 코드 페이지(보통 949).

### 4.1 A. ADB (Platform-Tools)

```powershell
# A-1 공식 배포처에서 받기 (브라우저로 받아도 됨)
Invoke-WebRequest https://dl.google.com/android/repository/platform-tools-latest-windows.zip -OutFile "$W\tools\pt.zip"
Get-FileHash "$W\tools\pt.zip" -Algorithm SHA256
Expand-Archive "$W\tools\pt.zip" "$W\tools" -Force
$ADB = "$W\tools\platform-tools\adb.exe"
& $ADB version                     # A-2 버전 기록 (37.0.3 인지)
Get-FileHash $ADB -Algorithm SHA256 # A-3 Windows adb.exe 해시 기록 (lock 후보)
Get-Command adb -ErrorAction SilentlyContinue   # A-4 PATH에 다른 adb가 있는지 (있으면 기록)
```

```powershell
# A-5 USB 연결 → 휴대폰에서 'USB 디버깅 허용'
& $ADB devices -l
```
확인: `device` 상태로 1대. `unauthorized`면 휴대폰 허용 창, 아무것도 안 보이면 **USB 드라이버 문제**. 장치 관리자에서 "Android ADB Interface"로 잡히는지, 제조사(삼성 등)는 제조사 USB 드라이버, Pixel은 Google USB Driver가 필요했는지 **반드시 기록**(설치 프로그램 설계에 직결).

```powershell
# A-6 MFC allowlist 조회가 Windows에서 같은 결과를 내는지
$S = "<시리얼>"
& $ADB -s $S shell getprop ro.build.version.security_patch
& $ADB -s $S shell pm list packages -3 -i
& $ADB -s $S shell settings get secure enabled_accessibility_services
& $ADB -s $S shell dumpsys device_policy | Select-Object -First 5
& $ADB -s $S shell ls -la /data/local/tmp
& $ADB kill-server
```
확인: 출력이 Linux와 같은지, 줄 끝이 `\r\n`으로 바뀌어 파싱 차이가 생기는지(`pm list` 결과를 파일로 저장해 바이트 비교 가능하면 좋음).

```powershell
# A-7 무선(Android 11+): 개발자 옵션 > 무선 디버깅 > 페어링 코드로 기기 페어링
& $ADB pair <IP>:<페어링포트>      # 코드 입력
& $ADB connect <IP>:<연결포트>
& $ADB devices -l
& $ADB mdns check
```
확인: 페어링 성공, Windows 방화벽 팝업이 떴는지(떴다면 어떤 문구·어느 네트워크 종류), `$env:ADB_MDNS="0"` 설정 후 다시 했을 때 팝업 여부.

```powershell
# A-8 Python에서 호출 시 멈추는지 (MFC engines.run과 같은 방식)
& $ADB kill-server
py -3.12 -c "import subprocess,time;t=time.time();r=subprocess.run([r'$ADB','devices'],capture_output=True,timeout=30);print(r.returncode,round(time.time()-t,1));print(r.stdout.decode())"
```
확인: 30초 안에 끝나는지. **TimeoutExpired가 나면** adb 서버가 파이프를 물고 있는 것 → 이식 시 `adb start-server`를 출력 버림으로 먼저 띄우는 설계 필요.

### 4.2 B. AndroidQF 1.8.3

```powershell
New-Item -ItemType Directory -Force "$W\tools\aqf" | Out-Null
# B-1 GitHub mvt-project/androidqf Releases v1.8.3에서 androidqf_windows_amd64_1.8.3.exe, checksums.txt 받기
(Get-FileHash "$W\tools\aqf\androidqf_windows_amd64_1.8.3.exe").Hash.ToLower()
# 기대값: 2a5aa89b8aa2145d1246372ef3310ffd1e6d8a457c59b0a232c3de79892d4650
Get-AuthenticodeSignature "$W\tools\aqf\androidqf_windows_amd64_1.8.3.exe" | Format-List Status,SignerCertificate
```
확인: 해시 일치, 서명 상태(1.6.2부터 서명 배포라고 공지됨), 다운로드 시 SmartScreen·Defender 경고 문구.

```powershell
# B-2 key.txt 없음 확인, 버전
Test-Path "$W\tools\aqf\key.txt"     # False 여야 함
& "$W\tools\aqf\androidqf_windows_amd64_1.8.3.exe" -version
Get-ChildItem "$W\tools\aqf"          # adb.exe, AdbWinApi.dll, AdbWinUsbApi.dll 이 풀렸는지
Get-FileHash "$W\tools\aqf\adb.exe"; & "$W\tools\aqf\adb.exe" version   # 내장 adb 버전 기록
```

```powershell
# B-3 대화형 수집 (사람이 직접 답함): Backup=No backup, Download=Do not download any, Intrusion Logs=No
& $ADB kill-server
cd "$W\tools\aqf"
.\androidqf_windows_amd64_1.8.3.exe -serial $S -output "$W\cases\aqf-1"
```
확인:
- 질문 3개가 Linux와 같은 문구·순서인지, 방향키·Enter가 정상인지
- 걸린 시간, 끝의 "Press Enter to finish" 표시
- `"$W\cases\aqf-1\<UUID>\acquisition.json"`, `hashes.csv` 존재
- 수집 후 `& $ADB -s $S shell ls -la /data/local/tmp` 에 collector 잔존 0
- PATH에 다른 adb가 있었다면 어느 adb가 쓰였는지(`-verbose`로 "ADB found at path" 확인)

```powershell
# B-4 hashes.csv 대조 (MFC 무결성 단계와 같은 일)
$A = (Get-ChildItem "$W\cases\aqf-1" -Directory | Select-Object -First 1).FullName
Import-Csv "$A\hashes.csv" -Header Path,Hash | Select-Object -First 3
```
확인: 경로 구분자가 `\`인지 `/`인지, 절대경로인지 상대경로인지 기록(MFC `check_hashes_csv`는 `\`→`/` 처리함).

```powershell
# B-5 stdin 파이프로 답을 넣을 수 있는지 (pty 대체 가능성)
& $ADB kill-server
py -3.12 -c "import subprocess;p=subprocess.run([r'$W\tools\aqf\androidqf_windows_amd64_1.8.3.exe','-serial','$S','-output',r'$W\cases\aqf-pipe'],input=b'\x0e\x0e\r\x0e\x0e\r\x0e\r\r',capture_output=True,timeout=120);print(p.returncode);print(p.stdout[-800:].decode('utf-8','replace'));print(p.stderr[-400:].decode('utf-8','replace'))"
```
확인: 질문을 넘기는지, 에러로 끝나는지, 멈춰서 timeout 나는지. (예상: 실패. 실패면 2절 A안의 근거)

```powershell
# B-6 (가능하면) v1.8.4-rc.1 Windows 바이너리가 Releases에 있으면 무인 모드 시험
.\androidqf_windows_amd64_<rc>.exe -h            # -non-interactive 등 플래그 확인
.\androidqf_windows_amd64_<rc>.exe -serial $S -output "$W\cases\aqf-rc" -n -backup none -download none -intrusion-logs no -hash-files no
```
확인: 질문 없이 끝까지 가는지, 종료 코드 0, 산출물 구조가 1.8.3과 같은지.

### 4.3 C. MVT 2026.11.30

```powershell
# C-1 Python 3.12 + uv (python.org 설치본 또는 winget). uv 설치는 공식 설치 스크립트 사용
py -3.12 --version
uv --version
$env:MVT_DATA_FOLDER = "$W\mvtdata"     # IOC 저장 위치 고정
$env:PYTHONUTF8 = "1"
uv tool install mvt==2026.11.30 --python 3.12 2>&1 | Tee-Object "$W\logs\mvt-install.txt"
```
확인: 컴파일 없이 wheel만으로 설치됐는지(로그에 "Building" 없음), 설치 위치(`uv tool dir`, `Get-Command mvt-android`).

```powershell
# C-2 기본 동작
mvt-android --disable-update-check version
mvt-android --help
mvt-android download-iocs        # IOC 받기 (이 단계만 외부 통신, 검사 자료 아님)
Get-ChildItem "$W\mvtdata\indicators" | Measure-Object
```

```powershell
# C-3 B-3 수집본 검사 (MFC와 같은 인자)
Get-FileHash -Algorithm SHA256 (Get-ChildItem $A -Recurse -File).FullName | Export-Csv "$W\logs\before.csv" -NoTypeInformation
mvt-android --disable-update-check --disable-indicator-update-check check-androidqf -n --output "$W\cases\mvt-1" $A 2>&1 | Tee-Object "$W\logs\mvt-1.txt"
$LASTEXITCODE
Get-FileHash -Algorithm SHA256 (Get-ChildItem $A -Recurse -File).FullName | Export-Csv "$W\logs\after.csv" -NoTypeInformation
Compare-Object (Import-Csv "$W\logs\before.csv") (Import-Csv "$W\logs\after.csv") -Property Hash,Path
```
확인:
- 종료 코드 0, `$W\cases\mvt-1\info.json` 존재, 경고가 있으면 `alerts.json`
- 로그에 `Traceback`, `UnicodeEncodeError`, `PermissionError`, 모듈별 "Unable to …" 없음
- 모듈별 결과 JSON 개수 기록(`Get-ChildItem "$W\cases\mvt-1" *.json`)
- Compare-Object 결과 없음(= MVT가 원본을 바꾸지 않음)

```powershell
# C-4 인코딩 스트레스: PYTHONUTF8 끄고 파이프로 출력
Remove-Item Env:PYTHONUTF8
mvt-android --disable-update-check --disable-indicator-update-check check-androidqf -n --output "$W\cases\mvt-2" $A > "$W\logs\mvt-2.txt" 2>&1
$LASTEXITCODE
```
확인: 실패하면 MFC에서 `PYTHONUTF8=1` 고정이 필수라는 근거.

```powershell
# C-5 저장소 합성 픽스처로 Linux 골든과 대조 (기기 없이도 가능)
git clone --branch v0.1.0 https://github.com/hacknyang-back/Mobile-Forensics-Center.git "$W\mfc"
mvt-android --disable-update-check --disable-indicator-update-check check-androidqf -n --output "$W\cases\mvt-fixture" "$W\mfc\tests\fixtures\dryrun-synthetic\acquisition"
```

**C-6 교차 대조 (가장 중요):** 같은 수집본으로 Linux와 Windows 결과가 같아야 "Windows MVT 사용 가능"으로 판정합니다.
1. Windows 수집본 `$A`를 zip으로 묶어 Linux VM에 복사, Linux MVT로 검사
2. Linux에서 만든 AVD 골든 케이스 수집본을 Windows로 복사, Windows MVT로 검사
3. 두 방향 모두 비교: `alerts.json` 개수·레벨별 개수·`matched_indicator` 일치, 모듈별 결과 JSON 파일 목록과 레코드 수, 실패 모듈 유무
4. 테스트 IOC(`scripts/make_test_ioc.py`로 만든 STIX)를 `--iocs`로 넣어 양성 탐지가 Windows에서도 나오는지(Linux 골든 기준 양성 30)

### 4.4 D. MFC 코드가 Windows에서 어디까지 뜨는지 (선택, 근거 확보용)

```powershell
cd "$W\mfc"; uv sync
uv run python -c "import hacknyang.analyze, hacknyang.case; print('core ok')"
uv run python -c "import hacknyang.androidqf"     # 예상: ImportError (termios)
uv run hacknyang serve                            # 예상: 같은 이유로 기동 실패
uv run pytest -q 2>&1 | Select-Object -Last 15    # 실패 목록 = 이식 작업 목록
```

### 4.5 E. 백신·SmartScreen

- 다운로드한 `androidqf_*.exe`, `adb.exe`, `mvt-android.exe`에 대해 Defender 경고·격리 여부 (`Get-MpThreatDetection`)
- 수집 중 Defender 실시간 검사가 케이스 폴더 파일을 잠가 해시 단계에서 오류가 났는지
- TAC 때 경험한 오탐 패턴과 비교

---

## 5. 결과 기록 양식

| ID | 항목 | 결과(PASS/FAIL/관찰) | 수치·메모 |
|---|---|---|---|
| A-2/3 | adb 버전·해시 | | |
| A-5 | USB 인식, 필요했던 드라이버 | | 제조사/모델 |
| A-6 | allowlist 조회 동일성 | | |
| A-7 | 무선 페어링, 방화벽 팝업 | | |
| A-8 | Python 호출 멈춤 여부 | | 걸린 초 |
| B-1 | AndroidQF 해시·서명·SmartScreen | | |
| B-2 | 내장 adb 버전 | | |
| B-3 | 대화형 수집 완료, collector 잔존 | | 소요 시간 |
| B-4 | hashes.csv 경로 형식 | | |
| B-5 | stdin 파이프 무인 응답 | | |
| B-6 | rc 무인 모드 | | |
| C-1 | MVT 설치(빌드 없음) | | 설치 경로 |
| C-3 | check-androidqf 완료, 원본 불변 | | 경고 수 |
| C-4 | cp949 파이프 출력 | | |
| C-6 | Linux↔Windows 결과 일치 | | 차이 목록 |
| C-6.4 | 테스트 IOC 양성 탐지 | | 개수 |
| D | MFC import·pytest | | 실패 수 |
| E | 백신 경고 | | |

**판정 기준(제안):** A-5·B-3·C-3·C-6이 PASS면 "Windows 네이티브 3종 실행 가능"으로 보고 이식 설계 단계로 넘어갑니다. C-6이 어긋나면 그 모듈만 원인 분석, 해결 불가면 MVT 부분만 WSL 또는 내장 Linux 런타임 대안을 다시 검토합니다.

---

## 6. 출처

- MVT 설치 문서(Windows 공식 미지원, WSL 권장): https://docs.mvt.re/en/latest/install/
- AndroidQF 소스 v1.8.3 / v1.8.4-rc.1: https://github.com/mvt-project/androidqf (`Makefile`, `adb/adb_windows.go`, `assets/assets.go`, `acquisition/secure.go`, `main.go`)
- AndroidQF 1.8.3 checksums.txt: https://github.com/mvt-project/androidqf/releases/download/v1.8.3/checksums.txt
- MVT 2026.11.30 wheel 소스(PyPI): `mvt/android/cli.py`, `cmd_check_androidqf.py`, `modules/androidqf/base.py`, `common/password.py`, `common/indicators.py`
- PyPI JSON API로 의존성 Windows wheel 확인 (2026-12-12)
- Python 문서: `termios`·`pty`는 Unix 전용
