# AVD 연결 경로 실험 계획 (Kickoff v1.3 기술 사항 1~3)

확인된 사실: Ubuntu VM `<vm-ip>` → Windows VMnet8 `<avd-host>` ping 응답(2026-12-09). Ubuntu adb 37.0.3 (adb 1.0.41).

## 방법 A (우선) — Windows `netsh portproxy`

AVD `emulator-5554`의 adb 포트는 5555이며 Windows 127.0.0.1에만 열린다. VMnet8 주소에서만 받아 127.0.0.1:5555로 넘긴다.

### Windows에서 사용자가 할 일 (관리자 PowerShell)

```powershell
# 0) AVD 실행 확인 (Android Studio adb). 이미지 정보 기록용
adb devices -l
adb -s emulator-5554 shell getprop ro.build.version.sdk
adb -s emulator-5554 shell getprop ro.product.cpu.abi
adb -s emulator-5554 shell getprop ro.build.flavor     # google_apis / google_apis_playstore 구분용

# 1) portproxy 서비스 (IP Helper) 실행 확인
Get-Service iphlpsvc

# 2) VMnet8 주소에만 포워딩 (0.0.0.0 금지)
netsh interface portproxy add v4tov4 listenaddress=<avd-host> listenport=15555 connectaddress=127.0.0.1 connectport=5555
netsh interface portproxy show v4tov4

# 3) 방화벽: Ubuntu VM 주소에서만 허용
New-NetFirewallRule -DisplayName "HackNyang AVD adb (VM only)" -Direction Inbound -Protocol TCP `
  -LocalAddress <avd-host> -LocalPort 15555 -RemoteAddress <vm-ip> -Action Allow

# 4) 충돌 시 Windows adb 서버 중지 (Ubuntu 테스트 중에만)
adb kill-server
```

정리(실험 종료 시):

```powershell
netsh interface portproxy delete v4tov4 listenaddress=<avd-host> listenport=15555
Remove-NetFirewallRule -DisplayName "HackNyang AVD adb (VM only)"
```

### Ubuntu에서 에이전트가 할 일 (사용자 확인 후)

```bash
ADB=~/HackNyangLab/tools/platform-tools/adb
$ADB connect <avd-host>:15555
$ADB devices -l                          # 상태 device 확인
$ADB kill-server && $ADB connect <avd-host>:15555   # kill-server 후 재연결 필요 여부 확인
```

확인 항목: (1) 연결 성공 여부, (2) Windows adb가 켜진 상태에서 끊김/`offline` 발생 여부, (3) kill-server 후 재연결 필요 여부, (4) AndroidQF가 이 기기를 인식하는지(`-serial <avd-host>:15555` 또는 `-connect <avd-host>:15555`).

참고: 에뮬레이터 adb 포트가 Windows 쪽 adb 서버 연결과 동시에 두 클라이언트를 받는지는 미확인(UNVERIFIED). 문제 시 4)를 적용.

## 방법 B (차선) — Windows adb 서버를 모든 인터페이스에 개방(`adb -a`) 후 Ubuntu에서 원격 서버 사용

adb 버전 일치가 필요하고 노출 범위가 넓어 A가 실패할 때만 검토한다.

## 보안 조건

- 포워딩은 `<avd-host>`에만, 방화벽은 `<vm-ip>`에서만. 0.0.0.0·외부 네트워크 금지.
- 스냅샷: 각 테스트 전 깨끗한 상태 저장, 후 복원(사용자 수행). 테스트 기록에 스냅샷 이름을 남긴다.
- 네트워크 차단 테스트(TC-SEC-23)는 AVD에서 하지 않는다(실기기).
