# 단계 4 보안 도구 설치 (사용자 실행, 별도 터미널)

조회일 2026-12-09.

**진행 상태(2026-12-09 갱신):** 사용자 결정에 따라 sudo가 필요 없는 설치는 Claude가 직접 수행했다.
- 1 gitleaks: 설치 완료(Claude, 체크섬 2중 대조 성공) — VERIFIED
- 2 ZAP: apt Java 대신 Adoptium Temurin JRE 21.0.13.1(공식 tarball, sha256 대조)을 `~/HackNyangLab/tools/jre21`에 두어 sudo 없이 설치 완료 — VERIFIED. 아래 2절의 apt 명령은 쓰지 않음
- 3 TShark, 4 ClamAV: 사용자 설치 완료(2026-12-09). 캡처는 재로그인 전이라 `sg wireshark`로 실행. 일반 사용자 캡처 허용(wireshark 그룹)을 택해, 설치 후 Claude가 sudo 없이 캡처한다

## 1. gitleaks v8.30.1 (sudo 없음)

```bash
mkdir -p ~/HackNyangLab/tools/dl-gitleaks && cd ~/HackNyangLab/tools/dl-gitleaks
V=8.30.1; B=https://github.com/gitleaks/gitleaks/releases/download/v$V
curl -sSLO "$B/gitleaks_${V}_linux_x64.tar.gz" && curl -sSLO "$B/gitleaks_${V}_checksums.txt"
grep " gitleaks_${V}_linux_x64.tar.gz\$" "gitleaks_${V}_checksums.txt" | sha256sum -c -
echo "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  gitleaks_${V}_linux_x64.tar.gz" | sha256sum -c -
tar -xzf "gitleaks_${V}_linux_x64.tar.gz" gitleaks && install -m 700 gitleaks ~/HackNyangLab/tools/gitleaks
~/HackNyangLab/tools/gitleaks version && sha256sum ~/HackNyangLab/tools/gitleaks
```

## 2. ZAP 2.17.1 (Java는 apt·sudo, ZAP 본체는 공식 tarball)

docker를 쓰지 않는다. `zap-baseline.py`는 docker 이미지 전용이므로, 같은 내용(spider + 수동 스캔 규칙 + 보고서)을 ZAP Automation Framework 계획 파일로 실행한다(계획 파일은 Phase 2-4에서 작성).

```bash
sudo apt update
sudo apt install -y openjdk-17-jre-headless
mkdir -p ~/HackNyangLab/tools/dl-zap && cd ~/HackNyangLab/tools/dl-zap
curl -sSLO https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Linux.tar.gz
echo "422ef5424c291a6ed7154894e83df3f4e6fbad511465c0ceaf0fc47b0eb24a58  ZAP_2.17.1_Linux.tar.gz" | sha256sum -c -
tar -xzf ZAP_2.17.1_Linux.tar.gz -C ~/HackNyangLab/tools/ && ls ~/HackNyangLab/tools/ZAP_2.17.1/zap.sh
java -version 2>&1 | head -1
~/HackNyangLab/tools/ZAP_2.17.1/zap.sh -cmd -version
```
`zap.sh`가 Java 버전이 낮다고 하면 `sudo apt install -y openjdk-21-jre-headless` 후 다시 확인한다.
해시는 GitHub API의 자산 digest(위 값)와 대조한다. 독립 출처가 아니라는 한계는 gitleaks와 같다.

## 3. TShark (apt, sudo)

```bash
sudo DEBIAN_FRONTEND=noninteractive apt install -y tshark
tshark --version | head -1
```
갱신된 결정: 일반 사용자 캡처를 허용해 Claude가 AVD 검사 중 캡처를 직접 수행한다.
```bash
sudo usermod -aG wireshark "$USER"
sudo dpkg-reconfigure wireshark-common   # "예"
# 재로그인(또는 VM 재시작) 후 Claude Code 재시작
```
위험: 이 계정은 sudo 없이 모든 인터페이스를 캡처할 수 있게 된다(실험용 VM 한정으로 수용).

## 4. ClamAV (apt, sudo)

```bash
sudo apt install -y clamav
sudo systemctl stop clamav-freshclam
sudo freshclam
sudo systemctl start clamav-freshclam
clamscan --version
```
검사 대상은 내려받은 엔진·도구 바이너리(`~/HackNyangLab/tools/`)이며, `cases/`는 검사하지 않는다(Phase 2-5).

## 회신할 것

각 확인 명령의 출력(버전, `sha256sum -c`의 OK 줄).
