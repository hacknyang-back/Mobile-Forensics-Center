# gitleaks 설치 제안 (sudo 없음, 공식 릴리스 + 체크섬)

조회일 2026-12-09, GitHub API `repos/gitleaks/gitleaks/releases/latest`:
- 최신 v8.30.1 (2026-03-21)
- `gitleaks_8.30.1_linux_x64.tar.gz` — GitHub 자산 digest `sha256:551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`
- `gitleaks_8.30.1_checksums.txt` — digest `sha256:061476c21adaf5441516f96f185c1a4706a83cd6329b9b38762271b3d4a52fae`

## 설치 (사용자 실행, 상태: DOC-CONFIRMED — 아직 실행 안 함)

```bash
cd ~/HackNyangLab/tools
V=8.30.1; B=https://github.com/gitleaks/gitleaks/releases/download/v$V
curl -sSLO "$B/gitleaks_${V}_linux_x64.tar.gz"
curl -sSLO "$B/gitleaks_${V}_checksums.txt"
# 1) 릴리스의 checksums.txt와 대조
grep " gitleaks_${V}_linux_x64.tar.gz\$" "gitleaks_${V}_checksums.txt" | sha256sum -c -
# 2) GitHub API가 보고한 자산 digest와 대조(위 값)
echo "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  gitleaks_${V}_linux_x64.tar.gz" | sha256sum -c -
# 3) 실행 파일만 꺼내서 tools/gitleaks로 배치
tar -xzf "gitleaks_${V}_linux_x64.tar.gz" gitleaks && chmod u+x gitleaks
./gitleaks version
sha256sum gitleaks      # docs/versions.md에 기록
```

두 대조가 모두 "성공"일 때만 사용한다. `scripts/security_check.sh`는 `~/HackNyangLab/tools/gitleaks`를 자동으로 사용한다(`GITLEAKS` 환경변수로 변경 가능).

## 한계

- checksums.txt와 API digest는 모두 GitHub에서 오므로 서로 독립적인 출처가 아니다. 다운로드 손상과 자산 바꿔치기 탐지에는 유효하지만, GitHub 저장소 자체가 침해된 경우까지 막지는 못한다.
- gitleaks 릴리스의 서명 검증 수단은 이번에 확인하지 않았다(UNVERIFIED). 코드 서명·SLSA는 이번 실행 범위 밖(02 문서 범위).
