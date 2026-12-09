# HackNyang MFC (Mobile Forensics Center) — Claude Code 작업 규칙

- 브랜드: 제품명 HackNyang MFC, 캐릭터 Sentinel, 정식 명칭 Mobile Forensics Center (assets/sentinel.png). 기술 설계·범위는 사양 문서 그대로.
- 사양: docs/spec/HackNyang_Mobile_01_Product_Development_v1.2.md (+ 02 v1.2). 기기 구성·단계 완료 조건은 docs/spec/HackNyang_Mobile_Kickoff_Prompt_v1.3.md가 우선.
- 진행: 5단계(01 = 단계 1~3, 02 = 단계 4~5). 단계 끝에서만 멈추고 보고.
- 환경: VMware Ubuntu 22.04, Python 3.12 (uv), Google Platform-Tools adb (~/HackNyangLab/tools/platform-tools)
- 기기: AVD(개발·반복 테스트, 네트워크 ADB) + 실제 Galaxy 공기계(최종 검증, USB Passthrough). 결과는 VERIFIED (AVD) / VERIFIED (DEVICE) / VERIFIED (synthetic)로 구분.
- ~/HackNyangLab/cases/(실기기·기본 경로), ~/HackNyangLab/keys/ 는 절대 읽지 않는다. 테스트는 tests/fixtures/ 합성 자료만.
- AVD 전용 케이스 루트 ~/HackNyangLab/cases-avd/ 는 개인정보가 없으므로 직접 읽고 검증한다(2026-12-09 사용자 결정). AVD 검사는 반드시 `--cases-root ~/HackNyangLab/cases-avd`로 실행하고, adb는 `<avd-host>:15555`(AVD)에만 직접 실행한다. USB 실기기 검사·조회는 계속 사용자가 세션 밖에서 실행한다.
- sudo 명령과 Windows 쪽 명령은 직접 실행하지 말고 사용자에게 제시한다.
- 기기 상태를 바꾸는 adb 명령(install, uninstall, pm 쓰기, settings put, reboot)은 금지.
- ADB 단계와 AndroidQF 단계는 병렬 실행 금지. AndroidQF 전 adb kill-server (네트워크 기기는 이후 adb connect 재실행).
- subprocess는 인자 리스트로만 호출, shell=True 금지, 모든 외부 명령에 timeout.
- 검증 상태 표기: VERIFIED / VERIFIED (DEVICE|AVD|synthetic) / DOC-CONFIRMED / UNVERIFIED / BLOCKED / N/A.
- 설치된 도구의 --help가 문서와 다르면 도움말을 따르고 docs/phase1/issues.md에 기록.
- 단계가 끝나면 멈추고 산출물과 종료 기준을 보고한다.
- 커밋 전 scripts/security_check.sh 실행.
- 공개 저장소다(github.com/hacknyang-back/Mobile-Forensics-Center). 문서·테스트·스크린샷에 실제 IP·시리얼·ADB 키 지문·토큰·계정·홈 경로를 넣지 않는다. 실제 값은 Git에 없는 CLAUDE.local.md에 있다(`<avd-host>` 등). 테스트용 IP는 192.0.2.x(문서용 대역).
- docs/security/trust.yaml과 docs/security/evidence/는 `hacknyang trust verify`만 만든다(손으로 고치지 않음, digest 테스트). engines.lock은 `hacknyang engines verify`만 갱신한다.
- 릴리스: `python3 scripts/release.py` → dist/(wheel·sdist·CycloneDX SBOM·SHA256SUMS). 버전 기록은 CHANGELOG.md, 진행 상황은 PROJECT_STATUS.md.
