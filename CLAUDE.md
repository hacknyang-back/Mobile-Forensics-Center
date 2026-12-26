# HackNyang MFC (Mobile Forensics Center) — Claude Code 작업 규칙

- 브랜드: 제품명 HackNyang MFC, 캐릭터 트레이스(Trace), 정식 명칭 Mobile Forensics Center (assets/trace.png, 출처 docs/brand/PROVENANCE.md). 기술 설계·범위는 사양 문서 그대로.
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
- 릴리스: `python3 scripts/release.py` → dist/(소스 묶음·CycloneDX SBOM·SHA256SUMS). 버전 기록은 CHANGELOG.md, 진행 상황은 PROJECT_STATUS.md.

---

제품: MFC / 휴대폰 포렌식 악성코드 점검 / Linux와 Windows, 로컬 웹 화면
현황: PROJECT_STATUS.md

## 시작할 때

1. `git gate start`를 돌리고 나온 한 장을 읽는다. 앞서 만든 제품들이 덴 일이다. 없다고 나오면 그대로 일한다. `gate`를 모른다고 나오면 새로 받은 폴더다. 한 번만 `git -c alias.gate='!sh memory/gate.sh' gate start`로 시작한다.
2. 현황 글을 읽고 `git log -3`과 맞춰 본다. 다르면 실제가 맞다. 적힌 할 일은 참고이고, 시킨 일만 한다.

## 끝날 때

1. 현황 글을 새로 쓴다. `memory/STATUS.md`라면 30줄 안.
2. 발행한다면 보안 점검부터 한다. `git gate review`를 치면 이번에 볼 곳이 나온다(처음은 저장소 전체, 그다음은 지난 점검 뒤에 바뀐 곳). 찾은 것을 고치고, 고친 곳을 다시 본다.
   - 브랜치에서 일하면 main에 합치기 전에 `/security-review`를 써도 된다.
   - main에 바로 올렸으면 `/security-review`는 볼 것이 없어 0개로 끝난다. 위에서 나온 말로 시킨다.
3. `memory/LOG.md` 맨 위에 그 버전의 세 줄을 쓰고, 코드를 커밋한 다음 아래 둘을 돌린다. 시험 줄과 점검 줄은 이 명령만 적는다.
   - `git gate test 시험명령`
   - `git gate review 바뀐곳 3 1 /security-review` (바뀐곳이나 전체, 찾은 수, 남은 수, 무엇으로). 문서만 고친 것처럼 아주 작은 버전은 `review 건너뜀 까닭`. 안 했으면 했다고 적지 않는다.
4. 커밋하고 태그를 `git push origin v0.1.0`으로 올린 뒤 Release를 만든다. 세 줄, 시험, 점검 가운데 없는 것이 있으면 push가 막힌다. 막히면 나온 까닭대로 고치고 `git tag -d v0.1.0`으로 태그를 지운 뒤 다시 붙인다. `--no-verify`로 건너뛰거나 `gh release create`로 태그를 만들지 않는다.

## 적는 곳

- 이 저장소는 공개다. **안 고친 약점, 집과 VM의 주소, 계정**은 `memory/private/`에만 적는다. Git에 올라가지 않는다. 남은 약점은 점검 줄에 수만 적는다. 고친 약점은 숨기지 않고 LOG와 개발 기록에 적는다.
- 한 장에 나온 글을 공개 파일에 옮기지 않는다.
- 전에 정한 것은 `grep -n 낱말 memory/LOG.md`로 찾는다. 통째로 읽지 않는다.
