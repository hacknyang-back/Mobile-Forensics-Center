# Phase 1 — 오류·차이 기록

## ISSUE-01 AndroidQF 무인 실행 플래그가 공식 릴리스에 없음

- 사양 01 5.2: `-non-interactive`, `-backup`, `-download`, `-remove-trusted`, `-intrusion-logs`, `-hash-files`, `-browser-history`, `-magisk-modules`
- 설치 버전: AndroidQF **1.8.3** (최신 공식 릴리스, 2026-05-12, 공식 checksums.txt 대조 성공)
- `androidqf -h` 실제 옵션: `-connect/-c ip:port`, `-fast/-f`, `-list/-l`, `-module/-m`, `-output/-o`, `-serial/-s`, `-verbose/-v`, `-version`
- 위 플래그들은 GitHub **main 브랜치 README에만** 있음(미릴리스). 1.8.3은 백업·APK 다운로드·Intrusion Logs를 실행 중 대화형으로 물음
- 조치: 설치된 도움말을 따른다. 사양 문서는 고치지 않는다. 단계 2(무인 `hacknyang scan`)에 영향 → 사용자 결정 필요(보고서의 결정 사항 참고)
- 상태: 사양의 기본 수집 프로필 명령 = UNVERIFIED(해당 버전에 옵션 없음)

## ISSUE-02 AndroidQF 1.8.3 출력 형태 (ZIP 여부) 미확인

- 사양: 항상 `<UUID>.zip` 출력. 1.8.3 README: "실행 파일과 같은 경로에 acquisition 폴더 생성", `key.txt`가 실행 파일과 같은 폴더에 있으면 압축·암호화
- 1.8.3에서 ZIP이 생성되는지, `-output` 동작, 현재 디렉터리 `key.txt` 우선 여부는 실제 실행으로 확인 → UNVERIFIED

## ISSUE-03 AndroidQF `-connect` 옵션 (사양에 없음)

- 1.8.3에 `-connect ip:port`(네트워크 기기 연결)가 있음. AVD 네트워크 ADB 연결에 사용할 수 있는지 Phase 1에서 확인 (Kickoff 기술 사항 3번)

## ISSUE-04 MVT 도움말 차이 (경미)

- `check-androidqf` 옵션은 사양과 일치. 사양에 없는 옵션: `--load-module`, `-d/--delay`(VirusTotal 전용)
- 전역 옵션 `--disable-update-check`, `--disable-indicator-update-check` 존재 → 오프라인 검사·외부 통신 최소화에 관련. 실제 외부 접속 여부는 단계 4 네트워크 검사(10.1)에서 확인

## ISSUE-05 샌드박스 비활성 (socat 미설치)

- docs/phase0/access-block-test.md 참고

## 결정 기록 (2026-12-09, 사용자)

- ISSUE-01: 단계 1은 (a) AndroidQF 1.8.3 공식 배포본을 대화형으로 사용. 단계 2에서는 1.8.3의 대화형 질문에 정해진 답(Backup=No backup, Download=Do not download, Intrusion Logs=No)을 넣는 래퍼(stdin 또는 expect)를 먼저 검토. 불가능할 때만 (b) main 빌드 검토.
- Phase 1 실습 계획(commands.md P1-01~P1-21) 승인. AVD부터 실행.
- AVD 연결은 방법 A(portproxy `<avd-host>:15555`, 방화벽 허용은 `<vm-ip>` 하나로 제한).

## ISSUE-06 1.8.3 산출물은 ZIP이 아닌 폴더 (ISSUE-02 갱신)

- AVD 실행에서 `-output` 아래에 수집 ZIP이 생기지 않음(내부 `bugreport.zip`만 존재). 사양의 "항상 `<UUID>.zip`"은 1.8.3과 다름(main 브랜치 기준 설명으로 추정)
- 에이전트 실수: 산출물 판정을 `*.zip` 글로브로 해서 bugreport.zip을 오인 → 1차 MVT 결과 무효. 판정 기준을 "최상위 `acquisition.json`이 있는 폴더"로 변경
- 영향: 원본 불변 보관은 ZIP `chmod 400` 대신 폴더 파일 전체 읽기 전용 + 파일별 SHA-256 목록. MVT는 폴더 입력을 받음(`ANDROIDQF_PATH`, 사양 5.3 "디렉터리도 받는다")

## ISSUE-07 hashes.csv 파서 오류 (에이전트 코드) — 수정됨

- 원인: 1.8.3 `hashes.csv`는 헤더 없이 `[전체 경로, sha256]`. 파서가 상대 이름과 정확 일치만 비교 → 17행 모두 unparsed
- 수정: 경로 접미사 일치(`/` 경계), 자기 자신(`hashes.csv`) 행 별도 처리, 형식 정보(`column_counts`, `header_like`, `col_roles`) 값 없이 출력
- 검증: 합성 픽스처(절대 경로·변조 1건·자기 행)로 match 2 / mismatch 1 / unparsed 0 → VERIFIED (synthetic). AVD 실제 재확인 대기

## ISSUE-08 acquisition.json에 모듈별 결과 없음 (1.8.3)

- Kickoff 기술 사항 4의 판정 방법을 그대로 적용할 수 없음. 콘솔의 실패 줄 + 생성 파일 목록으로 판정
- AVD 판정: 부분 수집(pull 실패 4건, 나머지 "Acquisition completed") → 전체 실패 아님

## ISSUE-09 hashes.csv mismatch 1건 = command.log (소스 기준) — 파서 반영

- 자기 행(`hashes.csv`)은 파서가 이미 대조에서 제외하고 있었음(`self_row_present=true`). 따라서 mismatch 1건은 다른 파일
- 소스: `command.log`는 `acquisition.New()`에서 DEBUG 파일 로그로 열려 끝까지 기록됨. `main.go`는 `HashFiles()` → `StoreInfo()`("Saving details…" 로그) → `Complete()` → "Acquisition completed." 순서 → **해시 이후 command.log에 줄이 추가되므로 불일치가 정상**
- 파서 변경: `command.log`는 `command_log_match`로 따로 보고(False = 사후 기록, 정상), 나머지 불일치는 `mismatch_entries`에 파일 이름 표시. 합성 테스트 VERIFIED (synthetic)
- 남은 확인: AVD 케이스에서 고친 파서를 다시 돌려 `mismatch=0`, `command_log_match=false`가 나오는지 (UNVERIFIED — 이번에는 소스 근거만)
- 무결성 기준: 원본 불변 증명은 HackNyang이 수집 직후 기록한 폴더 SHA-256 목록(`integrity/acquisition.sha256`)으로 한다. hashes.csv는 AndroidQF 자체 기록과의 보조 대조

## 결정 기록 (2026-12-09, 사용자) — 기기 검증 시점

- Kickoff v1.3 기준 단계 1~3은 AVD로 완료하고, 공기계(DEVICE) 검증은 단계 5에서 필수로 수행
- 단계 5로 넘긴 항목: 공기계 P1-01~P1-19 (ADB 조회, AndroidQF `-serial`, 무결성, MVT, collector 잔존), P1-20 오프라인 수집·분석, 설정 화면 대조, 공기계 MVT 경고와 AVD 경고 비교
- 참고: Kickoff 표의 단계 1 종료 조건 문구("AVD 결과와 공기계 결과가 각각 기록됨")와 머리말("단계 1~3은 AVD로 완료할 수 있고")이 다름 → 사용자 결정으로 머리말 기준 적용

## ISSUE-01 갱신 (2026-12-09)

- 자동 응답 래퍼로 1.8.3 공식 배포본 무인 실행 VERIFIED (AVD). main 빌드(b) 불필요. 상세: docs/phase2/androidqf-wrapper.md

## 결정 D-AVD-ACCESS (2026-12-09, 사용자)

- AVD 케이스는 개인정보가 없으므로 Claude가 직접 읽고 scan/analyze/adb(`<avd-host>:15555`)를 직접 실행해 검증한다. 실기기 케이스는 계속 차단.
- 구현: `hacknyang scan`의 케이스 ID는 기기 종류와 무관한 형식이라 경로 패턴으로 AVD/실기기를 나눌 수 없다 → **루트 디렉터리 분리**. AVD는 `--cases-root ~/HackNyangLab/cases-avd`, 실기기는 기본 `~/HackNyangLab/cases/`. `.claude/settings.json`의 cases/·keys/ deny와 샌드박스 denyRead는 변경하지 않음(실기기 차단 유지).
- 기존 AVD 케이스 6개(cases/ 안)는 Edit deny 때문에 Claude가 옮길 수 없음 → 그대로 둠(결과는 이미 기록됨). 옮기려면 사용자가 별도 터미널에서 `mv`.

## ISSUE-10: tshark extcap(androiddump)이 adb로 기기에 조회 명령을 보냄 (2026-12-09, 단계 4)

`tshark --version`만 실행해도 Wireshark extcap `androiddump`가 실행 중인 adb 서버(5037)를 통해 연결된 기기(AVD)에 `shell:ps -A | grep com.android.bluetooth`를 보냈다. 조회 명령이라 기기 상태는 바뀌지 않지만, HackNyang이 의도하지 않은 기기 명령이다.
대응: tshark는 `WIRESHARK_EXTCAP_DIR=<빈 폴더>`로만 실행하고, 캡처는 `dumpcap`으로 한다. 실기기 검사 중 패킷 캡처를 할 때도 같은 방법을 쓴다.
