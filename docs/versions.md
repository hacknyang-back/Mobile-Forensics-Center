# 엔진·도구 버전과 출처 (02 문서 11.1, 11.2 핵심 SBOM)

검증된 검사 엔진의 기계 판독 기록은 저장소 루트 `engines.lock`(버전·SHA-256·검증일·근거, MVT는 의존성별 PyPI wheel SHA-256 포함)이다. 릴리스 SBOM(CycloneDX 1.5)은 `scripts/release.py`가 uv.lock과 engines.lock으로 만든다. `hacknyang engines verify`가 회귀 시험 통과 시에만 갱신하고, 이 문서와 값이 같아야 한다(테스트로 대조). 2026-12-09 `engines check`: Platform-Tools 37.0.4가 공개됨 — 설치·검증 전이라 37.0.3 유지.

기록 2026-12-09. 검증하지 않은 버전으로 바꾸지 않는다. 실행 시 조회 버전은 매 검사 `summary.json` `stages.engines.versions`에 남는다.

## 검사 엔진 (제품이 실행)

| 엔진 | 버전 | 경로 | 출처 | SHA-256 | 라이선스 | 무결성 근거 |
|---|---|---|---|---|---|---|
| ADB (Platform-Tools) | 37.0.3-16887417 | ~/HackNyangLab/tools/platform-tools/adb | dl.google.com `platform-tools-latest-linux.zip` | zip `214548146cadb2ca3508143d8a1d4be4c59de5bb837253e3ede89ed74cf450d1`, adb `7c8042370cb04ad0f6ead179174d8cc52f119ffbcafdefe6db9a4db49b731f95` | Apache-2.0(Android SDK 약관) | Google 공식 체크섬 미대조, 최초 해시만 |
| AndroidQF | 1.8.3 | ~/HackNyangLab/tools/androidqf | GitHub Releases `androidqf_linux_amd64_1.8.3` | `59e6071fd41c4cee71f31f9a179ac3ebf9e783cece8422d89a73452335369ebe` | MVT License 1.1 | 공식 checksums.txt 대조 성공. 내장 collector는 바이너리에 포함(별도 sha256 파일 미확인 — UNVERIFIED) |
| MVT | 2026.11.30 (Python 3.12.16) | uv tool (`~/.local/share/uv/tools/mvt`) | PyPI | 환경 지문 `09d3ec0a1807dd97832f703a806d03b8e40352c2265b54a12cc05b51e1819d0f` (패키지 34개 + 인터프리터의 RECORD 해시 묶음) | MVT License 1.1 | 34개 패키지 모두 PyPI wheel을 받아 공개 SHA-256과 대조, wheel 안 RECORD = 설치본 RECORD(engines verify 2026-12-09, 회귀 20261209-084522-7fdf63). 실행할 때마다 RECORD의 모든 파일 해시 재대조. 패키지별 wheel 해시는 `engines.lock` |
| MVT IOC | STIX2 19개 | ~/.local/share/mvt/indicators/ | `mvt download-iocs` 2026-12-09T02:04Z | 기준선(아래 방법) `cd4cf67021ca9311771449d7fdc18782df810fce6aeec56b6dae178ea8d1f8df` | 각 저장소 | 아래 참고 |

IOC 기준선 계산 방법: `cd ~/.local/share/mvt/indicators && sha256sum *.stix2 | sha256sum`.
Phase 0에 기록한 목록 해시(`17d8eb32…0a0d0a`)는 계산 방법이 기록되지 않아 재현하지 못했다. 대신 `find indicators -newermt "2026-12-09 11:05"` 결과 0건(다운로드 이후 수정된 파일 없음)과 `latest_indicators_check/update` 시각이 다운로드 시각(11:04) 그대로임을 확인했다 — 검사 중 MVT가 IOC를 갱신하지 않았다는 근거이기도 하다(`--disable-indicator-update-check`).

## Python 의존성 (제품)

`uv.lock` 고정. 직접 의존성: fastapi 0.166.0, uvicorn, jinja2 3.1.6, pyyaml, pydantic 2.14.4(fastapi 경유). pip-audit 2.10.1: 49개 중 취약점 0 (2026-12-09).

## 보안 점검 도구 (개발용, 제품에 포함 안 함)

| 도구 | 버전 | 경로 | 출처·무결성 |
|---|---|---|---|
| Bandit | 1.9.4 | uv dev 의존성 | PyPI / uv.lock |
| pip-audit | 2.10.1 | uv dev 의존성 | PyPI / uv.lock |
| gitleaks | 8.30.1 | ~/HackNyangLab/tools/gitleaks (sha256 `88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509`) | GitHub Releases, checksums.txt + API digest 대조 |
| ZAP | 2.17.1 | ~/HackNyangLab/tools/ZAP_2.17.1 (jar sha256 `6592d3a4fa08069326f2b3c79949bd8230e64c76b8ddaf3b4cbd9d4c3da8f267`) | GitHub Releases, tarball API digest 대조 |
| Temurin JRE | 21.0.13.1+2 | ~/HackNyangLab/tools/jre21 | Adoptium GitHub Releases, `.sha256.txt` + API digest 대조 |
| strace | apt | /usr/bin/strace | Ubuntu 저장소 |
| TShark | 3.6.2 | /usr/bin/tshark, dumpcap | Ubuntu 저장소(apt, 사용자 설치) |
| ClamAV | 1.5.4, DB 28206 | /usr/bin/clamscan | Ubuntu 저장소(apt), freshclam 2026-12-09 |

한계: GitHub 배포물의 체크섬과 digest는 같은 출처라 서로 독립적이지 않다. 서명 검증은 범위 밖.
