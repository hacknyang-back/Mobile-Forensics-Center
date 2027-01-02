# HackNyang MFC · Trace · 트레이스

**모바일 자료에 남은 흔적을 정답과 대조합니다.**

[다운로드 v0.3.0](https://github.com/hacknyang-back/Mobile-Forensics-Center/releases/tag/v0.3.0)　·　Ubuntu 22.04 · Windows x64　·　[English](README.en.md)

**빠른 시작**　Windows는 Setup 파일을 사용합니다. Ubuntu는 압축을 풀고 Linux 안내에 따라 Python 3.12와 uv를 준비합니다.

합성 사건을 열고 수집 파일의 무결성을 확인한 뒤 탐지 근거와 누락을 설명하세요.

<p align="center"><img src="docs/screenshots/overview.png" width="620" alt="HackNyang MFC · Trace · 트레이스 — 모바일 자료에 남은 흔적을 정답과 대조합니다."></p>

<details>
<summary><strong>설치 파일과 SHA-256</strong></summary>

#### [v0.3.0](https://github.com/hacknyang-back/Mobile-Forensics-Center/releases/tag/v0.3.0) · 2026-12-27 UTC

- [hacknyang-0.3.0.tar.gz](https://github.com/hacknyang-back/Mobile-Forensics-Center/releases/download/v0.3.0/hacknyang-0.3.0.tar.gz)  
  SHA-256 `30d9f84503508722f47f98c8c2fbdec0b3cc52b469966c6c6f4871072a09c2e2`
- [HackNyang-MFC-Setup-0.3.0-x64.exe](https://github.com/hacknyang-back/Mobile-Forensics-Center/releases/download/v0.3.0/HackNyang-MFC-Setup-0.3.0-x64.exe)  
  SHA-256 `af069d54ead29027b8ff95a25429c72d26f374c6649ea0b9abf8ba61361cf6a1`

[SHA256SUMS](https://github.com/hacknyang-back/Mobile-Forensics-Center/releases/download/v0.3.0/SHA256SUMS)

실행 전 받은 파일의 SHA-256을 위 값과 대조하세요.

</details>

<details>
<summary><strong>검증 결과와 한계 · 개발 기록</strong></summary>

합성 자료 1,515개를 대조했습니다. 실제 휴대폰의 탐지율과 처리 속도는 미검증입니다.

[설치·사용](https://github.com/hacknyang-back/Mobile-Forensics-Center/blob/73f1c1343cb6a952d4aefee2a81cdb42fe5504e0/README.md) · [검증](https://github.com/hacknyang-back/Mobile-Forensics-Center/blob/73f1c1343cb6a952d4aefee2a81cdb42fe5504e0/docs/security/verification.md) · [개발 기록](https://github.com/hacknyang-back/Mobile-Forensics-Center/blob/73f1c1343cb6a952d4aefee2a81cdb42fe5504e0/CHANGELOG.md) · [계획·남은 검증](https://github.com/hacknyang-back/Mobile-Forensics-Center/blob/73f1c1343cb6a952d4aefee2a81cdb42fe5504e0/ROADMAP.md)

</details>

---

> **상세 사용법과 개발 기록**

<div align="center">
  <img src="assets/trace.png" width="520" alt="HackNyang MFC의 마스코트 트레이스(Trace)">
  <h1>HackNyang MFC</h1>
  <p><strong>Mobile Forensics Center</strong></p>
  <p>Android 기기를 공개 포렌식 도구(ADB · AndroidQF · MVT)로 검사하고, 결과를 쉬운 말로 정리해 이 컴퓨터 안에서만 보여 주는 검사 콘솔</p>
  <p>
    <img src="https://img.shields.io/badge/version-v0.3.0-C43BF5" alt="v0.3.0">
    <img src="https://img.shields.io/badge/Ubuntu-22.04-E95420?logo=ubuntu&logoColor=white" alt="Ubuntu 22.04">
    <img src="https://img.shields.io/badge/Windows-10_%7C_11-0078D4" alt="Windows 10, 11">
    <img src="https://img.shields.io/badge/Python-3.12_(uv)-3776AB?logo=python&logoColor=white" alt="Python 3.12, uv">
    <img src="https://img.shields.io/badge/FastAPI-127.0.0.1_only-009688?logo=fastapi&logoColor=white" alt="FastAPI, 127.0.0.1에서만">
    <img src="https://img.shields.io/badge/verified-AVD_%2B_synthetic-10192A" alt="AVD와 합성 자료로 검증">
    <img src="https://img.shields.io/badge/real_device-not_yet-lightgrey" alt="실기기 검증 전">
  </p>
  <p><a href="ROADMAP.md">로드맵</a> · <a href="docs/devlog/">개발 기록</a> · <a href="docs/security/vulnerabilities.md">보안 약점 기록</a></p>
  <p><a href="#핵심-기능">핵심 기능</a> · <a href="#동작-흐름">동작 흐름</a> · <a href="#화면-갤러리">화면 갤러리</a> · <a href="#아키텍처">아키텍처</a> · <a href="#빠른-시작">빠른 시작</a> · <a href="#사용-엔진과-라이선스">엔진과 라이선스</a> · <a href="#검증-기록">검증 기록</a> · <a href="#알려진-제한">알려진 제한</a></p>
</div>

<br>

MFC는 휴대폰 주인이 동의한 Android 기기를 USB(또는 에뮬레이터는 네트워크 ADB)로 연결해, Google 공식 **ADB**, MVT 프로젝트의 수집 도구 **AndroidQF**, Amnesty International이 만든 **MVT(Mobile Verification Toolkit)** 를 정해진 순서로 실행합니다. 원본 수집물은 읽기 전용으로 잠그고 SHA-256으로 고정하며, MVT 경고와 기기 설정을 **"특이사항 없음 · 보안 설정 개선 권장 · 확인 필요 · 의심 흔적 · 침해 지표 일치"** 같은 상태와 초록·주황·빨강 요약 판정으로 정리합니다. 모든 화면과 보고서는 `127.0.0.1`에서만 열리고, 검사 자료는 밖으로 보내지 않습니다.

> [!CAUTION]
> **검사 결과는 감염되지 않았음을 보장하지 않습니다.** MFC는 알려진 침해 지표(IOC)와 위험한 설정을 찾습니다. IOC에 없는 새로운 악성코드, 루트 권한이 필요한 영역, 이미 지워진 흔적은 찾지 못할 수 있습니다. 의심되면 전문 기관(예: Amnesty Security Lab, Access Now 디지털 보안 헬프라인)에 도움을 요청하세요.

> [!IMPORTANT]
> **실제 휴대폰에서는 아직 확인하지 않았습니다.** Linux판은 Android 에뮬레이터(AVD)와 합성 자료로, Windows판은 합성 자료로만 검증했습니다. Windows에서 실제 휴대폰을 끝까지 검사하려면 AndroidQF 1.8.4 정식판이 필요한데, 2026-12-25에는 아직 나오지 않았습니다. 휴대폰이 생기면 할 일은 [여기](docs/TO_VERIFY.md)에 있습니다. 본인 또는 명시적으로 동의한 사람의 기기에만 사용하세요.

## 핵심 기능

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🔎 한 번에 끝나는 검사</h3>
      <code>hacknyang scan</code> 하나로 ADB 조회 → AndroidQF 무인 수집 → 무결성 고정 → MVT 검사 → 분석까지 순서대로 실행합니다. 단계마다 성공·실패를 <code>summary.json</code>에 남기고, 실패한 검사를 "문제 없음"으로 보여 주지 않습니다.
    </td>
    <td width="50%" valign="top">
      <h3>🧭 쉬운 말 판정</h3>
      MVT 경고와 ADB 설정을 규칙 파일(<code>rules/analysis.yaml</code>)로 8가지 상태와 초록·주황·빨강 판정, "지금 할 일"로 바꿉니다. 에뮬레이터 특유의 경고는 참고 정보로 내려 보고, 교육용 테스트 IOC는 실제 탐지와 따로 표시합니다.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🔒 원본 보호</h3>
      수집물은 0400 권한과 SHA-256 매니페스트로 고정하고 AndroidQF의 <code>hashes.csv</code>와 대조합니다. MVT 실행 후 다시 해시를 확인해 분석 도구가 원본을 바꾸지 않았는지 검사합니다.
    </td>
    <td width="50%" valign="top">
      <h3>🖥️ 로컬 관리 콘솔</h3>
      개요 · 기기 · 새 검사 · 검사 기록·비교 · 보고서 · 탐지 규칙·IOC · 엔진 · Trust Center · 감사 로그. 접속 토큰 쿠키, Host·Origin·CSRF 검사, 외부 리소스 없는 CSP. 보고서는 한 파일 HTML로 저장되며 시리얼·키 지문·계정을 가립니다.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🧪 검증된 엔진만</h3>
      <code>engines.lock</code>에 검증된 버전과 SHA-256을 고정합니다. MVT는 파이썬 패키지 34개의 설치 기록(RECORD)과 PyPI wheel 해시까지 대조합니다. 새 버전은 <code>engines verify</code> 회귀 시험(골든 케이스 + 테스트 IOC)을 통과해야만 lock에 들어갑니다.
    </td>
    <td width="50%" valign="top">
      <h3>🛡️ Trust Center</h3>
      <code>hacknyang trust verify</code>가 보안 검사 10종을 다시 실행해 결과표를 자동으로 만듭니다. 각 행에 실제 도구 버전, 값을 가린 원본 증거 링크, OWASP ASVS · ISO/IEC 27037 · NIST SP 800-101 매핑(자체 해석, [원문 대조 근거](docs/security/standards-mapping.md))을 붙이고, 외부 검증 칸은 받은 것이 없으므로 비워 둡니다.
    </td>
  </tr>
</table>

## 동작 흐름

```mermaid
flowchart LR
    D["Android 기기<br/>USB 디버깅 승인"] --> A["① ADB<br/>조회 전용 명령<br/>(기기 정보·앱·설정)"]
    A --> K["adb kill-server<br/>(ADB와 AndroidQF<br/>병렬 실행 금지)"]
    K --> Q["② AndroidQF<br/>임시 collector로 수집<br/>→ 끝나면 삭제"]
    Q --> I["③ 무결성<br/>0400 잠금 · SHA-256<br/>hashes.csv 대조"]
    I --> M["④ MVT<br/>IOC 대조 · 위험 설정<br/>(인터넷 조회 끔)"]
    M --> I2["⑤ 재확인<br/>MVT 후 해시 일치"]
    I2 --> N["⑥ HackNyang 분석<br/>상태 · 판정 · 할 일"]
    N --> C["⑦ 콘솔 · 보고서<br/>127.0.0.1"]
```

| 단계 | 하는 일 | 남는 것 |
| --- | --- | --- |
| ① ADB | `getprop`, 패키지·설치 출처, 접근성·알림 접근·기기 관리자, 개발자 옵션 등 **조회 명령만** (allowlist) | `adb/*.txt`, `commands.jsonl`(시리얼 가림) |
| ② AndroidQF | 백업·APK 수집 없이 무인 실행, 수집 후 기기에 collector가 남았는지 확인 | `acquisition/` |
| ③ 무결성 | 모든 수집 파일 0400, `integrity/acquisition.sha256`, `hashes.csv` 일치·불일치 | `summary.json` integrity |
| ④ MVT | `check-androidqf`, 업데이트·IOC 갱신 확인 끔 | `mvt/` (alerts, 모듈별 결과) |
| ⑤ 재확인 | MVT가 원본을 바꾸지 않았는지 해시 재대조 | `integrity_after_mvt` |
| ⑥ 분석 | 규칙으로 상태 8종·판정·할 일, 테스트 IOC 분리 | `report/normalized.json` |
| ⑦ 콘솔 | 화면 표시, 보고서 HTML 저장 | `report/report.html` |

## 화면 갤러리

| 개요 | 검사 결과 |
|---|---|
| <img src="docs/screenshots/overview.png" alt="개요: 연결 기기, 최근 판정, 검사 횟수, IOC 갱신일, 엔진 검증, 판정 추이" width="420"> | <img src="docs/screenshots/case.png" alt="검사 결과: 요약 판정, 지금 할 일, 항목별 근거" width="420"> |
| **검사 기록·비교** | **종합 보고서** |
| <img src="docs/screenshots/cases.png" alt="검사 기록: 판정·기간 필터, 두 검사 비교" width="420"> | <img src="docs/screenshots/report.png" alt="단일 HTML 종합 보고서" width="420"> |
| **엔진** | **Trust Center** |
| <img src="docs/screenshots/engines.png" alt="엔진: 버전, SHA-256, MVT 환경 지문, 검증 상태" width="420"> | <img src="docs/screenshots/trust.png" alt="Trust Center: 10개 자체 검사, 도구 버전, 원본 증거, 표준 매핑, 외부 검증 없음" width="420"> |
| **탐지 규칙·IOC** | **기기** |
| <img src="docs/screenshots/rules.png" alt="IOC: 캠페인, 출처 기관, 날짜, 고유/전체 지표 수" width="420"> | <img src="docs/screenshots/devices.png" alt="기기: 시리얼 가림, 연결 방식, 모델, 보안 패치" width="420"> |

> [!NOTE]
> **0.2.2에서 바뀐 화면:** 마스코트가 바뀌어, 개요·검사 결과·종합 보고서 세 장은 2026-12-26에 Windows에서 예제(합성) 자료로 다시 찍었습니다. 실제 휴대폰 결과가 아닙니다. 나머지 다섯 장은 아래 조건으로 찍은 화면에서 옆 메뉴(옛 마스코트)만 잘라 낸 것입니다.
>
> **촬영 조건:** Android 에뮬레이터(AVD, Google `sdk_gphone64_x86_64`, Android 17, 보안 패치 2026-08-05)를 네트워크 ADB로 검사한 케이스(`20261210-021932-b926fd`, 개인정보 없음)를 콘솔(`127.0.0.1`)에 띄우고, 읽기 전용 GET으로 받은 페이지를 헤드리스 Firefox 130(창 폭 1440px)으로 촬영했습니다. 접속 토큰은 주소에 넣지 않았고(쿠키), 시리얼은 콘솔이 앞 두 글자만 남기고 가리며, ADB 키 지문·IP·홈 경로는 화면에 나오지 않음을 페이지 HTML 검사와 눈으로 확인했습니다. PNG 메타데이터는 지웠습니다. 검사 결과 화면은 "자세히 보기"를 펼친 상태입니다. 다크 모드·420px·빈 상태 화면과 리디자인 전후 비교는 [`docs/ui/`](docs/ui/README.md)에 있습니다.

### Windows판

| 처음 시작 | 개요(예제) |
|---|---|
| <img src="docs/screenshots/windows-guide.jpg" alt="처음 시작: 예제 검사 단추와 그림이 있는 7단계 안내" width="420"> | <img src="docs/screenshots/windows-overview.jpg" alt="개요: 예제 자료라는 안내, 판정, 지금 할 일" width="420"> |
| **엔진 준비** | **Trust Center** |
| <img src="docs/screenshots/windows-engines.jpg" alt="엔진 준비: 도구마다 있고 없음, 받는 곳, 둘 곳" width="420"> | <img src="docs/screenshots/windows-trust.jpg" alt="Windows용 Trust Center: 7가지 중 5가지 통과, 3가지 지원하지 않음" width="420"> |

> Windows판 화면은 예제 자료로 찍었습니다. 개요는 2026-12-26(0.2.2)에 찍었고, 나머지 세 장은 2026-12-25에 찍은 화면에서 옆 메뉴(옛 마스코트)만 잘라 낸 것입니다. 실제 휴대폰 결과가 아닙니다.

## 아키텍처

```mermaid
flowchart TD
    CLI["hacknyang CLI<br/>scan · analyze · serve · engines · trust"] --> SCAN["scan 오케스트레이터<br/>단계별 상태 · timeout · 인자 리스트"]
    SCAN --> ENG["엔진 실행기<br/>ADB(allowlist) · AndroidQF 래퍼 · MVT"]
    ENG --> CASE["케이스 폴더 (700/600/400)<br/>adb/ · acquisition/ · mvt/ · integrity/ · summary.json"]
    CASE --> AN["분석 엔진<br/>rules/analysis.yaml → normalized.json"]
    AN --> WEB["FastAPI 콘솔 · 127.0.0.1<br/>토큰 쿠키 · Host/Origin/CSRF · CSP"]
    WEB --> REP["보고서 HTML<br/>자체 완결 · 값 가림"]
    LOCK["engines.lock<br/>버전 · SHA-256 · MVT wheel 해시"] -.대조.-> SCAN
    TRUST["trust.yaml + evidence/<br/>trust verify 자동 생성"] -.표시.-> WEB
```

| 경로 | 역할 |
| --- | --- |
| `src/hacknyang/scan.py` | CLI와 검사 오케스트레이션(단계, 실패 기록, ADB·AndroidQF 순차 실행) |
| `src/hacknyang/engines.py` · `androidqf.py` | 엔진 실행(인자 리스트·timeout), ADB 조회 allowlist, AndroidQF 무인 응답 래퍼 |
| `src/hacknyang/case.py` | 케이스 ID·경로 검증, 권한, SHA-256 매니페스트 |
| `src/hacknyang/analyze.py` · `rules/analysis.yaml` | MVT 경고·설정 → 상태·판정·할 일 |
| `src/hacknyang/web.py` · `console.py` · `templates/` | 127.0.0.1 콘솔, 보고서 |
| `src/hacknyang/osplat.py` | Linux·Windows 차이(경로, adb 포트, 프로세스 정리) |
| `src/hacknyang/winsetup.py` · `winapp.py` · `example.py` | Windows 엔진 준비 확인, 바로가기로 켜는 실행기, 예제 검사 |
| `installer/windows/` · `scripts/build_windows.py` | Windows 설치 프로그램 |
| `src/hacknyang/enginelock.py` · `engines.lock` | 엔진 검증·버전 확인·회귀 시험 |
| `src/hacknyang/trust.py` · `docs/security/trust.yaml` · `evidence/` | 보안 검사 10종 재실행과 Trust Center 근거 |
| `scripts/release.py` | 소스 묶음, CycloneDX SBOM, SHA256SUMS |

## 빠른 시작

| 쓰는 컴퓨터 | 시작하는 법 |
| --- | --- |
| Windows 10, 11 | 바로 아래 [Windows](#windows) |
| Ubuntu 22.04 | [Linux](#linux) |

### Windows

1. [릴리스 화면](https://github.com/hacknyang-back/Mobile-Forensics-Center/releases)에서 `HackNyang-MFC-Setup-…-x64.exe`를 받습니다.
2. 받은 파일이 맞는지 확인합니다. PowerShell에서 아래 명령을 실행하고, 나온 값이 릴리스 화면의 SHA-256과 같은지 봅니다.

   ```powershell
   Get-FileHash .\HackNyang-MFC-Setup-*-x64.exe
   ```

3. 실행해서 설치합니다. 관리자 권한은 필요 없습니다. 아직 서명이 없어서 "Windows의 PC 보호" 창이 나올 수 있습니다. 2번에서 값이 같았을 때만 "추가 정보 → 실행"을 누르세요.
4. 시작 메뉴에서 **HackNyang MFC**를 켜면 브라우저에 **처음 시작** 화면이 열립니다. 휴대폰이 없어도 **예제 검사 만들기**를 누르면 모든 화면을 볼 수 있습니다.

검사 도구(adb, AndroidQF, MVT)는 들어 있지 않습니다. 엔진 화면이 무엇이 없는지, 어디서 받아 어디에 두는지 알려 줍니다. 제거는 Windows 설정의 앱 목록에서 하고, 검사 기록은 묻지 않고 지우지 않습니다. 자세한 내용: [Windows판 상태](docs/windows/PORTING.md)

### Linux

**Ubuntu 22.04 LTS + Python 3.12([uv](https://docs.astral.sh/uv/))** 에서 개발·검증했습니다. 엔진 실행 경로는 `~/HackNyangLab/tools/`로 고정되어 있습니다.

#### 1. 설치

```bash
git clone --branch v0.2.1 https://github.com/hacknyang-back/Mobile-Forensics-Center.git
cd Mobile-Forensics-Center
uv sync
```

#### 2. 검사 엔진 준비 (공식 배포처에서 직접)

| 엔진 | 받는 곳 | 놓는 곳 |
| --- | --- | --- |
| ADB (Platform-Tools 37.0.3) | dl.google.com `platform-tools-latest-linux.zip` | `~/HackNyangLab/tools/platform-tools/adb` |
| AndroidQF 1.8.3 | GitHub `mvt-project/androidqf` Releases (`checksums.txt`로 대조) | `~/HackNyangLab/tools/androidqf` |
| MVT 2026.11.30 | `uv tool install mvt==2026.11.30`, 지표는 `mvt-android download-iocs` | `~/.local/bin/mvt-android` |

설치한 엔진이 [`engines.lock`](engines.lock)과 다르면 콘솔과 보고서에 **"미검증 버전"** 이 표시됩니다. 새 버전은 `hacknyang engines verify`로 회귀 시험한 뒤에만 lock에 들어갑니다. 상세: [docs/versions.md](docs/versions.md)

#### 3. 검사와 콘솔

```bash
# 기기: 설정 → 개발자 옵션 → USB 디버깅 켜기, 연결 후 휴대폰에서 이 컴퓨터 허용
uv run hacknyang scan                     # 동의 질문 후 검사. 결과: ~/HackNyangLab/cases/<케이스 ID>/
uv run hacknyang serve                    # 터미널에 표시된 http://127.0.0.1:8765/?token=… 주소로 접속
```

기기 없이 흐름만 보려면 합성 자료로 실행합니다(결과는 실제 기기 검사가 아님).

```bash
uv run hacknyang scan --dry-run --fixture tests/fixtures/dryrun-synthetic --cases-root /tmp/mfc-demo --consent
uv run hacknyang serve --cases-root /tmp/mfc-demo
```

#### 4. 검증 도구

```bash
uv run pytest -q                          # 자동 테스트
uv run hacknyang engines check            # 엔진 새 버전 확인(설치하지 않음)
uv run hacknyang trust verify --cases-root <AVD 케이스 루트> --connect <AVD ip:port>   # 보안 검사 10종 재실행
python3 scripts/release.py && (cd dist && sha256sum -c SHA256SUMS)                       # 릴리스 산출물·SBOM
```

## 사용 엔진과 라이선스

| 구성 요소 | 제작 | 라이선스 | MFC에서의 역할 |
| --- | --- | --- | --- |
| [ADB (Android SDK Platform-Tools)](https://developer.android.com/tools/releases/platform-tools) | Google | Apache License 2.0 (Android SDK 약관) | 기기 정보·설정 조회 |
| [AndroidQF](https://github.com/mvt-project/androidqf) | MVT 프로젝트 | MVT License 1.1 | 포렌식 수집 |
| [MVT](https://github.com/mvt-project/mvt) | Amnesty International Security Lab / MVT 프로젝트 | MVT License 1.1 | IOC 대조·위험 설정 경고 |
| MVT 기본 IOC | Amnesty International, MVT 프로젝트, Échap 등 | 각 저장소 | 침해 지표 |
| 파이썬 의존성 | FastAPI, Uvicorn, Jinja2, PyYAML 등 | 각 패키지 | 콘솔·설정 ([SBOM](#빠른-시작)) |

화면에는 글꼴 [Pretendard](https://github.com/orioncactus/pretendard)(SIL OFL 1.1)와 아이콘 [Lucide](https://lucide.dev)(ISC)를 내장했습니다. 원문은 [`src/hacknyang/static/licenses/`](src/hacknyang/static/licenses)에 있습니다.

엔진은 이 저장소에 포함되지 않으며 사용자가 공식 배포처에서 직접 설치합니다. MVT License 1.1은 사용 목적에 조건이 있으니 원문을 확인하세요.

**HackNyang MFC 자체 코드와 글은 [Apache License 2.0](LICENSE)입니다.** 누구나 무료로 쓰고, 고치고, 나눠 줄 수 있습니다. 나눠 줄 때는 `LICENSE`와 [NOTICE](NOTICE)를 함께 넣고, 고친 파일에는 고쳤다고 적어 주세요. HackNyang 이름과 고양이 그림은 이 라이선스에 들어 있지 않습니다([이름과 그림](BRAND.md)). v0.2.1까지의 설치 파일에는 이 글이 들어 있지 않고, 다음 버전부터 들어갑니다.

## 검증 기록

**Windows판** 의 기록은 [Windows판 상태](docs/windows/PORTING.md)와 [Windows용 Trust Center 원자료](docs/security/trust.windows.yaml)에 따로 있습니다. 아래는 Linux판 기록입니다.

**v0.1.0**은 2026-12-09~10 VMware Ubuntu 22.04 VM과 Android 에뮬레이터(AVD, 네트워크 ADB)에서 기록했습니다. 실기기 결과는 없습니다. [보안 검증 결과표](docs/security/verification.md) · [Trust Center 원자료](docs/security/trust.yaml) · [프로젝트 상태](PROJECT_STATUS.md) · [변경 이력](CHANGELOG.md)

| 범위 | 기록 |
| --- | --- |
| 전체 흐름 (AVD) | `hacknyang scan` ADB → AndroidQF → 무결성 → MVT → 분석 완료, collector 잔존 0, 화면·보고서 일치 — VERIFIED (AVD) |
| 자동 테스트 | 265개 모두 통과 |
| 보안 검사 10종 | `hacknyang trust verify` 10/10 PASS (2026-12-10, 커밋 `3602037`): Bandit HIGH·MEDIUM 0, pip-audit 취약점 0, gitleaks 이력·작업 트리 0, ZAP active scan High·Medium·Low 0, ClamAV 파일 3,008개 감염 0, 실제 AVD 검사(430초)를 strace·TShark로 관찰해 외부 통신 0·기기 상태 변경 adb 명령 0, 수집물 해시 불일치 0, 접근 통제 테스트 41개 통과. 이번 실행에서 ZAP가 찾은 보고서 CSP 경고 3건(`style-src 'unsafe-inline'`, meta `frame-ancestors`, Content-Type 누락)은 수정 후 재검사. 같은 날 표준 매핑 정정과 UI 리디자인(커밋 `bac74db`) 뒤에 SAST·비밀정보·DAST·입력 검증·접근 통제 5종만 다시 실행해 PASS(나머지 5종은 위 실행 결과) — [Trust Center 원자료](docs/security/trust.yaml) · [결과표](docs/security/verification.md) |
| 정답지 채점 (v0.3.0) | 우리가 만든 가짜 휴대폰 1,515대에 위험을 심고 먼저 적은 정답에만 견줌. v0.2.4 → v0.3.0: 놓침 938 → 0, 잘못 위험하다고 함 3,139 → 3, 못 봤는데 괜찮다고 함 737 → 0, 판정 색이 틀린 휴대폰 143 → 0. 실제 휴대폰의 숫자가 아님 — [채점표와 과정](docs/devlog/v0.3.0-answer-key.md) |
| 엔진 무결성 | `engines verify` 통과: MVT 의존성 34개 PyPI wheel SHA-256 대조 일치, 골든 케이스 회귀 시험(테스트 IOC 양성 30 · 음성 0) |
| 탐지 실증 | TC-DET-01 기준 상태 · TC-DET-04 테스트 IOC — PASS (AVD). TC-DET-02·03 AVD 조작 대기 |
| 실기기 | **보류(테스트 기기 확보 후 진행)** — [미션 A~C와 실기기 공통 점검](PROJECT_STATUS.md#3-보류--실기기-미션-ad): 앱·권한 변화 탐지와 대응, 테스트 IOC, 수집본 변조 탐지, 오프라인·케이블 분리. 미션 D(자체 방어)는 합성 자료로 검증 |

## 알려진 제한

- **Windows판은 이식 중**: 가짜 엔진 자동 시험까지만 확인했고 실제 기기 검사는 하지 않았습니다([이식 상태](docs/windows/PORTING.md)).
- **실기기 미검증**: 공기계 USB 전체 흐름, TC-DET 실기기, 오프라인 실행(TC-SEC-23), 검사 중 케이블 분리(TC-SEC-24)는 테스트 기기 확보 후 진행합니다([PROJECT_STATUS.md](PROJECT_STATUS.md#3-보류--실기기-미션-ad)).
- **탐지 범위**: IOC 기반 탐지라 알려지지 않은 위협은 찾지 못할 수 있습니다. 루트 권한이 필요한 영역, 앱 내부 데이터, 지워진 흔적은 보지 않습니다.
- **외부 검증 없음**: 제3자 인증·침투 테스트·표준 기관 심사를 받지 않았습니다. 표준 매핑은 자체 해석입니다.
- **엔진 출처**: Platform-Tools는 Google이 공식 체크섬을 배포하지 않아 최초 해시만 고정했습니다. GitHub 배포물의 체크섬은 배포처와 같은 출처라 독립적이지 않습니다.
- **환경 고정**: 엔진·케이스 경로가 `~/HackNyangLab/`(Windows는 `%LOCALAPPDATA%\HackNyang\MFC\`) 아래로 고정되어 있고, 콘솔은 한국어만 지원합니다.
- **같은 PC의 다른 사용자**: 콘솔 토큰 쿠키는 포트를 구분하지 않습니다(같은 PC의 다른 localhost 서비스). 실행할 때마다 토큰을 새로 만듭니다.

<div align="center">
  <img src="assets/trace.png" width="160" alt=""><br><sub>트레이스(Trace)가 지키는 HackNyang MFC · Mobile Forensics Center</sub>
</div>
