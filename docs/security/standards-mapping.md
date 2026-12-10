# 표준 매핑 원문 대조 (2026-12-10)

Trust Center의 표준 매핑(`src/hacknyang/trust.py`의 `CHECKS`)에 쓴 조항 번호를 원문과 대조한 기록이다. 매핑은 HackNyang의 자체 해석이며 인증이나 충족 선언이 아니다. 표에 있는 조항과 `CHECKS`의 조항이 다르면 `tests/security/test_trust.py`가 실패한다.

## 확인한 출처

| 표준 | 출처 | 받은 파일 SHA-256 | 확인 범위 |
|---|---|---|---|
| OWASP ASVS 4.0.3 | [OWASP/ASVS 저장소 태그 v4.0.3, 영문 CSV](https://raw.githubusercontent.com/OWASP/ASVS/v4.0.3/4.0/docs_en/OWASP%20Application%20Security%20Verification%20Standard%204.0.3-en.csv) | `debad938866cddb9c673c1d12045284d0dfe3e7edea46c19ad0b659ecb8a3951` | 번호와 요구사항 전문 |
| NIST SP 800-101 Rev.1 (2014-05) | [NIST 공식 PDF](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-101r1.pdf) | `efd3f02258276fb294d62a73bb0a6ec80051fd625d5197584220beaface31718` | 번호와 해당 절 본문 |
| ISO/IEC 27037:2012 | [iTeh 공개 미리보기 PDF](https://cdn.standards.iteh.ai/samples/44381/4002941492f247deac2a7bca1bc69e5b/ISO-IEC-27037-2012.pdf) ([ISO 표준 페이지](https://www.iso.org/standard/44381.html)) | `78cd80cce52af7b5ab7700ea1dfd573d85f197bc1150321794cb910364853e0b` | **목차(번호·제목)와 1~4장만.** 5장 이후 본문은 유료라 확인하지 못함 |

ASVS는 5.0에서 번호 체계가 바뀌었으므로 버전(4.0.3)을 항상 함께 적는다.

## OWASP ASVS 4.0.3

| 조항 | 원문 요지 | 쓰는 검사 |
|---|---|---|
| V2.10.4 | 비밀번호·API 키 등을 소스 코드와 저장소에 두지 않음 | secret |
| V3.4.2 | 쿠키 세션 토큰에 HttpOnly | access |
| V3.4.3 | 쿠키 세션 토큰에 SameSite | access |
| V4.1.1 | 신뢰할 수 있는 서비스 계층에서 접근 통제 적용 | access |
| V4.2.2 | CSRF 방어 | dast, access |
| V5.1.3 | 모든 입력을 허용 목록으로 검증 | input |
| V5.1.4 | 구조화된 데이터를 타입·스키마·길이·패턴으로 검증 | input |
| V5.3.3 | 문맥에 맞는 출력 이스케이프로 XSS 방어 | dast, input |
| V5.3.8 | OS 명령 삽입 방어, 매개변수화된 OS 호출 | sast, input |
| V10.2.1 | 소스와 제3자 라이브러리에 무단 외부 통신·수집 기능 없음 | network, behavior |
| V10.2.5 | 소스와 제3자 라이브러리에 악성 코드 없음 (ClamAV는 알려진 시그니처만 확인) | malware |
| V12.3.1 | 사용자가 준 파일 이름을 직접 쓰지 않음, 경로 이탈 방어 | input |
| V14.2.1 | 모든 구성요소를 최신으로 유지, 의존성 검사 도구 사용 권장 | sca |
| V14.4.1 | 모든 응답에 Content-Type(문자셋 포함) | dast |
| V14.4.3 | CSP 응답 헤더 | dast |
| V14.4.4 | `X-Content-Type-Options: nosniff` | dast |
| V14.4.7 | 다른 사이트에서 프레임 삽입 차단(frame-ancestors) | dast |

콘솔은 127.0.0.1 평문 HTTP라 V3.4.1(Secure 쿠키), V3.4.4(`__Host-` 접두사), V14.4.5(HSTS)는 충족하지 않는다. 그래서 절 전체(V3.4, V14.4)가 아니라 확인한 조항만 적는다.

## ISO/IEC 27037:2012

| 조항 | 원문 제목(목차) | 쓰는 검사 |
|---|---|---|
| 5.4.4 | Acquisition | behavior |
| 5.4.5 | Preservation (정의 3.15: 잠재적 디지털 증거의 무결성·원래 상태를 유지하고 보호하는 과정) | integrity, access |

## NIST SP 800-101 Rev.1

| 조항 | 원문 제목과 근거 | 쓰는 검사 |
|---|---|---|
| 3.4 | Forensic Tool Capabilities — 기기에 대한 쓰기 요청을 막고, 증거 파일의 암호학적 해시를 계산해 계속 같은지 확인(본문 26쪽 "Forensic Hash Validation") | integrity, behavior |
| 4.4 | Packaging, Transporting, and Storing Evidence — 접근이 통제된 안전한 곳에 보관(원문은 물리 보관, 파일 권한은 우리 해석) | access |
| 5.3 | Mobile Device Memory Acquisition — 다룰 때 기기 상태를 바꾸지 않도록 주의 | behavior |

## 고친 것

| 검사 | 이전 | 문제 | 지금 |
|---|---|---|---|
| input | ISO 5.3.2 반복성 · 5.3.3 재현성 | **번호 오류.** 5.3.2는 Auditability이고 반복성은 5.3.3, 재현성은 5.3.4. 또 입력 검증 테스트는 증거 처리 과정의 반복성·재현성 시험이 아님(정의 3.17·3.18) | 제거 |
| malware | ISO 5.3.4 정당성 | **번호 오류.** 5.3.4는 Reproducibility, 정당성(Justifiability)은 5.3.5. 또 악성코드 검사를 정당성에 잇는 근거를 본문에서 확인하지 못함 | 제거 |
| malware | NIST 3 포렌식 도구 | 3장(3.4)의 도구 검증은 시험 데이터로 결과를 평가하는 것이지 악성코드 검사가 아님 | 제거 |
| network | NIST 4.3 격리 | 4.3은 **휴대 기기**를 무선망에서 격리하는 절. 검사 PC의 외부 통신 측정이 아님 | 제거 |
| integrity | NIST 4 보존 · 5 획득(해시 검증) | 해시 검증은 3.4에 있음 | 3.4 |
| integrity | ISO 6.1 연계 보관 | 번호는 맞지만 연계 보관은 증거의 이동·취급 기록이고 해시 대조가 아님 | 제거 |
| behavior | NIST 5 획득 | 장 단위라 근거를 짚을 수 없음 | 3.4 · 5.3 |
| access | NIST 4.4 보관 | 번호는 맞고 제목이 줄어 있음 | 4.4 포장·운송·보관 |
| dast, access, input | ASVS 절 단위(V3.4, V4.1, V5.1, V5.3, V12.3, V14.4) | 번호는 맞지만 확인하지 않은 조항까지 포함 | 확인한 조항만 |
| dast | ASVS V3.4 쿠키 | ZAP에는 세션 쿠키를 직접 넣어 주므로 쿠키 속성 확인이 아님. 테스트가 확인하는 access로 옮김 | 제거 |
| malware | ASVS V10.2 | 절 단위 | V10.2.5 |
| sca | ASVS V14.2.1 "취약점 점검" | 번호는 맞지만 원문은 "최신 유지" | 설명 수정 |

그대로 둔 것: sast V5.3.8, secret V2.10.4, network·behavior V10.2.1, behavior ISO 5.4.4, integrity·access ISO 5.4.5.
