# UI 리디자인 전후 (2026-12-10)

이 폴더는 2026-12-10의 기록입니다. 화면에는 0.2.2에서 바꾸기 전의 마스코트(Sentinel)와 판정 패널의 눈이 보입니다.

| Trust Center 전 | Trust Center 후 |
|---|---|
| <img src="before/trust.png" alt="이전 Trust Center: 좁은 열에서 글자가 세로로 쪼개짐" width="420"> | <img src="after/trust.png" alt="새 Trust Center: 5열 표, 외부 검증 열이 한 줄" width="420"> |

| 화면 | 전 | 후 |
|---|---|---|
| 개요 | [전](before/overview.png) | [후](after/overview.png) |
| 개요 420px | [전](before/overview-420.png) | [후](after/overview-420.png) |
| 개요 빈 상태 | [전](before/overview-empty.png) | [후](after/overview-empty.png) |
| 기기 | [전](before/devices.png) | [후](after/devices.png) |
| 새 검사 | [전](before/new.png) | [후](after/new.png) |
| 검사 진행 | [전](before/progress.png) | [후](after/progress.png) |
| 검사 기록 | [전](before/cases.png) | [후](after/cases.png) |
| 검사 기록 420px | [전](before/cases-420.png) | [후](after/cases-420.png) |
| 검사 결과 | [전](before/case.png) | [후](after/case.png) |
| 케이스 비교 | [전](before/compare.png) | [후](after/compare.png) |
| 보고서 목록 | [전](before/reports.png) | [후](after/reports.png) |
| 종합 보고서 | [전](before/report.png) | [후](after/report.png) |
| 탐지 규칙·IOC | [전](before/rules.png) | [후](after/rules.png) |
| 엔진 | [전](before/engines.png) | [후](after/engines.png) |
| Trust Center | [전](before/trust.png) | [후](after/trust.png) |
| Trust Center 420px | [전](before/trust-420.png) | [후](after/trust-420.png) |
| 감사 로그 | [전](before/audit.png) | [후](after/audit.png) |

새로 추가한 상태: [audit-420](after/audit-420.png), [case-420](after/case-420.png), [case-dark](after/case-dark.png), [cases-dark](after/cases-dark.png), [cases-empty](after/cases-empty.png), [devices-420](after/devices-420.png), [devices-empty](after/devices-empty.png), [engines-420](after/engines-420.png), [menu-420](after/menu-420.png), [new-420](after/new-420.png), [new-dark](after/new-dark.png), [overview-dark](after/overview-dark.png), [reports-420](after/reports-420.png), [rules-420](after/rules-420.png), [trust-dark](after/trust-dark.png)

## 정한 규칙
- 남색은 구조, 보라는 조작과 현재 위치에만 쓴다. 상태 색은 초록(이상 없음), 주황(확인 필요), 빨강(위협·실패), 회색(직접 확인·미지원) 네 가지. 색만으로 구분하지 않도록 모양과 글자를 함께 쓴다.
- 판정 패널의 Sentinel 눈이 판정을 따른다: 초록은 웃는 눈, 주황은 뜬 눈, 빨강은 치켜뜬 눈, 판정 없음은 감은 눈.
- 색은 `src/hacknyang/static/app.css` 맨 위의 `light-dark()` 변수에서만 정의한다(Firefox 120+, Chrome 123+, Safari 17.5+).

## 확인한 것
- 헤드리스 Firefox로 3회 찍어 보며 수정. 폭 500~1920px 9종 × 13개 화면에서 가로 넘침 0. 화면 밝기 전환과 모바일 메뉴는 실제 클릭으로 확인.
- 본문·상태 글자 대비 4.5:1 이상(밝은·어두운 모두, 계산값).
- AVD 자료만 사용. 13개 화면 HTML에서 IP·홈 경로·계정·호스트 이름·MAC·토큰·이메일·에뮬레이터 시리얼 검색 0건, PNG 메타데이터 제거.
- 초록·빨강·판정 없음 패널은 합성 자료로만 확인했다(AVD 검사는 모두 주황). 420px 이외의 실제 휴대폰, Chrome·Safari에서는 확인하지 않았다.
