# Phase 1 — 9장 검사 항목별 자동화 가능 여부

AVD와 DEVICE 열을 분리한다. DEVICE(실제 Galaxy 공기계)는 사용자 결정에 따라 단계 5에서 수행한다(→ 단계 5).

| 분류 | 검사 항목 | 담당 | AVD | DEVICE | 비고 |
|---|---|---|---|---|---|
| 시스템 | 제조사·모델·OS·보안 패치 | ADB getprop | VERIFIED (AVD) | → 단계 5 | 설정 화면 대조는 사용자 확인 대기 |
| 시스템 | 루팅 흔적 | AndroidQF root_binaries + MVT `root_binaries` | VERIFIED (AVD) — MVT `root_binaries` HIGH 1건 (userdebug 이미지 특성) | → 단계 5 | AVD에서는 정상적으로 "있음"이 나와야 함 |
| 시스템 | 개발자 옵션·USB 디버깅 | ADB `settings get global` | UNVERIFIED — 계획에 명령 미포함 | → 단계 5 | 단계 2에서 조회 명령 추가 검토 (`settings get global adb_enabled`, `development_settings_enabled`, 조회 전용) |
| 앱 | 사용자 설치 앱·설치 주체·APK 경로 | ADB pm / AQF packages.json | VERIFIED (AVD) — 사용자 앱 0개, 경로 형식 확인 | → 단계 5 | 설치 주체 출력 형식은 사용자 앱이 있어야 확인 가능(TC-DET-02) |
| 앱 | APK 해시·서명 | AQF `-download` 프로필 | N/A (기본 프로필 Download=none) | N/A | 필요 시 별도 프로필 |
| 앱 | 런처 미표시 앱 후보 | 자체 분석 | N/A (단계 3) | N/A | |
| 권한 | 접근성 | ADB settings | VERIFIED (AVD) — `null` | → 단계 5 | 켜짐 상태 형식은 TC-DET-03 |
| 권한 | 알림 접근 | ADB settings | VERIFIED (AVD) — 시스템 2개 | → 단계 5 | |
| 권한 | 기기 관리자 | ADB dumpsys device_policy | VERIFIED (AVD) — 활성 관리자 0 | → 단계 5 | 관리자 있는 형식 미확인 |
| 권한 | 다른 앱 위 표시·외부 APK 설치·사용정보·모든 파일 | ADB dumpsys package / appops | 부분 — `dumpsys package` 실행 VERIFIED (AVD), 항목별 해석 UNVERIFIED | → 단계 5 | |
| 네트워크 | VPN·네트워크 사용 | ADB | UNVERIFIED — 미실행 | → 단계 5 | |
| 인증서 | 사용자 설치 인증서 | 지원 범위/수동 | UNVERIFIED | → 단계 5 | 수동 확인 안내 후보 |
| 포렌식 | 로그·진단·프로세스·패키지 | AndroidQF | VERIFIED (AVD) — 수집 완료, pull 실패 4건(kmsg 등) | → 단계 5 | |
| 포렌식 | IOC 대조 | MVT | VERIFIED (AVD) — 폴더 입력, IOC 11494개 | → 단계 5 | |
| 계정 | WhatsApp·카카오톡 연결 기기, 2단계 인증 | 수동 안내 | N/A (자동화 안 함) | N/A | |
| 보안 | Play Protect | 지원 범위/수동 | UNVERIFIED | → 단계 5 | Google APIs 이미지에는 Play 없음 |
| 운영 | 오프라인 수집·분석 | — | N/A (AVD는 네트워크 ADB) | → 단계 5 | P1-20, 공기계 |
| 운영 | collector 잔존 | ADB ls | VERIFIED (AVD) — 없음 | → 단계 5 | |
