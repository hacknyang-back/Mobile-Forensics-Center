"""정답: 이런 휴대폰이면 사람이 무엇이라고 말해야 하나.

이 파일은 제품의 analyze.py와 rules/analysis.yaml을 불러오지 않는다. 불러와서 계산하면 규칙이 틀려도 정답이 함께 틀려
영영 모른다. 아래 문장은 01 문서 9장(무엇을 보나)과 12장(어떻게 말하나), Android의 뜻만 보고 사람이 정했다.

say:  화면의 제목이나 설명, 근거에 이 가운데 하나는 있어야 한다(사람이 읽고 알아들을 말).
state: 01 문서 12장의 상태. 이보다 약하면 놓친 것이고, 이보다 세면 잘못 겁준 것이다.
counts: 전체 판정 색에 넣어야 하는가.
"""
from __future__ import annotations

OK, SET, CHECK, SUS, IOC, FAIL = ("특이사항 없음", "보안 설정 개선 권장", "확인 필요", "의심 흔적 발견",
                                  "침해 지표 일치", "검사 실패")
RANK = {OK: 0, SET: 1, CHECK: 1, SUS: 2, IOC: 3}

# ---------------------------------------------------------------- 심은 것
PLANTED: dict[str, dict] = {
    "sideload": dict(state=CHECK, say=("스토어 외", "스토어 밖", "브라우저로 설치", "설치 파일", "third party store"),
        sentence="스토어 밖에서 깐 앱이 있다. 직접 깐 것인지 확인한다.",
        why="문자나 메신저 링크로 깔게 하는 악성 앱의 흔한 길이다. 회사 앱일 수도 있어 악성이라고 하지 않는다."),
    "accessibility": dict(state=CHECK, say=("접근성",),
        sentence="이 앱이 화면을 읽을 수 있다. 직접 켠 것인지 확인한다.",
        why="접근성 권한은 화면 내용과 입력을 볼 수 있다. 보조 앱도 쓰므로 확인 필요에서 멈춘다."),
    "notification": dict(state=CHECK, say=("알림 접근",),
        sentence="이 앱이 알림을 읽을 수 있다. 직접 켠 것인지 확인한다.",
        why="알림에는 인증 번호와 메신저 내용이 나온다."),
    "admin": dict(state=CHECK, say=("기기 관리자",),
        sentence="이 앱이 휴대폰을 제어할 수 있다. 직접 허용한 것인지 확인한다.",
        why="잠금과 초기화를 할 수 있고 지우기도 어렵다. 회사 관리 앱은 정상적으로 쓴다."),
    "perms": dict(state=CHECK, say=("민감 권한", "권한"),
        sentence="이 앱에 문자, 통화, 마이크, 위치 같은 권한이 허용돼 있다. 정말 필요한지 확인한다.",
        why="위험 권한만으로 악성이라고 하지 않는다(12장). 그래도 어떤 권한인지는 빠짐없이 말한다."),
    "root_binary": dict(state=SUS, say=("루팅",),
        sentence="루팅 도구 파일이 있다.",
        why="판매된 휴대폰에는 없는 파일이다. 본인이 한 것이 아니면 다른 사람이 전체 권한을 얻은 흔적이다."),
    "root_app": dict(state=CHECK, say=("루팅",),
        sentence="루팅 관련 앱이 깔려 있다. 직접 깐 것인지 확인한다.",
        why="앱이 있다는 것만으로 루팅됐다고 할 수 없다."),
    "system_rw": dict(state=SUS, say=("/system", "시스템 영역"),
        sentence="시스템 영역이 고쳐 쓸 수 있게 열려 있다.",
        why="판매된 휴대폰의 시스템 영역은 읽기 전용이다."),
    "patch_old": dict(state=SET, say=("보안 패치",),
        sentence="보안 업데이트가 오래됐다. 업데이트한다.",
        why="기준은 90일이다. 침해 증거가 아니라 고칠 설정이다."),
    "usb_on": dict(state=SET, say=("USB 디버깅",),
        sentence="USB 디버깅이 켜져 있다. 검사가 끝나면 끈다.", why="연결된 PC가 자료를 볼 수 있다."),
    "dev_on": dict(state=SET, say=("개발자 옵션",),
        sentence="개발자 옵션이 켜져 있다. 검사가 끝나면 끈다.", why="USB 디버깅이 이 안에 있다."),
    "security_off": dict(state=CHECK, say=("보안 앱",),
        sentence="보안을 맡은 시스템 앱이 꺼져 있다.", why="악성 앱은 자기를 찾는 것을 먼저 끈다."),
    "update_off": dict(state=CHECK, say=("업데이트",),
        sentence="시스템 업데이트를 맡은 앱이 꺼져 있다.", why="보안 업데이트를 받지 못한다."),
    "verifier_off": dict(state=CHECK, say=("시스템 설정", "설치 검증", "설치 검사"),
        sentence="앱 설치 검사가 꺼져 있다.", why="나쁜 앱을 깔 때 막아 주는 검사다."),
    "report_off": dict(state=CHECK, say=("오류 보고", "보고"),
        sentence="오류 보고 보내기가 꺼져 있다. 직접 끈 것인지 확인한다.",
        why="많은 사람이 일부러 끈다. 보안 검사를 끈 것처럼 말하면 틀린 말이다. 그러나 MVT가 말한 것을 숨기지는 않는다."),
    "other_pc": dict(state=CHECK, say=("승인한 PC", "다른 PC"),
        sentence="검사한 PC가 아닌 다른 PC가 이 휴대폰을 조회할 수 있게 허락돼 있다.",
        why="그 PC가 누구 것인지는 자료로 알 수 없다."),
    "shell_used": dict(state=CHECK, say=("PC 연결",),
        sentence="PC에서 USB 디버깅으로 다룬 기록이 있다. 본인이 한 것인지 확인한다.",
        why="이번 검사도 같은 기록을 남긴다. 그래서 시각을 함께 보여 준다."),
    "can_install": dict(state=CHECK, say=("다른 앱을 설치", "출처를 알 수 없는 앱", "REQUEST_INSTALL_PACKAGES"),
        sentence="사용자가 깐 이 앱이 다른 앱을 설치하려 한 기록이 있다.",
        why="먼저 깐 앱이 나쁜 앱을 더 까는 일이 흔하다."),
    "test_ioc": dict(state=IOC, say=("IOC", "침해 지표"), counts=False,
        sentence="교육용 테스트 지표와 일치했다. 실제 탐지가 아니다.",
        why="연습용이라 전체 판정에 넣지 않는다(12장: 테스트 IOC 결과는 실제 탐지 결과와 분리한다)."),
    "real_ioc": dict(state=IOC, say=("IOC", "침해 지표"),
        sentence="알려진 침해 지표와 일치했다. 감염이 확정된 것은 아니다.", why="지표 일치는 가장 센 신호다."),
    "dev_build": dict(state=CHECK, say=("개발용 빌드",),
        sentence="판매용이 아닌 개발용 시스템이다.", why="진짜 휴대폰이면 다른 사람이 시스템을 바꿔 놓은 것일 수 있다."),
    # 에뮬레이터라서 원래 그런 것: 말은 하되 전체 판정에는 넣지 않는다
    "emulator_build": dict(state=CHECK, say=("개발용 빌드",), counts=False,
        sentence="에뮬레이터라 개발용 시스템이다.", why="에뮬레이터는 원래 이렇다."),
    "emulator_su": dict(state=CHECK, say=("루팅",), counts=False,
        sentence="에뮬레이터 이미지에 원래 들어 있는 su다.", why="/system/xbin/su 하나는 이미지의 일부다. 다른 자리의 것은 아니다."),
    "emulator_setting": dict(state=CHECK, say=("시스템 설정", "설치 검증", "설치 검사"), counts=False,
        sentence="에뮬레이터라 PC에서 깐 앱을 검사하지 않는다.", why="에뮬레이터의 기본값이다."),
}

# ---------------------------------------------------------------- 멀쩡한 것: 어떤 상태로도 겁주지 않는다
HARMLESS = {
    "store_app": "Play나 갤럭시 스토어에서 받은 보통 앱이다.",
    "system_accessibility": "처음부터 들어 있는 보조 기능(TalkBack)이다. 켜져 있어도, 꺼져 있어도 위험하지 않다.",
    "system_notification": "처음부터 들어 있는 앱의 알림 접근이다.",
    "system_admin": "내 기기 찾기처럼 처음부터 들어 있는 기기 관리자다.",
    "system_install": "내 파일이나 브라우저처럼 처음부터 들어 있는 앱의 설치 기록이다.",
    "light_perms": "알림 보내기, 블루투스, 사진 고르기 같은 가벼운 권한이다. 거부한 권한도 여기에 든다.",
    "similar_name": "위험한 앱과 이름만 비슷한 멀쩡한 앱이다.",
    "own_key": "지금 검사하는 이 PC의 키다.",
    "emulator_space": "에뮬레이터에서 사용자 앱처럼 보이는 시스템 구성 요소(com.android.privatespace)다.",
}

# ---------------------------------------------------------------- 못 본 것: 반드시 "검사 실패"로 말한다
# say: 무엇을 못 봤는지 알아들을 말(제품이 조회 이름을 그대로 적은 것도 인정한다). fine: 이 말이 "특이사항 없음"으로 나오면 거짓말
UNSEEN: dict[str, dict] = {
    "packages_third_party": dict(say=("앱 목록", "packages_third_party"), fine=("사용자 설치 앱",)),
    "app_list_cut": dict(say=("앱 목록",), fine=()),
    "accessibility_services": dict(say=("접근성", "accessibility_services"), fine=()),
    "notification_listeners": dict(say=("알림 접근", "notification_listeners"), fine=()),
    "device_policy": dict(say=("기기 관리자", "device_policy"), fine=()),
    "prop_ro.build.version.security_patch": dict(say=("보안 패치", "security_patch"), fine=("보안 패치",)),
    "patch_future": dict(say=("보안 패치",), fine=("보안 패치",)),
    "adb_enabled": dict(say=("USB 디버깅", "adb_enabled"), fine=("USB 디버깅",)),
    "development_settings_enabled": dict(say=("개발자 옵션", "development_settings_enabled"), fine=("개발자 옵션",)),
    "packages_system": dict(say=("packages_system", "시스템 앱 목록"), fine=()),
    "processes": dict(say=("processes", "프로세스"), fine=()),
    "dump": dict(say=("권한", "앱 상세", "package_dump"), fine=()),
    "root_binaries.json": dict(say=("루팅", "root_binaries"), fine=()),
    "mounts.json": dict(say=("mounts", "시스템 영역"), fine=()),
    "packages.json": dict(say=("packages.json", "aqf_packages"), fine=()),
    "getprop.txt": dict(say=("getprop",), fine=()),
    "settings_global.txt": dict(say=("settings_global", "aqf_settings"), fine=()),
    "settings_secure.txt": dict(say=("settings_secure", "aqf_settings"), fine=()),
    "files.json": dict(say=("files.json", "aqf_files"), fine=()),
    "bugreport.zip": dict(say=("bugreport",), fine=()),
    "androidqf": dict(say=("AndroidQF",), fine=()),
    "aqf_module": dict(say=("AndroidQF",), fine=()),
    "mvt": dict(say=("MVT", "침해 지표"), fine=("일치한 항목 없음",)),
    "mvt_module": dict(say=("MVT",), fine=("일치한 항목 없음",)),
    "ioc_none": dict(say=("침해 지표",), fine=("일치한 항목 없음",)),
    "ioc_old": dict(say=("침해 지표", "지표"), fine=()),
}

# Android 문서의 권한 묶음(문자, 통화 기록, 전화, 연락처, 마이크, 카메라, 위치)에서 사람이 고른 것.
# 전화 가로채기에 쓰는 권한(걸려 온 전화 받기, 거는 전화 바꾸기, 통화 기록 고치기)도 문자 읽기와 같은 무게로 본다.
RISKY_PERMS = ["READ_SMS", "RECEIVE_SMS", "SEND_SMS", "RECEIVE_MMS", "READ_CALL_LOG", "WRITE_CALL_LOG",
               "PROCESS_OUTGOING_CALLS", "ANSWER_PHONE_CALLS", "READ_CONTACTS", "RECORD_AUDIO", "CAMERA",
               "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_PHONE_STATE"]
LIGHT_PERMS = ["POST_NOTIFICATIONS", "BLUETOOTH_CONNECT", "READ_MEDIA_IMAGES", "ACTIVITY_RECOGNITION"]

PATCH_LIMIT_DAYS = 90      # 01 문서와 README가 약속한 기준
PATCH_FUTURE_DAYS = 31     # 패치 날짜는 한 달쯤 앞설 수 있다. 그보다 앞이면 날짜를 믿을 수 없다
IOC_OLD_DAYS = 30          # README와 콘솔이 약속한 기준


def colour(planted: list[dict], unseen: list[dict]) -> tuple[str, str]:
    """전체 판정 색과 까닭."""
    states = {p["state"] for p in planted if p["counts"]}
    if states & {SUS, IOC}:
        return "red", "침해와 관련될 수 있는 흔적을 보았다."
    if states:
        return "orange", "직접 확인하거나 바꿀 것이 있다."
    if unseen:
        return "orange", "위험한 것은 보지 못했지만 못 본 곳이 있어 괜찮다고 할 수 없다."
    return "green", "볼 수 있는 것을 모두 보았고 위험한 것이 없다."
