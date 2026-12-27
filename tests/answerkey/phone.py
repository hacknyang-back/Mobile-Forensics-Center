"""가짜 휴대폰: 무엇을 심을지 먼저 정하고(plan), 정답을 적고(key), 그다음에 자료를 만든다(render).

모두 글로 된 가짜 자료다. 실제 휴대폰, 실제 악성 앱, 남의 자료는 쓰지 않는다. 앱 이름은 example과 sample뿐이고,
시스템 앱, 스토어, 루팅 앱의 이름만 널리 알려진 진짜 이름이다.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import random
import zipfile
from datetime import datetime, timedelta, timezone

import answers as A

SERIAL = "R5CTSECRET01"
ACCOUNT = "minji.secret@example.com"
PHONE_NO = "010-1234-5678"
PLAY, GALAXY = "com.android.vending", "com.sec.android.app.samsungapps"
TALKBACK = "com.google.android.marvin.talkback"
SYSTEM_APPS = ["android", "com.android.settings", "com.android.shell", TALKBACK, "com.google.android.gms",
               "com.android.chrome", "com.samsung.android.app.omcagent", "com.sec.android.app.myfiles", "com.wssyncmldm"]
# 스토어 밖 설치 주체. 이름이 스토어와 비슷한 가짜도 있다
OUTSIDE = ["null", "null", "null", "com.google.android.packageinstaller", "com.android.chrome", "org.fdroid.fdroid",
           "com.android.vending.update", "com.android.vendingx", "com.xiaomi.market"]
ROOT_PATHS = ["/system/bin/su", "/data/local/xbin/su", "/sbin/magisk", "/system/xbin/supersu", "/system/xbin/busybox"]
VENDORS = [("samsung", "SM-S942N"), ("Google", "Pixel 11"), ("Xiaomi", "2411DRN47C"), ("HUAWEI", "CLT-L29"),
           ("LGE", "LM-V500N"), ("samsung", "갤럭시 <b>S26</b>"), ("OPPO", "CPH\u202e2609"), ("Example", "\x1b[31m빨강\x1b[0m")]
ANDROID = [("5.1", 22), ("7.0", 24), ("9", 28), ("11", 30), ("13", 33), ("14", 34), ("16", 36)]
WORDS = ["bank", "notes", "memo", "flash", "camera", "talk", "game", "map", "music", "radio", "wallet", "school",
         "diary", "photo", "clock", "taxi", "movie", "book", "lens", "mail"]
# 겹친 이름, 아주 긴 조각, 16진수처럼 보이는 조각, 전화번호처럼 보이는 조각(무작위 이름은 악성 앱에 흔하다)
ODD_NAMES = ["com.example.qwertyuiopasdfghjklzxcvbnmqwertyuiopa.app", "com.example.deadbeefdeadbeefcafe.app",
             "com.example.n01012345678.app", "com.example.a_1.B2.c3", "kr.co.example.app.app.app"]
ERROR_TEXT = {
    "pm": "cmd: Failure calling service package: Broken pipe (32)\n",
    "settings": "\nException occurred while executing 'get':\njava.lang.SecurityException: Permission Denial: get-setting\n",
    "dumpsys": "Can't find service: {name}\n",
}
KIND = {"packages_third_party": "pm", "packages_system": "pm", "accessibility_services": "settings",
        "notification_listeners": "settings", "adb_enabled": "settings", "development_settings_enabled": "settings",
        "device_policy": "dumpsys"}
ACQ_FILES = ["root_binaries.json", "mounts.json", "packages.json", "getprop.txt", "settings_global.txt",
             "settings_secure.txt", "files.json", "bugreport.zip"]
MVT_MODULES = ["aqf_packages", "aqf_settings", "root_binaries", "dumpsys_accessibility"]


def today():
    return datetime.now(timezone.utc).date()


# ================================================================ 1. 무엇을 심을지 정하기

def _name(r: random.Random, used: set) -> str:
    while True:
        n = f"{r.choice(['com.example', 'org.sample', 'kr.co.example', 'net.sample.kr'])}.{r.choice(WORDS)}{r.choice(['', '', r.randint(2, 99)])}"
        if n not in used:
            used.add(n)
            return n


def make_plan(seed: int, big: bool = False) -> dict:
    """씨앗 하나로 휴대폰 한 대. 같은 씨앗은 늘 같은 휴대폰이다."""
    r = random.Random(seed)
    yes = lambda p: r.random() < p  # noqa: E731
    used: set[str] = set()
    vendor, model = r.choice(VENDORS)
    android, sdk = r.choice(ANDROID)
    calm = yes(0.25)  # 아무것도 심지 않은 휴대폰. 조용한 거짓말(초록)은 여기서만 드러난다
    p = {"seed": seed, "vendor": vendor, "model": model, "android": android, "sdk": sdk,
         "newline": r.choice(["\n", "\n", "\r\n", "\r\r\n"]), "emulator": not calm and yes(0.15), "build_type": "user",
         "usb": not calm and yes(0.8), "patch_age": r.choice([0, 30, 89, 90]), "apps": [], "disabled": [],
         "acc": [], "acc_off": [], "notif": [], "admin": [], "root": [], "system_rw": False,
         "global": {}, "secure": {}, "other_keys": [], "shell_used": False, "install_ops": [], "ioc": [],
         "ioc_age": r.choice([0, 3, 29, 30]), "ioc_count": 1200, "crash_record": yes(0.5), "troubles": []}
    for _ in range(r.randint(0, 8) if not big else r.randint(285, 460)):
        p["apps"].append({"name": _name(r, used) if not big else f"com.example.store{len(p['apps'])}",
                          "installer": r.choice([PLAY, PLAY, GALAXY]), "perms": [], "light": r.sample(A.LIGHT_PERMS, r.randint(0, 3))})

    def app(installer=None) -> dict:
        """새 앱이거나 이미 있는 앱(여러 가지를 한 앱에 겹쳐 심는다)."""
        if p["apps"] and yes(0.4) and installer is None:
            return r.choice(p["apps"])
        name = r.choice(ODD_NAMES) if yes(0.2) else _name(r, used)
        found = next((a for a in p["apps"] if a["name"] == name), None)
        if not found:
            used.add(name)
            found = {"name": name, "installer": installer or PLAY, "perms": [], "light": []}
            p["apps"].append(found)
        elif installer:
            found["installer"] = installer
        return found

    if not calm:
        for _ in range(r.randint(0, 2)):
            app(r.choice(OUTSIDE))
        for key in ("acc", "notif", "admin"):
            for _ in range(yes(0.35) + yes(0.1)):
                n = app()["name"]
                p[key] += [n] if n not in p[key] else []
        for _ in range(yes(0.5) + yes(0.2)):
            app()["perms"] = r.sample(A.RISKY_PERMS, r.randint(1, 6))
        if yes(0.15):
            p["apps"].append({"name": r.choice(["com.topjohnwu.magisk", "eu.chainfire.supersu"]), "installer": r.choice([PLAY, "null"]),
                              "perms": [], "light": []})
        if p["emulator"]:
            p["build_type"] = r.choice(["userdebug", "eng", "user"])
            p["root"] += ["/system/xbin/su"] if p["build_type"] != "user" else []
            p["apps"] += [{"name": "com.android.privatespace.helper", "installer": "null", "perms": [], "light": []}] if yes(0.3) else []
        elif yes(0.06):
            p["build_type"] = "userdebug"
        p["root"] += r.sample(ROOT_PATHS, r.randint(1, 2)) if yes(0.15) else []
        p["system_rw"] = yes(0.08)
        p["patch_age"] = r.choice([0, 30, 89, 90, 91, 120, 200, 400, 3000, -10, -400])
        p["disabled"] = [n for n in ("com.samsung.android.app.omcagent", "com.wssyncmldm") if yes(0.12)]
        for k, prob in (("package_verifier_enable", 0.12), ("verifier_verify_adb_installs", 0.1)):
            p["global"].update({k: "0"} if yes(prob) else {})
        p["global"].update({"samsung_errorlog_agree": "0"} if vendor == "samsung" and yes(0.25) else {})
        p["other_keys"] = r.sample(["alice@laptop", "DESKTOP-SECRET1@pc", "unknown"], yes(0.25) + yes(0.1))
        p["shell_used"] = p["usb"] and yes(0.4)
        p["install_ops"] = [app()["name"]] if yes(0.15) else []
        for test in (True, False):
            if yes(0.12):  # 한 앱이 두 지표에 걸리면 MVT는 먼저 찾은 하나만 말한다 → 겹치지 않게 심는다
                n = app()["name"]
                p["ioc"] += [{"app": n, "test": test}] if n not in {i["app"] for i in p["ioc"]} else []
        p["ioc_age"] = r.choice([0, 3, 29, 30, 30, 31, 200, None])
    # 멀쩡한데 헷갈리는 것
    p["acc"] += [TALKBACK] if yes(0.3) else []
    p["acc_off"] = [TALKBACK] if TALKBACK not in p["acc"] and yes(0.5) else []
    p["notif"] += ["com.android.settings"] if yes(0.5) else []
    p["admin"] += ["com.google.android.gms"] if yes(0.5) else []
    p["install_ops"] += ["com.sec.android.app.myfiles"] if yes(0.3) else []
    p["global"].update({k: "1" for k in ("package_verifier_enable",) if k not in p["global"] and yes(0.5)})
    if p["apps"] and yes(0.4):  # 이름이 비슷한 멀쩡한 앱
        twin = r.choice(p["apps"])["name"] + r.choice(["2", ".pro", "_new"])
        if twin not in {a["name"] for a in p["apps"]}:
            p["apps"].append({"name": twin, "installer": PLAY, "perms": [], "light": ["POST_NOTIFICATIONS"]})
    r.shuffle(p["apps"])
    if yes(0.6):
        p["troubles"] = _troubles(r, p)
    # 검토에서 정답지에 없다고 알려 준 둘. 다른 주사위를 써서 앞에서 정한 휴대폰은 바뀌지 않는다
    r2 = random.Random(f"{seed} 다른 공간")
    p["hangul"] = r2.random() < 0.2
    if not calm and r2.random() < 0.15:  # 업무 프로필이나 보안 폴더에만 있는 앱: 두 앱 목록 어디에도 없다
        p["elsewhere"] = "com.example.elsewhere"
        for key in r2.sample(["acc", "notif", "admin"], r2.randint(1, 2)):
            p[key].append(p["elsewhere"])
    return p


def _troubles(r: random.Random, p: dict) -> list[dict]:
    """못 보게 하는 일. 하나에서 넷까지 겹친다."""
    out: dict[str, dict] = {}
    for _ in range(r.choice([1, 1, 1, 2, 2, 3, 4])):
        kind = r.choice(["query", "query", "query", "dump", "acq", "acq", "acq", "mvt", "ioc", "aqf"])
        if kind == "query":
            name = r.choice([*KIND, "processes", "prop_ro.build.version.security_patch"])
            how = r.choice(["fail", "text", "empty", "half"] if name in ("packages_third_party", "device_policy")
                           else ["fail", "text", "empty"] if name in KIND else ["fail"])
            # 앱 목록의 빈 답은 "하나도 없다"는 뜻일 수 있어 못 본 것인지 알 수 없다 → 심지 않는다
            if how == "empty" and name in ("packages_third_party",):
                how = "text"
            out[name] = {"kind": "query", "name": name, "how": how}
        elif kind == "dump" and p["apps"]:
            app = r.choice(p["apps"])["name"]
            out["dump:" + app] = {"kind": "dump", "app": app, "how": r.choice(["fail", "text", "empty", "half"])}
        elif kind == "acq":
            name = r.choice(ACQ_FILES)
            out["acq:" + name] = {"kind": "acq", "name": name, "how": r.choice(["missing", "empty", "half"])}
        elif kind == "mvt":
            out["mvt"] = r.choice([{"kind": "mvt", "how": h} for h in ("exit", "killed", "timeout", "cut")]
                                  + [{"kind": "mvt", "how": "module", "name": m} for m in MVT_MODULES])
        elif kind == "ioc":
            out["ioc"] = {"kind": "ioc", "how": r.choice(["none", "old"])}
        elif kind == "aqf":
            out["aqf"] = {"kind": "aqf", "how": r.choice(["dead", "module"])}
    return list(out.values())


# ================================================================ 2. 정답 적기 (자료를 만들기 전에, 제품을 돌리기 전에)

def broken_zip(p: dict) -> bool:
    """bugreport.zip이 비었거나 끊겼으면 진짜 MVT 2026.11.30은 아무 결과도 남기지 않고 1로 끝난다(직접 돌려 확인)."""
    return any(x["kind"] == "acq" and x["name"] == "bugreport.zip" and x["how"] != "missing" for x in p["troubles"])


def lost(p: dict) -> set[str]:
    """보이지 않게 된 자료의 이름."""
    t = p["troubles"]
    gone = {x["name"] for x in t if x["kind"] == "query" and x["how"] != "half"}
    gone |= {"dump:" + x["app"] for x in t if x["kind"] == "dump"}
    gone |= {x["name"] for x in t if x["kind"] == "acq"}
    if any(x["kind"] == "mvt" and x["how"] != "module" for x in t) or any(x["kind"] == "aqf" and x["how"] == "dead" for x in t) or broken_zip(p):
        gone |= {"mvt"}
    gone |= {"mvt:" + x["name"] for x in t if x["kind"] == "mvt" and x["how"] == "module"}
    if any(x["kind"] == "aqf" and x["how"] == "dead" for x in t):  # 수집이 멈추면 수집 파일이 하나도 없다
        gone |= set(ACQ_FILES)
    return gone


def service(p: dict, app: str) -> str:
    """앱의 서비스 이름. 클래스 이름은 한글로도 지을 수 있다."""
    return f"{app}.{'서비스' if p.get('hangul') else 'Service'}"


def make_key(p: dict) -> dict:
    """사람이 적는 정답: 무엇을 말해야 하고, 무엇을 못 봤다고 해야 하고, 무엇에는 겁주지 않아야 하나."""
    gone = lost(p)
    planted: dict[tuple, dict] = {}
    harmless: list[dict] = []

    def mvt_sees(module: str, *files: str) -> bool:
        return not gone & {"mvt", "mvt:" + module, *files}

    def plant(item: str, subject: str = "", seen: bool = True, words: list[str] = ()):
        if seen:
            a = A.PLANTED[item]
            old = planted.setdefault((item, subject), {"item": item, "subject": subject, "state": a["state"],
                                                       "counts": a.get("counts", True), "words": [], "sentence": a["sentence"]})
            old["words"] = sorted({*old["words"], *words})

    def fine(item: str, subject: str):
        harmless.append({"item": item, "subject": subject, "sentence": A.HARMLESS[item]})

    half = {x["name"] for x in p["troubles"] if x["kind"] == "query" and x["how"] == "half"}
    names = [a["name"] for a in p["apps"]]
    list_ok = "packages_third_party" not in gone
    in_list = set(names[:len(names) // 2] if "packages_third_party" in half else names) if list_ok else set()
    system_ok = "packages_system" not in gone
    emulator_known = p["emulator"] and "getprop.txt" not in gone
    has_iocs = not any(t["kind"] == "ioc" and t["how"] == "none" for t in p["troubles"])
    known_bad = {i["app"] for i in p["ioc"]} if has_iocs else set()
    for a in p["apps"]:
        n = a["name"]
        pkg_alert = mvt_sees("aqf_packages", "packages.json")
        rooty = n in ("com.topjohnwu.magisk", "eu.chainfire.supersu")
        if rooty:
            plant("root_app", n, pkg_alert)
        if a["installer"] not in (PLAY, GALAXY):
            by_mvt = pkg_alert and not rooty and a["installer"] in ("null", "com.google.android.packageinstaller", "org.fdroid.fdroid")
            plant("sideload", n, n in in_list or by_mvt)
        elif not (a["perms"] or rooty or n in p["acc"] + p["notif"] + p["admin"] + p["install_ops"] or any(i["app"] == n for i in p["ioc"])):
            fine("store_app", n)
        if a["perms"]:
            plant("perms", n, n in in_list and "dump:" + n not in gone, a["perms"])
        elif a["light"]:
            fine("light_perms", n)

    def user_app(n: str) -> bool | None:
        """사용자가 깐 앱인가. 어느 목록으로도 알 수 없으면 None."""
        if n in in_list:
            return True
        if system_ok:  # 어느 목록에도 없는 앱은 다른 공간(업무 프로필 등)의 앱이다. 처음부터 있던 앱이라고 하면 안 된다
            return n not in SYSTEM_APPS
        return False if list_ok and "packages_third_party" not in half else None
    for key, item, query, sys_item in (("acc", "accessibility", "accessibility_services", "system_accessibility"),
                                       ("notif", "notification", "notification_listeners", "system_notification"),
                                       ("admin", "admin", "device_policy", "system_admin")):
        for n in p[key]:
            seen = query not in gone or (key == "acc" and mvt_sees("dumpsys_accessibility", "bugreport.zip"))
            if user_app(n) is False and n == p.get("elsewhere"):
                continue  # 처음부터 있던 앱 목록까지 못 읽어 가릴 수 없다. 그 목록을 못 읽었다고 말하는 것이 답이다
            if user_app(n) is False:
                fine(sys_item, n)
            else:  # 사용자 앱이거나, 누가 깐 것인지 모른다 → 확인해 보라고 한다
                plant(item, n, seen)
    for n in p["acc_off"]:
        fine("system_accessibility", n)
    for n in p["install_ops"]:
        if user_app(n) is False:
            fine("system_install", n)
        else:
            plant("can_install", n, mvt_sees("dumpsys_appops", "bugreport.zip") and n not in known_bad)  # 지표에 걸린 앱은 지표로 말한다

    for path in p["root"]:
        plant("emulator_su" if emulator_known and p["build_type"] != "user" and path == "/system/xbin/su" else "root_binary",
              path, mvt_sees("root_binaries", "root_binaries.json"))
    plant("system_rw", "", p["system_rw"] and mvt_sees("mounts", "mounts.json"))
    old_by_adb = p["patch_age"] > A.PATCH_LIMIT_DAYS and "prop_ro.build.version.security_patch" not in gone
    old_by_mvt = p["patch_age"] > 6 * 31 and (mvt_sees("aqf_getprop", "getprop.txt") or mvt_sees("dumpsys_getprop", "bugreport.zip"))
    plant("patch_old", "", old_by_adb or old_by_mvt)
    plant("usb_on", "", p["usb"] and "adb_enabled" not in gone)
    plant("dev_on", "", p["usb"] and not {"adb_enabled", "development_settings_enabled"} <= gone)
    for n in p["disabled"]:
        plant("update_off" if n == "com.wssyncmldm" else "security_off", n, mvt_sees("aqf_packages", "packages.json"))
    for k, v in p["global"].items():
        if v == "0":
            plant("report_off" if k == "samsung_errorlog_agree" else "emulator_setting" if emulator_known and k == "verifier_verify_adb_installs"
                  else "verifier_off", k, mvt_sees("aqf_settings", "settings_global.txt"))
    for user in p["other_keys"]:
        plant("other_pc", "", mvt_sees("dumpsys_adb_state", "bugreport.zip"))
    fine("own_key", "")
    plant("shell_used", "", p["shell_used"] and mvt_sees("dumpsys_appops", "bugreport.zip"))
    for i in p["ioc"]:
        n = i["app"]  # 지표와 견주는 자리: 앱 목록, 접근성 서비스, 앱 작업 기록
        seen = (mvt_sees("aqf_packages", "packages.json") or (n in p["acc"] and mvt_sees("dumpsys_accessibility", "bugreport.zip"))
                or (n in p["install_ops"] and mvt_sees("dumpsys_appops", "bugreport.zip")))
        plant("test_ioc" if i["test"] else "real_ioc", n, has_iocs and seen)
    if p["build_type"] != "user":
        plant("emulator_build" if emulator_known else "dev_build")
    if p["emulator"]:
        fine("emulator_space", "com.android.privatespace")

    unseen = _unseen(p, gone)
    level, why = A.colour(list(planted.values()), unseen)
    return {"seed": p["seed"], "colour": level, "why": why, "planted": list(planted.values()), "unseen": unseen, "harmless": harmless}


def _unseen(p: dict, gone: set[str]) -> list[dict]:
    out: dict[tuple, dict] = {}

    def miss(item: str, subject: str = "", why: str = ""):
        out.setdefault((item, subject), {"item": item, "subject": subject, "why": why})
    dead = False
    for t in p["troubles"]:
        k, how = t["kind"], t["how"]
        if k == "query":
            name = "app_list_cut" if t["name"] == "packages_third_party" and how == "half" else t["name"]
            miss(name, why={"fail": "조회가 실패했다", "text": "답 대신 오류 문장이 왔다", "empty": "빈 답이 왔다", "half": "답이 중간에 끊겼다"}[how])
        elif k == "dump":  # 앱 목록을 못 읽었으면 어느 앱인지도 모른다. 그때는 앱 목록을 못 봤다고만 하면 된다
            names = [a["name"] for a in p["apps"]]
            half = any(x["kind"] == "query" and x["name"] == "packages_third_party" and x["how"] == "half" for x in p["troubles"])
            if "packages_third_party" not in gone and not (half and t["app"] not in names[:len(names) // 2]):
                miss("dump", t["app"], "앱 하나의 권한을 읽지 못했다")
        elif k == "mvt":
            miss("mvt_module" if how == "module" else "mvt", why="침해 흔적 대조가 끝나지 않았다")
        elif k == "ioc":
            miss("ioc_none" if how == "none" else "ioc_old", why="비교할 지표가 없거나 낡았다")
        elif k == "aqf":
            dead |= how == "dead"
            miss("androidqf" if how == "dead" else "aqf_module", why="수집이 끝나지 않았다")
    if dead:
        miss("mvt", why="수집한 자료가 없어 침해 흔적을 대조하지 못했다")
    elif broken_zip(p):
        miss("mvt", why="수집한 파일 하나가 망가져 침해 흔적 대조가 멈췄다")
    else:
        for t in p["troubles"]:
            if t["kind"] == "acq" and "mvt" not in gone:
                miss(t["name"], why="수집한 파일이 없거나 비었거나 중간에 끊겼다")
    if p["patch_age"] < -A.PATCH_FUTURE_DAYS and "prop_ro.build.version.security_patch" not in gone:
        miss("patch_future", why="보안 패치 날짜가 먼 미래라 믿을 수 없다")
    age = p["ioc_age"]
    if (age is None or age > A.IOC_OLD_DAYS) and not any(t["kind"] == "ioc" for t in p["troubles"]):
        miss("ioc_old", why="지표가 오래됐거나 언제 받았는지 모른다")
    return list(out.values())


# ================================================================ 3. 자료 만들기

def _perm_lines(p: dict, a: dict) -> str:
    risky = [f"android.permission.{x}" for x in a["perms"]]
    light = [f"android.permission.{x}" for x in a["light"]]
    denied = [f"android.permission.{x}" for x in A.RISKY_PERMS if x not in a["perms"]][:3]
    asked = "".join(f"      {x}\n" for x in ["android.permission.INTERNET", *risky, *light, *denied])
    if p["sdk"] < 23:  # Android 5까지는 설치할 때 모두 허용되고 다른 모양으로 적힌다. 거부라는 것이 없다
        return ("    grantedPermissions:\n" + "".join(f"      {x}\n" for x in ["android.permission.INTERNET", *risky, *light]))
    flags = ", flags=[ USER_SET|USER_SENSITIVE_WHEN_GRANTED ]" if p["sdk"] >= 29 else ", flags=[ USER_SET ]"
    return ("    requested permissions:\n" + asked + "    install permissions:\n      android.permission.INTERNET: granted=true\n"
            "    User 0: ceDataInode=1234 installed=true hidden=false suspended=false stopped=false notLaunched=false enabled=0\n"
            "      gids=[3003]\n      runtime permissions:\n"
            + "".join(f"        {x}: granted=true{flags}\n" for x in risky + light)
            + "".join(f"        {x}: granted=false{flags}\n" for x in denied))


def dump(p: dict, a: dict, half: bool = False) -> str:
    head = (f"Activity Resolver Table:\n  Non-Data Actions:\n      android.intent.action.MAIN:\n        1a2b3c {a['name']}/.Main\n\n"
            f"Packages:\n  Package [{a['name']}] (5f6e7d):\n    userId=10234\n    codePath=/data/app/{a['name']}-1\n"
            f"    versionName=1.2.3\n    targetSdk={min(p['sdk'], 35)}\n    installerPackageName={a['installer']}\n")
    if half:  # dumpsys가 시간 안에 못 끝내면 실제로 이 줄을 남기고 0으로 끝난다
        return head + "\n*** SERVICE 'package' DUMP TIMEOUT (10000ms) EXPIRED ***\n\n"
    return head + _perm_lines(p, a)


def _policy(p: dict, half: bool) -> str:
    out = "Current Device Policy Manager state:\n  Immutable state:\n    mHasFeature=true\n"
    out += "  Enabled Device Admins (User 0, provisioningState: 0):\n"
    for i, n in enumerate(p["admin"]):
        comp = f"{n}/{n}.AdminReceiver" if i % 2 else f"{n}/.AdminReceiver"
        out += f"    {comp}:\n      uid=10{i:03d}\n      testOnlyAdmin=false\n      policies:\n        wipe-data\n        force-lock\n"
    if half:
        return out + "\n*** SERVICE 'device_policy' DUMP TIMEOUT (10000ms) EXPIRED ***\n\n"
    return out + "    mPasswordOwner=-1\n\n  Encryption Status: per-user\n"


def adb_answer(p: dict, name: str) -> tuple[int, bytes]:
    """`adb shell` 조회 하나의 종료 코드와 출력."""
    t = next((x for x in p["troubles"] if x["kind"] == "query" and x["name"] == name), {"how": ""})
    if t["how"] == "fail":
        return 1, b""
    if t["how"] == "empty":  # 접근성과 알림 설정은 줄 바꿈 하나면 "하나도 없다"는 답이다. 한 글자도 없어야 답이 없는 것이다
        return 0, b"" if name in ("accessibility_services", "notification_listeners") else b"\n"
    if t["how"] == "text":
        return 0, _enc(p, ERROR_TEXT[KIND[name]].format(name=name))
    half = t["how"] == "half"
    comp = lambda ns: ":".join(f"{n}/{service(p, n)}" if i % 2 else f"{n}/{service(p, '')}" for i, n in enumerate(ns))  # noqa: E731
    patch = (today() - timedelta(days=p["patch_age"])).isoformat()
    if name == "packages_third_party":
        tail = "  uid:10{:03d}" if p["sdk"] in (30, 33) else ""
        lines = [f"package:{a['name']}  installer={a['installer']}" + tail.format(i % 1000) for i, a in enumerate(p["apps"])]
        if half:  # 줄 가운데에서 끊긴다
            text = "\n".join([*lines[:len(lines) // 2], "package:com.exam"])
            return 0, _enc(p, text)
        return 0, _enc(p, "\n".join(lines) + "\n" if lines else "")
    text = {
        "packages_system": "".join(f"package:{n}\n" for n in SYSTEM_APPS),
        "packages_paths": "".join(f"package:/data/app/{a['name']}/base.apk={a['name']}\n" for a in p["apps"]) or "package:/system/app/a.apk=android\n",
        # 정한 적이 없으면 "null", 켰다가 모두 껐으면 빈 줄
        "accessibility_services": (comp(p["acc"]) or ("" if p["acc_off"] else "null")) + "\n",
        "notification_listeners": (comp(p["notif"]) or ("" if p["sdk"] % 2 else "null")) + "\n",
        "adb_enabled": "1\n" if p["usb"] else "0\n",
        "development_settings_enabled": "1\n" if p["usb"] else "0\n",
        "device_policy": _policy(p, half),
        "processes": "USER PID PPID VSZ RSS WCHAN ADDR S NAME\nroot 1 0 1 1 0 0 S init\n",
        "tmp_listing": "total 0\n",
        "prop_ro.product.manufacturer": p["vendor"] + "\n", "prop_ro.product.model": p["model"] + "\n",
        "prop_ro.build.version.release": p["android"] + "\n", "prop_ro.build.version.sdk": f"{p['sdk']}\n",
        "prop_ro.build.version.security_patch": patch + "\n", "prop_ro.build.type": p["build_type"] + "\n",
        "prop_ro.product.cpu.abi": "arm64-v8a\n",
    }[name]
    return 0, _enc(p, text)


def dump_answer(p: dict, app: str) -> tuple[int, bytes]:
    t = next((x for x in p["troubles"] if x["kind"] == "dump" and x["app"] == app), {"how": ""})
    a = next((a for a in p["apps"] if a["name"] == app), None)
    if a is None:  # 끊긴 목록의 마지막 줄처럼, 없는 앱을 물었다
        return 0, _enc(p, f"Unable to find package: {app}\n")
    if t["how"] == "fail":
        return 1, b""
    if t["how"] == "text":
        return 0, _enc(p, f"Unable to find package: {app}\n")
    if t["how"] == "empty":
        return 0, b""
    return 0, _enc(p, dump(p, a, t["how"] == "half"))


def _enc(p: dict, text: str) -> bytes:
    return text.replace("\n", p["newline"]).encode()


def _key(user: str) -> tuple[str, str]:
    raw = hashlib.sha512(user.encode()).digest() * 5
    d = hashlib.md5(raw, usedforsecurity=False).hexdigest().upper()
    return base64.b64encode(raw).decode(), ":".join(d[i:i + 2] for i in range(0, 32, 2))


OWN_KEY = "trace@this-pc"
MADE = (2026, 12, 1, 10, 0, 0)  # ZIP에 적는 시각. 같은 계획이면 언제 만들어도 같은 바이트다
TOMBSTONE = """*** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***
Build fingerprint: 'example/syn/syn:16/AAA/1:user/release-keys'
Revision: '0'
ABI: 'arm64'
Timestamp: 2026-12-01 10:00:00.000000000+0900
Process uptime: 10s
Cmdline: com.example.game
pid: 1234, tid: 1234, name: example.game  >>> com.example.game <<<
uid: 10123
signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0000000000000000
"""


def _bugreport(p: dict) -> bytes:
    keys = "\n".join(f"    {_key(u)[0]} {u}" if i else f"user_keys={_key(u)[0]} {u}" for i, u in enumerate([OWN_KEY, *p["other_keys"]]))
    acc_all = [*p["acc"], *p["acc_off"]]
    comps = lambda ns: "".join(f"\n        {i} : {n}/{service(p, n)}" for i, n in enumerate(ns))  # noqa: E731
    stamp = f"{today() - timedelta(days=2)} 10:20:30.000"
    ops = "  Uid 0:\n    state=pers\n"
    for uid, n, op in [("2000", "com.android.shell", "RECORD_AUDIO")] * p["shell_used"] + [("u0a77", n, "REQUEST_INSTALL_PACKAGES") for n in p["install_ops"]]:
        ops += f"  Uid {uid}:\n    state=cch\n    Package {n}:\n      {op} (allow):\n        null=[\n          Access: [fgsvc-s] {stamp} (-2d0h0m0s0ms)\n        ]\n"
    line = "-" * 79 + "\n"
    dumpstate = (
        "========================================================\n== dumpstate: 2026-12-01 10:00:00\n========================================================\n"
        "------ SYSTEM PROPERTIES (getprop) ------\n" + _getprop(p) + "------ 0.010s was the duration of 'SYSTEM PROPERTIES' ------\n"
        + line + "DUMP OF SERVICE accessibility:\nACCESSIBILITY MANAGER (dumpsys accessibility)\n\n"
        f"User state[\n     attributes:{{id=0, touchExplorationEnabled=false, installedServiceCount={len(acc_all)}}}\n"
        f"     installed services: {{{comps(acc_all)}\n     }}\n     enabled services: {{{comps(p['acc'])}\n     }}\n" + line
        + "DUMP OF SERVICE adb:\nADB MANAGER STATE (dumpsys adb):\n{\n  debugging_manager={\n    connected_to_adb=true\n"
        f"    {keys}\n\n  }}\n}}\n--------- 0.002s was the duration of dumpsys adb, ending at: 2026-12-01 10:00:01\n" + line
        + "DUMP OF SERVICE appops:\nCurrent AppOps Service state:\n" + ops + line
        + "".join(f"DUMP OF SERVICE {s}:\n{t}" + line for s, t in (
            ("package", "Activity Resolver Table:\n\nReceiver Resolver Table:\n\nPackages:\n"), ("dbinfo", "Applications Database Info:\n\n"),
            ("batterystats", "Battery History (0% used):\n\nPer-PID Stats:\n"), ("platform_compat", "ChangeId(1; name=A)\n"),
            ("settings", "GLOBAL SETTINGS (user 0)\nversion: 1\n")))
        + "------ PROCESSES AND THREADS (ps -A -T) ------\nLABEL USER PID TID PPID VSZ RSS WCHAN ADDR S PRI NI RTPRIO SCH PCY TIME CMD\n")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(zipfile.ZipInfo("main_entry.txt", MADE), "bugreport-syn.txt")
        z.writestr(zipfile.ZipInfo("bugreport-syn.txt", MADE), dumpstate)
        if p["crash_record"]:  # 앱이 멈춘 기록. 멈춘 적이 없는 휴대폰에는 없다
            z.writestr(zipfile.ZipInfo("FS/data/tombstones/tombstone_00", MADE), TOMBSTONE)
    return buf.getvalue()


def _getprop(p: dict) -> str:
    patch = (today() - timedelta(days=p["patch_age"])).isoformat()
    props = {"ro.product.manufacturer": p["vendor"], "ro.product.model": p["model"], "ro.build.version.release": p["android"],
             "ro.build.version.sdk": p["sdk"], "ro.build.version.security_patch": patch, "ro.build.type": p["build_type"],
             "persist.sys.timezone": "Asia/Seoul", "ro.serialno": SERIAL}
    if p["emulator"]:
        props |= {"ro.kernel.qemu": "1", "ro.hardware": "ranchu"}
    return "".join(f"[{k}]: [{v}]\n" for k, v in props.items())


def acquisition(p: dict) -> dict[str, bytes]:
    """AndroidQF가 남기는 파일들."""
    pkgs = [{"name": a["name"], "installer": a["installer"], "uid": 10100 + i, "disabled": False, "system": False, "third_party": True, "files": []}
            for i, a in enumerate(p["apps"])]
    pkgs += [{"name": n, "installer": "null" if n != "com.android.chrome" else PLAY, "uid": 1000, "disabled": n in p["disabled"], "system": True,
              "third_party": False, "files": []} for n in SYSTEM_APPS]
    if p["emulator"]:
        pkgs.append({"name": "com.android.privatespace", "installer": "null", "uid": 10099, "disabled": False, "system": False, "files": []})
    lines = [f"/dev/block/dm-1 on /system type ext4 ({'rw' if p['system_rw'] else 'ro'},seclabel,relatime)",
             "/dev/block/dm-2 on /data type f2fs (rw,seclabel,nosuid,nodev)"]
    secure = {"accessibility_enabled": "1" if p["acc"] else "0", **p["secure"]}
    js = lambda x: json.dumps(x, ensure_ascii=False, indent=1).encode()  # noqa: E731
    started = datetime.now(timezone.utc)
    modules = [{"name": m, "status": "completed"} for m in ("packages", "root_binaries", "mounts", "settings", "bugreport")]
    if any(t["kind"] == "aqf" and t["how"] == "module" for t in p["troubles"]):
        modules[-1]["status"] = "failed"
    files = {
        "getprop.txt": _getprop(p).encode(), "settings_global.txt": "".join(f"{k}={v}\n" for k, v in {"adb_enabled": int(p["usb"]), **p["global"]}.items()).encode(),
        "settings_secure.txt": "".join(f"{k}={v}\n" for k, v in secure.items()).encode(), "settings_system.txt": b"screen_brightness=100\n",
        "packages.json": js(pkgs), "root_binaries.json": js(p["root"]), "mounts.json": js(lines),
        "files.json": js([{"path": "/sdcard/Download/사진 1.jpg", "size": 10, "mode": "-rw-r--r--", "user_id": 0, "user_name": "", "group_id": 0, "group_name": "",
                           "changed_time": 1760000000, "modified_time": 1760000000, "access_time": 1760000000, "error": "", "context": "", "sha1": "", "sha256": "", "sha512": "", "md5": ""}]),
        "processes.txt": b"USER PID PPID VSZ RSS WCHAN ADDR S NAME\nroot 1 0 10000 1000 0 0 S init\n",
        "bugreport.zip": _bugreport(p), "command.log": b"synthetic\n",
        "logs/log1.txt": f"account {ACCOUNT} tel {PHONE_NO}\n".encode(),
        "acquisition.json": js({"uuid": "00000000-0000-4000-8000-000000000000", "androidqf_version": "1.8.4", "started": started.isoformat(),
                                "completed": (started + timedelta(minutes=3)).isoformat(), "adb_host_public_key": f"{_key(OWN_KEY)[0]} {OWN_KEY}",
                                "module_results": modules}),
    }
    for t in p["troubles"]:
        if t["kind"] == "acq":
            data = files.pop(t["name"])
            if t["how"] != "missing":
                # 글 파일은 첫 줄의 이름 가운데에서, JSON과 zip은 절반에서 끊긴다
                files[t["name"]] = b"" if t["how"] == "empty" else data[:7] if t["name"].endswith(".txt") else data[:len(data) // 2]
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows([k, hashlib.sha256(v).hexdigest()] for k, v in files.items() if k != "acquisition.json")
    return {**files, "hashes.csv": out.getvalue().encode()}


def stix(app_names: list[str], label: str) -> str:
    objs = [{"type": "malware", "spec_version": "2.1", "id": "malware--00000000-0000-4000-8000-000000000001", "created": "2026-01-01T00:00:00.000Z",
             "modified": "2026-01-01T00:00:00.000Z", "name": label, "is_family": False}]
    for i, n in enumerate(app_names):
        ind = f"indicator--00000000-0000-4000-8000-{i + 10:012d}"
        objs += [{"type": "indicator", "spec_version": "2.1", "id": ind, "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
                  "indicator_types": ["malicious-activity"], "pattern": f"[app:id='{n}']", "pattern_type": "stix", "valid_from": "2026-01-01T00:00:00Z"},
                 {"type": "relationship", "spec_version": "2.1", "id": f"relationship--00000000-0000-4000-8000-{i + 10:012d}", "created": "2026-01-01T00:00:00.000Z",
                  "modified": "2026-01-01T00:00:00.000Z", "relationship_type": "indicates", "source_ref": ind, "target_ref": objs[0]["id"]}]
    return json.dumps({"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000002", "objects": objs})


TEST_STIX, REAL_STIX = "hacknyang-test-answerkey.stix2", "answerkey-campaign.stix2"
TEST_LABEL, REAL_LABEL = "HackNyang TEST IOC", "ANSWER KEY CAMPAIGN"
DANGER_TEXT = {"package_verifier_enable": "disabled Google Play Protect", "verifier_verify_adb_installs": "disabled Google Play Services apps verification",
               "samsung_errorlog_agree": "disabled sharing of crash logs with manufacturer"}


def mvt_result(p: dict) -> tuple[list[dict], list[str]]:
    """MVT 2026.11.30이 이 수집물에서 낼 경고와, 오류를 남길 모듈. 진짜 MVT와 같은지는 score_answers.py --real-mvt가 견준다."""
    bad = {t["name"]: t["how"] for t in p["troubles"] if t["kind"] == "acq"}
    out: list[dict] = []
    errors: list[str] = []

    def say(level, module, message, ioc=None):
        out.append({"level": level, "module": module, "message": message, "event_time": "", "event": {}, "matched_indicator": ioc})
    readable = lambda f: f not in bad  # noqa: E731

    def known(n: str, module: str) -> bool:
        for i in iocs:
            if i["app"] == n:
                label, f = (TEST_LABEL, TEST_STIX) if i["test"] else (REAL_LABEL, REAL_STIX)
                say("CRITICAL", module, f'Found a known suspicious app with ID "{n}" matching indicators from "{label}"',
                    {"value": n, "type": "app_ids", "name": label, "stix2_file_name": f})
                return True
        return False
    iocs = [] if any(t["kind"] == "ioc" and t["how"] == "none" for t in p["troubles"]) else p["ioc"]
    if readable("packages.json"):
        rows = [(a["name"], a["installer"], False, False) for a in p["apps"]] + [(n, "null", True, n in p["disabled"]) for n in SYSTEM_APPS]
        rows += [("com.android.privatespace", "null", False, False)] if p["emulator"] else []
        for n, inst, system, off in rows:
            if n in ("com.topjohnwu.magisk", "eu.chainfire.supersu"):
                say("MEDIUM", "aqf_packages", f'Found an installed package related to rooting/jailbreaking: "{n}"')
            elif inst == "org.fdroid.fdroid":
                say("INFORMATIONAL", "aqf_packages", f'Found a package installed via a third party store (installer="{inst}"): "{n}"')
            elif inst == "com.google.android.packageinstaller":
                say("MEDIUM", "aqf_packages", f'Found a package installed via a browser (installer="{inst}"): "{n}"')
            elif inst == "null" and not system:
                say("MEDIUM", "aqf_packages", f'Found a non-system package installed via adb or another method: "{n}"')
            if off:
                say("MEDIUM", "aqf_packages", f'System OTA update package "{n}" disabled on the phone' if n == "com.wssyncmldm"
                    else f'Security package "{n}" disabled on the phone')
            known(n, "aqf_packages")
    elif bad["packages.json"] != "missing":
        errors.append("aqf_packages")
    if readable("root_binaries.json"):
        for path in p["root"]:
            say("HIGH", "root_binaries", f'Found root binary "{path.split("/")[-1]}" at path "{path}"')
    elif bad["root_binaries.json"] != "missing":
        errors.append("root_binaries")
    if readable("mounts.json"):
        if p["system_rw"]:
            say("HIGH", "mounts", "Root detected /system partition is mounted as read-write (rw)")
            say("MEDIUM", "mounts", "Suspicious mount options found for /system: rw")
    elif bad["mounts.json"] != "missing":
        errors.append("mounts")
    old = f"This phone has not received security updates for more than six months (last update: {(today() - timedelta(days=p['patch_age'])).isoformat()})."
    if p["patch_age"] > 186 and readable("getprop.txt"):
        say("MEDIUM", "aqf_get_prop", old)
    for f, ns, vals in (("settings_global.txt", "global", p["global"]), ("settings_secure.txt", "secure", {"accessibility_enabled": "1" if p["acc"] else "0"})):
        for k, v in vals.items() if readable(f) else ():
            if k == "accessibility_enabled" and v == "1":
                say("MEDIUM", "aqf_settings", f'Found suspicious "{ns}" setting "{k} = {v}" (enabled accessibility services)')
            elif k in DANGER_TEXT and v == "0":
                say("MEDIUM", "aqf_settings", f'Found suspicious "{ns}" setting "{k} = {v}" ({DANGER_TEXT[k]})')
    if bad.get("files.json") == "half":  # 빈 files.json은 MVT가 말없이 넘긴다
        errors.append("aqf_files")
    if readable("bugreport.zip"):
        if p["patch_age"] > 186:
            say("MEDIUM", "dumpsys_get_prop", old)
        for n in p["acc"]:
            if not known(n, "dumpsys_accessibility"):
                say("MEDIUM", "dumpsys_accessibility", f'Found accessibility service: "{n}/{service(p, n)}" (enabled)')
        for n in p["acc_off"]:
            say("LOW", "dumpsys_accessibility", f'Found accessibility service: "{n}/{service(p, n)}" (installed, not enabled)')
        stamp = f"{today() - timedelta(days=2)} 10:20:30.000000"
        if p["shell_used"]:
            say("MEDIUM", "dumpsys_appops", f"Risky package 'com.android.shell' had 'RECORD_AUDIO' permission set to 'access' at {stamp}")
        for n in p["install_ops"]:
            if not known(n, "dumpsys_appops"):
                say("MEDIUM", "dumpsys_appops", f"Package '{n}' had risky permission 'REQUEST_INSTALL_PACKAGES' set to 'access' at {stamp}")
        for u in p["other_keys"]:
            say("LOW", "dumpsys_adb_state", f"Found a trusted ADB host key different from the AndroidQF acquisition host: {_key(u)[1]} ({u})")
        errors += [] if p["crash_record"] else ["tombstones"]
    dead = {t["name"] for t in p["troubles"] if t["kind"] == "mvt" and t["how"] == "module"}
    return [a for a in out if a["module"] not in dead], [*errors, *sorted(dead)]
