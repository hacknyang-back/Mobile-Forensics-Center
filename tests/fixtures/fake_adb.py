#!/usr/bin/env python3
"""합성 테스트용 가짜 adb (실제 엔진 아님). 호출 인자를 FAKE_ADB_LOG에 기록한다.
FAKE_ADB_DEVICES: "serial:state,..." (기본 R5CTSECRET01:device)
FAKE_ADB_FAIL: 실패시킬 shell 첫 토큰(예: dumpsys)
"""
import json
import os
import sys

argv = sys.argv[1:]
if os.environ.get("FAKE_ADB_LOG"):
    with open(os.environ["FAKE_ADB_LOG"], "a") as f:
        f.write(json.dumps(argv) + "\n")

if argv[:1] == ["version"]:
    print("Android Debug Bridge version 1.0.41\nVersion 0.0.0-fake")
elif argv[:1] == ["devices"]:
    print("List of devices attached")
    for item in os.environ.get("FAKE_ADB_DEVICES", "R5CTSECRET01:device").split(","):
        if item:
            s, st = item.rsplit(":", 1)
            # devices -l: USB 기기만 usb: 필드가 붙는다(네트워크·에뮬레이터는 없음)
            usb = " usb:1-1" if "-l" in argv and ":" not in s and not s.startswith("emulator-") else ""
            print(f"{s}\t{st}" + (f"{usb} product:fake model:<b>X</b> transport_id:1" if "-l" in argv else ""))
elif argv[:1] in (["kill-server"], ["connect"]):
    print("ok")
elif len(argv) >= 3 and argv[0] == "-s" and argv[2] == "shell":
    sh = argv[3:]
    if sh[:1] == [os.environ.get("FAKE_ADB_FAIL", "")]:
        sys.exit(1)
    if sh[:4] == ["pm", "list", "packages", "-3"]:
        print("package:com.example.benign  installer=com.android.vending")
        print("package:com.evil;reboot  installer=null")  # 정규식에서 걸러져야 함
    elif sh[:3] == ["pm", "list", "packages"]:
        print("package:android" if sh[3] == "-s" else "package:/system/framework/framework-res.apk=android")
    elif sh == ["dumpsys", "device_policy"]:
        print("Current Device Policy Manager state:\n  Enabled Device Admins (User 0, provisioningState: 0):")
    elif sh[:1] == ["getprop"]:
        print(os.environ.get("FAKE_ADB_PROP", "fake"))
    elif sh[:2] == ["ls", "-la"]:
        print("total 0\ndrwxrwx--x 2 shell shell 40 . \ndrwxr-x--x 4 root root 80 ..")
    elif sh[:2] == ["dumpsys", "package"]:
        print(f"Package [{sh[2]}]\n  granted=true")
    else:
        print("null")
else:
    sys.exit(2)
