#!/usr/bin/env python3
"""합성 테스트용 가짜 mvt-android (실제 엔진 아님).
FAKE_MVT_SCENARIO: none(경고 0, alerts.json 없음) / alerts / corrupt / fail / incomplete(info.json 없음) / hang
"""
import json
import os
import sys
import time

argv = sys.argv[1:]
if "version" in argv:
    print("Version: 0.0.0-fake")
    sys.exit(0)
sc = os.environ.get("FAKE_MVT_SCENARIO", "none")
if sc == "fail":
    print("Traceback: fake failure", file=sys.stderr)
    sys.exit(1)
if sc == "hang":
    time.sleep(60)
out = argv[argv.index("--output") + 1]
os.makedirs(out, exist_ok=True)
if sc != "incomplete":
    open(os.path.join(out, "info.json"), "w").write("{}")
if sc == "alerts":
    json.dump([{"level": "HIGH", "module": "root_binaries", "message": "x", "matched_indicator": None},
               {"level": "CRITICAL", "module": "aqf_packages", "message": "y", "matched_indicator": {"v": 1}}],
              open(os.path.join(out, "alerts.json"), "w"))
elif sc == "corrupt":
    open(os.path.join(out, "alerts.json"), "w").write("{not json")
