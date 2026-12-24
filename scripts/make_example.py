"""예제 검사 자료(src/hacknyang/example_data/)를 다시 만든다. 개발용.

휴대폰 없이 화면을 보여 주기 위한 합성 자료다. 기기에서 온 값은 하나도 없고, 분석 결과만 진짜 MVT로 만든다.
    uv run python scripts/make_example.py <mvt-android 경로>
날짜 @RECENT@는 예제를 만들 때 그날 기준 20일 전으로 바뀐다(시간이 지나도 "최신 패치" 예제가 유지되게).
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

from hacknyang import testioc

OUT = Path(__file__).resolve().parents[1] / "src" / "hacknyang" / "example_data"
RECENT = date.today().isoformat()
BAD = "com.example.flashlight"  # "손전등" 앱인 척하며 접근성·문자 권한을 가져간 가상의 앱
APPS = {"com.example.bank": "com.android.vending", "com.example.notes": "com.android.vending", BAD: "com.android.chrome"}
PERMS = {"com.example.bank": ["CAMERA"], "com.example.notes": [],
         BAD: ["READ_SMS", "RECEIVE_SMS", "RECORD_AUDIO", "ACCESS_FINE_LOCATION"]}


def phone(bad: bool) -> tuple[dict[str, str], dict[str, str]]:
    apps = {k: v for k, v in APPS.items() if bad or k != BAD}
    patch = "2025-06-01" if bad else RECENT
    props = {"ro.product.manufacturer": "HackNyang", "ro.product.model": "EXAMPLE-1", "ro.build.version.release": "16",
             "ro.build.version.sdk": "36", "ro.build.version.security_patch": patch, "ro.build.type": "user",
             "ro.product.cpu.abi": "arm64-v8a"}
    svc = f"{BAD}/{BAD}.Service" if bad else "null"
    ps = "USER           PID  PPID        VSZ    RSS WCHAN            ADDR S NAME\n" \
         "root             1     0   10000   1000 0                   0 S init\n" + \
         "".join(f"u0_a{100 + i}       {1000 + i}   600   20000   3000 0                   0 S {p}\n" for i, p in enumerate(apps))
    adb = {f"prop_{k}.txt": v + "\n" for k, v in props.items()}
    adb |= {"packages_third_party.txt": "".join(f"package:{p}  installer={i}\n" for p, i in apps.items()),
            "packages_system.txt": "package:com.android.settings\n",
            "accessibility_services.txt": svc + "\n", "notification_listeners.txt": svc + "\n",
            "adb_enabled.txt": "1\n", "development_settings_enabled.txt": "1\n",  # 검사하려면 켜야 하므로 두 예제 모두 켜짐
            "device_policy.txt": "Enabled Device Admins:\n", "processes.txt": ps, "tmp_listing.txt": "total 0\n",
            "tmp_listing_after_androidqf.txt": "total 0\n",
            "packages/index.tsv": "".join(f"{i:04d}\t{p}\t0\n" for i, p in enumerate(apps))}
    for i, p in enumerate(apps):
        adb[f"packages/{i:04d}.txt"] = f"Package [{p}]\n  runtime permissions:\n" + \
            "".join(f"      android.permission.{x}: granted=true\n" for x in PERMS[p])
    acq = {"acquisition.json": json.dumps({"uuid": "00000000-0000-4000-8000-000000000000", "androidqf_version": "example",
                                           "started": "2026-01-01T00:00:00Z", "completed": "2026-01-01T00:03:00Z",
                                           "tmp_dir": "/data/local/tmp/", "sdcard": "/sdcard/", "cpu": "arm64-v8a"}, indent=1),
           "command.log": "example\n", "files.json": "[]", "mounts.json": "[]", "root_binaries.json": "[]",
           "getprop.txt": "".join(f"[{k}]: [{v}]\n" for k, v in props.items()) + "[persist.sys.timezone]: [Asia/Seoul]\n",
           "packages.json": json.dumps([{"name": p, "installer": i, "system": False, "disabled": False, "uid": 10100 + n,
                                         "files": []} for n, (p, i) in enumerate(apps.items())], indent=1),
           "processes.txt": ps, "settings_secure.txt": f"accessibility_enabled={int(bad)}\n",
           "settings_global.txt": f"adb_enabled=1\npackage_verifier_enable={0 if bad else 1}\n"}
    return adb, acq


def write(base: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        p = base / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, "utf-8", newline="\n")


def main(mvt: str) -> None:
    shutil.rmtree(OUT, ignore_errors=True)
    with tempfile.TemporaryDirectory() as td:
        ioc = Path(td) / f"{testioc.PREFIX}example.stix2"
        ioc.write_text(json.dumps(testioc.bundle(BAD)), "utf-8")
        for name, bad in (("before", True), ("after", False)):
            adb, acq = phone(bad)
            write(Path(td) / name / "acquisition", acq)
            out = Path(td) / name / "mvt"
            subprocess.run([mvt, "--disable-update-check", "--disable-indicator-update-check", "check-androidqf", "-n",
                            "--iocs", str(ioc), "--output", str(out), str(Path(td) / name / "acquisition")],
                           check=True, capture_output=True, timeout=300)
            log = (out / "command.log").read_text("utf-8")
            assert " - ERROR - " not in log, log
            files = {f"mvt/{p.name}": p.read_text("utf-8") for p in out.iterdir() if p.suffix in (".json", ".log")}
            files["mvt/info.json"] = json.dumps({"mvt_version": json.loads(files["mvt/info.json"]).get("mvt_version"),
                                                 "note": "HackNyang 예제: 합성 자료를 진짜 MVT로 분석한 기록"}, ensure_ascii=False)
            files["mvt/command.log"] = "".join(ln + "\n" for ln in log.splitlines()
                                               if "path:" not in ln and td not in ln and "file:" not in ln)
            files |= {f"adb/{k}": v for k, v in adb.items()} | {f"acquisition/{k}": v for k, v in acq.items()}
            for k, v in files.items():
                v = v.replace(json.dumps(str(ioc))[1:-1], ioc.name).replace(str(ioc), ioc.name)
                v = re.sub(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+", "2026-01-01 00:00:00,000", v, flags=re.M)
                if not bad:
                    v = v.replace(RECENT, "@RECENT@")
                assert Path.home().name not in v or Path.home().name in ("user", "root"), k
                assert str(Path.home()) not in v and td not in v and Path(td).name not in v, k
                write(OUT / name, {k: v})
    print(*sorted(p.relative_to(OUT).as_posix() for p in OUT.rglob("*") if p.is_file()), sep="\n")


if __name__ == "__main__":
    main(sys.argv[1])
