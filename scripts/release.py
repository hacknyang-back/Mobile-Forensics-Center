#!/usr/bin/env python3
"""릴리스 산출물: dist/에 소스 묶음(uv build, 커밋된 파일만), CycloneDX 1.5 SBOM, SHA256SUMS.
wheel은 만들지 않는다: 규칙과 lock이 저장소에 있어 wheel만으로는 돌지 않는다.

SBOM = uv.lock의 런타임 의존성(uv export --format cyclonedx1.5, PyPI 배포 해시 포함)
     + 검사 엔진(engines.lock: ADB·AndroidQF 실행 파일 SHA-256, MVT 환경 지문과 패키지별 PyPI wheel SHA-256).
설치 파일(HackNyang-MFC-Setup-*.exe)을 dist/에 먼저 넣어 두면 SHA256SUMS에 함께 적는다.
확인: cd dist && sha256sum -c SHA256SUMS
사용: python3 scripts/release.py [--out dist]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def sh(args: list[str], timeout: int = 600, cwd: Path | None = None) -> str:
    return subprocess.run(args, cwd=cwd or ROOT, check=True, capture_output=True, text=True, encoding="utf-8",
                          timeout=timeout).stdout


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def committed_source(out: Path) -> Path:
    """커밋된 파일만 담은 폴더. 작업 폴더에서 바로 묶으면 Git이 모르는 개인 파일까지 들어간다."""
    out.mkdir(parents=True)
    sh(["git", "archive", "--format=tar", "-o", str(out / "source.tar"), "HEAD"])
    with tarfile.open(out / "source.tar") as t:
        t.extractall(out / "source", filter="data")
    return out / "source"


def engine_components(lock: dict) -> list[dict]:
    """engines.lock → CycloneDX 컴포넌트. MVT의 의존성은 하위 컴포넌트(purl·wheel 해시)."""
    e = lock["engines"]
    out = [
        {"type": "application", "bom-ref": "engine-adb", "name": "adb", "version": str(e["adb"]["version"]),
         "supplier": {"name": "Google (Android Platform-Tools)"},
         "hashes": [{"alg": "SHA-256", "content": e["adb"]["sha256"]}]},
        {"type": "application", "bom-ref": "engine-androidqf", "name": "androidqf",
         "version": str(e["androidqf"]["version"]), "supplier": {"name": "MVT project"},
         "purl": f"pkg:github/mvt-project/androidqf@v{e['androidqf']['version']}",
         "hashes": [{"alg": "SHA-256", "content": e["androidqf"]["sha256"]}]},
    ]
    mvt = {"type": "application", "bom-ref": "engine-mvt", "name": "mvt", "version": str(e["mvt"]["version"]),
           "purl": f"pkg:pypi/mvt@{e['mvt']['version']}", "supplier": {"name": "MVT project"},
           "properties": [{"name": "hacknyang:uv-env-fingerprint-sha256", "value": str(e["mvt"]["sha256"])}],
           "components": []}
    for name, p in (e["mvt"].get("packages") or {}).items():
        if name.startswith("_"):
            mvt["properties"].append({"name": f"hacknyang:{name.strip('_')}",
                                      "value": f"{p.get('version')} sha256={p.get('record_sha256')}"})
            continue
        c = {"type": "library", "bom-ref": f"mvt-dep-{name}", "name": name, "version": str(p["version"]),
             "purl": f"pkg:pypi/{name}@{p['version']}"}
        if p.get("wheel_sha256"):
            c["hashes"] = [{"alg": "SHA-256", "content": p["wheel_sha256"]}]
            c["externalReferences"] = [{"type": "distribution", "comment": p["wheel"],
                                        "url": f"https://pypi.org/project/{name}/{p['version']}/#files"}]
        mvt["components"].append(c)
    out.append(mvt)
    return out


def build_sbom(base: dict, lock: dict, source: Path | None) -> dict:
    bom = dict(base)
    bom["components"] = [*base.get("components", []), *engine_components(lock)]
    if source is not None:
        bom["metadata"]["component"]["hashes"] = [{"alg": "SHA-256", "content": sha256(source)}]
    bom["metadata"].setdefault("properties", []).append(
        {"name": "hacknyang:engines-lock-verified-at", "value": str(lock.get("verified_at"))})
    return bom


def write_sums(out: Path, files: list[Path]) -> Path:
    sums = out / "SHA256SUMS"
    sums.write_text("".join(f"{sha256(f)}  {f.name}\n" for f in sorted(files, key=lambda p: p.name)), "utf-8", newline="\n")
    return sums


def outputs(out: Path, prefixes: tuple[str, ...] = ("hacknyang-", "HackNyang-MFC-Setup-")) -> list[Path]:
    return [p for p in out.iterdir() if p.is_file() and p.name.startswith(prefixes)]  # glob은 Windows에서 대소문자를 구분하지 않는다


def clean(out: Path) -> None:
    """지난번에 만든 것만 지운다. 설치 파일은 남긴다."""
    for old in outputs(out, ("hacknyang-",)):
        old.unlink()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="dist")
    out = ROOT / ap.parse_args().out
    out.mkdir(exist_ok=True)
    clean(out)
    with tempfile.TemporaryDirectory() as td:
        sh(["uv", "build", "--sdist", "--out-dir", str(out)], cwd=committed_source(Path(td) / "build"))
    base = json.loads(sh(["uv", "export", "--frozen", "--no-dev", "--format", "cyclonedx1.5",
                          "--preview-features", "sbom-export"]))
    lock = yaml.safe_load((ROOT / "engines.lock").read_text("utf-8"))
    source = next(out.glob("hacknyang-*.tar.gz"))
    ver = base["metadata"]["component"]["version"]
    sbom = out / f"hacknyang-{ver}.cdx.json"
    sbom.write_text(json.dumps(build_sbom(base, lock, source), ensure_ascii=False, indent=1), "utf-8")
    sums = write_sums(out, outputs(out))
    print(sums.read_text(), end="")
    print(f"확인: cd {out.relative_to(ROOT)} && sha256sum -c SHA256SUMS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
