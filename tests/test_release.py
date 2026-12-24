"""scripts/release.py: SBOM에 엔진(ADB·AndroidQF·MVT와 MVT 의존성 wheel 해시) 포함, SHA256SUMS가 sha256sum -c로 맞는지."""

import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("release", ROOT / "scripts" / "release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

LOCK = {"verified_at": "2026-12-09", "engines": {
    "adb": {"version": "37.0.3-1", "sha256": "a" * 64}, "androidqf": {"version": "1.8.3", "sha256": "b" * 64},
    "mvt": {"version": "2026.11.30", "sha256": "c" * 64, "packages": {
        "_interpreter": {"version": "3.12.16", "record_sha256": "d" * 64},
        "requests": {"version": "2.34.2", "record_sha256": "e" * 64, "wheel": "requests-2.34.2-py3-none-any.whl",
                     "wheel_sha256": "f" * 64}}}}}


def test_sbom_adds_engines_with_hashes(tmp_path):
    whl = tmp_path / "hacknyang-0.1.0-py3-none-any.whl"
    whl.write_bytes(b"wheel")
    base = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"name": "hacknyang"}},
            "components": [{"name": "fastapi", "purl": "pkg:pypi/fastapi@0.166.0"}]}
    bom = release.build_sbom(base, LOCK, whl)
    names = [c["name"] for c in bom["components"]]
    assert names == ["fastapi", "adb", "androidqf", "mvt"]
    adb, aqf, mvt = bom["components"][1:]
    assert adb["hashes"][0]["content"] == "a" * 64 and aqf["purl"] == "pkg:github/mvt-project/androidqf@v1.8.3"
    dep = mvt["components"][0]
    assert dep["purl"] == "pkg:pypi/requests@2.34.2" and dep["hashes"] == [{"alg": "SHA-256", "content": "f" * 64}]
    assert any(p["value"] == "c" * 64 for p in mvt["properties"])
    assert any("3.12.16" in p["value"] for p in mvt["properties"])  # 인터프리터는 속성으로
    assert bom["metadata"]["component"]["hashes"][0]["content"] == release.sha256(whl)


@pytest.mark.skipif(shutil.which("sha256sum") is None, reason="sha256sum 없음(Git for Windows의 usr/bin이 PATH에 없는 PC)")
def test_sha256sums_verifies_with_coreutils(tmp_path):
    files = []
    for n in ("hacknyang-0.1.0.tar.gz", "hacknyang-0.1.0.cdx.json"):
        (tmp_path / n).write_text(n)
        files.append(tmp_path / n)
    release.write_sums(tmp_path, files)
    r = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=tmp_path, capture_output=True, text=True, timeout=30,
                       env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    assert r.returncode == 0 and r.stdout.count(": OK") == 2
    (tmp_path / "hacknyang-0.1.0.tar.gz").write_text("변조")
    assert subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=tmp_path, capture_output=True,
                          timeout=30).returncode != 0
