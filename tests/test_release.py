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


def test_release_files_work_when_made_on_windows(tmp_path):
    """Windows에서 만들어도 sha256sum -c가 읽을 수 있어야 하고(줄 끝 LF), 설치 파일을 지우지 않고 목록에 넣는다."""
    for n in ("hacknyang-0.1.0.tar.gz", "HackNyang-MFC-Setup-0.1.0-x64.exe", "other.txt"):
        (tmp_path / n).write_text(n)
    release.clean(tmp_path)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["HackNyang-MFC-Setup-0.1.0-x64.exe", "other.txt"]
    (tmp_path / "hacknyang-0.2.0.cdx.json").write_text("{}")
    sums = release.write_sums(tmp_path, release.outputs(tmp_path)).read_bytes()
    assert b"\r" not in sums
    assert [ln.split(b"  ")[1] for ln in sums.splitlines()] == [b"HackNyang-MFC-Setup-0.1.0-x64.exe", b"hacknyang-0.2.0.cdx.json"]


def test_source_bundle_has_only_committed_files(tmp_path, monkeypatch):
    """작업 폴더에 있던 개인 파일이 소스 묶음에 들어가지 않는다(커밋된 파일만)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=false"]
    (repo / "a.py").write_text("x")
    for args in (["init", "-q"], ["add", "a.py"], ["commit", "-q", "-m", "x"]):
        subprocess.run([*git, *args], cwd=repo, check=True, timeout=30)
    (repo / "private-notes.txt").write_text("개인 메모", "utf-8")
    monkeypatch.setattr(release, "ROOT", repo)
    src = release.committed_source(tmp_path / "out")
    assert [p.name for p in src.iterdir()] == ["a.py"]
