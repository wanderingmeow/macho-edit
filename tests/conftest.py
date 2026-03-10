from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
BUILD = FIXTURES / "build"


def _run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
    )


def _is_macos() -> bool:
    return sys.platform == "darwin"


@pytest.fixture(scope="session")
def built_binaries() -> dict[str, Path]:
    if not _is_macos():
        pytest.skip("Mach-O integration tests require macOS")

    if shutil.which("clang") is None:
        pytest.skip("Mach-O integration tests require clang")

    BUILD.mkdir(parents=True, exist_ok=True)

    proc = _run(["uv", "run", "python3", "build_fixtures.py"], cwd=FIXTURES)
    if proc.returncode != 0:
        pytest.skip(
            f"Fixture build failed: {proc.stderr.strip() or proc.stdout.strip()}"
        )

    manifest_path = BUILD / "manifest.json"
    if not manifest_path.exists():
        pytest.skip("Fixture build did not produce manifest")

    manifest = json.loads(manifest_path.read_text())
    if not manifest.get("available", False):
        pytest.skip("Fixtures not available")

    # If a build error happened, still allow partial coverage.
    errors = manifest.get("errors") or {}
    if errors and not any(k.startswith("binary_") for k in manifest.keys()):
        pytest.skip(f"No usable fixtures built: {errors}")

    out: dict[str, Path] = {}
    for k, v in manifest.items():
        if k in ("available", "errors"):
            continue
        p = Path(v)
        if p.exists():
            out[k] = p
    return out


@pytest.fixture()
def isolated_copy(tmp_path: Path):
    """Copy a fixture binary into tmp_path and clean backups."""

    created: list[Path] = []

    def _copy(src: Path, name: str | None = None) -> Path:
        dst = tmp_path / (name or src.name)
        shutil.copy2(src, dst)
        created.append(dst)
        return dst

    yield _copy

    # Cleanup any backups produced during tests
    for p in list(tmp_path.glob("*.backup")):
        try:
            p.unlink()
        except OSError:
            pass


@pytest.fixture()
def clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Ensure tests don't inherit DYLD_* settings."""
    for k in list(os.environ.keys()):
        if k.startswith("DYLD_"):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    return monkeypatch
