#!/usr/bin/env python3
"""Build real Mach-O fixtures for integration tests.

Produces binaries and dylibs in tests/fixtures/build/ with checksum caching.
Skips gracefully on non-macOS or missing toolchain.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parent
BUILD = ROOT / "build"
SOURCES = [
    ROOT / "test_lib.c",
    ROOT / "test_main.c",
    ROOT / "dummy.c",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def compute_checksum() -> str:
    h = hashlib.sha256()
    for p in sorted(SOURCES):
        h.update(p.name.encode("utf-8"))
        h.update(b"\0")
        h.update(sha256_file(p).encode("ascii"))
        h.update(b"\0")
    # Also key on this script version (basic invalidation)
    h.update(b"build_fixtures_v1")
    return h.hexdigest()


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
    )


def clang_available() -> bool:
    return shutil.which("clang") is not None


def build_one_arch(arch: str) -> dict[str, str]:
    """Build arm64 or x86_64 single-arch fixtures."""
    out: dict[str, str] = {}

    lib = BUILD / f"libtest_{arch}.dylib"
    binp = BUILD / f"binary_{arch}"
    dummy = BUILD / f"libdummy_{arch}.dylib"

    # Dylib
    proc = run(
        [
            "clang",
            "-arch",
            arch,
            "-dynamiclib",
            str(ROOT / "test_lib.c"),
            "-o",
            str(lib),
            "-install_name",
            f"@rpath/{lib.name}",
            "-Wl,-current_version,1.2.3",
            "-Wl,-compatibility_version,1.0.0",
        ]
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip())

    # Dummy dylib
    proc = run(
        [
            "clang",
            "-arch",
            arch,
            "-dynamiclib",
            str(ROOT / "dummy.c"),
            "-o",
            str(dummy),
            "-install_name",
            "@rpath/libdummy.dylib",
            "-Wl,-current_version,2.0.0",
            "-Wl,-compatibility_version,2.0.0",
        ]
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip())

    # Executable (with rpath to its own directory)
    proc = run(
        [
            "clang",
            "-arch",
            arch,
            str(ROOT / "test_main.c"),
            "-o",
            str(binp),
            "-L",
            str(BUILD),
            f"-ltest_{arch}",
            "-Wl,-rpath,@executable_path",
        ]
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip())

    out[f"libtest_{arch}"] = str(lib)
    out[f"binary_{arch}"] = str(binp)
    out[f"libdummy_{arch}"] = str(dummy)
    return out


def build_universal() -> dict[str, str]:
    """Build universal (fat) fixtures."""
    out: dict[str, str] = {}

    lib = BUILD / "libtest_fat.dylib"
    binp = BUILD / "binary_fat"
    dummy = BUILD / "libdummy.dylib"

    # Universal test dylib
    proc = run(
        [
            "clang",
            "-arch",
            "arm64",
            "-arch",
            "x86_64",
            "-dynamiclib",
            str(ROOT / "test_lib.c"),
            "-o",
            str(lib),
            "-install_name",
            "@rpath/libtest_fat.dylib",
            "-Wl,-current_version,1.2.3",
            "-Wl,-compatibility_version,1.0.0",
        ]
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip())

    # Universal dummy dylib
    proc = run(
        [
            "clang",
            "-arch",
            "arm64",
            "-arch",
            "x86_64",
            "-dynamiclib",
            str(ROOT / "dummy.c"),
            "-o",
            str(dummy),
            "-install_name",
            "@rpath/libdummy.dylib",
            "-Wl,-current_version,2.0.0",
            "-Wl,-compatibility_version,2.0.0",
        ]
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip())

    # Universal executable
    proc = run(
        [
            "clang",
            "-arch",
            "arm64",
            "-arch",
            "x86_64",
            str(ROOT / "test_main.c"),
            "-o",
            str(binp),
            "-L",
            str(BUILD),
            "-ltest_fat",
            "-Wl,-rpath,@executable_path",
        ]
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip())

    out["libtest_fat"] = str(lib)
    out["binary_fat"] = str(binp)
    out["libdummy"] = str(dummy)
    return out


def main() -> int:
    BUILD.mkdir(parents=True, exist_ok=True)

    manifest_path = BUILD / "manifest.json"
    checksum_path = BUILD / ".checksum"

    if sys.platform != "darwin":
        print("Skipping fixture build: non-macOS")
        manifest_path.write_text(json.dumps({"available": False}, indent=2))
        return 0

    if not clang_available():
        print("Skipping fixture build: clang not found")
        manifest_path.write_text(json.dumps({"available": False}, indent=2))
        return 0

    checksum = compute_checksum()
    if checksum_path.exists() and checksum_path.read_text().strip() == checksum:
        if manifest_path.exists():
            print("Fixtures up to date")
            return 0

    built: dict[str, str] = {"available": True}
    errors: dict[str, str] = {}

    # Build per-arch fixtures (best-effort)
    for arch in ("arm64", "x86_64"):
        try:
            built.update(build_one_arch(arch))
        except Exception as e:
            errors[arch] = str(e)

    # Build universal fixtures only if both thin arch builds succeeded
    if "binary_arm64" in built and "binary_x86_64" in built:
        try:
            built.update(build_universal())
        except Exception as e:
            errors["fat"] = str(e)

    built["errors"] = errors
    manifest_path.write_text(json.dumps(built, indent=2, sort_keys=True))
    checksum_path.write_text(checksum)
    print("Built fixtures:")
    for k in sorted(built.keys()):
        if k in ("available", "errors"):
            continue
        print(f"  - {k}: {built[k]}")
    if errors:
        print("Build warnings:")
        for k, v in errors.items():
            print(f"  - {k}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
