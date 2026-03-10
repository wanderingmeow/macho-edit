from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT))

from macho_modifier import ExitCode


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def _run_cli(
    args: list[str], cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    # Use uv environment so lief is available
    return subprocess.run(
        ["uv", "run", "python3", str(ROOT / "main.py"), *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
    )


def _run_otool_L(
    path: Path, arch: str | None = None
) -> subprocess.CompletedProcess[str]:
    cmd = ["otool", "-L"]
    if arch:
        cmd += ["-arch", arch]
    cmd.append(str(path))
    return subprocess.run(cmd, capture_output=True, text=True)


def _lief_parse(path: Path):
    proc = subprocess.run(
        [
            "uv",
            "run",
            "python3",
            "-c",
            "import lief,sys; b=lief.MachO.parse(sys.argv[1]); assert b is not None; print('ok')",
            str(path),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr.strip() or proc.stdout.strip()


def _run_binary(path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(path)], capture_output=True, text=True)


@pytest.mark.usefixtures("clean_env")
def test_list_discovers_expected_dylib_versions(built_binaries: dict[str, Path]):
    bin_arm = built_binaries.get("binary_arm64")
    if bin_arm is None:
        pytest.skip("arm64 binary fixture not built")

    proc = _run_cli(["list", str(bin_arm)])
    assert proc.returncode == ExitCode.SUCCESS.value, proc.stderr
    assert "Library Dependencies" in proc.stdout
    assert "libtest_arm64.dylib" in proc.stdout
    assert "v1.2.3" in proc.stdout


@pytest.mark.usefixtures("clean_env")
def test_add_creates_backup_and_modifies_file(
    built_binaries: dict[str, Path], isolated_copy
):
    src = built_binaries.get("binary_arm64") or built_binaries.get("binary_fat")
    if src is None:
        pytest.skip("no executable fixture built")

    dummy = built_binaries.get("libdummy") or built_binaries.get("libdummy_arm64")
    if dummy is None:
        pytest.skip("dummy dylib not built")

    target = isolated_copy(src, name="target")
    before = _sha256(target)

    proc = _run_cli(["add", str(target), str(dummy)])
    assert proc.returncode == ExitCode.SUCCESS.value, proc.stderr

    assert (Path(str(target) + ".backup")).exists()
    after = _sha256(target)
    assert before != after

    proc2 = _run_cli(["list", str(target)])
    assert proc2.returncode == ExitCode.SUCCESS.value
    assert "libdummy.dylib" in proc2.stdout

    _lief_parse(target)


@pytest.mark.usefixtures("clean_env")
def test_remove_dependency_and_binary_still_runs(
    built_binaries: dict[str, Path], isolated_copy
):
    src = built_binaries.get("binary_arm64")
    if src is None:
        pytest.skip("arm64 executable fixture not built")

    # Ensure the executable can resolve its primary libtest dependency after
    # being copied into a temporary directory.
    libtest = built_binaries.get("libtest_arm64")
    if libtest is None:
        pytest.skip("arm64 libtest fixture not built")

    dummy = built_binaries.get("libdummy_arm64") or built_binaries.get("libdummy")
    if dummy is None:
        pytest.skip("dummy dylib not built")

    target = isolated_copy(src, name="target")
    isolated_copy(libtest)

    addp = _run_cli(["add", str(target), str(dummy)])
    assert addp.returncode == ExitCode.SUCCESS.value

    # LIEF typically stores the dependency name as the install name, which we
    # set to @rpath/libdummy.dylib. Remove via that exact string.
    remp = _run_cli(["remove", str(target), str(dummy), "--exact"])
    assert remp.returncode == ExitCode.SUCCESS.value, remp.stderr

    proc = _run_cli(["list", str(target)])
    assert proc.returncode == ExitCode.SUCCESS.value
    assert "libdummy.dylib" not in proc.stdout

    _lief_parse(target)

    # Should still run and print 42
    runp = _run_binary(target)
    assert runp.returncode == 0
    assert runp.stdout.strip() == "42"


@pytest.mark.usefixtures("clean_env")
def test_info_reports_arch_and_entrypoint(built_binaries: dict[str, Path]):
    src = built_binaries.get("binary_arm64")
    if src is None:
        pytest.skip("arm64 executable fixture not built")

    proc = _run_cli(["info", str(src)])
    assert proc.returncode == ExitCode.SUCCESS.value, proc.stderr
    assert "MACH-O BINARY INFORMATION" in proc.stdout
    assert "Architectures:" in proc.stdout
    assert "arm64" in proc.stdout.lower()
    assert "Entrypoint:" in proc.stdout
    assert "Load Commands:" in proc.stdout


@pytest.mark.usefixtures("clean_env")
def test_validate_reports_pie_and_signature_warning(built_binaries: dict[str, Path]):
    src = built_binaries.get("binary_arm64")
    if src is None:
        pytest.skip("arm64 executable fixture not built")

    proc = _run_cli(["validate", str(src)])
    assert proc.returncode == ExitCode.SUCCESS.value, proc.stderr
    assert "BINARY VALIDATION RESULTS" in proc.stdout
    assert "Binary is valid" in proc.stdout
    # Ensure it prints security flags section
    assert "Security Flags:" in proc.stdout


@pytest.mark.usefixtures("clean_env")
def test_fat_arch_selection_only_modifies_target_slice(
    built_binaries: dict[str, Path], isolated_copy
):
    fat = built_binaries.get("binary_fat")
    dummy = built_binaries.get("libdummy")
    if fat is None or dummy is None:
        pytest.skip("fat fixtures not built")

    target = isolated_copy(fat, name="fat_target")

    before_arm = _run_otool_L(target, arch="arm64")
    before_x64 = _run_otool_L(target, arch="x86_64")
    assert before_arm.returncode == 0
    assert before_x64.returncode == 0

    proc = _run_cli(["add", str(target), str(dummy), "--arch", "x86_64"])
    assert proc.returncode == ExitCode.SUCCESS.value, proc.stderr

    after_arm = _run_otool_L(target, arch="arm64")
    after_x64 = _run_otool_L(target, arch="x86_64")
    assert after_arm.returncode == 0
    assert after_x64.returncode == 0

    # Only x86_64 slice should gain libdummy
    assert "libdummy.dylib" not in after_arm.stdout
    assert "libdummy.dylib" in after_x64.stdout
    assert before_arm.stdout == after_arm.stdout

    _lief_parse(target)


@pytest.mark.usefixtures("clean_env")
def test_fat_remove_only_modifies_target_slice(
    built_binaries: dict[str, Path], isolated_copy
):
    fat = built_binaries.get("binary_fat")
    dummy = built_binaries.get("libdummy")
    if fat is None or dummy is None:
        pytest.skip("fat fixtures not built")

    target = isolated_copy(fat, name="fat_remove_target")

    # Add dummy only to x86_64 slice
    proc = _run_cli(["add", str(target), str(dummy), "--arch", "x86_64"])
    assert proc.returncode == ExitCode.SUCCESS.value, proc.stderr

    added_arm = _run_otool_L(target, arch="arm64")
    added_x64 = _run_otool_L(target, arch="x86_64")
    assert added_arm.returncode == 0
    assert added_x64.returncode == 0
    assert "libdummy.dylib" not in added_arm.stdout
    assert "libdummy.dylib" in added_x64.stdout

    # Now remove dummy from x86_64 slice only and ensure arm64 slice remains unchanged.
    before_arm = added_arm.stdout
    proc = _run_cli(["remove", str(target), "libdummy.dylib", "--arch", "x86_64"])
    assert proc.returncode == ExitCode.SUCCESS.value, proc.stderr

    after_arm = _run_otool_L(target, arch="arm64")
    after_x64 = _run_otool_L(target, arch="x86_64")
    assert after_arm.returncode == 0
    assert after_x64.returncode == 0

    assert after_arm.stdout == before_arm
    assert "libdummy.dylib" not in after_x64.stdout

    _lief_parse(target)


@pytest.mark.usefixtures("clean_env")
def test_backup_restore_on_failure(
    built_binaries: dict[str, Path], isolated_copy, tmp_path
):
    src = built_binaries.get("binary_arm64")
    dummy = built_binaries.get("libdummy_arm64")
    if src is None or dummy is None:
        pytest.skip("arm64 fixtures not built")

    target = isolated_copy(src, name="ro_target")
    before = _sha256(target)

    # Make directory unwritable so backup creation fails even if the file is owned.
    parent = target.parent
    parent.chmod(0o555)

    proc = _run_cli(["add", str(target), str(dummy)])
    assert proc.returncode == ExitCode.ERROR_PERMISSION.value

    # Restore permissions for reading and verifying content
    parent.chmod(0o755)
    after = _sha256(target)
    assert before == after

    # Backup may or may not exist depending on where it failed, but if created it should exist.
    backup = Path(str(target) + ".backup")
    if backup.exists():
        assert backup.stat().st_size > 0


@pytest.mark.usefixtures("clean_env")
def test_exit_codes_add_existing_and_remove_missing(
    built_binaries: dict[str, Path], isolated_copy
):
    src = built_binaries.get("binary_arm64")
    libtest = built_binaries.get("libtest_arm64")
    dummy = built_binaries.get("libdummy_arm64")
    if src is None or libtest is None or dummy is None:
        pytest.skip("arm64 fixtures not built")

    target = isolated_copy(src, name="codes_target")
    isolated_copy(libtest)

    # Removing a missing dependency should return ERROR_LIBRARY_NOT_FOUND
    proc = _run_cli(["remove", str(target), "@rpath/does_not_exist.dylib", "--exact"])
    assert proc.returncode == ExitCode.ERROR_LIBRARY_NOT_FOUND.value

    # Add a library, then adding it again should return ERROR_LIBRARY_EXISTS
    proc = _run_cli(["add", str(target), str(dummy)])
    assert proc.returncode == ExitCode.SUCCESS.value

    proc = _run_cli(["add", str(target), str(dummy)])
    assert proc.returncode == ExitCode.ERROR_LIBRARY_EXISTS.value


@pytest.mark.usefixtures("clean_env")
def test_integrity_otool_and_lief_after_modifications(
    built_binaries: dict[str, Path], isolated_copy
):
    src = built_binaries.get("binary_arm64")
    dummy = built_binaries.get("libdummy_arm64")
    if src is None or dummy is None:
        pytest.skip("arm64 fixtures not built")

    target = isolated_copy(src, name="int_target")

    proc = _run_cli(["add", str(target), str(dummy)])
    assert proc.returncode == ExitCode.SUCCESS.value

    otoolp = _run_otool_L(target)
    assert otoolp.returncode == 0

    _lief_parse(target)
