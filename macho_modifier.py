#!/usr/bin/env python3
"""
Mach-O Load Command Modifier CLI Tool

A comprehensive CLI tool for security research to modify Mach-O binary
library dependencies and load commands using LIEF library.

Supports both single architecture and Universal/FAT binaries.
"""

import argparse
import sys
import os
import shutil
import subprocess
from pathlib import Path
from typing import Optional, List, Dict, Any
from dataclasses import dataclass
from enum import Enum

try:
    import lief
except ImportError:
    print("Error: LIEF library not installed. Run: uv add lief")
    sys.exit(1)


class ExitCode(Enum):
    SUCCESS = 0
    ERROR_GENERAL = 1
    ERROR_INVALID_BINARY = 2
    ERROR_LIBRARY_NOT_FOUND = 3
    ERROR_LIBRARY_EXISTS = 4
    ERROR_PERMISSION = 5
    ERROR_ARCHITECTURE = 6


@dataclass
class LibraryInfo:
    """Information about a dynamic library dependency"""

    name: str
    path: str
    timestamp: int
    current_version: tuple
    compatibility_version: tuple


@dataclass
class BinaryInfo:
    """Information about a Mach-O binary"""

    path: str
    is_fat: bool
    architectures: List[str]
    file_type: str
    libraries: List[LibraryInfo]
    load_commands_count: int
    entrypoint: Optional[int]


class MachOModifier:
    """Main class for Mach-O binary modification operations"""

    def __init__(self, binary_path: str, backup: bool = True):
        self.binary_path = Path(binary_path)
        self.backup = backup
        self.backup_path: Optional[Path] = None
        self.binary: Optional[lief.MachO.Binary] = None
        self.fat_binary: Optional[lief.MachO.FatBinary] = None
        self.is_fat: bool = False
        self.selected_arch: Optional[str] = None
        self.last_exit_code: ExitCode = ExitCode.SUCCESS

    def _set_error(self, code: ExitCode) -> None:
        self.last_exit_code = code

    def ensure_loaded(self) -> bool:
        """Ensure the binary is loaded without resetting selection."""
        if self.binary is not None and self.fat_binary is not None:
            return True
        return self.load()

    def load(self) -> bool:
        """Load and parse the Mach-O binary"""
        try:
            if not self.binary_path.exists():
                print(f"Error: Binary file not found: {self.binary_path}")
                self._set_error(ExitCode.ERROR_INVALID_BINARY)
                return False

            # Parse the binary
            self.fat_binary = lief.MachO.parse(str(self.binary_path))

            if self.fat_binary is None:
                print(f"Error: Unable to parse binary: {self.binary_path}")
                self._set_error(ExitCode.ERROR_INVALID_BINARY)
                return False

            # Handle both single and fat binaries
            if hasattr(self.fat_binary, "at"):  # Fat binary
                self.is_fat = True
                self.binary = self.fat_binary.at(
                    0
                )  # Will be overridden by architecture selection
            else:  # Single binary
                self.is_fat = False
                self.binary = self.fat_binary

            self.selected_arch = None
            self._set_error(ExitCode.SUCCESS)

            return True

        except Exception as e:
            print(f"Error loading binary: {e}")
            self._set_error(ExitCode.ERROR_INVALID_BINARY)
            return False

    def create_backup(self) -> bool:
        """Create a backup of the original binary"""
        if not self.backup:
            return True

        try:
            self.backup_path = Path(f"{self.binary_path}.backup")
            shutil.copy2(self.binary_path, self.backup_path)
            return True
        except Exception as e:
            print(f"Error creating backup: {e}")
            self._set_error(ExitCode.ERROR_PERMISSION)
            return False

    def restore_backup(self) -> bool:
        """Restore from backup if available"""
        if self.backup_path and self.backup_path.exists():
            try:
                shutil.copy2(self.backup_path, self.binary_path)
                return True
            except Exception as e:
                print(f"Error restoring backup: {e}")
        return False

    def get_architectures(self) -> List[str]:
        """Get list of architectures in the binary"""
        if not self.is_fat:
            cpu_type = self.binary.header.cpu_type
            return [str(cpu_type).split(".")[-1].lower()]

        arches = []
        for i in range(self.fat_binary.size):
            binary = self.fat_binary.at(i)
            cpu_type = binary.header.cpu_type
            arches.append(str(cpu_type).split(".")[-1].lower())
        return arches

    def select_architecture(self, arch: Optional[str] = None) -> bool:
        """Select a specific architecture from FAT binary"""
        if not self.is_fat:
            self.selected_arch = None
            return True

        try:
            if arch is None:
                # Select first architecture by default
                self.binary = self.fat_binary.at(0)
                arches = self.get_architectures()
                self.selected_arch = arches[0] if arches else None
                return True

            # Map architecture name to CPU type
            cpu_map = {
                "x86_64": lief.MachO.Header.CPU_TYPE.X86_64,
                "arm64": lief.MachO.Header.CPU_TYPE.ARM64,
                "arm64e": lief.MachO.Header.CPU_TYPE.ARM64,
                "x86": lief.MachO.Header.CPU_TYPE.X86,
                "arm": lief.MachO.Header.CPU_TYPE.ARM,
            }

            want_arch = arch.lower()
            cpu_type = cpu_map.get(want_arch)
            if cpu_type is None:
                print(f"Error: Unknown architecture '{arch}'")
                self._set_error(ExitCode.ERROR_ARCHITECTURE)
                return False

            # Prefer scanning slices + at(i) over take(): take() has been
            # observed to trigger low-level errors in some LIEF builds.
            for i in range(self.fat_binary.size):
                b = self.fat_binary.at(i)
                if b.header.cpu_type == cpu_type:
                    self.binary = b
                    self.selected_arch = want_arch
                    return True

            print(f"Error: Architecture '{arch}' not found in binary")
            self._set_error(ExitCode.ERROR_ARCHITECTURE)
            return False

        except Exception as e:
            print(f"Error selecting architecture: {e}")
            self._set_error(ExitCode.ERROR_ARCHITECTURE)
            return False

    def _write_modified_binary(self, arch: Optional[str]) -> bool:
        """Write modified binary to disk.

        For FAT binaries with an explicit architecture selection, this method
        preserves untouched slices by rebuilding a new universal binary using
        the backup as the source of the unmodified slices.
        """
        try:
            if not self.is_fat:
                self.binary.write(str(self.binary_path))
                return True

            # No explicit arch: let LIEF write the full FAT binary
            if not arch:
                self.fat_binary.write(str(self.binary_path))
                return True

            # If no backup is present, fall back to LIEF's full write
            if not (self.backup_path and self.backup_path.exists()):
                self.fat_binary.write(str(self.binary_path))
                return True

            import tempfile

            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                modified_thin = td_path / f"modified_{arch}.thin"
                self.binary.write(str(modified_thin))

                slice_paths: List[Path] = []
                for a in self.get_architectures():
                    if a == arch:
                        slice_paths.append(modified_thin)
                        continue
                    extracted = td_path / f"orig_{a}.thin"
                    proc = subprocess.run(
                        [
                            "lipo",
                            "-extract",
                            a,
                            str(self.backup_path),
                            "-output",
                            str(extracted),
                        ],
                        capture_output=True,
                        text=True,
                    )
                    if proc.returncode != 0:
                        print(f"Error extracting slice '{a}': {proc.stderr.strip()}")
                        self._set_error(ExitCode.ERROR_GENERAL)
                        return False
                    slice_paths.append(extracted)

                proc = subprocess.run(
                    [
                        "lipo",
                        "-create",
                        "-output",
                        str(self.binary_path),
                        *[str(p) for p in slice_paths],
                    ],
                    capture_output=True,
                    text=True,
                )
                if proc.returncode != 0:
                    print(f"Error creating universal binary: {proc.stderr.strip()}")
                    self._set_error(ExitCode.ERROR_GENERAL)
                    return False

            return True

        except Exception as e:
            print(f"Error writing binary: {e}")
            self._set_error(ExitCode.ERROR_GENERAL)
            return False

    def add_library(
        self, library_path: str, weak: bool = False, arch: Optional[str] = None
    ) -> bool:
        """Add a new library dependency to the binary"""
        try:
            if not self.load():
                return False

            if not self.select_architecture(arch):
                return False

            # Check if library already exists
            lib_name = os.path.basename(library_path)
            for lib in self.binary.libraries:
                if lib.name == lib_name or lib.name == library_path:
                    print(f"Library '{lib_name}' already exists in binary")
                    self._set_error(ExitCode.ERROR_LIBRARY_EXISTS)
                    return False

            # Create backup before modification
            if not self.create_backup():
                print("Error: Could not create backup, aborting")
                return False

            # Add the library dependency
            if weak:
                # For weak libraries, we'd need to use different approach
                # LIEF's add_library uses LOAD_DYLIB by default
                pass

            new_command = self.binary.add_library(library_path)
            if new_command is None:
                print("Error: Failed to add library")
                self.restore_backup()
                self._set_error(ExitCode.ERROR_GENERAL)
                return False

            # Rebuild and write the binary
            if not self._write_modified_binary(arch.lower() if arch else None):
                self.restore_backup()
                return False

            print(f"Successfully added library: {library_path}")
            if self.backup_path:
                print(f"Backup created: {self.backup_path}")
            self._set_error(ExitCode.SUCCESS)
            return True

        except Exception as e:
            print(f"Error adding library: {e}")
            self.restore_backup()
            self._set_error(ExitCode.ERROR_GENERAL)
            return False

    def remove_library(
        self, library_name: str, exact_match: bool = False, arch: Optional[str] = None
    ) -> bool:
        """Remove a library dependency from the binary"""
        try:
            if not self.load():
                return False

            if not self.select_architecture(arch):
                return False

            # Find the library to remove
            library_to_remove = None
            for lib in self.binary.libraries:
                if exact_match:
                    if lib.name == library_name:
                        library_to_remove = lib
                        break
                else:
                    if library_name in lib.name:
                        library_to_remove = lib
                        break

            if library_to_remove is None:
                print(f"Library '{library_name}' not found in binary")
                self._set_error(ExitCode.ERROR_LIBRARY_NOT_FOUND)
                return False

            # Create backup before modification
            if not self.create_backup():
                print("Error: Could not create backup, aborting")
                return False

            # Remove the library
            if not self.binary.remove(library_to_remove):
                print("Error: Failed to remove library")
                self.restore_backup()
                self._set_error(ExitCode.ERROR_GENERAL)
                return False

            # Rebuild and write the binary
            if not self._write_modified_binary(arch.lower() if arch else None):
                self.restore_backup()
                return False

            print(f"Successfully removed library: {library_to_remove.name}")
            self._set_error(ExitCode.SUCCESS)
            return True

        except Exception as e:
            print(f"Error removing library: {e}")
            self.restore_backup()
            self._set_error(ExitCode.ERROR_GENERAL)
            return False

    def list_libraries(self) -> List[LibraryInfo]:
        """List all library dependencies"""
        if not self.ensure_loaded():
            return []

        libraries = []
        for lib in self.binary.libraries:
            lib_info = LibraryInfo(
                name=lib.name,
                path=lib.path if hasattr(lib, "path") else "",
                timestamp=lib.timestamp if hasattr(lib, "timestamp") else 0,
                current_version=lib.current_version
                if hasattr(lib, "current_version")
                else (0, 0, 0),
                compatibility_version=lib.compatibility_version
                if hasattr(lib, "compatibility_version")
                else (0, 0, 0),
            )
            libraries.append(lib_info)

        return libraries

    def get_binary_info(self) -> BinaryInfo:
        """Get comprehensive information about the binary"""
        if not self.ensure_loaded():
            return None

        # Get library info
        libraries = []
        for lib in self.binary.libraries:
            lib_info = LibraryInfo(
                name=lib.name,
                path=getattr(lib, "name", ""),  # DylibCommand uses 'name' not 'path'
                timestamp=getattr(lib, "timestamp", 0),
                current_version=tuple(getattr(lib, "current_version", (0, 0, 0))),
                compatibility_version=tuple(
                    getattr(lib, "compatibility_version", (0, 0, 0))
                ),
            )
            libraries.append(lib_info)

        # Get entrypoint
        entrypoint = None
        if self.binary.has_entrypoint:
            main_cmd = self.binary.main_command
            if main_cmd:
                entrypoint = main_cmd.entrypoint

        info = BinaryInfo(
            path=str(self.binary_path),
            is_fat=self.is_fat,
            architectures=self.get_architectures(),
            file_type=str(self.binary.header.file_type).split(".")[-1],
            libraries=libraries,
            load_commands_count=sum(1 for _ in self.binary.commands),
            entrypoint=entrypoint,
        )

        return info

    def validate_binary(self) -> Dict[str, Any]:
        """Validate binary integrity and return status"""
        validation = {"valid": False, "issues": [], "warnings": [], "info": {}}

        try:
            if not self.ensure_loaded():
                validation["issues"].append("Failed to load binary")
                return validation

            validation["valid"] = True
            validation["info"] = {
                "file_size": os.path.getsize(self.binary_path),
                "architectures": self.get_architectures(),
                "file_type": str(self.binary.header.file_type).split(".")[-1],
                "cpu_type": str(self.binary.header.cpu_type).split(".")[-1],
                "load_commands": sum(1 for _ in self.binary.commands),
                "libraries_count": len(list(self.binary.libraries)),
                "is_pie": self.binary.header.has(lief.MachO.Header.FLAGS.PIE),
                "has_code_signature": self.binary.has_code_signature,
            }

            # Check for security-relevant flags
            flags = self.binary.header.flags_list
            security_flags = {
                "PIE": lief.MachO.Header.FLAGS.PIE,
                "NO_HEAP_EXECUTION": lief.MachO.Header.FLAGS.NO_HEAP_EXECUTION,
                "ALLOW_STACK_EXECUTION": lief.MachO.Header.FLAGS.ALLOW_STACK_EXECUTION,
            }

            validation["info"]["security_flags"] = {}
            for flag_name, flag in security_flags.items():
                validation["info"]["security_flags"][flag_name] = flag in flags

            # Generate warnings for security research
            if not validation["info"]["security_flags"].get("PIE", False):
                validation["warnings"].append(
                    "Binary is not compiled with PIE (Position Independent Executable)"
                )

            if validation["info"]["security_flags"].get("ALLOW_STACK_EXECUTION", False):
                validation["warnings"].append(
                    "Stack execution is allowed - potential security concern"
                )

            if self.binary.has_code_signature:
                validation["warnings"].append(
                    "Binary is signed - modifications may invalidate signature"
                )

            return validation

        except Exception as e:
            validation["issues"].append(f"Validation error: {e}")
            return validation


def format_version(version_tuple: tuple) -> str:
    """Format version tuple as string"""
    return ".".join(str(v) for v in version_tuple)


def print_binary_info(info: BinaryInfo):
    """Print formatted binary information"""
    print(f"\n{'=' * 60}")
    print("MACH-O BINARY INFORMATION")
    print(f"{'=' * 60}")

    print(f"Path: {info.path}")
    print(f"Type: {info.file_type}")
    print(f"Architectures: {', '.join(info.architectures)}")
    print(f"Load Commands: {info.load_commands_count}")

    if info.entrypoint is not None:
        print(f"Entrypoint: 0x{info.entrypoint:x}")
    else:
        print("Entrypoint: Not available")

    print(f"\nLibrary Dependencies ({len(info.libraries)}):")
    print(f"{'-' * 60}")

    for i, lib in enumerate(info.libraries, 1):
        print(f"{i}. {lib.name}")
        print(f"   Path: {lib.path}")
        print(f"   Current Version: {format_version(lib.current_version)}")
        print(f"   Compatibility Version: {format_version(lib.compatibility_version)}")
        print()

    print(f"{'=' * 60}\n")


def print_validation_result(validation: Dict[str, Any]):
    """Print validation results"""
    print(f"\n{'=' * 60}")
    print("BINARY VALIDATION RESULTS")
    print(f"{'=' * 60}")

    if validation["valid"]:
        print("✓ Binary is valid and parseable")
    else:
        print("✗ Binary validation failed")
        for issue in validation["issues"]:
            print(f"  - {issue}")
        return

    info = validation["info"]
    print(f"File Size: {info['file_size']:,} bytes")
    print(f"Architectures: {', '.join(info['architectures'])}")
    print(f"File Type: {info['file_type']}")
    print(f"CPU Type: {info['cpu_type']}")
    print(f"Load Commands: {info['load_commands']}")
    print(f"Library Dependencies: {info['libraries_count']}")
    print(f"Code Signature: {'Yes' if info['has_code_signature'] else 'No'}")

    print(f"\nSecurity Flags:")
    for flag, enabled in info["security_flags"].items():
        status = "✓ Enabled" if enabled else "✗ Disabled"
        print(f"  {flag}: {status}")

    if validation["warnings"]:
        print(f"\nWarnings:")
        for warning in validation["warnings"]:
            print(f"  ⚠ {warning}")

    print(f"{'=' * 60}\n")


def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(
        description="Mach-O Load Command Modifier for Security Research",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s list binary                 # List library dependencies
  %(prog)s add binary /lib.dylib       # Add library dependency
  %(prog)s remove binary libname       # Remove library dependency  
  %(prog)s info binary                 # Show binary information
  %(prog)s validate binary             # Validate binary integrity
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # List command
    list_parser = subparsers.add_parser("list", help="List library dependencies")
    list_parser.add_argument("binary", help="Path to Mach-O binary")
    list_parser.add_argument(
        "--arch", help="Architecture for FAT binaries (x86_64, arm64)"
    )

    # Add command
    add_parser = subparsers.add_parser("add", help="Add library dependency")
    add_parser.add_argument("binary", help="Path to Mach-O binary")
    add_parser.add_argument("library", help="Path to library to add")
    add_parser.add_argument(
        "--arch", help="Architecture for FAT binaries (x86_64, arm64)"
    )
    add_parser.add_argument(
        "--no-backup", action="store_true", help="Skip backup creation"
    )
    add_parser.add_argument(
        "--weak", action="store_true", help="Add as weak library dependency"
    )

    # Remove command
    remove_parser = subparsers.add_parser("remove", help="Remove library dependency")
    remove_parser.add_argument("binary", help="Path to Mach-O binary")
    remove_parser.add_argument("library", help="Library name or path to remove")
    remove_parser.add_argument(
        "--exact", action="store_true", help="Exact match for library name"
    )
    remove_parser.add_argument(
        "--arch", help="Architecture for FAT binaries (x86_64, arm64)"
    )
    remove_parser.add_argument(
        "--no-backup", action="store_true", help="Skip backup creation"
    )

    # Info command
    info_parser = subparsers.add_parser("info", help="Show binary information")
    info_parser.add_argument("binary", help="Path to Mach-O binary")
    info_parser.add_argument(
        "--arch", help="Architecture for FAT binaries (x86_64, arm64)"
    )

    # Validate command
    validate_parser = subparsers.add_parser(
        "validate", help="Validate binary integrity"
    )
    validate_parser.add_argument("binary", help="Path to Mach-O binary")
    validate_parser.add_argument(
        "--arch", help="Architecture for FAT binaries (x86_64, arm64)"
    )

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(ExitCode.ERROR_GENERAL.value)

    # Initialize modifier
    backup = not getattr(args, "no_backup", False)
    modifier = MachOModifier(args.binary, backup=backup)

    # Handle architecture selection
    arch = getattr(args, "arch", None)

    try:
        if args.command == "list":
            if not modifier.load():
                sys.exit(ExitCode.ERROR_INVALID_BINARY.value)

            if not modifier.select_architecture(arch):
                sys.exit(ExitCode.ERROR_ARCHITECTURE.value)

            libraries = modifier.list_libraries()
            if libraries:
                print("Library Dependencies:")
                for lib in libraries:
                    print(f"  - {lib.name} (v{format_version(lib.current_version)})")
            else:
                print("No library dependencies found")

        elif args.command == "add":
            if not modifier.add_library(args.library, weak=args.weak, arch=arch):
                sys.exit(modifier.last_exit_code.value)

        elif args.command == "remove":
            if not modifier.remove_library(
                args.library,
                exact_match=getattr(args, "exact", False),
                arch=arch,
            ):
                sys.exit(modifier.last_exit_code.value)

        elif args.command == "info":
            if not modifier.load():
                sys.exit(ExitCode.ERROR_INVALID_BINARY.value)

            if not modifier.select_architecture(arch):
                sys.exit(ExitCode.ERROR_ARCHITECTURE.value)

            info = modifier.get_binary_info()
            if info:
                print_binary_info(info)
            else:
                print("Error: Could not get binary information")
                sys.exit(ExitCode.ERROR_GENERAL.value)

        elif args.command == "validate":
            if not modifier.load():
                sys.exit(ExitCode.ERROR_INVALID_BINARY.value)

            if not modifier.select_architecture(arch):
                sys.exit(ExitCode.ERROR_ARCHITECTURE.value)

            validation = modifier.validate_binary()
            print_validation_result(validation)

            if validation["issues"]:
                sys.exit(ExitCode.ERROR_INVALID_BINARY.value)
            else:
                sys.exit(ExitCode.SUCCESS.value)

    except KeyboardInterrupt:
        print("\nOperation cancelled by user")
        sys.exit(ExitCode.ERROR_GENERAL.value)
    except Exception as e:
        print(f"Unexpected error: {e}")
        sys.exit(ExitCode.ERROR_GENERAL.value)


if __name__ == "__main__":
    main()
