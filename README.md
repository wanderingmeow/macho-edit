# Mach-O Load Command Modifier

A CLI tool to modify Mach-O binary dependencies. Uses LIEF.

## Features

- **Add libraries**: Add dynamic library dependencies
- **Remove libraries**: Remove dependencies 
- **List libraries**: Show dependencies and versions
- **Binary info**: Display binary metadata
- **Validation**: Check binary integrity and security flags
- **Universal/FAT support**: Works with single and multi-architecture binaries
- **Architecture selection**: Target specific architectures in FAT binaries
- **Backup**: Saves `.backup` copy before modifying

## Installation

```bash
# Using uv (recommended)
uv add .

# (Optional) Install test dependencies
uv sync --group test

# Or using pip
pip install lief
```

## Development

This repo includes macOS integration tests that compile real Mach-O fixtures with `clang`
and validate `macho-edit` against actual single-arch and FAT/universal binaries.

```bash
uv run pytest
```

Notes:
- Tests skip automatically on non-macOS systems or if `clang` is unavailable.
- Test fixtures are built/cached under `tests/fixtures/build/`.

## Usage

### List Library Dependencies
```bash
python3 main.py list /path/to/binary
python3 main.py list /path/to/fat_binary --arch x86_64  # For specific architecture
```

### Add Library Dependency
```bash
python3 main.py add /path/to/binary /path/to/library.dylib
python3 main.py add /path/to/binary /path/to/library.dylib --arch arm64  # For FAT binaries (slice-only)
```

### Remove Library Dependency
```bash
python3 main.py remove /path/to/binary library_name
python3 main.py remove /path/to/binary library_name --exact  # Exact match
python3 main.py remove /path/to/fat_binary library_name --arch x86_64  # For FAT binaries (slice-only)
```

### Show Binary Information
```bash
python3 main.py info /path/to/binary
python3 main.py info /path/to/binary --arch x86_64
```

### Validate Binary Integrity
```bash
python3 main.py validate /path/to/binary
python3 main.py validate /path/to/binary --arch arm64e
```

## Examples

### Basic Operations
```bash
# List all libraries in /bin/ls
python3 main.py list /bin/ls

# Get detailed information about a binary
python3 main.py info /bin/ls

# Validate binary integrity
python3 main.py validate /bin/ls
```

### Modify Libraries
```bash
# Add a library
python3 main.py add ./target_binary /path/to/inject.dylib

# Remove a library dependency
python3 main.py remove ./target_binary unwanted_lib.dylib

# Verify changes
python3 main.py list ./target_binary
```

## Architecture Selection

For FAT/Universal binaries containing multiple architectures, use the `--arch` flag:

```bash
# Target x86_64 architecture
python3 main.py add fat_binary.dylib /newlib.dylib --arch x86_64

# Target ARM64 architecture  
python3 main.py info fat_binary --arch arm64
```

Supported architectures: `x86_64`, `arm64`, `arm64e`, `x86`, `arm`

When operating on FAT/universal binaries with `--arch`, modifications are applied only to
the targeted slice and other slices are preserved.

## Security Research Use Cases

- **Injection analysis**: Analyze library injection
- **Format research**: Study Mach-O modifications
- **Dependency analysis**: Analyze library dependencies
- **Security assessment**: Check binary properties

## Technical Details

- Uses LIEF (Library to Instrument Executable Formats)
- Supports Mach-O (single and FAT)
- Python 3.12+
- LIEF >= 0.17.2

## Backup and Safety

- Creates `.backup` before modifying
- Restore from backup if needed
- Validates before and after
- Warns on security-relevant changes

## Error Handling

Handles:
- Invalid binary format
- Library not found
- Permission denied
- Architecture not available
- Modification conflicts

## License

Unlicensed. A playground to explore AI coding agent capabilities. Prompts would be recorded in every commit message.
