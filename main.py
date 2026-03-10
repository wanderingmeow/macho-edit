#!/usr/bin/env python3
"""
Mach-O Load Command Modifier CLI Tool

A CLI tool to modify Mach-O binary dependencies. Uses LIEF.

Supports both single architecture and Universal/FAT binaries.
"""

import sys
from macho_modifier import main

if __name__ == "__main__":
    main()
