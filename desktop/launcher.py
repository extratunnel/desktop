# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""The program PyInstaller freezes. Everything is in extratunnel_desktop; see its __main__ for the roles."""
import multiprocessing
import os
import sys
import time

if __name__ == "__main__":
    started = time.time()
    multiprocessing.freeze_support()
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))    # run from source: find extratunnel_desktop
    from extratunnel_desktop.__main__ import main
    sys.exit(main(started=started))
