# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Copy the browser add-on's page code into the tunnel, which serves the same code into a chat site itself
(app/extratunnel/intercept/page.py). Run after changing any of these files in extension/:

    python app/scripts/sync_pagekit.py          # copy
    python app/scripts/sync_pagekit.py --check  # exit 1 if a copy is out of date (the tests run this)
"""
import filecmp
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "extension"
TARGET = ROOT / "app" / "extratunnel" / "intercept" / "pagekit" / "ext"
FILES = ["lib/shared.js", "content/tokens.gen.js", "content/handles.js", "content/editor.js", "content/adapters/chatgpt.js",
         "content/adapters/claude.js", "content/adapters/gemini.js", "content/adapters/generic.js", "content/adapters/index.js",
         "content/ui.js", "content/restore.js", "content/page.css", "page/hook.js"]


def stale():
    return [name for name in FILES if not (TARGET / name).is_file() or not filecmp.cmp(SOURCE / name, TARGET / name, shallow=False)]


def main(argv):
    if "--check" in argv:
        old = stale()
        if old:
            print("Out of date (run app/scripts/sync_pagekit.py): " + ", ".join(old))
        return 1 if old else 0
    for name in FILES:
        (TARGET / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(SOURCE / name, TARGET / name)
    print("Copied %d files to %s" % (len(FILES), TARGET))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
