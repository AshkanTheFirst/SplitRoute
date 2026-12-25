"""Download and extract WinDivert 2.2.2-A (x64) into vendor/windivert/x64/."""

from __future__ import annotations

import io
import os
import sys
import urllib.request
import zipfile
from pathlib import Path

WINDIVERT_VERSION = "2.2.2"
WINDIVERT_URL = (
    "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip"
)
BASE_DIR = Path(__file__).resolve().parent
TARGET_DIR = BASE_DIR / "vendor" / "windivert" / "x64"
REQUIRED_FILES = ("WinDivert.dll", "WinDivert64.sys")


def is_installed() -> bool:
    return all((TARGET_DIR / name).is_file() for name in REQUIRED_FILES)


def install_windivert(timeout: int = 45) -> dict:
    """Download and extract x64/WinDivert.dll and x64/WinDivert64.sys.

    Returns a dict with keys: ok (bool), message (str), files (list[str]).
    Never raises so the UI/app can degrade gracefully when offline.
    """
    if is_installed():
        return {
            "ok": True,
            "already_installed": True,
            "message": f"WinDivert {WINDIVERT_VERSION} is already installed.",
            "files": [str(TARGET_DIR / name) for name in REQUIRED_FILES],
        }

    TARGET_DIR.mkdir(parents=True, exist_ok=True)
    try:
        req = urllib.request.Request(
            WINDIVERT_URL,
            headers={"User-Agent": "SplitRoute/1.0 (WinDivert-Setup)"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read()

        extracted: list[str] = []
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            for req_name in REQUIRED_FILES:
                match = next(
                    (n for n in names if n.replace("\\", "/").endswith(f"/x64/{req_name}") or n.replace("\\", "/") == f"x64/{req_name}"),
                    None,
                )
                if not match:
                    return {
                        "ok": False,
                        "message": f"Missing x64/{req_name} inside downloaded archive.",
                        "files": extracted,
                    }
                dest = TARGET_DIR / req_name
                with zf.open(match) as src, open(dest, "wb") as dst:
                    dst.write(src.read())
                extracted.append(str(dest))

        return {
            "ok": True,
            "already_installed": False,
            "message": f"WinDivert {WINDIVERT_VERSION} installed successfully.",
            "files": extracted,
        }
    except Exception as exc:
        return {
            "ok": False,
            "message": (
                f"Failed to download WinDivert: {exc}\n"
                f"Manual install:\n"
                f"  1. Download: {WINDIVERT_URL}\n"
                f"  2. Extract x64\\WinDivert.dll and x64\\WinDivert64.sys\n"
                f"  3. Place both files in: {TARGET_DIR}"
            ),
            "files": [],
        }


def main() -> int:
    result = install_windivert()
    print(result["message"])
    if result.get("files"):
        for f in result["files"]:
            size = os.path.getsize(f) if os.path.isfile(f) else 0
            print(f"  - {f} ({size:,} bytes)")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
