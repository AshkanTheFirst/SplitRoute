"""Path resolution helper for both source runs and PyInstaller frozen builds."""

from __future__ import annotations

import sys
from pathlib import Path


def get_bundle_dir() -> Path:
    """Directory containing bundled read-only resources (ui/, assets/, vendor/)."""
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass)
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_app_dir() -> Path:
    """Directory for writable user data (data/config.json, logs, webview_cache)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent
