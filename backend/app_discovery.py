"""Discover running processes, common installed Windows apps, file picker, and EXE icons."""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wintypes
import io
import os
import sys
import threading
from pathlib import Path
from typing import Optional

import psutil

from backend.config import normalize_exe_path

SYSTEM_EXCLUDE_NAMES = {
    "system",
    "system idle process",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "winlogon.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "wudfhost.exe",
    "conhost.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "searchhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "textinputhost.exe",
    "lockapp.exe",
    "dllhost.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "smartscreen.exe",
    "sppsvc.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "wmiprvse.exe",
    "dashost.exe",
    "aggregatorhost.exe",
    "applicationframehost.exe",
    "compattelrunner.exe",
}

_icon_cache: dict[str, Optional[str]] = {}
_icon_lock = threading.Lock()


def _friendly_name(exe_path: str, fallback: str = "") -> str:
    stem = Path(exe_path).stem if exe_path else fallback
    if not stem:
        return fallback or "App"
    # Clean common suffixes
    return stem.replace("_", " ").strip()


def list_running_apps() -> list[dict]:
    """Return deduplicated user-space running apps with name, path, pid, and icon."""
    self_pid = os.getpid()
    self_exe = normalize_exe_path(sys.executable)
    seen: dict[str, dict] = {}

    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            pid = proc.info["pid"]
            name = (proc.info["name"] or "").strip()
            exe = (proc.info["exe"] or "").strip()
            if not exe or not name:
                continue
            if pid == self_pid:
                continue
            if name.lower() in SYSTEM_EXCLUDE_NAMES:
                continue
            norm = normalize_exe_path(exe)
            if norm == self_exe and "splitroute" in norm:
                continue
            # Skip core System32/SysWOW64 executables unless user-picked
            if "\\windows\\system32\\" in norm or "\\windows\\syswow64\\" in norm:
                continue
            if norm in seen:
                continue
            seen[norm] = {
                "name": _friendly_name(exe, name),
                "exe_name": name,
                "path": exe,
                "pid": pid,
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    apps = sorted(seen.values(), key=lambda x: x["name"].lower())
    return apps


def list_common_installed_apps() -> list[dict]:
    """Check well-known installation paths for popular desktop applications."""
    local_app = os.environ.get("LOCALAPPDATA", "")
    roaming = os.environ.get("APPDATA", "")
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")

    candidates = [
        ("Google Chrome", rf"{pf}\Google\Chrome\Application\chrome.exe"),
        ("Google Chrome", rf"{pf86}\Google\Chrome\Application\chrome.exe"),
        ("Google Chrome", rf"{local_app}\Google\Chrome\Application\chrome.exe"),
        ("Microsoft Edge", rf"{pf86}\Microsoft\Edge\Application\msedge.exe"),
        ("Microsoft Edge", rf"{pf}\Microsoft\Edge\Application\msedge.exe"),
        ("Mozilla Firefox", rf"{pf}\Mozilla Firefox\firefox.exe"),
        ("Mozilla Firefox", rf"{pf86}\Mozilla Firefox\firefox.exe"),
        ("Brave Browser", rf"{pf}\BraveSoftware\Brave-Browser\Application\brave.exe"),
        ("Brave Browser", rf"{local_app}\BraveSoftware\Brave-Browser\Application\brave.exe"),
        ("Opera", rf"{local_app}\Programs\Opera\opera.exe"),
        ("Opera GX", rf"{local_app}\Programs\Opera GX\opera.exe"),
        ("Telegram Desktop", rf"{roaming}\Telegram Desktop\Telegram.exe"),
        ("Telegram Desktop", rf"{local_app}\Telegram Desktop\Telegram.exe"),
        ("Discord", rf"{local_app}\Discord\Update.exe"),
        ("Steam", rf"{pf86}\Steam\steam.exe"),
        ("Spotify", rf"{roaming}\Spotify\Spotify.exe"),
        ("VS Code", rf"{local_app}\Programs\Microsoft VS Code\Code.exe"),
        ("VS Code", rf"{pf}\Microsoft VS Code\Code.exe"),
        ("IDM", rf"{pf86}\Internet Download Manager\IDMan.exe"),
        ("qBittorrent", rf"{pf}\qBittorrent\qbittorrent.exe"),
        ("qBittorrent", rf"{pf86}\qBittorrent\qbittorrent.exe"),
        ("VLC", rf"{pf}\VideoLAN\VLC\vlc.exe"),
        ("WhatsApp", rf"{local_app}\WhatsApp\WhatsApp.exe"),
        ("Slack", rf"{local_app}\slack\slack.exe"),
        ("Postman", rf"{local_app}\Postman\Postman.exe"),
        ("Obsidian", rf"{local_app}\Programs\obsidian\Obsidian.exe"),
        ("Notion", rf"{local_app}\Programs\Notion\Notion.exe"),
    ]

    # Also detect versioned Discord executable
    discord_dir = Path(local_app) / "Discord"
    if discord_dir.is_dir():
        app_dirs = sorted(discord_dir.glob("app-*"), reverse=True)
        for ad in app_dirs:
            exe = ad / "Discord.exe"
            if exe.is_file():
                candidates.insert(0, ("Discord", str(exe)))
                break

    found: dict[str, dict] = {}
    for label, path_str in candidates:
        if path_str and os.path.isfile(path_str):
            norm = normalize_exe_path(path_str)
            if norm not in found:
                # Skip Discord Update.exe if real Discord.exe was found
                if label == "Discord" and path_str.lower().endswith("update.exe"):
                    if any(v["name"] == "Discord" for v in found.values()):
                        continue
                found[norm] = {
                    "name": label,
                    "exe_name": os.path.basename(path_str),
                    "path": path_str,
                }

    return sorted(found.values(), key=lambda x: x["name"].lower())


def browse_exe_dialog() -> Optional[str]:
    """Open native Windows file dialog (GetOpenFileNameW) to pick an .exe file."""
    try:
        class OPENFILENAMEW(ctypes.Structure):
            _fields_ = [
                ("lStructSize", wintypes.DWORD),
                ("hwndOwner", wintypes.HWND),
                ("hInstance", wintypes.HINSTANCE),
                ("lpstrFilter", wintypes.LPCWSTR),
                ("lpstrCustomFilter", wintypes.LPWSTR),
                ("nMaxCustFilter", wintypes.DWORD),
                ("nFilterIndex", wintypes.DWORD),
                ("lpstrFile", wintypes.LPWSTR),
                ("nMaxFile", wintypes.DWORD),
                ("lpstrFileTitle", wintypes.LPWSTR),
                ("nMaxFileTitle", wintypes.DWORD),
                ("lpstrInitialDir", wintypes.LPCWSTR),
                ("lpstrTitle", wintypes.LPCWSTR),
                ("Flags", wintypes.DWORD),
                ("nFileOffset", wintypes.WORD),
                ("nFileExtension", wintypes.WORD),
                ("lpstrDefExt", wintypes.LPCWSTR),
                ("lCustData", wintypes.LPARAM),
                ("lpfnHook", ctypes.c_void_p),
                ("lpTemplateName", wintypes.LPCWSTR),
                ("pvReserved", ctypes.c_void_p),
                ("dwReserved", wintypes.DWORD),
                ("FlagsEx", wintypes.DWORD),
            ]

        buf = ctypes.create_unicode_buffer(4096)
        ofn = OPENFILENAMEW()
        ofn.lStructSize = ctypes.sizeof(OPENFILENAMEW)
        ofn.lpstrFilter = "Executable Files (*.exe)\0*.exe\0All Files (*.*)\0*.*\0\0"
        ofn.lpstrFile = ctypes.cast(buf, wintypes.LPWSTR)
        ofn.nMaxFile = 4096
        ofn.lpstrTitle = "Select Application (.exe) - انتخاب برنامه"
        OFN_FILEMUSTEXIST = 0x00001000
        OFN_PATHMUSTEXIST = 0x00000800
        OFN_NOCHANGEDIR = 0x00000008
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR

        ok = ctypes.windll.comdlg32.GetOpenFileNameW(ctypes.byref(ofn))
        if ok and buf.value:
            return buf.value
        return None
    except Exception:
        return None


def get_app_icon_base64(exe_path: str) -> Optional[str]:
    """Extract a 32x32 icon from a Windows executable as a base64 PNG data URI."""
    norm = normalize_exe_path(exe_path)
    if not norm or not os.path.isfile(exe_path):
        return None
    with _icon_lock:
        if norm in _icon_cache:
            return _icon_cache[norm]

    result: Optional[str] = None
    try:
        from PIL import Image

        shell32 = ctypes.windll.shell32
        user32 = ctypes.windll.user32
        gdi32 = ctypes.windll.gdi32

        large_icon = wintypes.HICON()
        count = shell32.ExtractIconExW(exe_path, 0, ctypes.byref(large_icon), None, 1)
        if count > 0 and large_icon.value:
            try:
                size = 32
                hdc_screen = user32.GetDC(0)
                hdc_mem = gdi32.CreateCompatibleDC(hdc_screen)

                class BITMAPINFOHEADER(ctypes.Structure):
                    _fields_ = [
                        ("biSize", wintypes.DWORD),
                        ("biWidth", wintypes.LONG),
                        ("biHeight", wintypes.LONG),
                        ("biPlanes", wintypes.WORD),
                        ("biBitCount", wintypes.WORD),
                        ("biCompression", wintypes.DWORD),
                        ("biSizeImage", wintypes.DWORD),
                        ("biXPelsPerMeter", wintypes.LONG),
                        ("biYPelsPerMeter", wintypes.LONG),
                        ("biClrUsed", wintypes.DWORD),
                        ("biClrImportant", wintypes.DWORD),
                    ]

                bmi = BITMAPINFOHEADER()
                bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
                bmi.biWidth = size
                bmi.biHeight = -size  # top-down DIB
                bmi.biPlanes = 1
                bmi.biBitCount = 32
                bmi.biCompression = 0  # BI_RGB

                bits = ctypes.c_void_p()
                hbmp = gdi32.CreateDIBSection(
                    hdc_mem, ctypes.byref(bmi), 0, ctypes.byref(bits), None, 0
                )
                old_obj = gdi32.SelectObject(hdc_mem, hbmp)
                DI_NORMAL = 0x0003
                user32.DrawIconEx(hdc_mem, 0, 0, large_icon, size, size, 0, None, DI_NORMAL)

                raw_bgra = ctypes.string_at(bits.value, size * size * 4)
                img = Image.frombuffer("RGBA", (size, size), raw_bgra, "raw", "BGRA", 0, 1)

                gdi32.SelectObject(hdc_mem, old_obj)
                gdi32.DeleteObject(hbmp)
                gdi32.DeleteDC(hdc_mem)
                user32.ReleaseDC(0, hdc_screen)

                bio = io.BytesIO()
                img.save(bio, format="PNG")
                result = "data:image/png;base64," + base64.b64encode(bio.getvalue()).decode("ascii")
            finally:
                user32.DestroyIcon(large_icon)
    except Exception:
        result = None

    with _icon_lock:
        _icon_cache[norm] = result
    return result
