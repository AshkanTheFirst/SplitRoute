"""Desktop launcher for SplitRoute (FastAPI + pywebview + pystray)."""

from __future__ import annotations

import argparse
import ctypes
import os
import sys
import threading
import time
import traceback
import urllib.request
import webbrowser
from pathlib import Path

from backend.paths import get_app_dir, get_bundle_dir

BASE_DIR = get_app_dir()
BUNDLE_DIR = get_bundle_dir()
DATA_DIR = BASE_DIR / "data"
LOG_PATH = DATA_DIR / "splitroute.log"
WEBVIEW_CACHE_DIR = DATA_DIR / "webview_cache"
ASSETS_DIR = BUNDLE_DIR / "assets"
ICO_PATH = ASSETS_DIR / "splitroute.ico"
APP_TITLE = "SplitRoute | اسپلیت‌روت"
APP_USER_MODEL_ID = "SplitRoute.Desktop.1"

HOST = "127.0.0.1"
PORT = 17420
URL = f"http://{HOST}:{PORT}"

_log_handle = None


def _setup_stdio() -> None:
    """Redirect None stdio streams (e.g. under pythonw.exe) to data/splitroute.log."""
    global _log_handle
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if sys.stdout is None or sys.stderr is None:
            _log_handle = open(LOG_PATH, "a", encoding="utf-8", buffering=1)
            if sys.stdout is None:
                sys.stdout = _log_handle
            if sys.stderr is None:
                sys.stderr = _log_handle
    except Exception:
        pass


def _log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}\n"
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass
    try:
        if sys.stdout is not None:
            sys.stdout.write(line)
            sys.stdout.flush()
    except Exception:
        pass


def _show_error_box(message: str) -> None:
    try:
        ctypes.windll.user32.MessageBoxW(0, message, "SplitRoute Error", 0x10)  # MB_ICONERROR
    except Exception:
        pass


def _set_app_user_model_id() -> None:
    """Ensure Windows Taskbar groups and shows SplitRoute's own icon instead of Python's."""
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
    except Exception:
        pass


def _is_server_alive(url: str, timeout: float = 0.8) -> bool:
    try:
        with urllib.request.urlopen(f"{url}/api/health", timeout=timeout) as resp:
            return resp.status == 200
    except Exception:
        return False


def _focus_existing_window(url: str) -> bool:
    """Bring an already-running SplitRoute window to the foreground, or open in browser."""
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.FindWindowW(None, APP_TITLE)
        if hwnd:
            SW_RESTORE = 9
            user32.ShowWindow(hwnd, SW_RESTORE)
            user32.SetForegroundWindow(hwnd)
            return True
    except Exception:
        pass
    try:
        webbrowser.open(url)
    except Exception:
        pass
    return False


def _wait_for_server(url: str, timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _is_server_alive(url, timeout=1.0):
            return True
        time.sleep(0.15)
    return False


def _create_tray_image():
    from PIL import Image, ImageDraw

    if ICO_PATH.is_file():
        try:
            return Image.open(ICO_PATH).convert("RGBA")
        except Exception:
            pass

    img = Image.new("RGBA", (64, 64), (15, 23, 42, 255))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([4, 4, 60, 60], radius=14, fill=(29, 78, 216, 255))
    d.line([(12, 32), (28, 32), (38, 18), (52, 18)], fill=(255, 255, 255, 255), width=4)
    d.line([(28, 32), (38, 46), (52, 46)], fill=(134, 239, 172, 255), width=4)
    d.ellipse([8, 28, 16, 36], fill=(255, 255, 255, 255))
    d.ellipse([48, 14, 56, 22], fill=(56, 189, 248, 255))
    d.ellipse([48, 42, 56, 50], fill=(34, 197, 94, 255))
    return img


def _apply_win32_window_icon(window) -> None:
    """Apply splitroute.ico to the native WinForms/Win32 window titlebar and taskbar."""
    if not ICO_PATH.is_file():
        return
    ico_str = str(ICO_PATH)

    # Set WinForms Icon property if available (pythonnet)
    try:
        native = getattr(window, "native", None)
        if native is not None:
            import clr

            clr.AddReference("System.Drawing")
            from System.Drawing import Icon

            native.Icon = Icon(ico_str)
    except Exception:
        pass

    # Fallback / reinforcement via Win32 WM_SETICON
    try:
        user32 = ctypes.windll.user32
        WM_SETICON = 0x0080
        ICON_SMALL = 0
        ICON_BIG = 1
        IMAGE_ICON = 1
        LR_LOADFROMFILE = 0x0010

        hicon_small = user32.LoadImageW(None, ico_str, IMAGE_ICON, 16, 16, LR_LOADFROMFILE)
        hicon_big = user32.LoadImageW(None, ico_str, IMAGE_ICON, 48, 48, LR_LOADFROMFILE)

        for _ in range(30):
            hwnd = user32.FindWindowW(None, APP_TITLE)
            if hwnd:
                if hicon_small:
                    user32.SendMessageW(hwnd, WM_SETICON, ICON_SMALL, hicon_small)
                if hicon_big:
                    user32.SendMessageW(hwnd, WM_SETICON, ICON_BIG, hicon_big)
                break
            time.sleep(0.15)
    except Exception:
        pass


def _start_server_thread(app, host: str, port: int):
    import uvicorn

    # log_config=None avoids uvicorn calling sys.stderr.isatty() which crashes under pythonw.exe
    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        log_config=None,
        access_log=False,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, name="SplitRoute-Uvicorn", daemon=True)
    thread.start()
    return server, thread


def main() -> int:
    global PORT, URL
    _setup_stdio()

    parser = argparse.ArgumentParser(description="SplitRoute Per-App VPN Split Tunneling")
    parser.add_argument("--web", action="store_true", help="Run in browser instead of desktop window")
    parser.add_argument("--no-browser", action="store_true", help="With --web, do not auto-open browser")
    parser.add_argument("--port", type=int, default=PORT, help="Local UI server port")
    args = parser.parse_args()

    PORT = args.port
    URL = f"http://{HOST}:{PORT}"

    _set_app_user_model_id()

    # If already running on this port, focus existing window instead of crashing
    if _is_server_alive(URL):
        _log(f"SplitRoute is already running at {URL}; focusing existing instance.")
        if not args.web or not args.no_browser:
            _focus_existing_window(URL)
        return 0

    from backend.server import app

    server, srv_thread = _start_server_thread(app, HOST, PORT)
    if not _wait_for_server(URL):
        _log("SplitRoute server failed to start.")
        _show_error_box(f"SplitRoute server failed to start.\nCheck log: {LOG_PATH}")
        return 1

    _log(f"SplitRoute running at {URL}")

    if args.web:
        if not args.no_browser:
            webbrowser.open(URL)
        try:
            while srv_thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            if app.state.engine.running:
                app.state.engine.stop()
            server.should_exit = True
            srv_thread.join(timeout=3.0)
        return 0

    # Desktop window + system tray mode
    try:
        import pystray
        import webview

        WEBVIEW_CACHE_DIR.mkdir(parents=True, exist_ok=True)

        window = webview.create_window(
            APP_TITLE,
            URL,
            width=1120,
            height=780,
            min_size=(820, 600),
            background_color="#0b1020",
        )

        tray_holder = {"icon": None}
        quitting = {"flag": False}

        def _on_closing():
            try:
                if not quitting["flag"] and app.state.config_manager.get().minimize_to_tray:
                    window.hide()
                    return False
            except Exception:
                pass
            return True

        try:
            window.events.closing += _on_closing
        except Exception as exc:
            _log(f"Could not attach closing handler: {exc}")

        def _toggle_engine(icon, item):
            eng = app.state.engine
            if eng.running:
                eng.stop()
            else:
                eng.start()

        def _show_window(icon, item):
            try:
                window.show()
                window.restore()
            except Exception:
                webbrowser.open(URL)

        def _quit_app(icon, item):
            quitting["flag"] = True
            if app.state.engine.running:
                app.state.engine.stop()
            server.should_exit = True
            try:
                icon.stop()
            except Exception:
                pass
            try:
                window.destroy()
            except Exception:
                pass

        def _run_tray():
            try:
                menu = pystray.Menu(
                    pystray.MenuItem("Show SplitRoute", _show_window, default=True),
                    pystray.MenuItem("Toggle Routing ON/OFF", _toggle_engine),
                    pystray.Menu.SEPARATOR,
                    pystray.MenuItem("Quit", _quit_app),
                )
                icon = pystray.Icon("SplitRoute", _create_tray_image(), "SplitRoute", menu)
                tray_holder["icon"] = icon
                icon.run()
            except Exception as exc:
                _log(f"System tray error: {exc}")

        tray_thread = threading.Thread(target=_run_tray, name="SplitRoute-Tray", daemon=True)
        tray_thread.start()

        start_kwargs: dict = {
            "func": _apply_win32_window_icon,
            "args": (window,),
            "private_mode": False,
            "storage_path": str(WEBVIEW_CACHE_DIR),
        }
        if ICO_PATH.is_file():
            start_kwargs["icon"] = str(ICO_PATH)
        webview.start(**start_kwargs)

        if app.state.engine.running:
            app.state.engine.stop()
        server.should_exit = True
        if tray_holder["icon"]:
            try:
                tray_holder["icon"].stop()
            except Exception:
                pass
        return 0
    except Exception as exc:
        _log(f"Desktop window unavailable ({exc}), falling back to browser mode.\n{traceback.format_exc()}")
        webbrowser.open(URL)
        try:
            while srv_thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            if app.state.engine.running:
                app.state.engine.stop()
            server.should_exit = True
        return 0


if __name__ == "__main__":
    os.chdir(BASE_DIR)
    try:
        code = main()
    except Exception:
        tb = traceback.format_exc()
        _log(f"Unhandled crash:\n{tb}")
        _show_error_box(f"SplitRoute encountered an error:\n\n{tb[-600:]}\n\nLog: {LOG_PATH}")
        code = 1
    sys.exit(code)
