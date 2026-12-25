"""Create elevated direct-launch Windows shortcuts (.lnk) for SplitRoute."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PYTHONW_EXE = BASE_DIR / ".venv" / "Scripts" / "pythonw.exe"
APP_SCRIPT = BASE_DIR / "app.py"
ICON_PATH = BASE_DIR / "assets" / "splitroute.ico"


def _ps_escape(value: str) -> str:
    return value.replace("'", "''")


def _get_special_paths() -> dict[str, Path]:
    cmd = (
        "$d = [Environment]::GetFolderPath('Desktop'); "
        "$s = [Environment]::GetFolderPath('Programs'); "
        "Write-Output \"DESKTOP=$d\"; "
        "Write-Output \"PROGRAMS=$s\""
    )
    out = subprocess.check_output(
        ["powershell", "-NoProfile", "-Command", cmd],
        text=True,
        encoding="utf-8",
    )
    result: dict[str, Path] = {}
    for line in out.splitlines():
        if line.startswith("DESKTOP="):
            result["desktop"] = Path(line.split("=", 1)[1].strip())
        elif line.startswith("PROGRAMS="):
            result["programs"] = Path(line.split("=", 1)[1].strip())
    return result


def create_shortcut(lnk_path: Path) -> None:
    lnk_path.parent.mkdir(parents=True, exist_ok=True)
    ps_script = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$sc = $ws.CreateShortcut('{_ps_escape(str(lnk_path))}'); "
        f"$sc.TargetPath = '{_ps_escape(str(PYTHONW_EXE))}'; "
        f"$sc.Arguments = '\"{_ps_escape(str(APP_SCRIPT))}\"'; "
        f"$sc.WorkingDirectory = '{_ps_escape(str(BASE_DIR))}'; "
        f"$sc.IconLocation = '{_ps_escape(str(ICON_PATH))},0'; "
        "$sc.Description = 'SplitRoute - Per-App VPN Split Tunneling'; "
        "$sc.WindowStyle = 1; "
        "$sc.Save()"
    )
    subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_script],
        check=True,
    )

    # Patch MS-SHLLINK LinkFlags byte 0x15 bit 0x20 (RunAsUser / Run as Administrator)
    data = bytearray(lnk_path.read_bytes())
    if len(data) <= 0x15:
        raise RuntimeError(f"Invalid .lnk file generated: {lnk_path}")
    data[0x15] |= 0x20
    lnk_path.write_bytes(data)


def main() -> int:
    if not PYTHONW_EXE.is_file():
        raise FileNotFoundError(f"Missing pythonw.exe at {PYTHONW_EXE}")
    if not ICON_PATH.is_file():
        raise FileNotFoundError(f"Missing icon at {ICON_PATH}")

    special = _get_special_paths()
    targets: list[tuple[str, Path]] = [
        ("Project Folder", BASE_DIR / "SplitRoute.lnk"),
    ]
    if "desktop" in special and special["desktop"].is_dir():
        targets.append(("Desktop", special["desktop"] / "SplitRoute.lnk"))
    if "programs" in special:
        targets.append(("Start Menu", special["programs"] / "SplitRoute.lnk"))

    for label, path in targets:
        try:
            create_shortcut(path)
            b = path.read_bytes()
            is_elevated = bool(b[0x15] & 0x20)
            print(f"[OK] {label}: {path} (RunAsAdmin={is_elevated})")
        except Exception as exc:
            print(f"[FAIL] {label}: {path} -> {exc}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
