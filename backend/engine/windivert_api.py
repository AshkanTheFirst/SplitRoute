"""ctypes bindings for WinDivert 2.2.2 (x64)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import sys
from pathlib import Path
from typing import Optional

from backend.paths import get_bundle_dir

BASE_DIR = get_bundle_dir()
WINDIVERT_DIR = BASE_DIR / "vendor" / "windivert" / "x64"
WINDIVERT_DLL = WINDIVERT_DIR / "WinDivert.dll"
WINDIVERT_SYS = WINDIVERT_DIR / "WinDivert64.sys"

# Layers
WINDIVERT_LAYER_NETWORK = 0
WINDIVERT_LAYER_NETWORK_FORWARD = 1
WINDIVERT_LAYER_FLOW = 2
WINDIVERT_LAYER_SOCKET = 3
WINDIVERT_LAYER_REFLECT = 4

# Flags
WINDIVERT_FLAG_SNIFF = 0x0001
WINDIVERT_FLAG_DROP = 0x0002
WINDIVERT_FLAG_RECV_ONLY = 0x0004
WINDIVERT_FLAG_READ_ONLY = WINDIVERT_FLAG_RECV_ONLY
WINDIVERT_FLAG_SEND_ONLY = 0x0008
WINDIVERT_FLAG_WRITE_ONLY = WINDIVERT_FLAG_SEND_ONLY
WINDIVERT_FLAG_NO_INSTALL = 0x0010
WINDIVERT_FLAG_FRAGMENTS = 0x0020

# Socket layer events
WINDIVERT_EVENT_SOCKET_BIND = 6
WINDIVERT_EVENT_SOCKET_CONNECT = 7
WINDIVERT_EVENT_SOCKET_LISTEN = 8
WINDIVERT_EVENT_SOCKET_ACCEPT = 9
WINDIVERT_EVENT_SOCKET_CLOSE = 10

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class WINDIVERT_DATA_NETWORK(ctypes.Structure):
    _fields_ = [
        ("IfIdx", ctypes.c_uint32),
        ("SubIfIdx", ctypes.c_uint32),
    ]


class WINDIVERT_DATA_FLOW(ctypes.Structure):
    _fields_ = [
        ("EndpointId", ctypes.c_uint64),
        ("ParentEndpointId", ctypes.c_uint64),
        ("ProcessId", ctypes.c_uint32),
        ("LocalAddr", ctypes.c_uint32 * 4),
        ("RemoteAddr", ctypes.c_uint32 * 4),
        ("LocalPort", ctypes.c_uint16),
        ("RemotePort", ctypes.c_uint16),
        ("Protocol", ctypes.c_uint8),
    ]


class WINDIVERT_DATA_SOCKET(ctypes.Structure):
    _fields_ = [
        ("EndpointId", ctypes.c_uint64),
        ("ParentEndpointId", ctypes.c_uint64),
        ("ProcessId", ctypes.c_uint32),
        ("LocalAddr", ctypes.c_uint32 * 4),
        ("RemoteAddr", ctypes.c_uint32 * 4),
        ("LocalPort", ctypes.c_uint16),
        ("RemotePort", ctypes.c_uint16),
        ("Protocol", ctypes.c_uint8),
    ]


class WINDIVERT_DATA_REFLECT(ctypes.Structure):
    _fields_ = [
        ("Timestamp", ctypes.c_int64),
        ("ProcessId", ctypes.c_uint32),
        ("Layer", ctypes.c_uint32),
        ("Flags", ctypes.c_uint64),
        ("Priority", ctypes.c_int16),
    ]


class _WINDIVERT_DATA_UNION(ctypes.Union):
    _fields_ = [
        ("Network", WINDIVERT_DATA_NETWORK),
        ("Flow", WINDIVERT_DATA_FLOW),
        ("Socket", WINDIVERT_DATA_SOCKET),
        ("Reflect", WINDIVERT_DATA_REFLECT),
        ("Reserved3", ctypes.c_uint8 * 64),
    ]


class WINDIVERT_ADDRESS(ctypes.Structure):
    """Exact 80-byte WinDivert 2.2.2 address structure."""

    _fields_ = [
        ("Timestamp", ctypes.c_int64),
        ("Layer", ctypes.c_uint32, 8),
        ("Event", ctypes.c_uint32, 8),
        ("Sniffed", ctypes.c_uint32, 1),
        ("Outbound", ctypes.c_uint32, 1),
        ("Loopback", ctypes.c_uint32, 1),
        ("Impostor", ctypes.c_uint32, 1),
        ("IPv6", ctypes.c_uint32, 1),
        ("IPChecksum", ctypes.c_uint32, 1),
        ("TCPChecksum", ctypes.c_uint32, 1),
        ("UDPChecksum", ctypes.c_uint32, 1),
        ("Reserved1", ctypes.c_uint32, 8),
        ("Reserved2", ctypes.c_uint32),
        ("Data", _WINDIVERT_DATA_UNION),
    ]


assert ctypes.sizeof(WINDIVERT_ADDRESS) == 80, (
    f"Expected WINDIVERT_ADDRESS size 80, got {ctypes.sizeof(WINDIVERT_ADDRESS)}"
)


def is_admin() -> bool:
    """Return True if current process has Windows Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_windivert_available() -> bool:
    """Return True if both WinDivert.dll and WinDivert64.sys are present."""
    return WINDIVERT_DLL.is_file() and WINDIVERT_SYS.is_file()


def restart_as_admin() -> bool:
    """Attempt to relaunch the current script elevated via ShellExecuteW 'runas'."""
    try:
        params = " ".join(f'"{a}"' for a in sys.argv)
        res = ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            sys.executable,
            params,
            os.getcwd(),
            1,  # SW_SHOWNORMAL
        )
        return int(res) > 32
    except Exception:
        return False


class WinDivertDLL:
    """Thin wrapper around WinDivert.dll exported functions."""

    def __init__(self, dll_path: Path | None = None) -> None:
        target = dll_path or WINDIVERT_DLL
        if not target.is_file():
            raise FileNotFoundError(
                f"WinDivert DLL not found at {target}. Run setup_windivert.py first."
            )
        # Ensure directory is on DLL search path so driver resolves correctly
        if hasattr(os, "add_dll_directory"):
            os.add_dll_directory(str(target.parent))
        self.lib = ctypes.WinDLL(str(target), use_last_error=True)

        self.lib.WinDivertOpen.argtypes = [
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_int16,
            ctypes.c_uint64,
        ]
        self.lib.WinDivertOpen.restype = ctypes.c_void_p

        self.lib.WinDivertRecv.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.POINTER(ctypes.c_uint),
            ctypes.POINTER(WINDIVERT_ADDRESS),
        ]
        self.lib.WinDivertRecv.restype = wintypes.BOOL

        self.lib.WinDivertSend.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.POINTER(ctypes.c_uint),
            ctypes.POINTER(WINDIVERT_ADDRESS),
        ]
        self.lib.WinDivertSend.restype = wintypes.BOOL

        self.lib.WinDivertShutdown.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.lib.WinDivertShutdown.restype = wintypes.BOOL

        self.lib.WinDivertClose.argtypes = [ctypes.c_void_p]
        self.lib.WinDivertClose.restype = wintypes.BOOL

        self.lib.WinDivertHelperCalcChecksums.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.POINTER(WINDIVERT_ADDRESS),
            ctypes.c_uint64,
        ]
        self.lib.WinDivertHelperCalcChecksums.restype = ctypes.c_uint

    def open(
        self,
        filter_str: str,
        layer: int = WINDIVERT_LAYER_NETWORK,
        priority: int = 0,
        flags: int = 0,
    ) -> int:
        handle = self.lib.WinDivertOpen(
            filter_str.encode("ascii"), layer, priority, flags
        )
        if not handle or handle == INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            raise OSError(err, f"WinDivertOpen failed (error={err}, filter={filter_str!r})")
        return int(handle)

    def recv(
        self,
        handle: int,
        buf: ctypes.Array,
        addr: WINDIVERT_ADDRESS,
    ) -> Optional[int]:
        recv_len = ctypes.c_uint(0)
        ok = self.lib.WinDivertRecv(
            ctypes.c_void_p(handle),
            buf,
            len(buf),
            ctypes.byref(recv_len),
            ctypes.byref(addr),
        )
        if not ok:
            return None
        return int(recv_len.value)

    def send(
        self,
        handle: int,
        buf: ctypes.Array | bytes,
        pkt_len: int,
        addr: WINDIVERT_ADDRESS,
    ) -> bool:
        send_len = ctypes.c_uint(0)
        return bool(
            self.lib.WinDivertSend(
                ctypes.c_void_p(handle),
                buf,
                pkt_len,
                ctypes.byref(send_len),
                ctypes.byref(addr),
            )
        )

    def calc_checksums(
        self,
        buf: ctypes.Array,
        pkt_len: int,
        addr: WINDIVERT_ADDRESS,
        flags: int = 0,
    ) -> int:
        return int(
            self.lib.WinDivertHelperCalcChecksums(
                buf, pkt_len, ctypes.byref(addr), flags
            )
        )

    def shutdown(self, handle: int, how: int = 3) -> None:
        try:
            self.lib.WinDivertShutdown(ctypes.c_void_p(handle), how)
        except Exception:
            pass

    def close(self, handle: int) -> None:
        try:
            self.lib.WinDivertClose(ctypes.c_void_p(handle))
        except Exception:
            pass
