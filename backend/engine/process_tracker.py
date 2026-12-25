"""Real-time (protocol, local_port) -> (pid, exe_path) tracker."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import socket
import struct
import threading
import time
from typing import Optional

import psutil

from backend.config import normalize_exe_path
from backend.engine.windivert_api import (
    WINDIVERT_ADDRESS,
    WINDIVERT_EVENT_SOCKET_BIND,
    WINDIVERT_EVENT_SOCKET_CLOSE,
    WINDIVERT_EVENT_SOCKET_CONNECT,
    WINDIVERT_FLAG_RECV_ONLY,
    WINDIVERT_FLAG_SNIFF,
    WINDIVERT_LAYER_SOCKET,
    WinDivertDLL,
)

PROTO_TCP = 6
PROTO_UDP = 17

AF_INET = 2
AF_INET6 = 23
TCP_TABLE_OWNER_PID_ALL = 5
UDP_TABLE_OWNER_PID = 1

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


def _get_exe_path_win32(pid: int) -> str:
    """Resolve executable path for a PID using QueryFullProcessImageNameW with psutil fallback."""
    if pid <= 4:
        return ""
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if handle:
            try:
                size = wintypes.DWORD(1024)
                buf = ctypes.create_unicode_buffer(size.value)
                if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                    return buf.value
            finally:
                kernel32.CloseHandle(handle)
    except Exception:
        pass
    try:
        return psutil.Process(pid).exe() or ""
    except Exception:
        return ""


def lookup_tcp_pid_win32(local_port: int) -> Optional[int]:
    """Fallback lookup of owning PID for a TCP local port via GetExtendedTcpTable (IPv4 then IPv6)."""
    try:
        iphlpapi = ctypes.windll.iphlpapi
        size = wintypes.DWORD(0)
        iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if size.value > 0:
            buf = ctypes.create_string_buffer(size.value)
            res = iphlpapi.GetExtendedTcpTable(
                buf, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0
            )
            if res == 0:
                num = struct.unpack_from("<I", buf.raw, 0)[0]
                # MIB_TCPROW_OWNER_PID: 6 DWORDs = 24 bytes
                for i in range(num):
                    off = 4 + i * 24
                    if off + 24 > len(buf.raw):
                        break
                    _state, _laddr, lport_raw, _raddr, _rport_raw, pid = struct.unpack_from("<6I", buf.raw, off)
                    if socket.ntohs(lport_raw & 0xFFFF) == local_port:
                        return int(pid)

        # Fallback: IPv6 TCP table (MIB_TCP6ROW_OWNER_PID: 56 bytes)
        size6 = wintypes.DWORD(0)
        iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size6), False, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
        if size6.value > 0:
            buf6 = ctypes.create_string_buffer(size6.value)
            res6 = iphlpapi.GetExtendedTcpTable(
                buf6, ctypes.byref(size6), False, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0
            )
            if res6 == 0:
                num6 = struct.unpack_from("<I", buf6.raw, 0)[0]
                for i in range(num6):
                    off = 4 + i * 56
                    if off + 56 > len(buf6.raw):
                        break
                    # LocalAddr(16) + LocalScopeId(4) + LocalPort(4) + RemoteAddr(16) + RemoteScopeId(4) + RemotePort(4) + State(4) + Pid(4)
                    lport_raw = struct.unpack_from("<I", buf6.raw, off + 20)[0]
                    pid6 = struct.unpack_from("<I", buf6.raw, off + 52)[0]
                    if socket.ntohs(lport_raw & 0xFFFF) == local_port:
                        return int(pid6)
    except Exception:
        pass
    return None


def lookup_udp_pid_win32(local_port: int) -> Optional[int]:
    """Fallback lookup of owning PID for a UDP local port via GetExtendedUdpTable (IPv4 then IPv6)."""
    try:
        iphlpapi = ctypes.windll.iphlpapi
        size = wintypes.DWORD(0)
        iphlpapi.GetExtendedUdpTable(None, ctypes.byref(size), False, AF_INET, UDP_TABLE_OWNER_PID, 0)
        if size.value > 0:
            buf = ctypes.create_string_buffer(size.value)
            res = iphlpapi.GetExtendedUdpTable(
                buf, ctypes.byref(size), False, AF_INET, UDP_TABLE_OWNER_PID, 0
            )
            if res == 0:
                num = struct.unpack_from("<I", buf.raw, 0)[0]
                for i in range(num):
                    off = 4 + i * 12
                    if off + 12 > len(buf.raw):
                        break
                    _laddr, lport_raw, pid = struct.unpack_from("<3I", buf.raw, off)
                    if socket.ntohs(lport_raw & 0xFFFF) == local_port:
                        return int(pid)

        # Fallback: IPv6 UDP table (MIB_UDP6ROW_OWNER_PID: 28 bytes)
        size6 = wintypes.DWORD(0)
        iphlpapi.GetExtendedUdpTable(None, ctypes.byref(size6), False, AF_INET6, UDP_TABLE_OWNER_PID, 0)
        if size6.value > 0:
            buf6 = ctypes.create_string_buffer(size6.value)
            res6 = iphlpapi.GetExtendedUdpTable(
                buf6, ctypes.byref(size6), False, AF_INET6, UDP_TABLE_OWNER_PID, 0
            )
            if res6 == 0:
                num6 = struct.unpack_from("<I", buf6.raw, 0)[0]
                for i in range(num6):
                    off = 4 + i * 28
                    if off + 28 > len(buf6.raw):
                        break
                    # LocalAddr(16) + LocalScopeId(4) + LocalPort(4) + Pid(4)
                    lport_raw = struct.unpack_from("<I", buf6.raw, off + 20)[0]
                    pid6 = struct.unpack_from("<I", buf6.raw, off + 24)[0]
                    if socket.ntohs(lport_raw & 0xFFFF) == local_port:
                        return int(pid6)
    except Exception:
        pass
    return None


def find_listening_pid_for_port(port: int) -> Optional[int]:
    """Return PID listening on a local TCP port (used to avoid looping the proxy app)."""
    try:
        iphlpapi = ctypes.windll.iphlpapi
        size = wintypes.DWORD(0)
        iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
        if size.value == 0:
            return None
        buf = ctypes.create_string_buffer(size.value)
        res = iphlpapi.GetExtendedTcpTable(
            buf, ctypes.byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0
        )
        if res != 0:
            return None
        num = struct.unpack_from("<I", buf.raw, 0)[0]
        for i in range(num):
            off = 4 + i * 24
            if off + 24 > len(buf.raw):
                break
            state, _laddr, lport_raw, _raddr, _rport_raw, pid = struct.unpack_from("<6I", buf.raw, off)
            # MIB_TCP_STATE_LISTEN == 2
            if state == 2 and socket.ntohs(lport_raw & 0xFFFF) == port:
                return int(pid)
    except Exception:
        pass
    return None


class ProcessTracker:
    """Tracks socket -> (pid, exe_path) via WinDivert SOCKET layer + iphlpapi fallback."""

    def __init__(self, dll: Optional[WinDivertDLL] = None) -> None:
        self._dll = dll
        self._lock = threading.RLock()
        self._port_map: dict[tuple[int, int], tuple[int, str, float]] = {}
        self._pid_cache: dict[int, tuple[str, float]] = {}
        self._handle: Optional[int] = None
        self._thread: Optional[threading.Thread] = None
        self._running = False

    def start(self) -> None:
        if self._running or not self._dll:
            return
        self._running = True
        self._handle = self._dll.open(
            "tcp or udp",
            layer=WINDIVERT_LAYER_SOCKET,
            priority=-100,
            flags=WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
        )
        self._thread = threading.Thread(target=self._run, name="SplitRoute-SocketTracker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        h = self._handle
        self._handle = None
        if h and self._dll:
            self._dll.shutdown(h)
            self._dll.close(h)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None

    def _run(self) -> None:
        assert self._dll is not None
        addr = WINDIVERT_ADDRESS()
        empty_buf = ctypes.create_string_buffer(1)
        while self._running and self._handle:
            res = self._dll.recv(self._handle, empty_buf, addr)
            if res is None:
                break
            sock = addr.Data.Socket
            proto = int(sock.Protocol)
            port = int(sock.LocalPort)
            pid = int(sock.ProcessId)
            event = int(addr.Event)
            if proto not in (PROTO_TCP, PROTO_UDP) or port == 0:
                continue
            key = (proto, port)
            if event == WINDIVERT_EVENT_SOCKET_CLOSE:
                with self._lock:
                    self._port_map.pop(key, None)
            elif event in (WINDIVERT_EVENT_SOCKET_BIND, WINDIVERT_EVENT_SOCKET_CONNECT):
                if pid > 0:
                    exe = self.get_exe_for_pid(pid)
                    with self._lock:
                        self._port_map[key] = (pid, exe, time.monotonic())

    def get_exe_for_pid(self, pid: int) -> str:
        now = time.monotonic()
        with self._lock:
            cached = self._pid_cache.get(pid)
            if cached and (now - cached[1]) < 30.0:
                return cached[0]
        exe = _get_exe_path_win32(pid)
        with self._lock:
            if len(self._pid_cache) > 4096:
                self._pid_cache.clear()
            self._pid_cache[pid] = (exe, now)
        return exe

    def resolve(self, proto: int, local_port: int) -> tuple[int, str]:
        """Return (pid, exe_path) for a given (proto, local_port)."""
        key = (proto, local_port)
        now = time.monotonic()
        with self._lock:
            entry = self._port_map.get(key)
            if entry and (now - entry[2]) < 120.0:
                return entry[0], entry[1]

        pid: Optional[int]
        if proto == PROTO_TCP:
            pid = lookup_tcp_pid_win32(local_port)
        else:
            pid = lookup_udp_pid_win32(local_port)

        if pid and pid > 0:
            exe = self.get_exe_for_pid(pid)
            with self._lock:
                if len(self._port_map) > 16384:
                    # Prune oldest half
                    cutoff = now - 60.0
                    self._port_map = {k: v for k, v in self._port_map.items() if v[2] >= cutoff}
                self._port_map[key] = (pid, exe, now)
            return pid, exe
        return 0, ""

    @staticmethod
    def is_same_exe(exe_a: str, exe_b: str) -> bool:
        return bool(exe_a and exe_b and normalize_exe_path(exe_a) == normalize_exe_path(exe_b))
