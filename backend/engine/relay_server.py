"""Async transparent TCP relay supporting SOCKS5, HTTP CONNECT, interface binding, and UDP DNS forwarding."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Literal, Optional

# Windows socket option for binding outbound traffic to a specific interface index
IP_UNICAST_IF = 31

RouteKind = Literal["proxy", "vpn_adapter", "direct_adapter"]


def build_ipv4_udp_reply(orig_pkt: bytes, payload: bytes) -> bytearray:
    """Build an inbound IPv4/UDP reply packet from an outbound request packet.

    Swaps source/destination IPv4 addresses and UDP ports, updates IPv4 total
    length and UDP length, and appends ``payload``. Checksums are zeroed so the
    caller can compute them with ``WinDivertHelperCalcChecksums``.
    """
    if len(orig_pkt) < 28:
        raise ValueError("Original packet too short for IPv4+UDP")
    ihl = (orig_pkt[0] & 0x0F) * 4
    if ihl < 20 or len(orig_pkt) < ihl + 8:
        raise ValueError("Invalid IPv4 header length")

    src_ip = orig_pkt[12:16]
    dst_ip = orig_pkt[16:20]
    src_port = orig_pkt[ihl : ihl + 2]
    dst_port = orig_pkt[ihl + 2 : ihl + 4]

    udp_len = 8 + len(payload)
    total_len = 20 + udp_len

    reply = bytearray(total_len)
    reply[0] = 0x45  # IPv4, IHL=5 (20 bytes)
    struct.pack_into("!H", reply, 2, total_len)
    reply[8] = 64    # TTL
    reply[9] = 17    # UDP
    # Swap IPv4 addresses
    reply[12:16] = dst_ip
    reply[16:20] = src_ip
    # Swap UDP ports
    reply[20:22] = dst_port
    reply[22:24] = src_port
    struct.pack_into("!H", reply, 24, udp_len)
    # UDP checksum left 0 for WinDivertHelperCalcChecksums
    reply[28:] = payload
    return reply


def forward_udp_bound(
    payload: bytes,
    dst_ip: str,
    dst_port: int,
    bind_ip: str,
    bind_if_index: int,
    timeout: float = 3.0,
) -> Optional[bytes]:
    """Send a UDP datagram pinned to a specific Windows adapter and return the reply."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        if bind_if_index > 0:
            sock.setsockopt(
                socket.IPPROTO_IP,
                IP_UNICAST_IF,
                struct.pack("!I", bind_if_index),
            )
        if bind_ip:
            sock.bind((bind_ip, 0))
        sock.sendto(payload, (dst_ip, dst_port))
        data, _ = sock.recvfrom(4096)
        return data
    except Exception:
        return None
    finally:
        sock.close()


@dataclass
class FlowEntry:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    route_kind: RouteKind
    app_name: str
    exe_path: str
    created_at: float
    # For proxy mode
    proxy_protocol: str = "socks5"
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 10808
    proxy_username: str = ""
    proxy_password: str = ""
    # For adapter binding mode
    bind_ip: str = ""
    bind_if_index: int = 0


class FlowTable:
    """Thread-safe mapping of intercepted TCP flows for packet rewrite and relay lookup."""

    def __init__(self, ttl_seconds: float = 300.0) -> None:
        self._lock = threading.RLock()
        self._flows: dict[tuple[str, int], FlowEntry] = {}
        self._ttl = ttl_seconds

    def set(self, entry: FlowEntry) -> None:
        with self._lock:
            self._flows[(entry.dst_ip, entry.src_port)] = entry
            if len(self._flows) > 10000:
                self.prune()

    def get(self, peer_ip: str, client_port: int) -> Optional[FlowEntry]:
        with self._lock:
            return self._flows.get((peer_ip, client_port))

    def get_by_client(self, dst_ip: str, client_port: int) -> Optional[FlowEntry]:
        return self.get(dst_ip, client_port)

    def remove(self, dst_ip: str, client_port: int) -> None:
        with self._lock:
            self._flows.pop((dst_ip, client_port), None)

    def prune(self) -> None:
        now = time.monotonic()
        with self._lock:
            expired = [k for k, v in self._flows.items() if (now - v.created_at) > self._ttl]
            for k in expired:
                self._flows.pop(k, None)

    def clear(self) -> None:
        with self._lock:
            self._flows.clear()


class TrafficStats:
    """Thread-safe traffic byte counters, rolling throughput history, and live event log."""

    def __init__(self, max_logs: int = 250, history_len: int = 30) -> None:
        self._lock = threading.RLock()
        self.total_up = 0
        self.total_down = 0
        self.active_connections = 0
        self.total_connections = 0
        self.per_app: dict[str, dict] = {}
        self._logs: deque[dict] = deque(maxlen=max_logs)
        self._on_change: Optional[Callable[[], None]] = None

        # Throughput tracking
        self._last_sample_ts = time.monotonic()
        self._last_up = 0
        self._last_down = 0
        self.up_bps = 0.0
        self.down_bps = 0.0
        self._speed_history: deque[dict] = deque(maxlen=history_len)
        for _ in range(history_len):
            self._speed_history.append({"up_bps": 0.0, "down_bps": 0.0})

    def add_bytes(self, exe_path: str, app_name: str, up: int = 0, down: int = 0) -> None:
        with self._lock:
            self.total_up += up
            self.total_down += down
            key = exe_path or app_name
            rec = self.per_app.get(key)
            if rec is None:
                rec = {"name": app_name, "path": exe_path, "up": 0, "down": 0, "conns": 0}
                self.per_app[key] = rec
            rec["up"] += up
            rec["down"] += down

    def conn_opened(self, exe_path: str, app_name: str) -> None:
        with self._lock:
            self.active_connections += 1
            self.total_connections += 1
            key = exe_path or app_name
            rec = self.per_app.get(key)
            if rec is None:
                rec = {"name": app_name, "path": exe_path, "up": 0, "down": 0, "conns": 0}
                self.per_app[key] = rec
            rec["conns"] += 1

    def conn_closed(self) -> None:
        with self._lock:
            if self.active_connections > 0:
                self.active_connections -= 1

    def sample_speed(self, min_interval: float = 0.8) -> tuple[float, float]:
        """Compute current upload/download bytes/sec and append to rolling history."""
        with self._lock:
            now = time.monotonic()
            dt = now - self._last_sample_ts
            if dt < min_interval:
                return self.up_bps, self.down_bps
            safe_dt = max(dt, 1e-6)
            dup = max(0, self.total_up - self._last_up)
            ddown = max(0, self.total_down - self._last_down)
            self.up_bps = round(dup / safe_dt, 1)
            self.down_bps = round(ddown / safe_dt, 1)
            self._last_up = self.total_up
            self._last_down = self.total_down
            self._last_sample_ts = now
            self._speed_history.append({"up_bps": self.up_bps, "down_bps": self.down_bps})
            return self.up_bps, self.down_bps

    def log_event(
        self,
        app_name: str,
        exe_path: str,
        dst: str,
        route: str,
        status: str = "ok",
    ) -> None:
        with self._lock:
            self._logs.appendleft(
                {
                    "ts": time.strftime("%H:%M:%S"),
                    "app": app_name or "Unknown",
                    "path": exe_path,
                    "dst": dst,
                    "route": route,
                    "status": status,
                }
            )

    def clear_logs(self) -> None:
        with self._lock:
            self._logs.clear()

    def reset_counters(self) -> None:
        with self._lock:
            self.total_up = 0
            self.total_down = 0
            self._last_up = 0
            self._last_down = 0
            self.up_bps = 0.0
            self.down_bps = 0.0
            self._last_sample_ts = time.monotonic()
            self.active_connections = 0
            self.total_connections = 0
            self.per_app.clear()
            maxlen = self._speed_history.maxlen or 30
            self._speed_history.clear()
            for _ in range(maxlen):
                self._speed_history.append({"up_bps": 0.0, "down_bps": 0.0})

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "total_up": self.total_up,
                "total_down": self.total_down,
                "up_bps": self.up_bps,
                "down_bps": self.down_bps,
                "speed_history": list(self._speed_history),
                "active_connections": self.active_connections,
                "total_connections": self.total_connections,
                "per_app": dict(self.per_app),
            }

    def get_logs(self, limit: int = 100) -> list[dict]:
        with self._lock:
            return list(self._logs)[:limit]


async def open_socks5_stream(
    proxy_host: str,
    proxy_port: int,
    dst_host: str,
    dst_port: int,
    username: str = "",
    password: str = "",
    timeout: float = 10.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open an async TCP stream through a SOCKS5 proxy (RFC 1928 / RFC 1929)."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy_host, proxy_port), timeout=timeout
    )
    try:
        if username or password:
            writer.write(b"\x05\x02\x00\x02")
        else:
            writer.write(b"\x05\x01\x00")
        await writer.drain()

        resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if resp[0] != 0x05:
            raise ConnectionError("Invalid SOCKS5 version")
        method = resp[1]
        if method == 0x02:
            u = username.encode("utf-8")
            p = password.encode("utf-8")
            writer.write(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p)
            await writer.drain()
            auth_resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
            if auth_resp[1] != 0x00:
                raise ConnectionError("SOCKS5 auth rejected")
        elif method != 0x00:
            raise ConnectionError(f"Unsupported SOCKS5 method: {method}")

        try:
            ip_obj = ipaddress.IPv4Address(dst_host)
            addr_part = b"\x01" + ip_obj.packed
        except ipaddress.AddressValueError:
            hb = dst_host.encode("utf-8")
            addr_part = bytes([0x03, len(hb)]) + hb

        writer.write(b"\x05\x01\x00" + addr_part + struct.pack("!H", dst_port))
        await writer.drain()

        hdr = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        if hdr[1] != 0x00:
            raise ConnectionError(f"SOCKS5 CONNECT failed (code={hdr[1]})")
        atyp = hdr[3]
        if atyp == 0x01:
            await asyncio.wait_for(reader.readexactly(6), timeout=timeout)
        elif atyp == 0x03:
            ln = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
            await asyncio.wait_for(reader.readexactly(ln + 2), timeout=timeout)
        elif atyp == 0x04:
            await asyncio.wait_for(reader.readexactly(18), timeout=timeout)
        return reader, writer
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def open_http_connect_stream(
    proxy_host: str,
    proxy_port: int,
    dst_host: str,
    dst_port: int,
    username: str = "",
    password: str = "",
    timeout: float = 10.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open an async TCP tunnel through an HTTP CONNECT proxy."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy_host, proxy_port), timeout=timeout
    )
    try:
        lines = [
            f"CONNECT {dst_host}:{dst_port} HTTP/1.1",
            f"Host: {dst_host}:{dst_port}",
        ]
        if username or password:
            tok = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
            lines.append(f"Proxy-Authorization: Basic {tok}")
        lines.append("Proxy-Connection: Keep-Alive")
        writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        await writer.drain()

        header_bytes = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
        status_line = header_bytes.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
        if " 200 " not in status_line and not status_line.endswith(" 200"):
            raise ConnectionError(f"HTTP CONNECT rejected: {status_line}")
        return reader, writer
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def open_bound_stream(
    dst_host: str,
    dst_port: int,
    bind_ip: str,
    bind_if_index: int,
    timeout: float = 10.0,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open an outbound TCP stream pinned to a specific Windows network adapter."""
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setblocking(False)
    try:
        if bind_if_index > 0:
            # Windows expects network byte order (big-endian) DWORD for IP_UNICAST_IF
            sock.setsockopt(
                socket.IPPROTO_IP,
                IP_UNICAST_IF,
                struct.pack("!I", bind_if_index),
            )
        if bind_ip:
            sock.bind((bind_ip, 0))
        await asyncio.wait_for(loop.sock_connect(sock, (dst_host, dst_port)), timeout=timeout)
        return await asyncio.open_connection(sock=sock)
    except Exception:
        sock.close()
        raise


class RelayServer:
    """Runs an asyncio transparent TCP relay server on a dedicated background thread."""

    def __init__(
        self,
        flow_table: FlowTable,
        stats: TrafficStats,
        host: str = "0.0.0.0",
        port: int = 0,
    ) -> None:
        self.flow_table = flow_table
        self.stats = stats
        self._bind_host = host
        self._bind_port = port
        self.port: int = 0
        self._thread: Optional[threading.Thread] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._ready = threading.Event()
        self._start_error: Optional[Exception] = None

    def start(self) -> int:
        if self._thread and self._thread.is_alive():
            return self.port
        self._ready.clear()
        self._start_error = None
        self._thread = threading.Thread(
            target=self._run_loop, name="SplitRoute-RelayServer", daemon=True
        )
        self._thread.start()
        if not self._ready.wait(timeout=5.0):
            raise TimeoutError("Relay server failed to start in time")
        if self._start_error:
            raise self._start_error
        return self.port

    def stop(self) -> None:
        loop = self._loop
        if loop and loop.is_running():
            async def _shutdown() -> None:
                if self._server:
                    self._server.close()
                    try:
                        await self._server.wait_closed()
                    except Exception:
                        pass
                tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
                for t in tasks:
                    t.cancel()
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)

            fut = asyncio.run_coroutine_threadsafe(_shutdown(), loop)
            try:
                fut.result(timeout=3.0)
            except Exception:
                pass
            loop.call_soon_threadsafe(loop.stop)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None
        self._loop = None
        self._server = None
        self.port = 0

    def _run_loop(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            self._server = loop.run_until_complete(
                asyncio.start_server(
                    self._handle_client,
                    self._bind_host,
                    self._bind_port,
                    backlog=256,
                )
            )
            sock = self._server.sockets[0]
            self.port = int(sock.getsockname()[1])
        except Exception as exc:
            self._start_error = exc
            self._ready.set()
            loop.close()
            return

        self._ready.set()
        try:
            loop.run_forever()
        finally:
            try:
                loop.close()
            except Exception:
                pass

    async def _pipe(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        exe_path: str,
        app_name: str,
        is_upload: bool,
    ) -> None:
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
                if is_upload:
                    self.stats.add_bytes(exe_path, app_name, up=len(data))
                else:
                    self.stats.add_bytes(exe_path, app_name, down=len(data))
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        peer = client_writer.get_extra_info("peername")
        if not peer:
            client_writer.close()
            return
        peer_ip, client_port = str(peer[0]), int(peer[1])
        flow = self.flow_table.get(peer_ip, client_port)
        if not flow:
            client_writer.close()
            try:
                await client_writer.wait_closed()
            except Exception:
                pass
            return

        dst_label = f"{flow.dst_ip}:{flow.dst_port}"
        route_label = flow.route_kind.upper()
        self.stats.conn_opened(flow.exe_path, flow.app_name)

        remote_writer: Optional[asyncio.StreamWriter] = None
        try:
            if flow.route_kind == "proxy":
                if flow.proxy_protocol == "socks5":
                    remote_reader, remote_writer = await open_socks5_stream(
                        flow.proxy_host,
                        flow.proxy_port,
                        flow.dst_ip,
                        flow.dst_port,
                        flow.proxy_username,
                        flow.proxy_password,
                    )
                else:
                    remote_reader, remote_writer = await open_http_connect_stream(
                        flow.proxy_host,
                        flow.proxy_port,
                        flow.dst_ip,
                        flow.dst_port,
                        flow.proxy_username,
                        flow.proxy_password,
                    )
                route_label = f"PROXY ({flow.proxy_protocol.upper()})"
            else:
                remote_reader, remote_writer = await open_bound_stream(
                    flow.dst_ip,
                    flow.dst_port,
                    flow.bind_ip,
                    flow.bind_if_index,
                )
                route_label = "VPN" if flow.route_kind == "vpn_adapter" else "DIRECT"

            self.stats.log_event(flow.app_name, flow.exe_path, dst_label, route_label, "ok")

            up_task = asyncio.create_task(
                self._pipe(client_reader, remote_writer, flow.exe_path, flow.app_name, True)
            )
            down_task = asyncio.create_task(
                self._pipe(remote_reader, client_writer, flow.exe_path, flow.app_name, False)
            )
            await asyncio.gather(up_task, down_task, return_exceptions=True)
        except Exception as exc:
            self.stats.log_event(
                flow.app_name,
                flow.exe_path,
                dst_label,
                route_label,
                f"err: {type(exc).__name__}",
            )
            try:
                client_writer.close()
                await client_writer.wait_closed()
            except Exception:
                pass
            if remote_writer:
                try:
                    remote_writer.close()
                    await remote_writer.wait_closed()
                except Exception:
                    pass
        finally:
            self.stats.conn_closed()
