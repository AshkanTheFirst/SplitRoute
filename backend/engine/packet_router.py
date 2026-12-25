"""Main WinDivert IPv4 packet router implementing transparent per-app split tunneling & DNS bypass."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

from backend.config import ConfigManager, normalize_exe_path
from backend.engine.process_tracker import (
    PROTO_TCP,
    PROTO_UDP,
    ProcessTracker,
    find_listening_pid_for_port,
)
from backend.engine.relay_server import (
    FlowEntry,
    FlowTable,
    RelayServer,
    RouteKind,
    TrafficStats,
    build_ipv4_udp_reply,
    forward_udp_bound,
)
from backend.engine.windivert_api import (
    WINDIVERT_ADDRESS,
    WINDIVERT_LAYER_NETWORK,
    WinDivertDLL,
    is_admin,
    is_windivert_available,
)
from backend.network_info import (
    get_default_adapter,
    get_windows_system_proxy,
    list_network_adapters,
    pick_direct_adapter,
    pick_vpn_adapter,
    set_windows_system_proxy_enabled,
)

PRIVATE_NETWORKS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)


def is_fake_ip(ip_bytes: bytes) -> bool:
    """Return True if 4-byte IPv4 address is in the TUN Fake-IP benchmark range 198.18.0.0/15."""
    return len(ip_bytes) == 4 and ip_bytes[0] == 198 and ip_bytes[1] in (18, 19)


def is_public_ipv4(ip_bytes: bytes) -> bool:
    """Return True if 4-byte IPv4 address is publicly routable."""
    addr_int = struct.unpack("!I", ip_bytes)[0]
    first = ip_bytes[0]
    if first in (0, 10, 127) or first >= 224:
        return False
    if first == 172 and 16 <= ip_bytes[1] <= 31:
        return False
    if first == 192 and ip_bytes[1] == 168:
        return False
    if first == 169 and ip_bytes[1] == 254:
        return False
    if first == 100 and 64 <= ip_bytes[1] <= 127:
        return False
    return addr_int != 0xFFFFFFFF


def rewrite_ipv4_tcp_outbound_to_relay(pkt: bytearray, relay_port: int) -> tuple[str, int, str, int]:
    """Rewrite an outbound IPv4/TCP packet (A:P -> B:Q) to inbound (B:P -> A:R)."""
    if len(pkt) < 40:
        raise ValueError("Packet too short for IPv4+TCP")
    ihl = (pkt[0] & 0x0F) * 4
    if ihl < 20 or len(pkt) < ihl + 20:
        raise ValueError("Invalid IPv4 header length")

    src_ip_bytes = bytes(pkt[12:16])
    dst_ip_bytes = bytes(pkt[16:20])
    src_port = struct.unpack_from("!H", pkt, ihl)[0]
    dst_port = struct.unpack_from("!H", pkt, ihl + 2)[0]

    pkt[12:16] = dst_ip_bytes
    pkt[16:20] = src_ip_bytes
    struct.pack_into("!H", pkt, ihl + 2, relay_port)

    return (
        socket.inet_ntoa(src_ip_bytes),
        src_port,
        socket.inet_ntoa(dst_ip_bytes),
        dst_port,
    )


def rewrite_ipv4_tcp_relay_to_client(
    pkt: bytearray, orig_dst_port: int
) -> tuple[str, int, str, int]:
    """Rewrite a return IPv4/TCP packet from relay (A:R -> B:P) back to (B:Q -> A:P)."""
    if len(pkt) < 40:
        raise ValueError("Packet too short for IPv4+TCP")
    ihl = (pkt[0] & 0x0F) * 4
    if ihl < 20 or len(pkt) < ihl + 20:
        raise ValueError("Invalid IPv4 header length")

    src_ip_bytes = bytes(pkt[12:16])
    dst_ip_bytes = bytes(pkt[16:20])
    src_port = struct.unpack_from("!H", pkt, ihl)[0]
    dst_port = struct.unpack_from("!H", pkt, ihl + 2)[0]

    pkt[12:16] = dst_ip_bytes
    pkt[16:20] = src_ip_bytes
    struct.pack_into("!H", pkt, ihl, orig_dst_port)

    return (
        socket.inet_ntoa(src_ip_bytes),
        src_port,
        socket.inet_ntoa(dst_ip_bytes),
        dst_port,
    )


class SplitTunnelEngine:
    """Orchestrates WinDivert packet redirection, socket tracking, DNS bypass, and relay."""

    def __init__(self, config_manager: ConfigManager) -> None:
        self.config_manager = config_manager
        self.flow_table = FlowTable()
        self.stats = TrafficStats()
        self._dll: Optional[WinDivertDLL] = None
        self._tracker: Optional[ProcessTracker] = None
        self._relay: Optional[RelayServer] = None
        self._handle: Optional[int] = None
        self._loopback_handle: Optional[int] = None
        self._thread: Optional[threading.Thread] = None
        self._loopback_thread: Optional[threading.Thread] = None
        self._dns_pool: Optional[ThreadPoolExecutor] = None
        self._send_lock = threading.Lock()
        self._running = False
        self._last_error: str = ""
        self._self_pid = os.getpid()
        self._proxy_pid: Optional[int] = None
        self._proxy_pid_checked_at: float = 0.0
        self._adapter_cache_at: float = 0.0
        self._cached_default_is_vpn: bool = False
        self._cached_vpn_ip: str = ""
        self._cached_vpn_if: int = 0
        self._cached_direct_ip: str = ""
        self._cached_direct_if: int = 0
        self._cached_default_name: str = ""
        self._cached_vpn_name: str = ""
        self._cached_direct_name: str = ""
        self._lock = threading.RLock()
        self._logged_throttled: dict[tuple[str, str], float] = {}
        self._saved_system_proxy_enabled: Optional[bool] = None

    @property
    def running(self) -> bool:
        return self._running

    @property
    def last_error(self) -> str:
        return self._last_error

    def _safe_send(self, buf, pkt_len: int, addr: WINDIVERT_ADDRESS) -> None:
        h = self._handle
        dll = self._dll
        if not h or not dll:
            return
        with self._send_lock:
            dll.send(h, buf, pkt_len, addr)

    def _refresh_adapters(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._adapter_cache_at) < 3.0:
            return
        cfg = self.config_manager.get()
        ads = list_network_adapters()
        default_ad = get_default_adapter(ads)
        vpn_ad = pick_vpn_adapter(cfg.vpn_adapter_id, ads)
        direct_ad = pick_direct_adapter(cfg.direct_adapter_id, ads)

        self._cached_default_is_vpn = bool(default_ad and default_ad.is_vpn)
        self._cached_default_name = default_ad.name if default_ad else ""
        self._cached_vpn_ip = vpn_ad.ipv4 if vpn_ad else ""
        self._cached_vpn_if = vpn_ad.if_index if vpn_ad else 0
        self._cached_vpn_name = vpn_ad.name if vpn_ad else ""
        self._cached_direct_ip = direct_ad.ipv4 if direct_ad else ""
        self._cached_direct_if = direct_ad.if_index if direct_ad else 0
        self._cached_direct_name = direct_ad.name if direct_ad else ""
        self._adapter_cache_at = now

    def _get_proxy_pid(self, port: int) -> Optional[int]:
        now = time.monotonic()
        if (now - self._proxy_pid_checked_at) < 5.0:
            return self._proxy_pid
        self._proxy_pid = find_listening_pid_for_port(port)
        self._proxy_pid_checked_at = now
        return self._proxy_pid

    def status(self) -> dict:
        self._refresh_adapters()
        cfg = self.config_manager.get()
        sys_proxy = get_windows_system_proxy()
        return {
            "running": self._running,
            "is_admin": is_admin(),
            "windivert_ready": is_windivert_available(),
            "relay_port": self._relay.port if self._relay else 0,
            "last_error": self._last_error,
            "backend_type": cfg.backend_type,
            "mode": cfg.mode,
            "default_adapter": self._cached_default_name,
            "default_is_vpn": self._cached_default_is_vpn,
            "vpn_adapter_name": self._cached_vpn_name,
            "vpn_adapter_ip": self._cached_vpn_ip,
            "direct_adapter_name": self._cached_direct_name,
            "direct_adapter_ip": self._cached_direct_ip,
            "system_proxy_enabled": sys_proxy["enabled"],
            "system_proxy_server": sys_proxy["server"],
            "stats": self.stats.snapshot(),
        }

    def start(self) -> dict:
        with self._lock:
            if self._running:
                return {"ok": True, "message": "Engine is already running."}
            self._last_error = ""

            if not is_admin():
                self._last_error = "Administrator privileges are required."
                return {"ok": False, "error": "admin_required", "message": self._last_error}

            if not is_windivert_available():
                self._last_error = "WinDivert driver is not installed."
                return {"ok": False, "error": "windivert_missing", "message": self._last_error}

            cfg = self.config_manager.get()
            self._refresh_adapters(force=True)
            if cfg.backend_type == "vpn_adapter":
                if not self._cached_vpn_ip and not self._cached_direct_ip:
                    self._last_error = "No usable VPN or physical adapter found."
                    return {"ok": False, "error": "no_adapter", "message": self._last_error}

            try:
                self._dll = WinDivertDLL()
                self.flow_table.clear()
                self._relay = RelayServer(self.flow_table, self.stats)
                relay_port = self._relay.start()

                self._tracker = ProcessTracker(self._dll)
                self._tracker.start()

                self._dns_pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="SplitRoute-DNS")

                # Intercept outbound IPv4 TCP, UDP/443 (QUIC), UDP/53 (DNS bypass),
                # relay return packets, AND outbound IPv6 TCP/UDP (so proxied apps fall back to IPv4)
                win_filter = (
                    f"!loopback and ("
                    f"(ip and ("
                    f"(outbound and (tcp or (udp and (udp.DstPort == 443 or udp.DstPort == 53)))) or "
                    f"(outbound and tcp.SrcPort == {relay_port})"
                    f")) or "
                    f"(ipv6 and outbound and (tcp or udp))"
                    f")"
                )
                self._handle = self._dll.open(
                    win_filter, layer=WINDIVERT_LAYER_NETWORK, priority=0, flags=0
                )
                self._running = True
                self._thread = threading.Thread(
                    target=self._packet_loop,
                    args=(relay_port,),
                    name="SplitRoute-PacketRouter",
                    daemon=True,
                )
                self._thread.start()

                # In proxy mode, guard loopback connections directly to the VPN proxy port
                # so non-selected apps (e.g. Edge with cached System Proxy) cannot sneak through VPN.
                if cfg.backend_type == "proxy" and cfg.proxy_port > 0:
                    try:
                        lb_filter = f"loopback and ip and outbound and tcp and tcp.DstPort == {cfg.proxy_port}"
                        self._loopback_handle = self._dll.open(
                            lb_filter, layer=WINDIVERT_LAYER_NETWORK, priority=-1, flags=0
                        )
                        self._loopback_thread = threading.Thread(
                            target=self._loopback_guard_loop,
                            args=(cfg.proxy_port,),
                            name="SplitRoute-LoopbackGuard",
                            daemon=True,
                        )
                        self._loopback_thread.start()
                    except Exception as exc:
                        self.stats.log_event("SplitRoute", "", f"lb:{cfg.proxy_port}", "GUARD", f"err: {exc}")

                # In proxy mode, disable Windows System Proxy so non-selected apps (Edge/Chrome)
                # don't sneak through the VPN's local proxy port directly via loopback.
                if cfg.backend_type == "proxy" and cfg.disable_system_proxy_on_start:
                    sys_proxy = get_windows_system_proxy()
                    if sys_proxy["enabled"]:
                        self._saved_system_proxy_enabled = True
                        if set_windows_system_proxy_enabled(False):
                            self.stats.log_event(
                                "SystemProxy", "", sys_proxy["server"], "SYS_PROXY", "disabled"
                            )

                self.stats.log_event("SplitRoute", "", f"relay:{relay_port}", "ENGINE", "started")
                return {"ok": True, "relay_port": relay_port, "message": "Engine started."}
            except Exception as exc:
                self._last_error = str(exc)
                self.stop()
                return {"ok": False, "error": "start_failed", "message": self._last_error}

    def stop(self) -> dict:
        with self._lock:
            self._running = False
            lh = self._loopback_handle
            self._loopback_handle = None
            if lh and self._dll:
                self._dll.shutdown(lh)
                self._dll.close(lh)
            if self._loopback_thread and self._loopback_thread.is_alive():
                self._loopback_thread.join(timeout=1.5)
            self._loopback_thread = None

            h = self._handle
            self._handle = None
            if h and self._dll:
                self._dll.shutdown(h)
                self._dll.close(h)
            if self._thread and self._thread.is_alive():
                self._thread.join(timeout=2.0)
            self._thread = None

            if self._dns_pool:
                self._dns_pool.shutdown(wait=False, cancel_futures=True)
                self._dns_pool = None

            if self._tracker:
                self._tracker.stop()
                self._tracker = None

            if self._relay:
                self._relay.stop()
                self._relay = None

            self.flow_table.clear()

            if self._saved_system_proxy_enabled is True:
                self._saved_system_proxy_enabled = None
                if set_windows_system_proxy_enabled(True):
                    self.stats.log_event("SystemProxy", "", "-", "SYS_PROXY", "restored")

            self.stats.log_event("SplitRoute", "", "-", "ENGINE", "stopped")
            return {"ok": True, "message": "Engine stopped."}

    def _should_skip_pid(self, pid: int, proxy_port: int, backend_type: str) -> bool:
        if pid == 0 or pid == self._self_pid:
            return True
        if backend_type == "proxy":
            proxy_pid = self._get_proxy_pid(proxy_port)
            if proxy_pid and pid == proxy_pid:
                return True
        return False

    def _log_throttled(
        self,
        key: tuple[str, str],
        app_name: str,
        exe_path: str,
        dst: str,
        route: str,
        status: str = "ok",
        interval: float = 10.0,
    ) -> None:
        now = time.monotonic()
        if now - self._logged_throttled.get(key, 0.0) >= interval:
            if len(self._logged_throttled) > 4096:
                self._logged_throttled.clear()
            self._logged_throttled[key] = now
            self.stats.log_event(app_name, exe_path, dst, route, status)

    def _handle_dns_bypass(
        self,
        orig_raw: bytes,
        ihl: int,
        orig_if_idx: int,
        orig_sub_if_idx: int,
        direct_dns: str,
        bind_ip: str,
        bind_if: int,
        app_name: str,
        exe_path: str,
    ) -> None:
        if not self._running or not self._dll or not self._handle:
            return
        dns_payload = orig_raw[ihl + 8 :]
        if not dns_payload:
            return
        resp = forward_udp_bound(dns_payload, direct_dns, 53, bind_ip, bind_if, timeout=3.0)
        if not resp:
            self._log_throttled(
                (app_name, "dns_err"),
                app_name,
                exe_path,
                f"{direct_dns}:53",
                "DNS_DIRECT",
                "err: blocked/timeout",
                interval=15.0,
            )
            return
        if not self._running or not self._dll or not self._handle:
            return
        try:
            reply_pkt = build_ipv4_udp_reply(orig_raw, resp)
            reply_len = len(reply_pkt)
            reply_addr = WINDIVERT_ADDRESS()
            reply_addr.Outbound = 0
            reply_addr.Data.Network.IfIdx = orig_if_idx
            reply_addr.Data.Network.SubIfIdx = orig_sub_if_idx
            out_buf = (ctypes.c_char * reply_len).from_buffer(reply_pkt)
            self._dll.calc_checksums(out_buf, reply_len, reply_addr)
            self._safe_send(out_buf, reply_len, reply_addr)
            self._log_throttled(
                (app_name, "dns"),
                app_name,
                exe_path,
                f"{direct_dns}:53",
                "DNS_DIRECT",
                "ok",
                interval=5.0,
            )
        except Exception:
            pass

    def _loopback_guard_loop(self, proxy_port: int) -> None:
        """Drop direct loopback TCP packets to the VPN proxy port from NON-selected apps."""
        dll = self._dll
        tracker = self._tracker
        if not dll or not tracker:
            return
        buf = ctypes.create_string_buffer(65535)
        addr = WINDIVERT_ADDRESS()

        while self._running and self._loopback_handle:
            pkt_len = dll.recv(self._loopback_handle, buf, addr)
            if pkt_len is None or pkt_len < 40:
                if not self._running:
                    break
                continue

            raw = buf.raw[:pkt_len]
            if (raw[0] >> 4) != 4 or raw[9] != PROTO_TCP:
                dll.send(self._loopback_handle, buf, pkt_len, addr)
                continue

            ihl = (raw[0] & 0x0F) * 4
            if ihl < 20 or pkt_len < ihl + 20:
                dll.send(self._loopback_handle, buf, pkt_len, addr)
                continue

            src_port = struct.unpack_from("!H", raw, ihl)[0]
            cfg = self.config_manager.get()
            if cfg.backend_type != "proxy" or cfg.proxy_port != proxy_port:
                dll.send(self._loopback_handle, buf, pkt_len, addr)
                continue

            pid, exe_path = tracker.resolve(PROTO_TCP, src_port)
            # Always allow SplitRoute itself, unknown/kernel sockets, and the proxy app itself
            if not exe_path or self._should_skip_pid(pid, proxy_port, "proxy"):
                dll.send(self._loopback_handle, buf, pkt_len, addr)
                continue

            # Allow selected VPN apps; block non-selected apps (e.g. Edge with cached System Proxy!)
            if self.config_manager.should_route_via_vpn(exe_path):
                dll.send(self._loopback_handle, buf, pkt_len, addr)
                continue

            app_name = Path(exe_path).stem
            self._log_throttled(
                (app_name, "proxy_block"),
                app_name,
                normalize_exe_path(exe_path),
                f"127.0.0.1:{proxy_port}",
                "PROXY_BLOCK",
                "blocked",
                interval=12.0,
            )
            # Drop packet so the non-selected app cannot leak through the VPN proxy

    def _packet_loop(self, relay_port: int) -> None:
        assert self._dll is not None
        assert self._tracker is not None

        buf = ctypes.create_string_buffer(65535)
        addr = WINDIVERT_ADDRESS()

        while self._running and self._handle:
            pkt_len = self._dll.recv(self._handle, buf, addr)
            if pkt_len is None or pkt_len < 20:
                if not self._running:
                    break
                continue

            raw = buf.raw[:pkt_len]
            ip_ver = raw[0] >> 4

            # ── IPv6 handling: drop outbound IPv6 for proxied apps so they fall back to IPv4 ──
            if ip_ver == 6:
                if pkt_len >= 48 and not addr.Loopback:
                    cfg = self.config_manager.get()
                    if cfg.backend_type == "proxy":
                        next_hdr = raw[6]
                        if next_hdr in (PROTO_TCP, PROTO_UDP):
                            src_port6 = struct.unpack_from("!H", raw, 40)[0]
                            pid6, exe6 = self._tracker.resolve(next_hdr, src_port6)
                            if exe6 and not self._should_skip_pid(pid6, cfg.proxy_port, "proxy"):
                                if self.config_manager.should_route_via_vpn(exe6):
                                    app_name6 = Path(exe6).stem
                                    self._log_throttled(
                                        (app_name6, "ipv6_drop"),
                                        app_name6,
                                        normalize_exe_path(exe6),
                                        "IPv6→IPv4",
                                        "IPV6_FALLBACK",
                                        "blocked",
                                        interval=15.0,
                                    )
                                    continue
                self._safe_send(buf, pkt_len, addr)
                continue

            if ip_ver != 4:
                self._safe_send(buf, pkt_len, addr)
                continue

            ihl = (raw[0] & 0x0F) * 4
            if ihl < 20 or pkt_len < ihl + 8:
                self._safe_send(buf, pkt_len, addr)
                continue

            proto = raw[9]
            src_ip_bytes = raw[12:16]
            dst_ip_bytes = raw[16:20]

            # ── Case 1: Return TCP packet from our local relay server ─────────
            if proto == PROTO_TCP and pkt_len >= ihl + 20:
                src_port = struct.unpack_from("!H", raw, ihl)[0]
                dst_port = struct.unpack_from("!H", raw, ihl + 2)[0]
                if src_port == relay_port:
                    dst_ip_str = socket.inet_ntoa(dst_ip_bytes)
                    flow = self.flow_table.get(dst_ip_str, dst_port)
                    if flow:
                        pkt_mut = bytearray(raw)
                        rewrite_ipv4_tcp_relay_to_client(pkt_mut, flow.dst_port)
                        addr.Outbound = 0
                        out_buf = (ctypes.c_char * pkt_len).from_buffer(pkt_mut)
                        self._dll.calc_checksums(out_buf, pkt_len, addr)
                        self._safe_send(out_buf, pkt_len, addr)
                        continue
                    self._safe_send(buf, pkt_len, addr)
                    continue

            # Skip private / loopback / multicast destinations
            if not is_public_ipv4(dst_ip_bytes):
                self._safe_send(buf, pkt_len, addr)
                continue

            cfg = self.config_manager.get()
            self._refresh_adapters()
            pkt_if_idx = int(addr.Data.Network.IfIdx)

            # ── Case 2: Outbound UDP (QUIC blocking & DNS bypass for Fake-IP) ─
            if proto == PROTO_UDP:
                src_port = struct.unpack_from("!H", raw, ihl)[0]
                dst_port = struct.unpack_from("!H", raw, ihl + 2)[0]

                # 2a. DNS Bypass (UDP/53) when using a TUN VPN with Fake-IP
                # Only intercept if the DNS query is actually leaving the VPN adapter
                if (
                    dst_port == 53
                    and cfg.backend_type == "vpn_adapter"
                    and cfg.enable_dns_bypass
                    and self._cached_default_is_vpn
                    and self._cached_direct_ip
                    and self._cached_vpn_if
                    and pkt_if_idx == self._cached_vpn_if
                    and self._dns_pool is not None
                ):
                    pid, exe_path = self._tracker.resolve(PROTO_UDP, src_port)
                    if exe_path and not self._should_skip_pid(pid, cfg.proxy_port, cfg.backend_type):
                        if not self.config_manager.should_route_via_vpn(exe_path):
                            app_name = Path(exe_path).stem
                            self._dns_pool.submit(
                                self._handle_dns_bypass,
                                raw,
                                ihl,
                                int(addr.Data.Network.IfIdx),
                                int(addr.Data.Network.SubIfIdx),
                                (cfg.direct_dns or "8.8.8.8").strip(),
                                self._cached_direct_ip,
                                self._cached_direct_if,
                                app_name,
                                normalize_exe_path(exe_path),
                            )
                            continue

                # 2b. QUIC blocking (UDP/443) for proxied apps
                if (
                    dst_port == 443
                    and cfg.backend_type == "proxy"
                    and cfg.block_quic_for_proxied
                ):
                    pid, exe_path = self._tracker.resolve(PROTO_UDP, src_port)
                    if exe_path and not self._should_skip_pid(pid, cfg.proxy_port, cfg.backend_type):
                        if self.config_manager.should_route_via_vpn(exe_path):
                            app_name = Path(exe_path).stem
                            key = (app_name, "quic")
                            now = time.monotonic()
                            if now - self._logged_throttled.get(key, 0.0) > 10.0:
                                self._logged_throttled[key] = now
                                self.stats.log_event(
                                    app_name,
                                    exe_path,
                                    f"{socket.inet_ntoa(dst_ip_bytes)}:443",
                                    "QUIC",
                                    "blocked",
                                )
                            continue
                self._safe_send(buf, pkt_len, addr)
                continue

            # ── Case 3: Outbound IPv4 TCP packet ──────────────────────────────
            if proto != PROTO_TCP or pkt_len < ihl + 20:
                self._safe_send(buf, pkt_len, addr)
                continue

            src_port = struct.unpack_from("!H", raw, ihl)[0]
            dst_port = struct.unpack_from("!H", raw, ihl + 2)[0]
            tcp_flags = raw[ihl + 13]
            is_syn = bool(tcp_flags & 0x02) and not bool(tcp_flags & 0x10)

            dst_ip_str = socket.inet_ntoa(dst_ip_bytes)

            existing = self.flow_table.get(dst_ip_str, src_port)
            if existing and existing.dst_port == dst_port:
                pkt_mut = bytearray(raw)
                rewrite_ipv4_tcp_outbound_to_relay(pkt_mut, relay_port)
                addr.Outbound = 0
                out_buf = (ctypes.c_char * pkt_len).from_buffer(pkt_mut)
                self._dll.calc_checksums(out_buf, pkt_len, addr)
                self._safe_send(out_buf, pkt_len, addr)
                continue

            if not is_syn:
                self._safe_send(buf, pkt_len, addr)
                continue

            pid, exe_path = self._tracker.resolve(PROTO_TCP, src_port)
            if not exe_path or self._should_skip_pid(pid, cfg.proxy_port, cfg.backend_type):
                self._safe_send(buf, pkt_len, addr)
                continue

            want_vpn = self.config_manager.should_route_via_vpn(exe_path)
            app_name = Path(exe_path).stem
            route_kind: Optional[RouteKind] = None
            bind_ip = ""
            bind_if = 0

            if cfg.backend_type == "proxy":
                if want_vpn:
                    # Local proxies (e.g. Arman VPN 10810) time out if given a TUN Fake-IP (198.18.x.x)
                    if is_fake_ip(dst_ip_bytes) and self._cached_default_is_vpn:
                        self._log_throttled(
                            (app_name, f"fake_vpn:{dst_ip_str}"),
                            app_name,
                            normalize_exe_path(exe_path),
                            f"{dst_ip_str}:{dst_port}",
                            "VPN (NATIVE)",
                            "fake-ip",
                            interval=12.0,
                        )
                        self._safe_send(buf, pkt_len, addr)
                        continue
                    route_kind = "proxy"
                else:
                    if self._cached_default_is_vpn:
                        self._log_throttled(
                            (app_name, f"tun_leak:{dst_ip_str}"),
                            app_name,
                            normalize_exe_path(exe_path),
                            f"{dst_ip_str}:{dst_port}",
                            "TUN_LEAK",
                            "err: tun-on",
                            interval=12.0,
                        )
                    else:
                        self._log_throttled(
                            (app_name, f"direct_native:{dst_ip_str}"),
                            app_name,
                            normalize_exe_path(exe_path),
                            f"{dst_ip_str}:{dst_port}",
                            "DIRECT (NATIVE)",
                            "ok",
                            interval=15.0,
                        )
                    self._safe_send(buf, pkt_len, addr)
                    continue
            else:
                if want_vpn:
                    # Already leaving the VPN adapter -> pass through natively and log visibility
                    if self._cached_vpn_if and pkt_if_idx == self._cached_vpn_if:
                        self._log_throttled(
                            (app_name, f"vpn_native:{dst_ip_str}"),
                            app_name,
                            normalize_exe_path(exe_path),
                            f"{dst_ip_str}:{dst_port}",
                            "VPN (NATIVE)",
                            "ok",
                            interval=12.0,
                        )
                        self._safe_send(buf, pkt_len, addr)
                        continue
                    if not self._cached_default_is_vpn and self._cached_vpn_ip:
                        route_kind = "vpn_adapter"
                        bind_ip = self._cached_vpn_ip
                        bind_if = self._cached_vpn_if
                    else:
                        self._log_throttled(
                            (app_name, f"vpn_wait:{dst_ip_str}"),
                            app_name,
                            normalize_exe_path(exe_path),
                            f"{dst_ip_str}:{dst_port}",
                            "VPN (NATIVE)",
                            "ok",
                            interval=12.0,
                        )
                        self._safe_send(buf, pkt_len, addr)
                        continue
                else:
                    # Already leaving the physical Direct adapter (including VPN client's own tunnel!)
                    if self._cached_direct_if and pkt_if_idx == self._cached_direct_if:
                        self._safe_send(buf, pkt_len, addr)
                        continue
                    # Never redirect a Fake-IP (198.18.0.0/15) destination to physical Wi-Fi/Ethernet
                    if is_fake_ip(dst_ip_bytes):
                        self._log_throttled(
                            (app_name, "fake_ip_tun"),
                            app_name,
                            normalize_exe_path(exe_path),
                            f"{dst_ip_str}:{dst_port}",
                            "FAKE_IP→TUN",
                            "tun-only",
                            interval=12.0,
                        )
                        self._safe_send(buf, pkt_len, addr)
                        continue
                    if self._cached_default_is_vpn and self._cached_direct_ip:
                        route_kind = "direct_adapter"
                        bind_ip = self._cached_direct_ip
                        bind_if = self._cached_direct_if
                    else:
                        self._safe_send(buf, pkt_len, addr)
                        continue

            src_ip_str = socket.inet_ntoa(src_ip_bytes)
            self.flow_table.set(
                FlowEntry(
                    src_ip=src_ip_str,
                    src_port=src_port,
                    dst_ip=dst_ip_str,
                    dst_port=dst_port,
                    route_kind=route_kind,
                    app_name=app_name,
                    exe_path=normalize_exe_path(exe_path),
                    created_at=time.monotonic(),
                    proxy_protocol=cfg.proxy_protocol,
                    proxy_host=cfg.proxy_host,
                    proxy_port=cfg.proxy_port,
                    proxy_username=cfg.proxy_username,
                    proxy_password=cfg.proxy_password,
                    bind_ip=bind_ip,
                    bind_if_index=bind_if,
                )
            )
            pkt_mut = bytearray(raw)
            rewrite_ipv4_tcp_outbound_to_relay(pkt_mut, relay_port)
            addr.Outbound = 0
            out_buf = (ctypes.c_char * pkt_len).from_buffer(pkt_mut)
            self._dll.calc_checksums(out_buf, pkt_len, addr)
            self._safe_send(out_buf, pkt_len, addr)
