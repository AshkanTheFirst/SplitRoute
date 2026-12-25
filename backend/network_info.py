"""Windows network adapter enumeration, default route detection, and proxy probing."""

from __future__ import annotations

import asyncio
import base64
import ctypes
import ctypes.wintypes as wintypes
import ipaddress
import socket
import struct
from dataclasses import asdict, dataclass
from typing import Optional

import httpx
import psutil

VPN_KEYWORDS = (
    "wireguard",
    "wintun",
    "tap",
    "tun",
    "openvpn",
    "nordlynx",
    "proton",
    "tailscale",
    "cisco",
    "anyconnect",
    "ppp",
    "l2tp",
    "ikev2",
    "sing-box",
    "singbox",
    "clash",
    "nekoray",
    "hiddify",
    "cloudflare",
    "warp",
    "mullvad",
    "zerotier",
    "windscribe",
    "expressvpn",
    "surfshark",
    "fortinet",
    "sstp",
    "vpn",
)

PHYSICAL_KEYWORDS = ("wi-fi", "wifi", "ethernet", "wlan", "lan", "realtek", "intel")

LOCAL_PROXY_PRESETS = (
    {"port": 10810, "protocol": "socks5", "label": "Arman VPN (Mixed)"},
    {"port": 10808, "protocol": "socks5", "label": "v2rayN (SOCKS5)"},
    {"port": 10809, "protocol": "http", "label": "v2rayN (HTTP)"},
    {"port": 12334, "protocol": "socks5", "label": "Hiddify (Mixed)"},
    {"port": 7890, "protocol": "http", "label": "Clash (Mixed HTTP)"},
    {"port": 7891, "protocol": "socks5", "label": "Clash (SOCKS5)"},
    {"port": 2080, "protocol": "socks5", "label": "Nekoray (SOCKS5)"},
    {"port": 2081, "protocol": "http", "label": "Nekoray (HTTP)"},
    {"port": 1080, "protocol": "socks5", "label": "Shadowsocks / Generic SOCKS5"},
    {"port": 9050, "protocol": "socks5", "label": "Tor (SOCKS5)"},
)


@dataclass
class NetworkAdapter:
    id: str
    name: str
    description: str
    if_index: int
    ipv4: str
    gateway: str
    metric: int
    is_up: bool
    is_vpn: bool
    is_default_route: bool

    def to_dict(self) -> dict:
        return asdict(self)


def _classify_adapter(name: str, description: str) -> bool:
    haystack = f"{name} {description}".lower()
    if any(kw in haystack for kw in VPN_KEYWORDS):
        return True
    if any(kw in haystack for kw in PHYSICAL_KEYWORDS):
        return False
    return False


def _ipv4_from_dword(val: int) -> str:
    return socket.inet_ntoa(struct.pack("<I", val & 0xFFFFFFFF))


def _get_default_routes_win32() -> dict[int, tuple[str, int]]:
    """Return mapping if_index -> (gateway, metric) for 0.0.0.0/0 routes via iphlpapi."""
    routes: dict[int, tuple[str, int]] = {}
    try:
        iphlpapi = ctypes.windll.iphlpapi

        class MIB_IPFORWARDROW(ctypes.Structure):
            _fields_ = [
                ("dwForwardDest", wintypes.DWORD),
                ("dwForwardMask", wintypes.DWORD),
                ("dwForwardPolicy", wintypes.DWORD),
                ("dwForwardNextHop", wintypes.DWORD),
                ("dwForwardIfIndex", wintypes.DWORD),
                ("dwForwardType", wintypes.DWORD),
                ("dwForwardProto", wintypes.DWORD),
                ("dwForwardAge", wintypes.DWORD),
                ("dwForwardNextHopAS", wintypes.DWORD),
                ("dwForwardMetric1", wintypes.DWORD),
                ("dwForwardMetric2", wintypes.DWORD),
                ("dwForwardMetric3", wintypes.DWORD),
                ("dwForwardMetric4", wintypes.DWORD),
                ("dwForwardMetric5", wintypes.DWORD),
            ]

        size = wintypes.DWORD(0)
        res = iphlpapi.GetIpForwardTable(None, ctypes.byref(size), False)
        if res != 122 and res != 0:  # ERROR_INSUFFICIENT_BUFFER = 122
            return routes
        buf = ctypes.create_string_buffer(size.value)
        res = iphlpapi.GetIpForwardTable(buf, ctypes.byref(size), False)
        if res != 0:
            return routes

        num_entries = struct.unpack_from("<I", buf.raw, 0)[0]
        row_size = ctypes.sizeof(MIB_IPFORWARDROW)
        for i in range(num_entries):
            offset = 4 + i * row_size
            if offset + row_size > len(buf.raw):
                break
            row = MIB_IPFORWARDROW.from_buffer_copy(buf.raw, offset)
            if row.dwForwardDest == 0 and row.dwForwardMask == 0:
                if_idx = int(row.dwForwardIfIndex)
                gw = _ipv4_from_dword(row.dwForwardNextHop)
                metric = int(row.dwForwardMetric1)
                if if_idx not in routes or metric < routes[if_idx][1]:
                    routes[if_idx] = (gw, metric)
    except Exception:
        pass
    return routes


def _get_adapter_meta_win32() -> dict[str, dict]:
    """Return mapping friendly_name -> {id, if_index, description, ipv4} via GetAdaptersAddresses."""
    meta: dict[str, dict] = {}
    try:
        iphlpapi = ctypes.windll.iphlpapi
        AF_INET = 2
        GAA_FLAG_SKIP_ANYCAST = 0x0002
        GAA_FLAG_SKIP_MULTICAST = 0x0004
        GAA_FLAG_SKIP_DNS_SERVER = 0x0008
        flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER

        size = wintypes.ULONG(15000)
        for _ in range(3):
            buf = ctypes.create_string_buffer(size.value)
            ret = iphlpapi.GetAdaptersAddresses(
                wintypes.ULONG(AF_INET),
                wintypes.ULONG(flags),
                None,
                buf,
                ctypes.byref(size),
            )
            if ret == 0:
                break
            if ret != 111:  # ERROR_BUFFER_OVERFLOW
                return meta
        else:
            return meta

        class SOCKET_ADDRESS(ctypes.Structure):
            _fields_ = [
                ("lpSockaddr", ctypes.c_void_p),
                ("iSockaddrLength", ctypes.c_int),
            ]

        class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
            pass

        IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
            ("Length", wintypes.ULONG),
            ("Flags", wintypes.DWORD),
            ("Next", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
            ("Address", SOCKET_ADDRESS),
        ]

        class IP_ADAPTER_ADDRESSES_HEADER(ctypes.Structure):
            pass

        IP_ADAPTER_ADDRESSES_HEADER._fields_ = [
            ("Length", wintypes.ULONG),
            ("IfIndex", wintypes.DWORD),
            ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES_HEADER)),
            ("AdapterName", ctypes.c_char_p),
            ("FirstUnicastAddress", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
            ("FirstAnycastAddress", ctypes.c_void_p),
            ("FirstMulticastAddress", ctypes.c_void_p),
            ("FirstDnsServerAddress", ctypes.c_void_p),
            ("DnsSuffix", ctypes.c_wchar_p),
            ("Description", ctypes.c_wchar_p),
            ("FriendlyName", ctypes.c_wchar_p),
        ]

        ptr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES_HEADER))
        while ptr:
            item = ptr.contents
            friendly = item.FriendlyName or ""
            desc = item.Description or ""
            adapter_id = item.AdapterName.decode("ascii", errors="ignore") if item.AdapterName else friendly
            ipv4 = ""
            uptr = item.FirstUnicastAddress
            while uptr:
                sa = uptr.contents.Address
                if sa.lpSockaddr and sa.iSockaddrLength >= 8:
                    raw_sa = ctypes.string_at(sa.lpSockaddr, 8)
                    family = struct.unpack_from("<H", raw_sa, 0)[0]
                    if family == AF_INET:
                        ipv4 = socket.inet_ntoa(raw_sa[4:8])
                        break
                uptr = uptr.contents.Next
            if friendly:
                meta[friendly] = {
                    "id": adapter_id,
                    "if_index": int(item.IfIndex),
                    "description": desc,
                    "ipv4": ipv4,
                }
            ptr = item.Next
    except Exception:
        pass
    return meta


def list_network_adapters() -> list[NetworkAdapter]:
    """Enumerate active/available IPv4 Windows network adapters."""
    routes = _get_default_routes_win32()
    meta_map = _get_adapter_meta_win32()
    if_addrs = psutil.net_if_addrs()
    if_stats = psutil.net_if_stats()

    best_default_if: Optional[int] = None
    best_metric = 1_000_000_000
    for if_idx, (_gw, metric) in routes.items():
        if metric < best_metric:
            best_metric = metric
            best_default_if = if_idx

    adapters: list[NetworkAdapter] = []
    for name, addrs in if_addrs.items():
        if "loopback" in name.lower():
            continue
        ipv4 = ""
        for a in addrs:
            if a.family == socket.AF_INET and a.address and not a.address.startswith("127."):
                ipv4 = a.address
                break

        meta = meta_map.get(name, {})
        if not ipv4:
            ipv4 = meta.get("ipv4", "")
        if_index = int(meta.get("if_index", 0))
        desc = meta.get("description", name)
        adapter_id = meta.get("id", name)
        stats = if_stats.get(name)
        is_up = bool(stats.isup) if stats else bool(ipv4)
        gw, metric = routes.get(if_index, ("", 9999))
        is_vpn = _classify_adapter(name, desc)
        is_default = best_default_if is not None and if_index == best_default_if

        # Include adapters that either have an IPv4 address or are VPN adapters
        if not ipv4 and not is_vpn:
            continue
        if ipv4.startswith("169.254.") and not is_vpn:
            continue

        adapters.append(
            NetworkAdapter(
                id=adapter_id,
                name=name,
                description=desc,
                if_index=if_index,
                ipv4=ipv4,
                gateway=gw,
                metric=metric,
                is_up=is_up,
                is_vpn=is_vpn,
                is_default_route=is_default,
            )
        )

    adapters.sort(
        key=lambda a: (
            not a.is_default_route,
            not a.is_up,
            not a.is_vpn,
            a.metric,
            a.name.lower(),
        )
    )
    return adapters


def find_adapter_by_id_or_name(adapter_id: Optional[str]) -> Optional[NetworkAdapter]:
    if not adapter_id:
        return None
    target = adapter_id.lower()
    for ad in list_network_adapters():
        if ad.id.lower() == target or ad.name.lower() == target:
            return ad
    return None


def get_default_adapter(adapters: Optional[list[NetworkAdapter]] = None) -> Optional[NetworkAdapter]:
    ads = adapters if adapters is not None else list_network_adapters()
    for ad in ads:
        if ad.is_default_route and ad.is_up and ad.ipv4:
            return ad
    for ad in ads:
        if ad.is_up and ad.ipv4:
            return ad
    return None


def pick_direct_adapter(
    preferred_id: Optional[str] = None,
    adapters: Optional[list[NetworkAdapter]] = None,
) -> Optional[NetworkAdapter]:
    ads = adapters if adapters is not None else list_network_adapters()
    if preferred_id:
        for ad in ads:
            if ad.id.lower() == preferred_id.lower() or ad.name.lower() == preferred_id.lower():
                if ad.ipv4 and ad.if_index:
                    return ad
    # Prefer an active non-VPN adapter with a gateway
    candidates = [a for a in ads if not a.is_vpn and a.is_up and a.ipv4 and a.if_index]
    with_gw = [a for a in candidates if a.gateway]
    if with_gw:
        with_gw.sort(key=lambda a: a.metric)
        return with_gw[0]
    if candidates:
        return candidates[0]
    return None


def pick_vpn_adapter(
    preferred_id: Optional[str] = None,
    adapters: Optional[list[NetworkAdapter]] = None,
) -> Optional[NetworkAdapter]:
    ads = adapters if adapters is not None else list_network_adapters()
    if preferred_id:
        for ad in ads:
            if ad.id.lower() == preferred_id.lower() or ad.name.lower() == preferred_id.lower():
                if ad.ipv4 and ad.if_index:
                    return ad
    candidates = [a for a in ads if a.is_vpn and a.is_up and a.ipv4 and a.if_index]
    if candidates:
        return candidates[0]
    return None


async def _probe_tcp_port(host: str, port: int, timeout: float = 0.25) -> bool:
    try:
        conn = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def detect_local_proxies(host: str = "127.0.0.1") -> list[dict]:
    """Probe common local VPN proxy ports concurrently."""
    tasks = [_probe_tcp_port(host, item["port"]) for item in LOCAL_PROXY_PRESETS]
    results = await asyncio.gather(*tasks)
    detected: list[dict] = []
    for item, is_open in zip(LOCAL_PROXY_PRESETS, results):
        if is_open:
            detected.append(
                {
                    "host": host,
                    "port": item["port"],
                    "protocol": item["protocol"],
                    "label": item["label"],
                }
            )
    return detected


def _socks5_handshake_sync(
    sock: socket.socket,
    dst_host: str,
    dst_port: int,
    username: str = "",
    password: str = "",
) -> None:
    if username or password:
        sock.sendall(b"\x05\x02\x00\x02")
    else:
        sock.sendall(b"\x05\x01\x00")
    resp = sock.recv(2)
    if len(resp) < 2 or resp[0] != 0x05:
        raise ConnectionError("Invalid SOCKS5 greeting response")
    method = resp[1]
    if method == 0x02:
        u = username.encode("utf-8")
        p = password.encode("utf-8")
        sock.sendall(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p)
        auth_resp = sock.recv(2)
        if len(auth_resp) < 2 or auth_resp[1] != 0x00:
            raise ConnectionError("SOCKS5 authentication failed")
    elif method != 0x00:
        raise ConnectionError(f"Unsupported SOCKS5 auth method: {method}")

    try:
        ip_obj = ipaddress.IPv4Address(dst_host)
        addr_part = b"\x01" + ip_obj.packed
    except ipaddress.AddressValueError:
        host_b = dst_host.encode("utf-8")
        addr_part = bytes([0x03, len(host_b)]) + host_b

    req = b"\x05\x01\x00" + addr_part + struct.pack("!H", dst_port)
    sock.sendall(req)
    reply = sock.recv(4)
    if len(reply) < 4 or reply[1] != 0x00:
        code = reply[1] if len(reply) >= 2 else -1
        raise ConnectionError(f"SOCKS5 CONNECT rejected (code={code})")
    atyp = reply[3]
    if atyp == 0x01:
        sock.recv(6)
    elif atyp == 0x03:
        ln = sock.recv(1)[0]
        sock.recv(ln + 2)
    elif atyp == 0x04:
        sock.recv(18)


def _http_connect_handshake_sync(
    sock: socket.socket,
    dst_host: str,
    dst_port: int,
    username: str = "",
    password: str = "",
) -> None:
    lines = [
        f"CONNECT {dst_host}:{dst_port} HTTP/1.1",
        f"Host: {dst_host}:{dst_port}",
    ]
    if username or password:
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        lines.append(f"Proxy-Authorization: Basic {token}")
    lines.append("Proxy-Connection: Keep-Alive")
    req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    sock.sendall(req)
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 8192:
        chunk = sock.recv(1024)
        if not chunk:
            break
        data += chunk
    status_line = data.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
    if " 200 " not in status_line and not status_line.endswith(" 200"):
        raise ConnectionError(f"HTTP CONNECT failed: {status_line or 'empty response'}")


async def test_proxy(
    protocol: str,
    host: str,
    port: int,
    username: str = "",
    password: str = "",
    timeout: float = 5.0,
) -> dict:
    """Verify proxy connectivity by performing a handshake to 1.1.1.1:443."""
    def _run() -> dict:
        import time

        t0 = time.perf_counter()
        sock = socket.create_connection((host, port), timeout=timeout)
        try:
            sock.settimeout(timeout)
            if protocol.lower() == "socks5":
                _socks5_handshake_sync(sock, "1.1.1.1", 443, username, password)
            else:
                _http_connect_handshake_sync(sock, "1.1.1.1", 443, username, password)
            latency_ms = round((time.perf_counter() - t0) * 1000)
            return {
                "ok": True,
                "latency_ms": latency_ms,
                "message": f"Connected via {protocol.upper()} ({latency_ms} ms)",
            }
        finally:
            sock.close()

    try:
        return await asyncio.to_thread(_run)
    except Exception as exc:
        return {"ok": False, "latency_ms": None, "message": str(exc)}


async def get_public_ip(
    proxy_url: Optional[str] = None,
    timeout: float = 4.0,
) -> Optional[str]:
    """Fetch public IP address optionally via proxy URL."""
    try:
        kwargs: dict = {"timeout": timeout}
        if proxy_url:
            kwargs["proxy"] = proxy_url
        async with httpx.AsyncClient(**kwargs) as client:
            r = await client.get("https://api.ipify.org?format=text")
            if r.status_code == 200:
                return r.text.strip()
    except Exception:
        pass
    return None


def get_windows_system_proxy() -> dict:
    """Read current Windows per-user WinINET proxy settings from the registry."""
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            0,
            winreg.KEY_READ,
        ) as key:
            try:
                enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
            except FileNotFoundError:
                enabled = 0
            try:
                server, _ = winreg.QueryValueEx(key, "ProxyServer")
            except FileNotFoundError:
                server = ""
            return {"enabled": bool(enabled), "server": str(server or "")}
    except Exception:
        return {"enabled": False, "server": ""}


def set_windows_system_proxy_enabled(enabled: bool) -> bool:
    """Enable or disable Windows System Proxy (ProxyEnable) and notify WinINET apps immediately."""
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1 if enabled else 0)

        # Notify browsers (Edge/Chrome) and WinINET clients immediately without restart
        try:
            wininet = ctypes.windll.wininet
            INTERNET_OPTION_SETTINGS_CHANGED = 39
            INTERNET_OPTION_REFRESH = 37
            wininet.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
            wininet.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)
        except Exception:
            pass
        return True
    except Exception:
        return False


def _detect_fake_ip_os_dns() -> bool:
    """Return True if Windows DNS is returning Fake-IP addresses (198.18.0.0/15)."""
    try:
        ip_str = socket.gethostbyname("api.ipify.org")
        parts = [int(x) for x in ip_str.split(".")]
        return len(parts) == 4 and parts[0] == 198 and parts[1] in (18, 19)
    except Exception:
        return False


def _probe_direct_dns_blocked_sync(bind_ip: str, bind_if_index: int, dns_ip: str = "8.8.8.8") -> bool:
    """Return True if outbound DNS (port 53) over the physical adapter is blocked/timing out."""
    if not bind_ip or bind_if_index <= 0:
        return False
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.5)
    try:
        sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", bind_if_index))
        sock.bind((bind_ip, 0))
        q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03api\x05ipify\x03org\x00\x00\x01\x00\x01"
        sock.sendto(q, (dns_ip, 53))
        data, _ = sock.recvfrom(512)
        return len(data) < 12
    except Exception:
        return True
    finally:
        sock.close()


def _parse_cf_trace_ip(body: str) -> Optional[str]:
    for line in body.splitlines():
        if line.startswith("ip="):
            candidate = line.split("=", 1)[1].strip()
            try:
                ipaddress.IPv4Address(candidate)
                return candidate
            except Exception:
                return None
    return None


def _get_public_ip_bound_sync(
    bind_ip: str,
    bind_if_index: int,
    timeout: float = 4.0,
) -> Optional[str]:
    """Fetch public IP over a specific Windows network adapter via IP_UNICAST_IF.

    Uses direct IPv4 connection to 1.1.1.1:443 (TLS) first to avoid TUN Fake-IP DNS
    poisoning, falling back to api.ipify.org if OS DNS is not Fake-IP.
    """
    import ssl

    IP_UNICAST_IF = 31

    # 1. Try 1.1.1.1/cdn-cgi/trace over TLS (no DNS required)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if bind_if_index > 0:
            sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", bind_if_index))
        if bind_ip:
            sock.bind((bind_ip, 0))
        sock.connect(("1.1.1.1", 443))
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(sock, server_hostname="1.1.1.1") as ss:
            ss.sendall(
                b"GET /cdn-cgi/trace HTTP/1.1\r\n"
                b"Host: 1.1.1.1\r\n"
                b"Connection: close\r\n\r\n"
            )
            data = b""
            while len(data) < 4096:
                chunk = ss.recv(1024)
                if not chunk:
                    break
                data += chunk
            if b"\r\n\r\n" in data:
                ip_found = _parse_cf_trace_ip(data.split(b"\r\n\r\n", 1)[1].decode("ascii", errors="ignore"))
                if ip_found:
                    return ip_found
    except Exception:
        try:
            sock.close()
        except Exception:
            pass

    # 2. Fallback to api.ipify.org only if DNS is not Fake-IP
    try:
        target_ip = socket.gethostbyname("api.ipify.org")
        parts = [int(x) for x in target_ip.split(".")]
        if len(parts) == 4 and parts[0] == 198 and parts[1] in (18, 19):
            return None
        sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock2.settimeout(timeout)
        try:
            if bind_if_index > 0:
                sock2.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", bind_if_index))
            if bind_ip:
                sock2.bind((bind_ip, 0))
            sock2.connect((target_ip, 80))
            sock2.sendall(
                b"GET /?format=text HTTP/1.1\r\n"
                b"Host: api.ipify.org\r\n"
                b"Connection: close\r\n\r\n"
            )
            data = b""
            while len(data) < 4096:
                chunk = sock2.recv(1024)
                if not chunk:
                    break
                data += chunk
            if b"\r\n\r\n" not in data:
                return None
            header, body = data.split(b"\r\n\r\n", 1)
            if b"200" not in header.split(b"\r\n", 1)[0]:
                return None
            ip_str = body.decode("ascii", errors="ignore").strip().splitlines()[0].strip()
            ipaddress.IPv4Address(ip_str)
            return ip_str
        finally:
            sock2.close()
    except Exception:
        return None


def _get_public_ip_via_proxy_sync(
    protocol: str,
    host: str,
    port: int,
    username: str = "",
    password: str = "",
    timeout: float = 5.0,
) -> Optional[str]:
    """Fetch public IP through SOCKS5 or HTTP CONNECT proxy using 1.1.1.1/cdn-cgi/trace (TLS)."""
    import ssl

    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        try:
            sock.settimeout(timeout)
            if protocol.lower() == "socks5":
                _socks5_handshake_sync(sock, "1.1.1.1", 443, username, password)
            else:
                _http_connect_handshake_sync(sock, "1.1.1.1", 443, username, password)
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(sock, server_hostname="1.1.1.1") as ss:
                ss.sendall(
                    b"GET /cdn-cgi/trace HTTP/1.1\r\n"
                    b"Host: 1.1.1.1\r\n"
                    b"Connection: close\r\n\r\n"
                )
                data = b""
                while len(data) < 4096:
                    chunk = ss.recv(1024)
                    if not chunk:
                        break
                    data += chunk
                if b"\r\n\r\n" in data:
                    ip_found = _parse_cf_trace_ip(data.split(b"\r\n\r\n", 1)[1].decode("ascii", errors="ignore"))
                    if ip_found:
                        return ip_found
        finally:
            sock.close()
    except Exception:
        pass
    return None


async def check_split_ips(cfg) -> dict:
    """Compare Default/Direct public IP vs VPN/Proxy public IP with TUN Fake-IP diagnostics."""
    ads = await asyncio.to_thread(list_network_adapters)
    default_ad = get_default_adapter(ads)
    direct_ad = pick_direct_adapter(cfg.direct_adapter_id, ads)
    vpn_ad = pick_vpn_adapter(cfg.vpn_adapter_id, ads)

    fake_ip_detected = await asyncio.to_thread(_detect_fake_ip_os_dns)
    default_is_vpn = bool(default_ad and default_ad.is_vpn)
    direct_dns_blocked = False
    if default_is_vpn and direct_ad and direct_ad.ipv4 and direct_ad.if_index:
        direct_dns_blocked = await asyncio.to_thread(
            _probe_direct_dns_blocked_sync,
            direct_ad.ipv4,
            direct_ad.if_index,
            (cfg.direct_dns or "8.8.8.8").strip(),
        )

    default_ip_task = get_public_ip(timeout=4.5)
    if cfg.backend_type == "proxy":
        proxy_ip_task = asyncio.to_thread(
            _get_public_ip_via_proxy_sync,
            cfg.proxy_protocol,
            cfg.proxy_host,
            cfg.proxy_port,
            cfg.proxy_username,
            cfg.proxy_password,
            5.0,
        )
        default_ip, proxy_ip = await asyncio.gather(default_ip_task, proxy_ip_task)
        return {
            "ok": True,
            "backend_type": "proxy",
            "default_ip": default_ip,
            "vpn_ip": proxy_ip,
            "direct_ip": default_ip if not default_is_vpn else None,
            "default_adapter": default_ad.name if default_ad else "",
            "default_is_vpn": default_is_vpn,
            "fake_ip_detected": fake_ip_detected,
            "direct_dns_blocked": direct_dns_blocked,
            "vpn_label": f"{cfg.proxy_protocol.upper()} {cfg.proxy_host}:{cfg.proxy_port}",
        }

    # vpn_adapter mode
    bound_direct_task = (
        asyncio.to_thread(_get_public_ip_bound_sync, direct_ad.ipv4, direct_ad.if_index, 4.5)
        if (direct_ad and direct_ad.ipv4 and direct_ad.if_index)
        else asyncio.sleep(0, result=None)
    )
    bound_vpn_task = (
        asyncio.to_thread(_get_public_ip_bound_sync, vpn_ad.ipv4, vpn_ad.if_index, 4.5)
        if (vpn_ad and vpn_ad.ipv4 and vpn_ad.if_index)
        else asyncio.sleep(0, result=None)
    )
    default_ip, direct_ip, vpn_ip = await asyncio.gather(
        default_ip_task, bound_direct_task, bound_vpn_task
    )
    return {
        "ok": True,
        "backend_type": "vpn_adapter",
        "default_ip": default_ip,
        "direct_ip": direct_ip or (default_ip if not default_is_vpn else None),
        "vpn_ip": vpn_ip or (default_ip if default_is_vpn else None),
        "default_adapter": default_ad.name if default_ad else "",
        "default_is_vpn": default_is_vpn,
        "fake_ip_detected": fake_ip_detected,
        "direct_dns_blocked": direct_dns_blocked,
        "vpn_label": vpn_ad.name if vpn_ad else "",
    }
