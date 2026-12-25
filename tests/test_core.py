"""Automated unit and integration tests for SplitRoute core components."""

from __future__ import annotations

import asyncio
import ctypes
import socket
import struct
import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from backend.config import AppConfig, AppRule, ConfigManager
from backend.engine.packet_router import (
    is_fake_ip,
    is_public_ipv4,
    rewrite_ipv4_tcp_outbound_to_relay,
    rewrite_ipv4_tcp_relay_to_client,
)
from backend.engine.relay_server import (
    FlowEntry,
    FlowTable,
    RelayServer,
    TrafficStats,
    build_ipv4_udp_reply,
)
from backend.engine.windivert_api import WINDIVERT_ADDRESS
from backend.server import create_app


def _build_ipv4_tcp_packet(
    src_ip: str, src_port: int, dst_ip: str, dst_port: int, ihl_bytes: int = 20
) -> bytearray:
    """Construct a minimal synthetic IPv4 + TCP packet for rewrite tests."""
    assert ihl_bytes >= 20 and ihl_bytes % 4 == 0
    ip_hdr = bytearray(ihl_bytes)
    ip_hdr[0] = 0x40 | (ihl_bytes // 4)  # IPv4 + IHL
    total_len = ihl_bytes + 20
    struct.pack_into("!H", ip_hdr, 2, total_len)
    ip_hdr[9] = 6  # TCP
    ip_hdr[12:16] = socket.inet_aton(src_ip)
    ip_hdr[16:20] = socket.inet_aton(dst_ip)

    tcp_hdr = bytearray(20)
    struct.pack_into("!HH", tcp_hdr, 0, src_port, dst_port)
    tcp_hdr[12] = 0x50  # Data offset = 5 (20 bytes)
    tcp_hdr[13] = 0x02  # SYN
    return ip_hdr + tcp_hdr


def test_windivert_address_size():
    assert ctypes.sizeof(WINDIVERT_ADDRESS) == 80


def test_config_include_and_exclude_routing(tmp_path: Path):
    cfg_file = tmp_path / "config.json"
    cm = ConfigManager(cfg_file)

    chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    telegram = r"C:\Users\Test\AppData\Roaming\Telegram Desktop\Telegram.exe"

    cm.update(
        AppConfig(
            mode="include",
            apps=[
                AppRule(name="Chrome", path=chrome, enabled=True),
                AppRule(name="Telegram", path=telegram, enabled=False),
            ],
        )
    )

    # Case-insensitive matching in include mode
    assert cm.should_route_via_vpn(chrome.lower()) is True
    assert cm.should_route_via_vpn(telegram) is False
    assert cm.should_route_via_vpn(r"C:\Windows\notepad.exe") is False

    # Switch to exclude mode
    cm.update({"mode": "exclude"})
    assert cm.should_route_via_vpn(chrome.upper()) is False
    assert cm.should_route_via_vpn(telegram) is True  # disabled rule -> still via VPN
    assert cm.should_route_via_vpn(r"C:\Windows\notepad.exe") is True

    # Verify persistence across reload
    cm2 = ConfigManager(cfg_file)
    assert cm2.get().mode == "exclude"
    assert len(cm2.get().apps) == 2


def test_is_public_ipv4():
    assert is_public_ipv4(socket.inet_aton("1.1.1.1")) is True
    assert is_public_ipv4(socket.inet_aton("8.8.8.8")) is True
    assert is_public_ipv4(socket.inet_aton("127.0.0.1")) is False
    assert is_public_ipv4(socket.inet_aton("10.0.0.5")) is False
    assert is_public_ipv4(socket.inet_aton("172.16.1.1")) is False
    assert is_public_ipv4(socket.inet_aton("192.168.1.10")) is False
    assert is_public_ipv4(socket.inet_aton("169.254.1.2")) is False
    assert is_public_ipv4(socket.inet_aton("224.0.0.1")) is False


def test_ipv4_tcp_rewrite_roundtrip():
    # Client A:54321 -> Server B:443 with IP options (24-byte IP header)
    pkt = _build_ipv4_tcp_packet("192.168.1.10", 54321, "93.184.216.34", 443, ihl_bytes=24)
    orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port = rewrite_ipv4_tcp_outbound_to_relay(
        pkt, relay_port=19999
    )
    assert (orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port) == (
        "192.168.1.10",
        54321,
        "93.184.216.34",
        443,
    )
    # Rewritten packet should be B:54321 -> A:19999
    assert socket.inet_ntoa(pkt[12:16]) == "93.184.216.34"
    assert socket.inet_ntoa(pkt[16:20]) == "192.168.1.10"
    assert struct.unpack_from("!HH", pkt, 24) == (54321, 19999)

    # Return packet from relay A:19999 -> B:54321
    ret_pkt = _build_ipv4_tcp_packet("192.168.1.10", 19999, "93.184.216.34", 54321, ihl_bytes=24)
    rewrite_ipv4_tcp_relay_to_client(ret_pkt, orig_dst_port=443)
    # Restored packet should be B:443 -> A:54321
    assert socket.inet_ntoa(ret_pkt[12:16]) == "93.184.216.34"
    assert socket.inet_ntoa(ret_pkt[16:20]) == "192.168.1.10"
    assert struct.unpack_from("!HH", ret_pkt, 24) == (443, 54321)


def test_relay_server_via_mock_socks5():
    """End-to-end test: Client -> RelayServer -> Mock SOCKS5 -> Echo Server."""
    received_target = {}

    async def run_mock_servers():
        # 1. Echo server
        async def handle_echo(r: asyncio.StreamReader, w: asyncio.StreamWriter):
            data = await r.read(1024)
            w.write(b"ECHO:" + data)
            await w.drain()
            w.close()
            await w.wait_closed()

        echo_srv = await asyncio.start_server(handle_echo, "127.0.0.1", 0)
        echo_port = echo_srv.sockets[0].getsockname()[1]

        # 2. Mock SOCKS5 server (no auth)
        async def handle_socks(r: asyncio.StreamReader, w: asyncio.StreamWriter):
            greeting = await r.readexactly(3)
            assert greeting[0] == 0x05
            w.write(b"\x05\x00")
            await w.drain()
            req = await r.readexactly(4)
            assert req[1] == 0x01 and req[3] == 0x01
            dst_ip = socket.inet_ntoa(await r.readexactly(4))
            dst_port = struct.unpack("!H", await r.readexactly(2))[0]
            received_target["ip"] = dst_ip
            received_target["port"] = dst_port

            rr, rw = await asyncio.open_connection(dst_ip, dst_port)
            w.write(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", 0))
            await w.drain()

            async def pipe(src, dst):
                try:
                    while True:
                        chunk = await src.read(4096)
                        if not chunk:
                            break
                        dst.write(chunk)
                        await dst.drain()
                finally:
                    dst.close()

            await asyncio.gather(pipe(r, rw), pipe(rr, w), return_exceptions=True)

        socks_srv = await asyncio.start_server(handle_socks, "127.0.0.1", 0)
        socks_port = socks_srv.sockets[0].getsockname()[1]
        return echo_srv, echo_port, socks_srv, socks_port

    loop = asyncio.new_event_loop()
    echo_srv, echo_port, socks_srv, socks_port = loop.run_until_complete(run_mock_servers())
    srv_thread = threading.Thread(target=loop.run_forever, daemon=True)
    srv_thread.start()

    flow_table = FlowTable()
    stats = TrafficStats()
    relay = RelayServer(flow_table, stats, host="127.0.0.1", port=0)
    relay_port = relay.start()

    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.bind(("127.0.0.1", 0))
        client_port = client.getsockname()[1]

        flow_table.set(
            FlowEntry(
                src_ip="127.0.0.1",
                src_port=client_port,
                dst_ip="127.0.0.1",
                dst_port=echo_port,
                route_kind="proxy",
                app_name="TestApp",
                exe_path=r"C:\test\app.exe",
                created_at=time.monotonic(),
                proxy_protocol="socks5",
                proxy_host="127.0.0.1",
                proxy_port=socks_port,
            )
        )
        client.connect(("127.0.0.1", relay_port))
        client.sendall(b"SalamSplitRoute")
        resp = client.recv(1024)
        client.close()

        assert resp == b"ECHO:SalamSplitRoute"
        assert received_target == {"ip": "127.0.0.1", "port": echo_port}
        deadline = time.monotonic() + 1.0
        snap = stats.snapshot()
        while snap["total_down"] < len(b"ECHO:SalamSplitRoute") and time.monotonic() < deadline:
            time.sleep(0.02)
            snap = stats.snapshot()
        assert snap["total_connections"] == 1
        assert snap["total_up"] >= len(b"SalamSplitRoute")
        assert snap["total_down"] >= len(b"ECHO:SalamSplitRoute")
    finally:
        relay.stop()
        async def _close_all():
            echo_srv.close()
            socks_srv.close()
        asyncio.run_coroutine_threadsafe(_close_all(), loop).result(timeout=2.0)
        loop.call_soon_threadsafe(loop.stop)
        srv_thread.join(timeout=2.0)
        loop.close()


def test_fastapi_endpoints(tmp_path: Path):
    test_app = create_app(tmp_path / "config.json")
    client = TestClient(test_app)

    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["ok"] is True

    r = client.get("/api/status")
    assert r.status_code == 200
    data = r.json()
    assert "is_admin" in data and "windivert_ready" in data

    r = client.get("/api/config")
    assert r.status_code == 200
    cfg = r.json()
    assert cfg["language"] == "fa"
    assert cfg["mode"] == "include"

    cfg["mode"] = "exclude"
    cfg["proxy_port"] = 12334
    r = client.put("/api/config", json=cfg)
    assert r.status_code == 200
    assert r.json()["mode"] == "exclude"
    assert r.json()["proxy_port"] == 12334

    r = client.get("/api/network/adapters")
    assert r.status_code == 200
    assert isinstance(r.json()["adapters"], list)

    r = client.get("/api/apps/running")
    assert r.status_code == 200
    assert isinstance(r.json()["apps"], list)

    r = client.get("/")
    assert r.status_code == 200
    assert "SplitRoute" in r.text


def test_match_by_filename(tmp_path: Path):
    cm = ConfigManager(tmp_path / "config.json")
    old_discord = r"C:\Users\Test\AppData\Local\Discord\app-1.0.1\Discord.exe"
    new_discord = r"C:\Users\Test\AppData\Local\Discord\app-1.0.9\Discord.exe"

    cm.update(
        AppConfig(
            mode="include",
            match_by_filename=True,
            apps=[AppRule(name="Discord", path=old_discord, enabled=True)],
        )
    )
    assert cm.should_route_via_vpn(new_discord) is True

    cm.update({"match_by_filename": False})
    assert cm.should_route_via_vpn(new_discord) is False
    assert cm.should_route_via_vpn(old_discord) is True


def test_build_ipv4_udp_reply():
    # Build synthetic outbound IPv4+UDP DNS query (192.168.1.10:55555 -> 198.18.0.2:53)
    ip_hdr = bytearray(20)
    ip_hdr[0] = 0x45
    ip_hdr[9] = 17  # UDP
    ip_hdr[12:16] = socket.inet_aton("192.168.1.10")
    ip_hdr[16:20] = socket.inet_aton("198.18.0.2")
    udp_hdr = struct.pack("!HHHH", 55555, 53, 12, 0)
    orig_pkt = bytes(ip_hdr) + udp_hdr + b"\xaa\xbb\xcc\xdd"

    dns_response = b"\xaa\xbb\x81\x80\x00\x01\x00\x01"
    reply = build_ipv4_udp_reply(orig_pkt, dns_response)

    assert len(reply) == 20 + 8 + len(dns_response)
    assert struct.unpack_from("!H", reply, 2)[0] == len(reply)
    assert socket.inet_ntoa(reply[12:16]) == "198.18.0.2"
    assert socket.inet_ntoa(reply[16:20]) == "192.168.1.10"
    src_port, dst_port, udp_len, _ = struct.unpack_from("!HHHH", reply, 20)
    assert (src_port, dst_port, udp_len) == (53, 55555, 8 + len(dns_response))
    assert bytes(reply[28:]) == dns_response


def test_traffic_stats_speed_history():
    stats = TrafficStats(history_len=10)
    stats.add_bytes(r"C:\a.exe", "a", up=1024, down=4096)
    up_bps, down_bps = stats.sample_speed(min_interval=0.0)
    assert up_bps > 0 and down_bps > 0
    snap = stats.snapshot()
    assert len(snap["speed_history"]) == 10
    assert snap["speed_history"][-1]["up_bps"] == up_bps
    assert snap["speed_history"][-1]["down_bps"] == down_bps


def test_fastapi_new_config_fields(tmp_path: Path):
    test_app = create_app(tmp_path / "config.json")
    client = TestClient(test_app)
    cfg = client.get("/api/config").json()
    assert cfg["match_by_filename"] is True
    assert cfg["enable_dns_bypass"] is True
    assert cfg["direct_dns"] == "8.8.8.8"
    assert cfg["auto_start_engine"] is False
    assert cfg["minimize_to_tray"] is True

    cfg["match_by_filename"] = False
    cfg["enable_dns_bypass"] = False
    cfg["direct_dns"] = "1.1.1.1"
    cfg["auto_start_engine"] = True
    cfg["minimize_to_tray"] = False

    saved = client.put("/api/config", json=cfg).json()
    assert saved["match_by_filename"] is False
    assert saved["enable_dns_bypass"] is False
    assert saved["direct_dns"] == "1.1.1.1"
    assert saved["auto_start_engine"] is True
    assert saved["minimize_to_tray"] is False


def test_match_folder_children_and_safety(tmp_path: Path):
    cm = ConfigManager(tmp_path / "config.json")
    antigravity = r"C:\Users\Ashkan\AppData\Local\Programs\antigravity\Antigravity.exe"
    lang_srv = r"C:\Users\Ashkan\AppData\Local\Programs\antigravity\resources\bin\language_server.exe"
    notepad = r"C:\Windows\System32\notepad.exe"
    calc = r"C:\Windows\System32\calc.exe"
    unrelated = r"C:\Users\Ashkan\AppData\Local\Programs\OtherApp\other.exe"

    cm.update(
        AppConfig(
            mode="include",
            match_by_filename=True,
            match_folder_children=True,
            apps=[
                AppRule(name="Antigravity", path=antigravity, enabled=True),
                AppRule(name="Notepad", path=notepad, enabled=True),
            ],
        )
    )

    # Child helper inside Antigravity's dedicated folder MUST match
    assert cm.should_route_via_vpn(lang_srv) is True
    # Sibling app under Programs\ must NOT match
    assert cm.should_route_via_vpn(unrelated) is False
    # Generic System32 folder MUST NOT cross-match calc.exe from notepad.exe
    assert cm.should_route_via_vpn(calc) is False

    # Turning off match_folder_children stops matching language_server.exe
    cm.update({"match_folder_children": False})
    assert cm.should_route_via_vpn(lang_srv) is False
    assert cm.should_route_via_vpn(antigravity) is True


def test_is_fake_ip():
    assert is_fake_ip(socket.inet_aton("198.18.0.1")) is True
    assert is_fake_ip(socket.inet_aton("198.19.255.254")) is True
    assert is_fake_ip(socket.inet_aton("198.17.0.1")) is False
    assert is_fake_ip(socket.inet_aton("1.1.1.1")) is False
    assert is_fake_ip(socket.inet_aton("192.168.1.1")) is False


def test_disable_system_proxy_on_start_config(tmp_path: Path):
    test_app = create_app(tmp_path / "config.json")
    client = TestClient(test_app)
    cfg = client.get("/api/config").json()
    assert cfg["disable_system_proxy_on_start"] is True
    cfg["disable_system_proxy_on_start"] = False
    saved = client.put("/api/config", json=cfg).json()
    assert saved["disable_system_proxy_on_start"] is False
