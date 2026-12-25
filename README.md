# SplitRoute

![Windows CI](https://github.com/AshkanTheFirst/SplitRoute/actions/workflows/ci.yml/badge.svg)
![Release](https://img.shields.io/github/v/release/AshkanTheFirst/SplitRoute)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6)
![License](https://img.shields.io/badge/license-All%20Rights%20Reserved-red)

A Windows desktop application for **per-app VPN split tunneling**. Choose exactly which applications go through your VPN or proxy and which ones connect directly over your normal internet.

## Features
- **Dual VPN Backends:**
  - **Local Proxy (SOCKS5 / HTTP CONNECT):** Works seamlessly with v2rayN, Hiddify, Clash, Nekoray, Shadowsocks, Arman VPN (`127.0.0.1:10810`), and any standard SOCKS5/HTTP proxy. Includes one-click port auto-detection and connection testing.
  - **System VPN Adapter:** Supports WireGuard, OpenVPN, Wintun, NordLynx, ProtonVPN, Cisco, and other virtual network adapters.
- **Two Routing Modes:**
  - **Include (Allowlist):** Only selected, enabled apps go through the VPN/proxy; everything else goes direct.
  - **Exclude (Bypass):** All apps go through the VPN/proxy except selected, enabled apps.
- **Leak & Compatibility Protection:**
  - **Auto-disable Windows System Proxy** in Proxy mode so browsers (Edge/Chrome) cannot bypass SplitRoute via cached system proxy settings (restored cleanly on stop).
  - **Loopback Proxy Guard** to block non-selected apps from connecting straight to the local VPN proxy port.
  - **IPv6-to-IPv4 Fallback** for proxied apps so dual-stack connections route cleanly through the proxy.
  - **QUIC (UDP/443) Blocking** for proxied apps to prevent browser leaks and improve stability.
  - **Folder Child-Process Matching** so helper executables inside an app's folder (e.g., `language_server.exe` inside Antigravity or VS Code) inherit the parent app's routing rule.
  - **Filename Matching** so rules survive auto-updates (e.g., Discord or Chrome moving to a new versioned folder).
  - **Fake-IP Detection & DNS Bypass** warnings/handling for TUN-mode VPNs (`198.18.0.0/15`).
- **Modern Bilingual UI:** Smooth animated dark interface in **Persian (RTL)** and **English (LTR)** with a real-time throughput chart, live connection monitor, IP split verifier, one-click app presets, and System Tray support.

## Download & Run (Recommended)
1. Download **`SplitRoute-v1.0.0-win64.zip`** from the [Releases](https://github.com/AshkanTheFirst/SplitRoute/releases) page.
2. Extract the archive and run **`SplitRoute.exe`** (it automatically requests Administrator privileges).
3. In **VPN Settings**, choose **Local Proxy** or **System VPN**, save your settings, and click the power button.

> **Tip for VPN clients with TUN + Proxy modes (e.g. Arman VPN, Clash, v2rayN):**  
> Set your VPN client to **Proxy** mode (keep it connected with **TUN off**) and select its local port in SplitRoute (e.g. `SOCKS5 127.0.0.1:10810`). This avoids Fake-IP (`198.18.x.x`) and OS DNS locking so non-selected apps connect cleanly over your direct internet.

## Run from Source
```powershell
git clone https://github.com/AshkanTheFirst/SplitRoute.git
cd SplitRoute
py -3.12 -m venv .venv
.venv\Scripts\pip.exe install -r requirements.txt
.venv\Scripts\python.exe setup_windivert.py
```

Launch options:
```powershell
# Desktop window + System Tray (recommended via Run-SplitRoute.bat)
Run-SplitRoute.bat

# Run directly in browser
.venv\Scripts\python.exe app.py --web

# Create elevated Desktop & Start Menu shortcuts with custom icon
.venv\Scripts\python.exe create_shortcut.py
```

## Running Tests
```powershell
.venv\Scripts\python.exe -m pytest -v
```

## Requirements
- Windows 10 / 11 (x64)
- Administrator privileges (required by the **WinDivert 2.2.2** packet driver)
- Python 3.12+ (only when running from source)

## Copyright
**All Rights Reserved © 2026 AshkanTheFirst.**  
No permission is granted to copy, modify, redistribute, or reuse this code without explicit written permission from the author.
