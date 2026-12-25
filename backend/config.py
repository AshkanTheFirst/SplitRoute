"""Persistent configuration manager for SplitRoute."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Literal, Optional

from pydantic import BaseModel, Field

from backend.paths import get_app_dir

BASE_DIR = get_app_dir()
DATA_DIR = BASE_DIR / "data"
DEFAULT_CONFIG_PATH = DATA_DIR / "config.json"


def normalize_exe_path(path: str) -> str:
    """Normalize Windows executable paths for case-insensitive comparison."""
    if not path:
        return ""
    return os.path.normcase(os.path.normpath(os.path.abspath(path)))


_GENERIC_DIR_SUFFIXES = (
    "\\windows",
    "\\windows\\system32",
    "\\windows\\syswow64",
    "\\program files",
    "\\program files (x86)",
    "\\programdata",
    "\\appdata",
    "\\appdata\\local",
    "\\appdata\\roaming",
    "\\appdata\\local\\programs",
    "\\desktop",
    "\\downloads",
    "\\documents",
)


def _safe_app_folder_prefix(norm_exe_path: str) -> str:
    """Return normalized parent folder prefix (with trailing ``\\``) if it is a dedicated app folder.

    Returns ``""`` for drive roots or shared OS/user folders so we never accidentally
    match unrelated programs (e.g. ``C:\\Windows\\System32\\``).
    """
    if not norm_exe_path:
        return ""
    parent = os.path.dirname(norm_exe_path).rstrip("\\/")
    if not parent or len(parent) <= 3:  # drive root like "c:"
        return ""
    # Reject C:\Users or C:\Users\<username>
    parts = [p for p in parent.split("\\") if p]
    if len(parts) <= 2 and len(parts) >= 1 and parts[0].endswith(":"):
        # e.g. c:\tools -> OK only if not c:\users or c:\windows or c:\program files
        if len(parts) == 1:
            return ""
    if len(parts) == 2 and parts[1] == "users":
        return ""
    if len(parts) == 3 and parts[1] == "users":
        return ""
    for suffix in _GENERIC_DIR_SUFFIXES:
        if parent.endswith(suffix):
            return ""
    return parent + "\\"


class AppRule(BaseModel):
    name: str
    path: str
    enabled: bool = True


class AppConfig(BaseModel):
    language: Literal["fa", "en"] = "fa"
    mode: Literal["include", "exclude"] = "include"
    backend_type: Literal["vpn_adapter", "proxy"] = "proxy"
    vpn_adapter_id: Optional[str] = None
    direct_adapter_id: Optional[str] = None
    proxy_protocol: Literal["socks5", "http"] = "socks5"
    proxy_host: str = "127.0.0.1"
    proxy_port: int = Field(default=10808, ge=1, le=65535)
    proxy_username: str = ""
    proxy_password: str = ""
    block_quic_for_proxied: bool = True
    match_by_filename: bool = True
    match_folder_children: bool = True
    disable_system_proxy_on_start: bool = True
    enable_dns_bypass: bool = True
    direct_dns: str = "8.8.8.8"
    auto_start_engine: bool = False
    minimize_to_tray: bool = True
    apps: list[AppRule] = Field(default_factory=list)


class ConfigManager:
    """Thread-safe configuration persistence and per-app routing lookup."""

    def __init__(self, config_path: Path | str | None = None) -> None:
        self.path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
        self._lock = threading.RLock()
        self._config = AppConfig()
        self._enabled_paths: set[str] = set()
        self._enabled_names: set[str] = set()
        self._enabled_folder_prefixes: tuple[str, ...] = ()
        self.load()

    def _rebuild_index(self) -> None:
        paths: set[str] = set()
        names: set[str] = set()
        prefixes: set[str] = set()
        for rule in self._config.apps:
            if not rule.enabled or not rule.path:
                continue
            norm = normalize_exe_path(rule.path)
            if norm:
                paths.add(norm)
                base = os.path.basename(norm)
                if base:
                    names.add(base)
                pref = _safe_app_folder_prefix(norm)
                if pref:
                    prefixes.add(pref)
        self._enabled_paths = paths
        self._enabled_names = names
        self._enabled_folder_prefixes = tuple(prefixes)

    def load(self) -> AppConfig:
        with self._lock:
            if self.path.is_file():
                try:
                    raw = json.loads(self.path.read_text(encoding="utf-8"))
                    self._config = AppConfig.model_validate(raw)
                except Exception:
                    self._config = AppConfig()
            else:
                self._config = AppConfig()
                self.save()
            self._rebuild_index()
            return self._config.model_copy(deep=True)

    def save(self) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.path.with_suffix(".json.tmp")
            payload = self._config.model_dump_json(indent=2)
            tmp_path.write_text(payload, encoding="utf-8")
            os.replace(tmp_path, self.path)

    def get(self) -> AppConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    def update(self, new_config: AppConfig | dict) -> AppConfig:
        with self._lock:
            if isinstance(new_config, dict):
                merged = self._config.model_dump()
                merged.update(new_config)
                cfg = AppConfig.model_validate(merged)
            else:
                cfg = new_config.model_copy(deep=True)
            self._config = cfg
            self._rebuild_index()
            self.save()
            return self._config.model_copy(deep=True)

    def should_route_via_vpn(self, exe_path: str) -> bool:
        """Determine whether an executable should use the VPN backend.

        - In ``include`` mode (allowlist): only enabled listed apps use VPN.
        - In ``exclude`` mode (bypass): all apps use VPN EXCEPT enabled listed apps.
        - When ``match_by_filename`` is enabled, versioned Electron/browser paths
          continue matching after auto-updates (e.g. ``app-1.0.9\\Discord.exe``).
        - When ``match_folder_children`` is enabled, helper/child executables inside
          a dedicated app folder (e.g. ``...\\antigravity\\resources\\bin\\language_server.exe``)
          automatically inherit the parent app's routing rule.
        """
        norm = normalize_exe_path(exe_path)
        with self._lock:
            matched = False
            if norm:
                if norm in self._enabled_paths:
                    matched = True
                elif self._config.match_by_filename and os.path.basename(norm) in self._enabled_names:
                    matched = True
                elif self._config.match_folder_children and self._enabled_folder_prefixes:
                    matched = any(norm.startswith(p) for p in self._enabled_folder_prefixes)
            if self._config.mode == "include":
                return matched
            return not matched
