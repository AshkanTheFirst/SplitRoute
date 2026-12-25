"""FastAPI REST API, WebSocket live monitor, and static UI server for SplitRoute."""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.app_discovery import (
    browse_exe_dialog,
    get_app_icon_base64,
    list_common_installed_apps,
    list_running_apps,
)
from backend.config import AppConfig, ConfigManager
from backend.engine.packet_router import SplitTunnelEngine
from backend.engine.windivert_api import is_admin, is_windivert_available, restart_as_admin
from backend.network_info import (
    check_split_ips,
    detect_local_proxies,
    get_windows_system_proxy,
    list_network_adapters,
    set_windows_system_proxy_enabled,
    test_proxy,
)
from backend.paths import get_bundle_dir
from setup_windivert import install_windivert

BASE_DIR = get_bundle_dir()
UI_DIR = BASE_DIR / "ui"


class TestProxyRequest(BaseModel):
    protocol: Literal["socks5", "http"] = "socks5"
    host: str = "127.0.0.1"
    port: int = Field(default=10808, ge=1, le=65535)
    username: str = ""
    password: str = ""


def create_app(config_path: Path | str | None = None) -> FastAPI:
    app = FastAPI(title="SplitRoute", version="1.0.0")
    config_manager = ConfigManager(config_path)
    engine = SplitTunnelEngine(config_manager)

    app.state.config_manager = config_manager
    app.state.engine = engine

    @app.get("/api/health")
    async def health() -> dict:
        return {"ok": True, "app": "SplitRoute", "version": "1.0.0"}

    @app.get("/api/status")
    async def status() -> dict:
        return engine.status()

    @app.get("/api/config")
    async def get_config() -> dict:
        return config_manager.get().model_dump()

    @app.put("/api/config")
    async def update_config(cfg: AppConfig) -> dict:
        saved = config_manager.update(cfg)
        engine._adapter_cache_at = 0.0  # force adapter refresh on next check
        return saved.model_dump()

    @app.post("/api/engine/start")
    async def start_engine() -> dict:
        res = await asyncio.to_thread(engine.start)
        return res

    @app.post("/api/engine/stop")
    async def stop_engine() -> dict:
        res = await asyncio.to_thread(engine.stop)
        return res

    @app.post("/api/engine/restart-admin")
    async def restart_admin() -> dict:
        if is_admin():
            return {"ok": True, "already_admin": True, "message": "Already running as Administrator."}
        launched = restart_as_admin()
        return {
            "ok": launched,
            "message": "Elevated launch requested." if launched else "Failed to launch elevated instance.",
        }

    @app.post("/api/windivert/install")
    async def install_windivert_endpoint() -> dict:
        res = await asyncio.to_thread(install_windivert)
        res["windivert_ready"] = is_windivert_available()
        return res

    @app.get("/api/network/adapters")
    async def network_adapters() -> dict:
        adapters = await asyncio.to_thread(list_network_adapters)
        return {"adapters": [a.to_dict() for a in adapters]}

    @app.get("/api/network/proxies")
    async def network_proxies() -> dict:
        proxies = await detect_local_proxies()
        return {"proxies": proxies}

    @app.post("/api/network/test-proxy")
    async def network_test_proxy(req: TestProxyRequest) -> dict:
        return await test_proxy(
            protocol=req.protocol,
            host=req.host,
            port=req.port,
            username=req.username,
            password=req.password,
        )

    @app.post("/api/network/check-ip")
    async def network_check_ip() -> dict:
        return await check_split_ips(config_manager.get())

    @app.post("/api/network/disable-system-proxy")
    async def network_disable_system_proxy() -> dict:
        ok = await asyncio.to_thread(set_windows_system_proxy_enabled, False)
        return {"ok": ok, "system_proxy": get_windows_system_proxy()}

    @app.get("/api/apps/running")
    async def apps_running() -> dict:
        apps = await asyncio.to_thread(list_running_apps)
        return {"apps": apps}

    @app.get("/api/apps/installed")
    async def apps_installed() -> dict:
        apps = await asyncio.to_thread(list_common_installed_apps)
        return {"apps": apps}

    @app.post("/api/apps/browse")
    async def apps_browse() -> dict:
        path = await asyncio.to_thread(browse_exe_dialog)
        if not path:
            return {"ok": False, "path": None}
        return {
            "ok": True,
            "path": path,
            "name": Path(path).stem,
        }

    @app.get("/api/apps/icon")
    async def apps_icon(path: str = Query(..., min_length=1)) -> Response:
        data_uri = await asyncio.to_thread(get_app_icon_base64, path)
        if not data_uri:
            raise HTTPException(status_code=404, detail="Icon not found")
        raw = base64.b64decode(data_uri.split(",", 1)[1])
        return Response(content=raw, media_type="image/png", headers={"Cache-Control": "max-age=3600"})

    @app.get("/api/logs")
    async def get_logs(limit: int = Query(default=120, ge=1, le=500)) -> dict:
        return {"logs": engine.stats.get_logs(limit)}

    @app.delete("/api/logs")
    async def clear_logs() -> dict:
        engine.stats.clear_logs()
        return {"ok": True}

    @app.websocket("/ws")
    async def ws_live(websocket: WebSocket) -> None:
        await websocket.accept()
        try:
            while True:
                engine.stats.sample_speed(min_interval=0.8)
                payload = {
                    "type": "telemetry",
                    "status": engine.status(),
                    "logs": engine.stats.get_logs(100),
                }
                await websocket.send_json(payload)
                await asyncio.sleep(1.0)
        except WebSocketDisconnect:
            return
        except Exception:
            return

    @app.on_event("startup")
    async def _on_startup() -> None:
        cfg = config_manager.get()
        if cfg.auto_start_engine and is_admin() and is_windivert_available():
            await asyncio.to_thread(engine.start)

    @app.on_event("shutdown")
    async def _on_shutdown() -> None:
        if engine.running:
            engine.stop()

    if UI_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(UI_DIR)), name="static")

        @app.get("/")
        async def index() -> FileResponse:
            return FileResponse(str(UI_DIR / "index.html"))

    return app


app = create_app()
