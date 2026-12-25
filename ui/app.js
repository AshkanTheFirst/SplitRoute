(function () {
  const PRESET_DEFS = {
    browsers: ["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe"],
    messengers: ["telegram.exe", "discord.exe", "whatsapp.exe", "slack.exe", "signal.exe"],
    dev: ["code.exe", "postman.exe", "obsidian.exe", "notion.exe", "git.exe", "cursor.exe"],
  };

  const state = {
    config: null,
    status: null,
    adapters: [],
    installed: [],
    running: [],
    logs: [],
    ws: null,
    lang: "fa",
  };

  function t(key, vars = {}) {
    const dict = window.I18N[state.lang] || window.I18N.fa;
    let str = dict[key] || key;
    for (const [k, v] of Object.entries(vars)) {
      str = str.replace(`{${k}}`, String(v));
    }
    return str;
  }

  function normPath(p) {
    return (p || "").replace(/\//g, "\\").toLowerCase();
  }

  function formatBytes(bytes) {
    if (!bytes || bytes < 1024) return `${Math.round(bytes || 0)} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
    return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
  }

  function showToast(msg, kind = "ok") {
    const wrap = document.getElementById("toastContainer");
    const el = document.createElement("div");
    el.className = `toast toast-${kind}`;
    el.textContent = msg;
    wrap.appendChild(el);
    setTimeout(() => {
      el.classList.add("hiding");
      setTimeout(() => el.remove(), 260);
    }, 2800);
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...opts,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  function showError(msg) {
    const b = document.getElementById("errorBanner");
    const txt = document.getElementById("errorBannerText");
    if (!msg) {
      b.classList.add("hidden");
      return;
    }
    txt.textContent = msg;
    b.classList.remove("hidden");
  }

  function applyLanguage() {
    document.documentElement.lang = state.lang;
    document.documentElement.dir = state.lang === "fa" ? "rtl" : "ltr";
    document.getElementById("btnLang").textContent = state.lang === "fa" ? "EN" : "فارسی";

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      el.textContent = t(key);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      const key = el.getAttribute("data-i18n-placeholder");
      el.setAttribute("placeholder", t(key));
    });

    if (state.config) {
      renderModeHint();
      renderApps();
      renderInstalled();
    }
    if (state.status) renderStatus(state.status);
    renderAdapters();
    renderLogs();
  }

  function renderModeHint() {
    if (!state.config) return;
    const isInc = state.config.mode === "include";
    document.getElementById("modeInclude").classList.toggle("active", isInc);
    document.getElementById("modeExclude").classList.toggle("active", !isInc);
    document.getElementById("modeHint").textContent = t(
      isInc ? "modeIncludeHint" : "modeExcludeHint"
    );
  }

  function appIconHtml(name, path) {
    const letter = (name || "?").trim().charAt(0).toUpperCase();
    const url = `/api/apps/icon?path=${encodeURIComponent(path)}`;
    return `<div class="app-icon"><img src="${url}" alt="" /><span>${letter}</span></div>`;
  }

  function fixIconOverlays(container) {
    container.querySelectorAll(".app-icon img").forEach((img) => {
      const fallback = img.nextElementSibling;
      img.addEventListener("load", () => {
        if (fallback) fallback.style.display = "none";
      });
      img.addEventListener("error", () => {
        img.remove();
        if (fallback) fallback.style.display = "";
      });
      if (img.complete && img.naturalWidth > 0 && fallback) {
        fallback.style.display = "none";
      }
    });
  }

  function renderApps() {
    if (!state.config) return;
    const listEl = document.getElementById("appsList");
    const emptyEl = document.getElementById("appsEmpty");
    const countEl = document.getElementById("appsCount");
    const q = document.getElementById("appSearch").value.trim().toLowerCase();

    const perApp = (state.status && state.status.stats && state.status.stats.per_app) || {};
    const apps = state.config.apps || [];
    countEl.textContent = t("appsCount", { n: apps.length });

    const filtered = apps
      .map((a, idx) => ({ ...a, _idx: idx }))
      .filter((a) => !q || a.name.toLowerCase().includes(q) || a.path.toLowerCase().includes(q));

    if (filtered.length === 0) {
      listEl.innerHTML = "";
      emptyEl.classList.remove("hidden");
      return;
    }
    emptyEl.classList.add("hidden");

    const isInc = state.config.mode === "include";
    listEl.innerHTML = filtered
      .map((a, i) => {
        const key = normPath(a.path);
        const rec = perApp[key] || { up: 0, down: 0 };
        const badgeKey = a.enabled ? (isInc ? "routeViaVpn" : "routeDirect") : (isInc ? "routeDirect" : "routeViaVpn");
        const badgeCls =
          (a.enabled && isInc) || (!a.enabled && !isInc) ? "pill-ok" : "pill-info";
        const delay = Math.min(i * 35, 320);
        return `
          <div class="app-row ${a.enabled ? "" : "disabled"}" style="animation-delay:${delay}ms">
            <div class="app-meta">
              ${appIconHtml(a.name, a.path)}
              <div class="app-text">
                <div class="app-name">${escapeHtml(a.name)}</div>
                <div class="app-path">${escapeHtml(a.path)}</div>
              </div>
            </div>
            <div class="app-actions">
              <span class="app-traffic" data-traffic-key="${escapeHtml(key)}">↑${formatBytes(rec.up)} ↓${formatBytes(rec.down)}</span>
              <span class="pill ${badgeCls}">${t(badgeKey)}</span>
              <label class="switch">
                <input type="checkbox" data-toggle-idx="${a._idx}" ${a.enabled ? "checked" : ""} />
                <span class="switch-slider"></span>
              </label>
              <button class="btn btn-danger-ghost btn-xs" data-del-idx="${a._idx}" type="button">${t("remove")}</button>
            </div>
          </div>`;
      })
      .join("");

    fixIconOverlays(listEl);

    listEl.querySelectorAll("[data-toggle-idx]").forEach((el) => {
      el.addEventListener("change", async (e) => {
        const idx = Number(e.target.getAttribute("data-toggle-idx"));
        state.config.apps[idx].enabled = e.target.checked;
        await saveConfig(false);
        renderApps();
      });
    });

    listEl.querySelectorAll("[data-del-idx]").forEach((el) => {
      el.addEventListener("click", async (e) => {
        const idx = Number(e.target.getAttribute("data-del-idx"));
        state.config.apps.splice(idx, 1);
        await saveConfig(false);
        renderApps();
        renderInstalled();
      });
    });
  }

  function updateAppTrafficInPlace() {
    const perApp = (state.status && state.status.stats && state.status.stats.per_app) || {};
    document.querySelectorAll("[data-traffic-key]").forEach((el) => {
      const key = el.getAttribute("data-traffic-key");
      const rec = perApp[key] || { up: 0, down: 0 };
      el.textContent = `↑${formatBytes(rec.up)} ↓${formatBytes(rec.down)}`;
    });
  }

  function renderInstalled() {
    const wrap = document.getElementById("installedChips");
    const existing = new Set((state.config?.apps || []).map((a) => normPath(a.path)));
    if (!state.installed.length) {
      wrap.innerHTML = `<span class="muted small">-</span>`;
      return;
    }
    wrap.innerHTML = state.installed
      .map((a, i) => {
        const has = existing.has(normPath(a.path));
        return `<button class="chip" type="button" data-inst-idx="${i}" ${has ? "disabled style='opacity:0.48'" : ""}>
          <span>${has ? "✓" : "+"}</span>
          <span>${escapeHtml(a.name)}</span>
        </button>`;
      })
      .join("");

    wrap.querySelectorAll("[data-inst-idx]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const item = state.installed[Number(btn.getAttribute("data-inst-idx"))];
        await addAppRule(item.name, item.path);
      });
    });
  }

  function renderRunningModalList() {
    const listEl = document.getElementById("runningList");
    const q = document.getElementById("runningSearch").value.trim().toLowerCase();
    const existing = new Set((state.config?.apps || []).map((a) => normPath(a.path)));

    const items = state.running.filter(
      (a) => !q || a.name.toLowerCase().includes(q) || a.path.toLowerCase().includes(q)
    );
    listEl.innerHTML = items
      .map((a) => {
        const has = existing.has(normPath(a.path));
        return `
          <div class="app-row">
            <div class="app-meta">
              ${appIconHtml(a.name, a.path)}
              <div class="app-text">
                <div class="app-name">${escapeHtml(a.name)}</div>
                <div class="app-path">${escapeHtml(a.path)}</div>
              </div>
            </div>
            <button class="btn ${has ? "btn-ghost" : "btn-primary"} btn-sm" data-run-path="${encodeURIComponent(a.path)}" data-run-name="${encodeURIComponent(a.name)}" ${has ? "disabled" : ""} type="button">
              ${has ? t("added") : t("add")}
            </button>
          </div>`;
      })
      .join("");

    fixIconOverlays(listEl);

    listEl.querySelectorAll("[data-run-path]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const p = decodeURIComponent(btn.getAttribute("data-run-path"));
        const n = decodeURIComponent(btn.getAttribute("data-run-name"));
        await addAppRule(n, p);
        renderRunningModalList();
      });
    });
  }

  function renderBackendSettings() {
    if (!state.config) return;
    const isProxy = state.config.backend_type === "proxy";
    document.getElementById("backendProxy").classList.toggle("active", isProxy);
    document.getElementById("backendAdapter").classList.toggle("active", !isProxy);
    document.getElementById("panelProxy").classList.toggle("hidden", !isProxy);
    document.getElementById("panelAdapter").classList.toggle("hidden", isProxy);

    document.getElementById("proxyProtocol").value = state.config.proxy_protocol || "socks5";
    document.getElementById("proxyHost").value = state.config.proxy_host || "127.0.0.1";
    document.getElementById("proxyPort").value = state.config.proxy_port || 10808;
    document.getElementById("proxyUsername").value = state.config.proxy_username || "";
    document.getElementById("proxyPassword").value = state.config.proxy_password || "";
    document.getElementById("blockQuic").checked = state.config.block_quic_for_proxied !== false;

    document.getElementById("disableSysProxyOnStart").checked = state.config.disable_system_proxy_on_start !== false;
    document.getElementById("matchByFilename").checked = state.config.match_by_filename !== false;
    document.getElementById("matchFolderChildren").checked = state.config.match_folder_children !== false;
    document.getElementById("enableDnsBypass").checked = state.config.enable_dns_bypass !== false;
    document.getElementById("directDns").value = state.config.direct_dns || "8.8.8.8";
    document.getElementById("autoStartEngine").checked = !!state.config.auto_start_engine;
    document.getElementById("minimizeToTray").checked = state.config.minimize_to_tray !== false;
  }

  function renderAdapters() {
    const vpnSel = document.getElementById("vpnAdapterSelect");
    const dirSel = document.getElementById("directAdapterSelect");
    const tbody = document.getElementById("adaptersTbody");

    const curVpn = state.config?.vpn_adapter_id || "";
    const curDir = state.config?.direct_adapter_id || "";

    vpnSel.innerHTML =
      `<option value="">${t("autoDetectOption")}</option>` +
      state.adapters
        .map(
          (a) =>
            `<option value="${escapeHtml(a.id)}" ${a.id === curVpn || a.name === curVpn ? "selected" : ""}>${escapeHtml(a.name)} (${a.ipv4 || "-"})${a.is_vpn ? " [VPN]" : ""}</option>`
        )
        .join("");

    dirSel.innerHTML =
      `<option value="">${t("autoDetectOption")}</option>` +
      state.adapters
        .map(
          (a) =>
            `<option value="${escapeHtml(a.id)}" ${a.id === curDir || a.name === curDir ? "selected" : ""}>${escapeHtml(a.name)} (${a.ipv4 || "-"})</option>`
        )
        .join("");

    tbody.innerHTML = state.adapters
      .map(
        (a) => `
        <tr>
          <td><strong>${escapeHtml(a.name)}</strong> ${a.is_default_route ? `<span class="pill pill-info">${t("defaultTag")}</span>` : ""}</td>
          <td><span class="pill ${a.is_vpn ? "pill-ok" : "pill-info"}">${a.is_vpn ? t("typeVpn") : t("typePhysical")}</span></td>
          <td class="mono">${escapeHtml(a.ipv4 || "-")}</td>
          <td class="mono">${escapeHtml(a.gateway || "-")}</td>
          <td><span class="pill ${a.is_up ? "pill-ok" : "pill-danger"}">${a.is_up ? t("statusUp") : t("statusDown")}</span></td>
        </tr>`
      )
      .join("");
  }

  function renderSpeedChart(history) {
    if (!Array.isArray(history) || history.length < 2) return;
    const W = 600;
    const H = 130;
    const padTop = 10;
    const padBot = 6;
    const usableH = H - padTop - padBot;

    let maxVal = 10240; // minimum 10 KB/s scale
    for (const pt of history) {
      if (pt.up_bps > maxVal) maxVal = pt.up_bps;
      if (pt.down_bps > maxVal) maxVal = pt.down_bps;
    }
    maxVal *= 1.15;
    document.getElementById("chartMaxLabel").textContent = `${formatBytes(maxVal)}/s`;

    const buildPaths = (key) => {
      const step = W / (history.length - 1);
      const pts = history.map((pt, i) => {
        const x = +(i * step).toFixed(1);
        const y = +(H - padBot - (Math.min(pt[key] || 0, maxVal) / maxVal) * usableH).toFixed(1);
        return [x, y];
      });
      const line = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0]},${p[1]}`).join(" ");
      const area = `${line} L${W},${H} L0,${H} Z`;
      return { line, area };
    };

    const up = buildPaths("up_bps");
    const dn = buildPaths("down_bps");
    document.getElementById("lineUp").setAttribute("d", up.line);
    document.getElementById("areaUp").setAttribute("d", up.area);
    document.getElementById("lineDown").setAttribute("d", dn.line);
    document.getElementById("areaDown").setAttribute("d", dn.area);
  }

  function renderStatus(st) {
    state.status = st;
    document.body.classList.toggle("engine-active", !!st.running);

    const pillAdmin = document.getElementById("pillAdmin");
    const pillDriver = document.getElementById("pillDriver");
    const adminBanner = document.getElementById("adminBanner");
    const driverBanner = document.getElementById("driverBanner");

    pillAdmin.textContent = t(st.is_admin ? "adminOk" : "adminOff");
    pillAdmin.className = `pill ${st.is_admin ? "pill-ok" : "pill-warn"}`;
    adminBanner.classList.toggle("hidden", !!st.is_admin);

    pillDriver.textContent = t(st.windivert_ready ? "driverOk" : "driverMissing");
    pillDriver.className = `pill ${st.windivert_ready ? "pill-ok" : "pill-warn"}`;
    driverBanner.classList.toggle("hidden", !!st.windivert_ready);

    const sysBanner = document.getElementById("sysProxyBanner");
    if (st.system_proxy_enabled) {
      document.getElementById("sysProxyBannerDesc").textContent = t("sysProxyBannerDesc", {
        server: st.system_proxy_server || "127.0.0.1",
      });
      sysBanner.classList.remove("hidden");
    } else {
      sysBanner.classList.add("hidden");
    }

    const tunBanner = document.getElementById("tunActiveBanner");
    if (st.backend_type === "proxy" && st.default_is_vpn) {
      tunBanner.classList.remove("hidden");
    } else {
      tunBanner.classList.add("hidden");
    }

    const btnPower = document.getElementById("btnPower");
    btnPower.classList.toggle("on", !!st.running);
    btnPower.classList.toggle("off", !st.running);
    document.getElementById("powerLabel").textContent = t(st.running ? "engineOn" : "engineOff");

    document.getElementById("statStatusVal").textContent = t(st.running ? "engineOn" : "engineOff");
    const stats = st.stats || {};
    document.getElementById("statActiveConns").textContent = String(stats.active_connections || 0);
    document.getElementById("statUpload").textContent = formatBytes(stats.total_up || 0);
    document.getElementById("statDownload").textContent = formatBytes(stats.total_down || 0);
    document.getElementById("statUpRate").textContent = `${formatBytes(stats.up_bps || 0)}/s`;
    document.getElementById("statDownRate").textContent = `${formatBytes(stats.down_bps || 0)}/s`;

    renderSpeedChart(stats.speed_history || []);
  }

  function renderLogs() {
    const tbody = document.getElementById("logsTbody");
    if (!state.logs.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="muted" style="text-align:center;padding:20px">${t("noLogsYet")}</td></tr>`;
      return;
    }
    tbody.innerHTML = state.logs
      .map((l) => {
        const cls =
          l.route.includes("LEAK")
            ? "pill-danger"
            : l.route.includes("QUIC") || l.route.includes("FAKE_IP") || l.route.includes("IPV6") || l.route.includes("BLOCK")
            ? "pill-warn"
            : l.route.includes("VPN") || l.route.includes("PROXY")
            ? "pill-ok"
            : l.route.includes("DIRECT") || l.route.includes("DNS") || l.route.includes("SYS_PROXY")
            ? "pill-info"
            : "pill-danger";
        const okCls = l.status.startsWith("err") ? "pill-danger" : l.status === "tun-only" ? "pill-warn" : "pill-ok";
        return `
          <tr>
            <td class="mono">${escapeHtml(l.ts)}</td>
            <td>${escapeHtml(l.app)}</td>
            <td class="mono">${escapeHtml(l.dst)}</td>
            <td><span class="pill ${cls}">${escapeHtml(l.route)}</span></td>
            <td><span class="pill ${okCls}">${escapeHtml(l.status)}</span></td>
          </tr>`;
      })
      .join("");
  }

  async function addAppRule(name, path, silent = false) {
    const norm = normPath(path);
    if (state.config.apps.some((a) => normPath(a.path) === norm)) return false;
    state.config.apps.push({ name, path, enabled: true });
    if (!silent) {
      await saveConfig(false);
      renderApps();
      renderInstalled();
    }
    return true;
  }

  async function applyPreset(presetKey) {
    const targets = new Set(PRESET_DEFS[presetKey] || []);
    if (!state.installed.length) await loadInstalled();
    let added = 0;
    for (const app of state.installed) {
      const exe = (app.exe_name || app.path.split(/[\\/]/).pop() || "").toLowerCase();
      if (targets.has(exe)) {
        if (await addAppRule(app.name, app.path, true)) added++;
      }
    }
    if (added > 0) {
      await saveConfig(false);
      renderApps();
      renderInstalled();
      showToast(t("presetAdded", { n: added }), "ok");
    } else {
      showToast(t("presetNoneNew"), "warn");
    }
  }

  async function saveConfig(showToastFlag = true) {
    state.config = await api("/api/config", {
      method: "PUT",
      body: JSON.stringify(state.config),
    });
    if (showToastFlag) {
      const fb = document.getElementById("saveFeedback");
      fb.textContent = t("savedOk");
      showToast(t("savedOk"), "ok");
      setTimeout(() => { fb.textContent = ""; }, 2500);
    }
  }

  async function loadAdapters() {
    const data = await api("/api/network/adapters");
    state.adapters = data.adapters || [];
    renderAdapters();
  }

  async function loadInstalled() {
    const data = await api("/api/apps/installed");
    state.installed = data.apps || [];
    renderInstalled();
  }

  async function loadRunning() {
    const data = await api("/api/apps/running");
    state.running = data.apps || [];
    renderRunningModalList();
  }

  function connectWs() {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws`);
    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === "telemetry") {
          renderStatus(msg.status);
          state.logs = msg.logs || [];
          renderLogs();
          updateAppTrafficInPlace();
        }
      } catch (_) {}
    };
    ws.onclose = () => setTimeout(connectWs, 2500);
    state.ws = ws;
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function wireEvents() {
    // Tabs
    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
      });
    });

    // Presets
    document.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => applyPreset(btn.dataset.preset));
    });

    // Language toggle
    document.getElementById("btnLang").addEventListener("click", async () => {
      state.lang = state.lang === "fa" ? "en" : "fa";
      state.config.language = state.lang;
      applyLanguage();
      await saveConfig(false);
    });

    // Power toggle
    document.getElementById("btnPower").addEventListener("click", async () => {
      showError("");
      try {
        const isRunning = state.status && state.status.running;
        const res = await api(isRunning ? "/api/engine/stop" : "/api/engine/start", {
          method: "POST",
        });
        if (!res.ok) {
          showError(res.message || "Failed");
          showToast(res.message || "Failed", "err");
        } else {
          showToast(t(isRunning ? "engineStoppedToast" : "engineStartedToast"), "ok");
        }
        const st = await api("/api/status");
        renderStatus(st);
      } catch (err) {
        showError(err.message);
      }
    });

    // Restart as Admin
    document.getElementById("btnRestartAdmin").addEventListener("click", async () => {
      try {
        const res = await api("/api/engine/restart-admin", { method: "POST" });
        if (!res.ok) showError(res.message);
      } catch (err) {
        showError(err.message);
      }
    });

    // Install WinDivert
    document.getElementById("btnInstallDriver").addEventListener("click", async (e) => {
      const btn = e.target;
      btn.disabled = true;
      btn.textContent = t("installingDriver");
      showError("");
      try {
        const res = await api("/api/windivert/install", { method: "POST" });
        if (!res.ok) showError(res.message);
        else showToast("WinDivert installed!", "ok");
        const st = await api("/api/status");
        renderStatus(st);
      } catch (err) {
        showError(err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = t("installDriver");
      }
    });

    document.getElementById("btnDisableSysProxy").addEventListener("click", async () => {
      try {
        const res = await api("/api/network/disable-system-proxy", { method: "POST" });
        if (res.ok) {
          showToast(t("sysProxyDisabledToast"), "ok");
          const st = await api("/api/status");
          renderStatus(st);
        }
      } catch (err) {
        showError(err.message);
      }
    });

    document.getElementById("btnCloseError").addEventListener("click", () => showError(""));

    // Mode switch
    document.getElementById("modeInclude").addEventListener("click", async () => {
      state.config.mode = "include";
      renderModeHint();
      renderApps();
      await saveConfig(false);
    });
    document.getElementById("modeExclude").addEventListener("click", async () => {
      state.config.mode = "exclude";
      renderModeHint();
      renderApps();
      await saveConfig(false);
    });

    document.getElementById("appSearch").addEventListener("input", renderApps);

    // Running apps modal
    document.getElementById("btnAddRunning").addEventListener("click", async () => {
      document.getElementById("runningModal").classList.remove("hidden");
      await loadRunning();
    });
    document.getElementById("btnCloseModal").addEventListener("click", () => {
      document.getElementById("runningModal").classList.add("hidden");
    });
    document.querySelector(".modal-backdrop").addEventListener("click", () => {
      document.getElementById("runningModal").classList.add("hidden");
    });
    document.getElementById("btnRefreshRunning").addEventListener("click", loadRunning);
    document.getElementById("runningSearch").addEventListener("input", renderRunningModalList);

    // Browse exe
    document.getElementById("btnBrowseExe").addEventListener("click", async () => {
      const res = await api("/api/apps/browse", { method: "POST" });
      if (res.ok && res.path) {
        await addAppRule(res.name, res.path);
      }
    });

    document.getElementById("btnRefreshInstalled").addEventListener("click", loadInstalled);

    // Backend switch
    document.getElementById("backendProxy").addEventListener("click", () => {
      state.config.backend_type = "proxy";
      renderBackendSettings();
    });
    document.getElementById("backendAdapter").addEventListener("click", () => {
      state.config.backend_type = "vpn_adapter";
      renderBackendSettings();
      loadAdapters();
    });

    // Proxy detect & test
    document.getElementById("btnDetectProxies").addEventListener("click", async () => {
      const wrap = document.getElementById("detectedProxies");
      const data = await api("/api/network/proxies");
      const list = data.proxies || [];
      if (!list.length) {
        wrap.innerHTML = `<span class="muted small">${t("noProxyDetected")}</span>`;
        return;
      }
      wrap.innerHTML = list
        .map(
          (p, i) =>
            `<button class="chip" type="button" data-proxy-i="${i}">${escapeHtml(p.label)} :${p.port}</button>`
        )
        .join("");
      wrap.querySelectorAll("[data-proxy-i]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const p = list[Number(btn.getAttribute("data-proxy-i"))];
          document.getElementById("proxyProtocol").value = p.protocol;
          document.getElementById("proxyHost").value = p.host;
          document.getElementById("proxyPort").value = p.port;
        });
      });
    });

    document.getElementById("btnTestProxy").addEventListener("click", async (e) => {
      const btn = e.target;
      const box = document.getElementById("proxyTestResult");
      btn.disabled = true;
      btn.textContent = t("testing");
      box.className = "test-result hidden";
      try {
        const res = await api("/api/network/test-proxy", {
          method: "POST",
          body: JSON.stringify({
            protocol: document.getElementById("proxyProtocol").value,
            host: document.getElementById("proxyHost").value.trim(),
            port: Number(document.getElementById("proxyPort").value),
            username: document.getElementById("proxyUsername").value,
            password: document.getElementById("proxyPassword").value,
          }),
        });
        box.textContent = res.message;
        box.className = `test-result ${res.ok ? "test-ok" : "test-err"}`;
      } catch (err) {
        box.textContent = err.message;
        box.className = "test-result test-err";
      } finally {
        btn.disabled = false;
        btn.textContent = t("testProxy");
      }
    });

    // IP & Split Verification
    document.getElementById("btnCheckIp").addEventListener("click", async () => {
      const btn = document.getElementById("btnCheckIp");
      const spin = document.getElementById("ipCheckSpinner");
      const lbl = document.getElementById("ipCheckLabel");
      btn.disabled = true;
      spin.classList.remove("hidden");
      lbl.textContent = t("checkingIp");
      try {
        const res = await api("/api/network/check-ip", { method: "POST" });
        document.getElementById("ipDirectVal").textContent = res.direct_ip || "-";
        document.getElementById("ipVpnVal").textContent = res.vpn_ip || "-";
        const note = document.getElementById("ipDiagNote");
        if (res.fake_ip_detected || res.direct_dns_blocked) {
          note.textContent = t("fakeIpWarn");
          note.classList.remove("hidden");
        } else {
          note.classList.add("hidden");
        }
      } catch (err) {
        showToast(err.message, "err");
      } finally {
        btn.disabled = false;
        spin.classList.add("hidden");
        lbl.textContent = t("checkIpBtn");
      }
    });

    document.getElementById("btnRefreshAdapters").addEventListener("click", loadAdapters);

    // Save config
    document.getElementById("btnSaveConfig").addEventListener("click", async () => {
      state.config.proxy_protocol = document.getElementById("proxyProtocol").value;
      state.config.proxy_host = document.getElementById("proxyHost").value.trim() || "127.0.0.1";
      state.config.proxy_port = Number(document.getElementById("proxyPort").value) || 10808;
      state.config.proxy_username = document.getElementById("proxyUsername").value;
      state.config.proxy_password = document.getElementById("proxyPassword").value;
      state.config.block_quic_for_proxied = document.getElementById("blockQuic").checked;
      state.config.vpn_adapter_id = document.getElementById("vpnAdapterSelect").value || null;
      state.config.direct_adapter_id = document.getElementById("directAdapterSelect").value || null;
      state.config.disable_system_proxy_on_start = document.getElementById("disableSysProxyOnStart").checked;
      state.config.match_by_filename = document.getElementById("matchByFilename").checked;
      state.config.match_folder_children = document.getElementById("matchFolderChildren").checked;
      state.config.enable_dns_bypass = document.getElementById("enableDnsBypass").checked;
      state.config.direct_dns = document.getElementById("directDns").value.trim() || "8.8.8.8";
      state.config.auto_start_engine = document.getElementById("autoStartEngine").checked;
      state.config.minimize_to_tray = document.getElementById("minimizeToTray").checked;
      await saveConfig(true);
    });

    // Clear logs
    document.getElementById("btnClearLogs").addEventListener("click", async () => {
      await api("/api/logs", { method: "DELETE" });
      state.logs = [];
      renderLogs();
    });
  }

  async function init() {
    wireEvents();
    try {
      const [cfg, st] = await Promise.all([api("/api/config"), api("/api/status")]);
      state.config = cfg;
      state.lang = cfg.language || "fa";
      renderStatus(st);
      renderBackendSettings();
      applyLanguage();
      await Promise.all([loadAdapters(), loadInstalled()]);
      connectWs();
    } catch (err) {
      showError(`Init failed: ${err.message}`);
    }
  }

  init();
})();
