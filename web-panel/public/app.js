"use strict";

const panel = (() => {
  const state = { csrf: "", user: "", listenAddress: "", view: "users", users: [], summary: null, sessions: [], resources: null, history: null, historyOffset: 0, historyRequest: 0, action: null };
  const userStatuses = { active: "Activo", banned: "Baneado", revoked: "Revocado" };
  const sessionStatuses = { active: "Activa", disconnected: "Desconectada" };
  const historyStatuses = { login: "Entrada", logout: "Salida (cierre)", disconnect: "Desconexión", reconnect: "Reconexión" };
  const serviceStatuses = { Running: "En ejecución", Stopped: "Detenido", Paused: "Pausado", StartPending: "Iniciando", StopPending: "Deteniéndose", ContinuePending: "Reanudando", PausePending: "Pausando", NotInstalled: "No instalado" };
  const $ = (id) => document.getElementById(id);
  const visible = (id, value) => { $(id).hidden = !value; };
  const value = (item, fallback = "—") => item === null || item === undefined || item === "" ? fallback : item;
  const list = (items) => Array.isArray(items) ? items : [];
  const date = (text) => {
    if (!text) return "Sin registro";
    if (!/^\d{4}-\d{2}-\d{2}T/.test(String(text))) return String(text);
    const parsed = new Date(text);
    return Number.isNaN(parsed.getTime()) ? String(text) : parsed.toLocaleString("es", { dateStyle: "short", timeStyle: "short" });
  };
  const number = (item) => typeof item === "number" && Number.isFinite(item) ? item : "—";
  const percent = (item) => typeof item === "number" && Number.isFinite(item) ? `${item}%` : "—";

  function text(tag, content, className) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.textContent = content;
    return node;
  }

  function badge(label, status) {
    const known = ["active", "banned", "revoked", "disconnected", "running", "stopped", "notinstalled"];
    const normalized = String(status || "").toLowerCase();
    return text("span", label, `badge${known.includes(normalized) ? ` ${normalized}` : ""}`);
  }

  function cell(row, content) {
    const node = document.createElement("td");
    if (content instanceof Node) node.append(content); else node.textContent = content;
    row.append(node);
    return node;
  }

  function button(label, action, extra = "") {
    const node = text("button", label, `button quiet ${extra}`.trim());
    node.type = "button";
    node.addEventListener("click", action);
    return node;
  }

  async function request(path, { method = "GET", body, csrf = state.csrf } = {}) {
    const headers = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (method !== "GET" && csrf) headers["X-CSRF-Token"] = csrf;
    let response;
    try {
      response = await fetch(path, { method, headers, credentials: "same-origin", ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
    } catch {
      throw new Error("No se pudo conectar con el panel. Comprueba tu conexión e inténtalo de nuevo.");
    }
    if (response.status === 204) return {};
    const contentType = response.headers.get("content-type") || "";
    let data = {};
    if (contentType.includes("application/json")) {
      try { data = await response.json(); } catch { throw new Error("El servidor devolvió una respuesta inválida."); }
    } else if (!response.ok) {
      throw new Error(`El servidor devolvió un error (${response.status}).`);
    } else {
      throw new Error("El servidor no devolvió datos JSON.");
    }
    if (!response.ok) {
      const error = new Error(data.error || data.message || `El servidor devolvió un error (${response.status}).`);
      error.status = response.status;
      throw error;
    }
    return data;
  }

  function feedback(id, message) {
    const node = $(id);
    node.textContent = message || "";
    node.hidden = !message;
  }

  function notify(message, error = false) {
    const node = $("notification");
    node.textContent = message;
    node.classList.toggle("error", error);
    node.hidden = !message;
  }

  function renderUsers() {
    const rows = $("users-table");
    rows.replaceChildren();
    const query = $("user-search").value.trim().toLowerCase();
    const filter = $("user-filter").value;
    const filtered = state.users.filter((user) => (filter === "all" || user.status === filter) &&
      (!query || [user.userName, user.fullName].some((entry) => String(entry || "").toLowerCase().includes(query))));
    for (const user of filtered) {
      const row = document.createElement("tr");
      const identity = document.createElement("div");
      identity.append(text("strong", value(user.userName)), text("small", value(user.fullName, "")));
      if (user.directory) identity.append(text("small", "Active Directory"));
      cell(row, identity);
      const status = cell(row, badge(userStatuses[user.status] || value(user.status), user.status));
      if (user.online) status.append(text("small", "En línea"));
      if (user.banExpiresAt) status.append(text("small", `Hasta ${date(user.banExpiresAt)}`));
      if (user.banReason) status.append(text("small", user.banReason));
      cell(row, date(user.lastLogon));
      const actions = cell(row, "");
      const controls = text("div", "", "actions");
      controls.append(button("Ver historial", () => openUserHistory(user.userName)));
      if (user.status === "revoked") controls.append(button("Reasignar RDP", () => openAction("reassign", user)));
      if (user.status === "banned") controls.append(button("Desbanear", () => openAction("unban", user)));
      if (user.status !== "banned") controls.append(button("Banear", () => openAction("ban", user), "danger"));
      if (user.hasRdpAccess) controls.append(button("Dar de baja", () => openAction("revoke", user), "danger"));
      actions.append(controls);
      rows.append(row);
    }
    visible("users-empty", !filtered.length);
    visible("users-table-wrap", !!filtered.length);
    if (state.summary) {
      $("seats-used").textContent = number(state.summary.seatsUsed);
      $("seats-free").textContent = number(state.summary.seatsFree);
      $("banned-count").textContent = number(state.summary.bannedCount);
      $("revoked-count").textContent = number(state.summary.revokedCount);
      $("seats-limit").textContent = `Límite: ${number(state.summary.seatLimit)}`;
    }
  }

  function renderSessions() {
    const rows = $("sessions-table");
    rows.replaceChildren();
    for (const session of state.sessions) {
      const row = document.createElement("tr");
      const identity = document.createElement("div");
      identity.append(text("strong", value(session.userName)), text("small", `#${value(session.sessionId)}${session.sessionName ? ` · ${session.sessionName}` : ""}`));
      cell(row, identity);
      cell(row, badge(sessionStatuses[session.state] || value(session.rawState, value(session.state)), session.state));
      cell(row, date(session.logonTime));
      cell(row, value(session.idleTime));
      const controls = text("div", "", "actions");
      controls.append(button("Ver historial", () => openUserHistory(session.userName)));
      controls.append(button("Cerrar sesión", () => openAction("logoff", session), "danger"));
      cell(row, controls);
      rows.append(row);
    }
    visible("sessions-empty", !state.sessions.length);
    visible("sessions-table-wrap", !!state.sessions.length);
  }

  function openUserHistory(userName) {
    $("history-search").value = userName || "";
    $("history-filter").value = "";
    $("history-partial").checked = false;
    state.historyOffset = 0;
    changeView("history");
  }

  function renderHistory() {
    const rows = $("history-table");
    rows.replaceChildren();
    const entries = list(state.history?.entries);
    for (const entry of entries) {
      const row = document.createElement("tr");
      cell(row, value(entry.userName));
      cell(row, badge(historyStatuses[entry.action] || value(entry.action), entry.action === "login" || entry.action === "reconnect" ? "active" : entry.action === "logout" ? "stopped" : "disconnected"));
      cell(row, date(entry.timestamp));
      cell(row, value(entry.address, "No disponible"));
      cell(row, number(entry.sessionId));
      rows.append(row);
    }
    visible("history-empty", !entries.length);
    visible("history-table-wrap", !!entries.length);
    const total = state.history?.total || 0;
    visible("history-pagination", total > 0);
    $("history-count").textContent = total ? `${state.historyOffset + 1}–${state.historyOffset + entries.length} de ${total} eventos` : "";
    $("history-previous").disabled = state.historyOffset === 0;
    $("history-next").disabled = state.historyOffset + entries.length >= total;
  }

  function historyQuery(user, action, offset, partial) {
    const params = new URLSearchParams();
    if (user.trim()) {
      params.set("user", user.trim());
      if (!partial) params.set("exact", "true");
    }
    if (action) params.set("action", action);
    if (offset) params.set("offset", String(offset));
    const query = params.toString();
    return `/api/history${query ? `?${query}` : ""}`;
  }

  function historyPath() {
    return historyQuery($("history-search").value, $("history-filter").value, state.historyOffset, $("history-partial").checked);
  }

  function resourceItem(parent, title, detail, status) {
    const item = text("div", "", "resource-item");
    const heading = text("div", "");
    heading.append(text("strong", title));
    if (status) heading.append(status);
    item.append(heading);
    if (detail) item.append(text("small", detail));
    parent.append(item);
    return item;
  }

  function meter(id, amount) {
    $(id).style.width = typeof amount === "number" && Number.isFinite(amount) ? `${Math.max(0, Math.min(100, amount))}%` : "0%";
  }

  function renderResources() {
    if (!state.resources) return;
    const data = state.resources;
    $("cpu-value").textContent = percent(data.cpu?.percent);
    $("cpu-detail").textContent = `${number(data.cpu?.physicalCores)} físicos / ${number(data.cpu?.logicalCores)} lógicos`;
    meter("cpu-meter", data.cpu?.percent);
    $("memory-value").textContent = percent(data.memory?.usedPct);
    $("memory-detail").textContent = `${number(data.memory?.usedGB)} GB usados / ${number(data.memory?.totalGB)} GB`;
    meter("memory-meter", data.memory?.usedPct);
    $("active-sessions").textContent = number(data.sessions?.active);
    $("disconnected-sessions").textContent = number(data.sessions?.disconnected);
    $("host").textContent = value(data.host);
    $("uptime").textContent = value(data.uptime);
    $("updated").textContent = date(data.timestamp);
    const disks = $("disks");
    disks.replaceChildren();
    if (!list(data.disks).length) disks.append(text("p", "No hay discos disponibles.", "muted"));
    for (const disk of list(data.disks)) {
      const item = resourceItem(disks, `${value(disk.drive)}${disk.label ? ` · ${disk.label}` : ""}`, `${number(disk.usedGB)} GB usados / ${number(disk.totalGB)} GB · ${number(disk.freeGB)} GB libres`, text("span", percent(disk.usedPct)));
      const bar = text("div", "", "meter");
      const fill = document.createElement("span");
      if (typeof disk.usedPct === "number" && Number.isFinite(disk.usedPct)) fill.style.width = `${Math.max(0, Math.min(100, disk.usedPct))}%`;
      bar.append(fill);
      item.append(bar);
    }
    const services = $("services");
    services.replaceChildren();
    if (!list(data.services).length) services.append(text("p", "No hay servicios disponibles.", "muted"));
    for (const service of list(data.services)) {
      resourceItem(services, value(service.name), "", badge(serviceStatuses[service.status] || value(service.status), service.status));
    }
    const processes = $("processes");
    processes.replaceChildren();
    for (const process of list(data.topProcesses)) {
      const row = document.createElement("tr");
      cell(row, value(process.name));
      cell(row, number(process.pid));
      cell(row, `${number(process.ramMB)} MB`);
      cell(row, `${number(process.cpuSec)} s`);
      processes.append(row);
    }
    visible("processes-empty", !list(data.topProcesses).length);
    visible("processes-wrap", !!list(data.topProcesses).length);
  }

  async function refresh(view = state.view) {
    const config = {
      users: { path: "/api/users", render: renderUsers },
      sessions: { path: "/api/sessions", render: renderSessions },
      history: { path: historyPath(), render: renderHistory },
      resources: { path: "/api/resources", render: renderResources }
    }[view];
    if (!config) return;
    feedback(`${view}-error`, "");
    visible(`${view}-loading`, true);
    if (view === "users") visible("users-table-wrap", false);
    if (view === "sessions") visible("sessions-table-wrap", false);
    if (view === "history") { visible("history-table-wrap", false); visible("history-pagination", false); }
    if (view === "resources") visible("resources-content", false);
    if (view !== "resources") visible(`${view}-empty`, false);
    const requestId = view === "history" ? ++state.historyRequest : 0;
    try {
      const data = await request(config.path);
      if (view === "history" && requestId !== state.historyRequest) return;
      if (view === "users") { state.users = list(data.users); state.summary = data.summary; }
      if (view === "sessions") state.sessions = list(data.sessions);
      if (view === "history") state.history = data;
      if (view === "resources") { state.resources = data; visible("resources-content", true); }
      config.render();
    } catch (error) {
      if (view === "history" && requestId !== state.historyRequest) return;
      if (error.status === 401) { showLogin("Tu sesión expiró. Inicia sesión de nuevo."); return; }
      feedback(`${view}-error`, error.message);
    } finally {
      if (view !== "history" || requestId === state.historyRequest) visible(`${view}-loading`, false);
    }
  }

  function changeView(view) {
    if (!["users", "sessions", "resources", "history"].includes(view)) return;
    state.view = view;
    for (const name of ["users", "sessions", "resources", "history"]) visible(`${name}-view`, name === view);
    for (const button of document.querySelectorAll("[data-view]")) {
      const active = button.dataset.view === view;
      button.classList.toggle("selected", active);
      if (active) button.setAttribute("aria-current", "page"); else button.removeAttribute("aria-current");
    }
    $("breadcrumb").textContent = { users: "Usuarios", sessions: "Sesiones", resources: "Monitoreo", history: "Historial RDP" }[view];
    refresh(view);
  }

  function showLogin(message = "") {
    state.csrf = "";
    state.user = "";
    visible("app-view", false);
    visible("login-view", true);
    if ($("action-dialog").open) $("action-dialog").close();
    feedback("login-error", message);
    $("password").value = "";
    $("username").focus();
  }

  function showApp(data) {
    state.csrf = data.csrfToken || "";
    state.user = data.user || "";
    state.listenAddress = data.listenAddress || state.listenAddress;
    $("operator-name").textContent = state.user;
    $("connection-address").textContent = state.listenAddress || "Cloudflare WARP";
    visible("login-view", false);
    visible("app-view", true);
    feedback("login-error", "");
    $("password").value = "";
    changeView(state.view);
  }

  function openAction(type, target) {
    const details = {
      create: ["Nuevo usuario", "La cuenta recibirá acceso RDP sin permisos de administrador.", "Crear usuario", "primary"],
      reassign: ["Reasignar RDP", `¿Devolver el acceso RDP a ${target?.userName}?`, "Reasignar", "primary"],
      revoke: ["Dar de baja", `Se quitará el acceso RDP de ${target?.userName} y se cerrarán sus sesiones. La cuenta se conservará.`, "Dar de baja", "danger"],
      ban: ["Banear usuario", `Se deshabilitará la cuenta ${target?.userName} y se cerrarán sus sesiones.`, "Banear", "danger"],
      unban: ["Desbanear usuario", `¿Volver a habilitar la cuenta ${target?.userName}?`, "Desbanear", "primary"],
      logoff: ["Cerrar sesión", `¿Cerrar la sesión #${target?.sessionId} de ${target?.userName}? El usuario puede perder trabajo no guardado.`, "Cerrar sesión", "danger"]
    }[type];
    if (!details) return;
    state.action = { type, target };
    $("action-form").reset();
    $("dialog-title").textContent = details[0];
    $("dialog-message").textContent = details[1];
    $("dialog-submit").textContent = details[2];
    $("dialog-submit").className = `button ${details[3]}`;
    feedback("dialog-error", "");
    visible("create-fields", type === "create");
    visible("ban-fields", type === "ban");
    for (const input of $("create-fields").querySelectorAll("input")) input.disabled = type !== "create";
    for (const input of $("ban-fields").querySelectorAll("input")) input.disabled = type !== "ban";
    $("action-dialog").showModal();
    if (type === "create") $("new-username").focus(); else if (type === "ban") $("ban-reason").focus(); else $("dialog-submit").focus();
  }

  async function submitAction(event) {
    event.preventDefault();
    if (!state.action) return;
    const { type, target } = state.action;
    const data = new FormData($("action-form"));
    let body = {};
    if (type === "create") {
      body = Object.fromEntries(["userName", "fullName", "password", "description"].map((key) => [key, String(data.get(key) || "")]));
    } else if (type === "logoff") {
      body = { sessionId: target.sessionId };
    } else {
      body = { userName: target.userName };
      if (type === "ban") {
        body.reason = String(data.get("reason") || "");
        const duration = String(data.get("durationMinutes") || "");
        if (duration) body.durationMinutes = Number(duration);
      }
    }
    const path = type === "logoff" ? "/api/sessions/logoff" : `/api/users/${type}`;
    const submit = $("dialog-submit");
    submit.disabled = true;
    feedback("dialog-error", "");
    try {
      const response = await request(path, { method: "POST", body });
      $("action-dialog").close();
      $("action-form").reset();
      notify(response.message || "Operación completada.");
      await refresh();
      if (type === "logoff") await refresh("users");
    } catch (error) {
      if (error.status === 401) { showLogin("Tu sesión expiró. Inicia sesión de nuevo."); return; }
      feedback("dialog-error", error.message);
    } finally {
      submit.disabled = false;
    }
  }

  function start() {
    $("login-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const submit = event.currentTarget.querySelector("button");
      submit.disabled = true;
      feedback("login-error", "");
      try {
        const result = await request("/api/auth/login", { method: "POST", body: { username: $("username").value, password: $("password").value } });
        showApp(result);
      } catch (error) {
        feedback("login-error", error.message);
      } finally {
        submit.disabled = false;
      }
    });
    $("logout").addEventListener("click", async () => {
      try {
        await request("/api/auth/logout", { method: "POST" });
        showLogin();
      } catch (error) {
        if (error.status === 401) showLogin(); else notify(error.message, true);
      }
    });
    document.querySelectorAll("[data-view]").forEach((node) => node.addEventListener("click", () => changeView(node.dataset.view)));
    document.querySelectorAll("[data-refresh]").forEach((node) => node.addEventListener("click", () => refresh()));
    $("user-search").addEventListener("input", renderUsers);
    $("user-filter").addEventListener("change", renderUsers);
    const filterHistory = () => { state.historyOffset = 0; refresh("history"); };
    $("history-search").addEventListener("input", filterHistory);
    $("history-filter").addEventListener("change", filterHistory);
    $("history-partial").addEventListener("change", filterHistory);
    $("history-previous").addEventListener("click", () => { state.historyOffset = Math.max(0, state.historyOffset - 50); refresh("history"); });
    $("history-next").addEventListener("click", () => { state.historyOffset += 50; refresh("history"); });
    $("create-user").addEventListener("click", () => openAction("create"));
    $("action-form").addEventListener("submit", submitAction);
    document.querySelectorAll("[data-close]").forEach((node) => node.addEventListener("click", () => $("action-dialog").close()));
    $("action-dialog").addEventListener("close", () => { state.action = null; $("action-form").reset(); });
    window.setInterval(() => {
      if (state.csrf && !document.hidden && !$("action-dialog").open) refresh();
    }, 30000);
    request("/api/auth/me").then((data) => {
      state.listenAddress = data.listenAddress || "";
      if (data.authenticated) showApp(data); else showLogin();
    }).catch((error) => showLogin(error.message));
  }

  return { start, request, date, list, number, percent, historyQuery };
})();

if (typeof document !== "undefined") panel.start();
if (typeof module !== "undefined" && module.exports) module.exports = panel;
