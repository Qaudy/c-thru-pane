// C-Thru Pane MV3 Background Service Worker
// Holds outbound authenticated WebSocket to Pi Hub, enforces zero-trust permissions,
// manages per-agent Tab Groups (with Vivaldi fallback), approval queue, Kill Switch,
// MV3 alarm-based reconnect, and non-blocking CDP execution.

import {
  AGENTS,
  EXTENSION_VERSION,
  MUTATING_TOOLS,
  PROTOCOL_VERSION,
} from "../shared/constants.js";
import {
  ExtensionRateLimiter,
  checkUrlAllowed,
  evaluateActionPolicy,
  isBlankOrNewTabUrl,
  scrubUrl,
  validateHubUrl,
} from "../shared/policy.js";
import { CdpEngine } from "./cdp_engine.js";
import { TabGroupManager } from "./tab_groups.js";

const DEFAULT_SETTINGS = {
  hubUrl: "",
  deviceId: "my-browser",
  token: "",
  safetyMode: "work_strict",
  blockedDomains: [],
  autoConnect: false,
};

const PANEL_WIN_SESSION_KEY = "cthru_panel_win_id";

const state = {
  settings: { ...DEFAULT_SETTINGS },
  wsStatus: "disconnected", // disconnected | connecting | connected | error
  wsError: "",
  allowChat: true,
  paused: false,
  approvedDomains: new Set(), // per-agent session allowlist: `${agentId}:${host}`
  pendingApprovals: new Map(), // id -> { record, resolve }
  auditLog: [], // bounded ring buffer (max 200)
};

const tabGroups = new TabGroupManager();
const cdp = new CdpEngine();
const rateLimiter = new ExtensionRateLimiter(30);

let ws = null;
let reconnectAttempt = 0;
let intentionalDisconnect = false;
let lastNormalWindowId = null;

// --- Track last normal browser window (critical for Vivaldi popup fallback!) ---

chrome.windows.onFocusChanged.addListener(async (windowId) => {
  if (windowId === chrome.windows.WINDOW_ID_NONE) return;
  try {
    const win = await chrome.windows.get(windowId);
    if (win && win.type === "normal") {
      lastNormalWindowId = win.id;
    }
  } catch {
    // ignore
  }
});

async function getActiveWebpageTab() {
  if (lastNormalWindowId !== null) {
    try {
      const [t] = await chrome.tabs.query({ active: true, windowId: lastNormalWindowId });
      if (t?.id) return t;
    } catch {
      lastNormalWindowId = null;
    }
  }
  const normalWins = await chrome.windows.getAll({ windowTypes: ["normal"] });
  const focused = normalWins.find((w) => w.focused) || normalWins[0];
  if (focused?.id !== undefined) {
    lastNormalWindowId = focused.id;
    const [t] = await chrome.tabs.query({ active: true, windowId: focused.id });
    if (t?.id) return t;
  }
  const [fallback] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  return fallback || null;
}

// --- Toolbar click: works on BOTH Chrome (native Side Panel) AND Vivaldi (popup fallback) ---

async function openVivaldiPopupFallback() {
  let savedWinId = null;
  try {
    const res = await chrome.storage.session?.get([PANEL_WIN_SESSION_KEY]);
    savedWinId = res?.[PANEL_WIN_SESSION_KEY] ?? null;
  } catch {}
  if (savedWinId !== null) {
    try {
      await chrome.windows.update(savedWinId, { focused: true });
      return;
    } catch {
      savedWinId = null;
    }
  }
  const win = await chrome.windows.create({
    url: chrome.runtime.getURL("sidepanel/sidepanel.html"),
    type: "popup",
    width: 420,
    height: 820,
  });
  if (win?.id !== undefined) {
    chrome.storage.session?.set({ [PANEL_WIN_SESSION_KEY]: win.id }).catch(() => {});
  }
}

chrome.windows.onRemoved.addListener(async (winId) => {
  if (winId === lastNormalWindowId) lastNormalWindowId = null;
  try {
    const res = await chrome.storage.session?.get([PANEL_WIN_SESSION_KEY]);
    if (res?.[PANEL_WIN_SESSION_KEY] === winId) {
      await chrome.storage.session.remove([PANEL_WIN_SESSION_KEY]);
    }
  } catch {}
});

// Do NOT set openPanelOnActionClick: true (which suppresses action.onClicked on Vivaldi).
// Instead invoke sidePanel.open synchronously inside action.onClicked and fall back on error.
chrome.action.onClicked.addListener((tab) => {
  if (tab?.windowId !== undefined) {
    lastNormalWindowId = tab.windowId;
  }
  if (chrome.sidePanel?.open && tab?.windowId !== undefined) {
    chrome.sidePanel.open({ windowId: tab.windowId }).catch(() => {
      openVivaldiPopupFallback();
    });
  } else {
    openVivaldiPopupFallback();
  }
});

// --- Persistent Settings (awaited before every handler to prevent cold-boot token wipe) ---

async function loadSettings() {
  const stored = await chrome.storage.local.get(["cthru_settings", "cthru_paused"]);
  if (stored.cthru_settings) {
    state.settings = { ...DEFAULT_SETTINGS, ...stored.cthru_settings };
  }
  if (typeof stored.cthru_paused === "boolean") {
    state.paused = stored.cthru_paused;
  }
}

const settingsReady = loadSettings();

async function saveSettings(partial) {
  await settingsReady;
  state.settings = { ...state.settings, ...partial };
  await chrome.storage.local.set({ cthru_settings: state.settings });
  await broadcastUiState();
}

function addAudit(entry) {
  const rec = { ts: Date.now(), ...entry };
  state.auditLog.push(rec);
  if (state.auditLog.length > 200) {
    state.auditLog.splice(0, state.auditLog.length - 200);
  }
  broadcastUi({ type: "ui:audit_entry", entry: rec });
}

function updateActionBadge() {
  const pendingCount = state.pendingApprovals.size;
  if (state.paused) {
    chrome.action.setBadgeText({ text: "OFF" }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({ color: "#B91C1C" }).catch(() => {});
  } else if (pendingCount > 0) {
    chrome.action.setBadgeText({ text: String(pendingCount) }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({ color: "#D97706" }).catch(() => {});
  } else if (state.wsStatus === "connected") {
    chrome.action.setBadgeText({ text: "ON" }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({ color: "#047857" }).catch(() => {});
  } else {
    chrome.action.setBadgeText({ text: "" }).catch(() => {});
  }
}

function broadcastUi(msg) {
  chrome.runtime.sendMessage(msg).catch(() => {});
}

async function buildUiStateSnapshot() {
  await settingsReady;
  const attachedTabs = await tabGroups.getAllAttachedSummary(state.settings.blockedDomains);
  return {
    settings: {
      ...state.settings,
      hasToken: Boolean(state.settings.token),
      token: "", // never echo raw token to UI
    },
    wsStatus: state.wsStatus,
    wsError: state.wsError,
    allowChat: state.allowChat,
    paused: state.paused,
    approvedDomains: Array.from(state.approvedDomains),
    attachedTabs,
    pendingApprovals: Array.from(state.pendingApprovals.values()).map((p) => p.record),
    auditLog: state.auditLog.slice(-60),
  };
}

async function broadcastUiState() {
  updateActionBadge();
  const snapshot = await buildUiStateSnapshot();
  broadcastUi({ type: "ui:state", state: snapshot });
}

// --- MV3 Keepalive & Alarm-Based Reconnect (survives 30s SW idle suspension) ---

async function hasOffscreenDocument() {
  if (chrome.runtime?.getContexts) {
    const contexts = await chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"] });
    return contexts.length > 0;
  }
  if (chrome.offscreen?.hasDocument) {
    return chrome.offscreen.hasDocument();
  }
  return false;
}

async function ensureOffscreenKeepalive() {
  try {
    if (chrome.offscreen && !(await hasOffscreenDocument())) {
      await chrome.offscreen.createDocument({
        url: "offscreen/offscreen.html",
        reasons: ["WORKERS"],
        justification: "Keep C-Thru Pane WebSocket alive while connected to Pi hub",
      });
    }
  } catch {
    // Fallback to alarms below if offscreen unavailable
  }
  chrome.alarms.create("cthru_keepalive", { periodInMinutes: 0.5 });
}

async function stopOffscreenKeepalive() {
  chrome.alarms.clear("cthru_keepalive").catch(() => {});
  try {
    if (chrome.offscreen && (await hasOffscreenDocument())) {
      await chrome.offscreen.closeDocument();
    }
  } catch {
    // ignore
  }
}

function scheduleReconnectAlarm() {
  if (intentionalDisconnect) return;
  // Minimum chrome.alarms delay is ~30s in MV3, plus short immediate attempt via 0.1 min
  const delayMin = Math.min(2.0, Math.max(0.1, 0.1 * Math.pow(2, reconnectAttempt)));
  reconnectAttempt = Math.min(reconnectAttempt + 1, 5);
  chrome.alarms.create("cthru_reconnect", { delayInMinutes: delayMin });
}

chrome.alarms.onAlarm.addListener(async (alarm) => {
  await settingsReady;
  if (alarm.name === "cthru_keepalive") {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: "ping", ts: Date.now() }));
    } else if (state.settings.autoConnect && !intentionalDisconnect) {
      connectToHub();
    }
  } else if (alarm.name === "cthru_reconnect") {
    if (!intentionalDisconnect && state.settings.autoConnect) {
      connectToHub();
    }
  }
});

// --- WebSocket Hub Connection ---

function clearAllPendingApprovals(reason) {
  for (const [id, entry] of state.pendingApprovals.entries()) {
    entry.resolve({ approved: false, reason });
    state.pendingApprovals.delete(id);
  }
}

async function pushStateToHub() {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  const attachedTabs = await tabGroups.getAllAttachedSummary(state.settings.blockedDomains);
  ws.send(
    JSON.stringify({
      type: "state_update",
      paused: state.paused,
      safety_mode: state.settings.safetyMode,
      attached_tabs: attachedTabs,
    })
  );
}

async function connectToHub({ reconnect = false } = {}) {
  await settingsReady;
  chrome.alarms.clear("cthru_reconnect").catch(() => {});

  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
    if (!reconnect) return;
    const oldWs = ws;
    ws = null;
    try {
      oldWs.close(1000, "Reconnecting with updated settings");
    } catch {}
  }

  const urlCheck = validateHubUrl(state.settings.hubUrl);
  if (!urlCheck.ok) {
    state.wsStatus = "error";
    state.wsError = urlCheck.error;
    await broadcastUiState();
    return;
  }
  if (!state.settings.deviceId.trim() || !state.settings.token.trim()) {
    state.wsStatus = "error";
    state.wsError = "Device ID and Pairing Token are required.";
    await broadcastUiState();
    return;
  }

  intentionalDisconnect = false;
  state.wsStatus = "connecting";
  state.wsError = "";
  await broadcastUiState();

  let socket;
  try {
    socket = new WebSocket(urlCheck.url);
  } catch (err) {
    state.wsStatus = "error";
    state.wsError = String(err?.message || err);
    await broadcastUiState();
    scheduleReconnectAlarm();
    return;
  }
  ws = socket;
  let authRejected = false;
  let sawTransportError = false;

  socket.addEventListener("open", () => {
    if (ws !== socket) return;
    // Security: send token in FIRST WebSocket auth frame, never in URL query string
    socket.send(
      JSON.stringify({
        type: "auth",
        device_id: state.settings.deviceId.trim(),
        token: state.settings.token.trim(),
        protocol_version: PROTOCOL_VERSION,
        extension_version: EXTENSION_VERSION,
        safety_mode: state.settings.safetyMode,
        paused: state.paused,
      })
    );
  });

  socket.addEventListener("message", async (event) => {
    if (ws !== socket) return;
    let msg;
    try {
      msg = JSON.parse(event.data);
    } catch {
      return;
    }
    if (msg.type === "auth_ok") {
      reconnectAttempt = 0;
      state.wsStatus = "connected";
      state.wsError = "";
      state.allowChat = msg.allow_chat !== false;
      await ensureOffscreenKeepalive();
      await pushStateToHub();
      addAudit({ agent: "system", tool: "connect", status: "ok", detail: `Connected as ${msg.device_id}` });
      await broadcastUiState();
    } else if (msg.type === "auth_error") {
      authRejected = true;
      intentionalDisconnect = true;
      state.wsStatus = "error";
      state.wsError = msg.error || "Authentication rejected";
      addAudit({ agent: "system", tool: "auth", status: "denied", detail: state.wsError });
      await broadcastUiState();
    } else if (msg.type === "rpc_request") {
      handleRpcRequest(msg, socket);
    } else if (msg.type === "chat_event") {
      broadcastUi({ type: "ui:chat_event", event: msg });
    }
  });

  socket.addEventListener("error", () => {
    if (ws !== socket) return;
    sawTransportError = true;
    state.wsError = "WebSocket transport error (check Tailscale / Hub URL).";
    broadcastUiState();
  });

  socket.addEventListener("close", (ev) => {
    if (ws !== socket) return; // stale socket close must not clobber a newer live socket
    ws = null;
    clearAllPendingApprovals("Disconnected from Pi Hub");
    stopOffscreenKeepalive();

    if (authRejected || ev.code === 4003) {
      intentionalDisconnect = true;
      state.wsStatus = "error";
      if (!state.wsError) state.wsError = "Device token revoked or unauthorized.";
    } else if (ev.code === 4009) {
      // Prevent infinite reconnect ping-pong when two browsers share the same Device ID
      intentionalDisconnect = true;
      state.wsStatus = "error";
      state.wsError = "Replaced by another browser using the same Device ID. Rename one device.";
    } else if (!intentionalDisconnect) {
      state.wsStatus = "disconnected";
      if (!sawTransportError) {
        state.wsError = ev.reason || "Connection lost; reconnecting...";
      }
      scheduleReconnectAlarm();
    } else {
      state.wsStatus = "disconnected";
      state.wsError = "";
    }
    broadcastUiState();
  });
}

async function disconnectFromHub() {
  intentionalDisconnect = true;
  chrome.alarms.clear("cthru_reconnect").catch(() => {});
  clearAllPendingApprovals("Disconnected by user");
  if (ws) {
    const oldWs = ws;
    ws = null;
    try {
      oldWs.close(1000, "User disconnected");
    } catch {}
  }
  state.wsStatus = "disconnected";
  state.wsError = "";
  await stopOffscreenKeepalive();
  await broadcastUiState();
}

// --- Kill Switch / Pause ---

async function setPaused(nextPaused, reason = "User toggled Kill/Pause switch") {
  state.paused = Boolean(nextPaused);
  await chrome.storage.local.set({ cthru_paused: state.paused });
  if (state.paused) {
    clearAllPendingApprovals("Paused by Kill Switch");
    const allTabs = await chrome.tabs.query({});
    for (const t of allTabs) {
      cdp.notifyOverlay(t.id, { type: "overlay:clear" });
    }
    await cdp.detachAll();
    state.approvedDomains.clear();
    addAudit({ agent: "system", tool: "kill_switch", status: "paused", detail: reason });
  } else {
    rateLimiter.reset();
    addAudit({ agent: "system", tool: "kill_switch", status: "resumed", detail: "Resumed" });
  }
  await pushStateToHub();
  await broadcastUiState();
}

// --- Approval Queue ---

function requestUserApproval(record) {
  return new Promise((resolve) => {
    const timeout = setTimeout(() => {
      if (state.pendingApprovals.has(record.id)) {
        state.pendingApprovals.delete(record.id);
        broadcastUiState();
        resolve({ approved: false, reason: "Approval timed out in browser." });
      }
    }, 110_000);

    state.pendingApprovals.set(record.id, {
      record,
      resolve: (outcome) => {
        clearTimeout(timeout);
        state.pendingApprovals.delete(record.id);
        broadcastUiState();
        resolve(outcome);
      },
    });
    broadcastUiState();
  });
}

function summarizeParams(tool, params, probe = null) {
  if (tool === "javascript_eval") {
    // Show full expression (scrollable in UI) so trailing code can never be hidden by leading whitespace
    return String(params.expression || "");
  }
  if (tool === "navigate" || tool === "tabs_create") {
    return scrubUrl(String(params.url || "about:blank"));
  }
  if (tool === "type_text") {
    const raw = String(params.text || "");
    const preview = probe?.sensitive
      ? "[SENSITIVE INPUT REDACTED]"
      : JSON.stringify(raw.slice(0, 120)) + (raw.length > 120 ? "..." : "");
    return `type ${preview}${probe?.label ? ` into ${probe.label}` : params.ref ? ` into ${params.ref}` : ""}`;
  }
  if (tool === "form_input") {
    const preview = probe?.sensitive ? "[REDACTED]" : JSON.stringify(params.value).slice(0, 100);
    return `${probe?.label || params.ref} = ${preview}`;
  }
  if (tool === "click") {
    const target = probe?.label ? `${probe.label}${probe.href ? ` (${scrubUrl(probe.href)})` : ""}` : params.ref || `(${params.x}, ${params.y})`;
    return `click ${target}`;
  }
  if (tool === "press_key") {
    return `${(params.modifiers || []).join("+")}${params.modifiers?.length ? "+" : ""}${params.key}`;
  }
  return JSON.stringify(params).slice(0, 160);
}

// --- Zero-Trust RPC Execution ---

async function handleRpcRequest(msg, originSocket) {
  await settingsReady;
  const { id, agent_id: rawAgent, tool, params = {} } = msg;

  const reply = (ok, resultOrError) => {
    if (ws !== originSocket || !originSocket || originSocket.readyState !== WebSocket.OPEN) return;
    originSocket.send(
      JSON.stringify(
        ok
          ? { type: "rpc_result", id, ok: true, result: resultOrError }
          : { type: "rpc_result", id, ok: false, error: String(resultOrError) }
      )
    );
  };

  if (!AGENTS[rawAgent]) {
    reply(false, `Unknown agent_id '${rawAgent}'`);
    return;
  }
  const agentId = rawAgent;
  const agentMeta = AGENTS[agentId];

  try {
    if (state.paused) {
      throw new Error("Device is PAUSED via the Kill/Pause switch.");
    }

    // Circuit breaker on mutating actions
    if (MUTATING_TOOLS.has(tool) && !rateLimiter.allow(agentId)) {
      await setPaused(true, `Circuit breaker tripped: ${agentMeta.name} exceeded 30 actions/min`);
      throw new Error(`Circuit breaker tripped for ${agentMeta.name}; browser paused automatically.`);
    }

    // 1. Handle tabs_context (read-only list of agent's opted-in tabs)
    if (tool === "tabs_context") {
      let tabs = await tabGroups.getAgentTabs(agentId, state.settings.blockedDomains);
      if (tabs.length === 0 && params.create_if_empty) {
        const policy = evaluateActionPolicy({
          tool: "tabs_create",
          agentId,
          safetyMode: state.settings.safetyMode,
          paused: state.paused,
          extraBlockedDomains: state.settings.blockedDomains,
        });
        if (policy.decision === "deny") {
          throw new Error(policy.reason);
        }
        if (policy.decision === "prompt") {
          const outcome = await requestUserApproval({
            id,
            agentId,
            agentName: agentMeta.name,
            agentColor: agentMeta.color,
            tool: "tabs_create",
            tabTitle: "New Tab",
            tabUrl: "about:blank",
            summary: "Create initial blank tab in agent's tab group",
            reason: policy.reason,
            risk: policy.risk,
            domain: "",
            canAllowDomain: false,
          });
          if (!outcome.approved) throw new Error(outcome.reason || "Denied by user");
        }
        await tabGroups.createBackgroundTab(agentId, "about:blank", lastNormalWindowId);
        tabs = await tabGroups.getAgentTabs(agentId, state.settings.blockedDomains);
        await pushStateToHub();
        await broadcastUiState();
      }
      addAudit({ agent: agentId, tool, status: "ok", detail: `${tabs.length} tab(s)` });
      reply(true, { agent: agentId, tabs });
      return;
    }

    // 2. Handle tabs_create (background tab inside agent's group)
    if (tool === "tabs_create") {
      const targetUrl = params.url || "about:blank";
      const policy = evaluateActionPolicy({
        tool,
        agentId,
        safetyMode: state.settings.safetyMode,
        paused: state.paused,
        targetUrl: targetUrl === "about:blank" ? undefined : targetUrl,
        approvedDomains: state.approvedDomains,
        extraBlockedDomains: state.settings.blockedDomains,
      });
      if (policy.decision === "deny") {
        addAudit({ agent: agentId, tool, status: "denied", detail: policy.reason });
        throw new Error(policy.reason);
      }
      if (policy.decision === "prompt") {
        let domain = "";
        try { domain = new URL(targetUrl).hostname; } catch {}
        const outcome = await requestUserApproval({
          id,
          agentId,
          agentName: agentMeta.name,
          agentColor: agentMeta.color,
          tool,
          tabTitle: "New Background Tab",
          tabUrl: scrubUrl(targetUrl),
          summary: summarizeParams(tool, params),
          reason: policy.reason,
          risk: policy.risk,
          domain,
          canAllowDomain: false,
        });
        if (!outcome.approved) {
          addAudit({ agent: agentId, tool, status: "denied", detail: "User denied" });
          throw new Error(outcome.reason || "Action denied by user.");
        }
      }
      const tab = await tabGroups.createBackgroundTab(agentId, targetUrl, lastNormalWindowId);
      await pushStateToHub();
      await broadcastUiState();
      addAudit({ agent: agentId, tool, status: "ok", detail: `tab ${tab.id} (${scrubUrl(targetUrl)})` });
      reply(true, { tab_id: tab.id, url: scrubUrl(targetUrl) });
      return;
    }

    // 3. All other tools require a tab_id strictly inside this agent's opted-in group!
    const tabId = Number(params.tab_id);
    if (!Number.isInteger(tabId)) {
      throw new Error("Missing or invalid integer 'tab_id'. Call tabs_context first.");
    }
    const tab = await tabGroups.assertTabOptedIn(agentId, tabId);
    const currentUrl = tab.url || "";

    // Live DOM sensitivity probe BEFORE policy evaluation (prevents cold-cache/find_elements/x-y bypasses)
    let probe = { sensitive: false, label: "", href: "" };
    if (
      ["click", "type_text", "form_input", "press_key"].includes(tool) &&
      !isBlankOrNewTabUrl(currentUrl) &&
      checkUrlAllowed(currentUrl, state.settings.blockedDomains).allowed
    ) {
      probe = await cdp.probeSensitiveTarget(tabId, {
        ref: params.ref,
        x: tool === "click" ? params.x : undefined,
        y: tool === "click" ? params.y : undefined,
        checkActive: (tool === "type_text" || tool === "press_key") && !params.ref,
      });
    }

    const policy = evaluateActionPolicy({
      tool,
      agentId,
      safetyMode: state.settings.safetyMode,
      paused: state.paused,
      currentUrl,
      targetUrl: tool === "navigate" ? params.url : undefined,
      isSensitiveTarget: probe.sensitive,
      approvedDomains: state.approvedDomains,
      extraBlockedDomains: state.settings.blockedDomains,
    });

    if (policy.decision === "deny") {
      addAudit({ agent: agentId, tool, status: "denied", detail: policy.reason });
      throw new Error(policy.reason);
    }

    let userApprovedSensitive = false;
    if (policy.decision === "prompt") {
      let domain = "";
      try {
        if (!isBlankOrNewTabUrl(currentUrl)) {
          domain = new URL(currentUrl).hostname.toLowerCase().replace(/\.$/, "");
        }
      } catch {}
      const outcome = await requestUserApproval({
        id,
        agentId,
        agentName: agentMeta.name,
        agentColor: agentMeta.color,
        tool,
        tabId,
        tabTitle: tab.title || "(untitled)",
        tabUrl: scrubUrl(currentUrl),
        summary: summarizeParams(tool, params, probe),
        reason: policy.reason,
        risk: policy.risk,
        domain,
        canAllowDomain:
          Boolean(domain) &&
          tool !== "javascript_eval" &&
          tool !== "navigate" &&
          tool !== "tabs_close" &&
          !probe.sensitive &&
          state.settings.safetyMode === "home_balanced",
      });
      if (!outcome.approved) {
        addAudit({ agent: agentId, tool, status: "denied", detail: "User denied" });
        throw new Error(outcome.reason || "Action denied by user.");
      }
      if (probe.sensitive) userApprovedSensitive = true;
      if (outcome.allowDomain && domain) {
        // Scoped per agentId:domain so approving one agent never unlocks another
        state.approvedDomains.add(`${agentId}:${domain}`);
        await broadcastUiState();
      }
    }

    let expectedOrigin = "";
    try {
      if (currentUrl && !isBlankOrNewTabUrl(currentUrl)) {
        expectedOrigin = new URL(currentUrl).origin;
      }
    } catch {}

    // 4. Execute non-blocking CDP command serialized per-tab (re-validating URL & opt-in inside the queue!)
    const result = await cdp.enqueueTab(tabId, async () => {
      if (state.paused) throw new Error("Paused by Kill Switch.");

      // TOCTOU defense: re-verify opt-in and live tab URL RIGHT before execution
      const freshTab = await tabGroups.assertTabOptedIn(agentId, tabId);
      const freshUrl = freshTab.url || "";
      const allowBlankFresh =
        tool === "tabs_close" || (tool === "navigate" && isBlankOrNewTabUrl(freshUrl));
      if (!allowBlankFresh) {
        const freshCheck = checkUrlAllowed(freshUrl, state.settings.blockedDomains);
        if (!freshCheck.allowed) {
          await cdp.detachTab(tabId);
          cdp.clearTabBuffers(tabId);
          throw new Error(`Aborted before execution: tab navigated to blocked URL (${freshCheck.reason}).`);
        }
      }
      if (policy.decision === "prompt" && expectedOrigin && !isBlankOrNewTabUrl(freshUrl) && tool !== "tabs_close") {
        let freshOrigin = "";
        try { freshOrigin = new URL(freshUrl).origin; } catch {}
        if (freshOrigin && freshOrigin !== expectedOrigin) {
          throw new Error(
            `Aborted: tab origin changed from ${expectedOrigin} to ${freshOrigin} while waiting for approval.`
          );
        }
      }

      await cdp.notifyOverlay(tabId, {
        type: "overlay:busy",
        agent: agentMeta,
        action: `${agentMeta.name}: ${tool}`,
      });
      try {
        switch (tool) {
          case "tabs_close":
            await cdp.detachTab(tabId);
            cdp.clearTabBuffers(tabId);
            await chrome.tabs.remove(tabId);
            await pushStateToHub();
            await broadcastUiState();
            return { closed: tabId };
          case "read_page":
            return await cdp.readPage(tabId, params);
          case "get_page_text":
            return await cdp.getPageText(tabId);
          case "find_elements":
            return await cdp.findElements(tabId, params.query);
          case "screenshot":
            return await cdp.screenshot(tabId, params);
          case "navigate":
            return await cdp.navigate(tabId, agentMeta, {
              ...params,
              extraBlockedDomains: state.settings.blockedDomains,
            });
          case "click":
            return await cdp.click(tabId, agentMeta, { ...params, allowSensitive: userApprovedSensitive });
          case "type_text":
            return await cdp.typeText(tabId, agentMeta, { ...params, allowSensitive: userApprovedSensitive });
          case "press_key":
            return await cdp.pressKey(tabId, agentMeta, params);
          case "scroll":
            return await cdp.scroll(tabId, agentMeta, params);
          case "form_input":
            return await cdp.formInput(tabId, agentMeta, { ...params, allowSensitive: userApprovedSensitive });
          case "read_console_messages":
            await cdp.ensureAttached(tabId);
            return cdp.readConsoleMessages(tabId, params);
          case "read_network_requests":
            await cdp.ensureAttached(tabId);
            return cdp.readNetworkRequests(tabId, params);
          case "javascript_eval":
            return await cdp.javascriptEval(tabId, params.expression);
          default:
            throw new Error(`Unsupported tool '${tool}'`);
        }
      } finally {
        await cdp.notifyOverlay(tabId, { type: "overlay:idle", agent: agentMeta });
      }
    });

    addAudit({
      agent: agentId,
      tool,
      status: "ok",
      detail: summarizeParams(tool, params, probe).slice(0, 160),
    });
    reply(true, result);
  } catch (err) {
    reply(false, err?.message || String(err));
  }
}

// --- Security Watchdog: detach CDP & purge buffers on blocked-domain nav or manual ungroup ---

let tabSyncTimer = null;
function scheduleTabSync() {
  if (tabSyncTimer) return;
  tabSyncTimer = setTimeout(async () => {
    tabSyncTimer = null;
    await pushStateToHub();
    await broadcastUiState();
  }, 300);
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  await settingsReady;
  if (cdp.attachedTabs.has(tabId)) {
    // 1. If attached tab navigates onto a blocked domain or internal scheme -> immediately detach & purge!
    if (changeInfo.url && !isBlankOrNewTabUrl(changeInfo.url)) {
      const check = checkUrlAllowed(changeInfo.url, state.settings.blockedDomains);
      if (!check.allowed) {
        await cdp.detachTab(tabId);
        cdp.clearTabBuffers(tabId);
        await cdp.notifyOverlay(tabId, { type: "overlay:clear" });
        addAudit({
          agent: "system",
          tool: "watchdog",
          status: "denied",
          detail: `Detached tab ${tabId}: navigated to blocked destination`,
        });
      }
    }
    // 2. If user manually dragged tab out of its agent Tab Group -> immediately detach & purge!
    if (changeInfo.groupId !== undefined) {
      const stillOpted = await tabGroups.isTabOptedInAnyAgent(tabId);
      if (!stillOpted) {
        await cdp.detachTab(tabId);
        cdp.clearTabBuffers(tabId);
        await cdp.notifyOverlay(tabId, { type: "overlay:clear" });
      }
    }
  }
  if (changeInfo.groupId !== undefined || changeInfo.title !== undefined || changeInfo.url !== undefined) {
    scheduleTabSync();
  }
});

chrome.tabs.onRemoved.addListener(scheduleTabSync);
chrome.tabs.onAttached?.addListener(scheduleTabSync);
chrome.tabs.onDetached?.addListener(scheduleTabSync);
if (chrome.tabGroups?.onUpdated) {
  chrome.tabGroups.onUpdated.addListener(scheduleTabSync);
}
if (chrome.tabGroups?.onRemoved) {
  chrome.tabGroups.onRemoved.addListener(scheduleTabSync);
}

// --- Runtime message handler (strict sender boundary between extension UI and content scripts) ---

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    await settingsReady;
    const type = msg?.type;
    if (typeof type !== "string") {
      sendResponse({ ok: false, error: "Invalid message" });
      return;
    }

    // Security: ui:* messages MUST come from this extension's own pages (works for Chrome
    // Side Panel, Vivaldi popup windows, AND Vivaldi Web Panels — never webpage content scripts).
    const extBaseUrl = chrome.runtime.getURL("");
    const isExtensionPage =
      sender.id === chrome.runtime.id &&
      typeof sender.url === "string" &&
      sender.url.startsWith(extBaseUrl);

    if (type.startsWith("ui:") && !isExtensionPage) {
      sendResponse({ ok: false, error: "Forbidden: ui:* messages must originate from C-Thru Pane extension pages." });
      return;
    }
    // overlay:* messages MUST come from a content script tab (not extension pages)
    if (type.startsWith("overlay:") && (!sender.tab || isExtensionPage)) {
      sendResponse({ ok: false, error: "Invalid overlay sender" });
      return;
    }

    switch (type) {
      case "offscreen_keepalive":
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "ping", ts: Date.now() }));
        }
        sendResponse({ ok: true });
        return;

      case "ui:get_state":
        sendResponse({ ok: true, state: await buildUiStateSnapshot() });
        return;

      case "ui:save_settings": {
        const next = { ...msg.settings };
        if (!next.token) {
          delete next.token; // preserve existing saved token when field left blank
        }
        await saveSettings(next);
        await pushStateToHub();
        sendResponse({ ok: true, state: await buildUiStateSnapshot() });
        return;
      }

      case "ui:connect":
        await saveSettings({ autoConnect: true });
        await connectToHub({ reconnect: Boolean(msg.reconnect) });
        sendResponse({ ok: true });
        return;

      case "ui:disconnect":
        await saveSettings({ autoConnect: false });
        await disconnectFromHub();
        sendResponse({ ok: true });
        return;

      case "ui:toggle_pause":
        await setPaused(!state.paused);
        sendResponse({ ok: true, paused: state.paused });
        return;

      case "overlay:pause_clicked":
        await setPaused(true, "Paused from floating on-page Pause button");
        sendResponse({ ok: true });
        return;

      case "ui:attach_current_tab": {
        const active = await getActiveWebpageTab();
        if (!active?.id) {
          sendResponse({ ok: false, error: "No active webpage tab found." });
          return;
        }
        const url = active.url || "";
        if (!isBlankOrNewTabUrl(url)) {
          const check = checkUrlAllowed(url, state.settings.blockedDomains);
          if (!check.allowed) {
            sendResponse({ ok: false, error: `Cannot attach tab: ${check.reason}` });
            return;
          }
        }
        const agentId = AGENTS[msg.agentId] ? msg.agentId : "antigravity";
        await tabGroups.attachTab(agentId, active.id);
        await pushStateToHub();
        await broadcastUiState();
        addAudit({
          agent: agentId,
          tool: "attach_tab",
          status: "ok",
          detail: active.title || scrubUrl(url) || `tab ${active.id}`,
        });
        sendResponse({ ok: true, tabId: active.id });
        return;
      }

      case "ui:detach_tab":
        await cdp.detachTab(msg.tabId);
        cdp.clearTabBuffers(msg.tabId);
        await cdp.notifyOverlay(msg.tabId, { type: "overlay:clear" });
        await tabGroups.detachTab(msg.tabId);
        await pushStateToHub();
        await broadcastUiState();
        sendResponse({ ok: true });
        return;

      case "ui:approval_response": {
        const pending = state.pendingApprovals.get(msg.id);
        if (pending) {
          pending.resolve({
            approved: Boolean(msg.approved),
            allowDomain: Boolean(msg.allowDomain),
            reason: msg.approved ? "" : "Denied by user",
          });
        }
        sendResponse({ ok: true });
        return;
      }

      case "ui:clear_approved_domains":
        state.approvedDomains.clear();
        await broadcastUiState();
        sendResponse({ ok: true });
        return;

      case "ui:start_element_picker": {
        const active = await getActiveWebpageTab();
        if (!active?.id) {
          sendResponse({ ok: false, error: "No active webpage tab to pick from." });
          return;
        }
        const check = checkUrlAllowed(active.url || "", state.settings.blockedDomains);
        if (!check.allowed) {
          sendResponse({ ok: false, error: `Element picker blocked on this page: ${check.reason}` });
          return;
        }
        try {
          await chrome.tabs.sendMessage(active.id, {
            type: "overlay:start_picker",
            agent: AGENTS[msg.agentId] || AGENTS.antigravity,
          });
          sendResponse({ ok: true });
        } catch {
          sendResponse({
            ok: false,
            error: "Reload this tab once so C-Thru Pane's overlay can attach.",
          });
        }
        return;
      }

      case "overlay:element_picked":
        broadcastUi({
          type: "ui:element_picked",
          tabId: sender.tab?.id,
          tabTitle: sender.tab?.title || "",
          tabUrl: scrubUrl(sender.tab?.url || ""),
          element: msg.element,
        });
        sendResponse({ ok: true });
        return;

      case "ui:chat_send":
        if (!ws || ws.readyState !== WebSocket.OPEN) {
          sendResponse({ ok: false, error: "Not connected to Pi Hub." });
          return;
        }
        if (!state.allowChat) {
          sendResponse({ ok: false, error: "Side-panel chat is disabled for this device on the Pi." });
          return;
        }
        ws.send(
          JSON.stringify({
            type: "chat_send",
            request_id: msg.requestId,
            agent_id: msg.agentId,
            message: msg.message,
            attached_tabs: await tabGroups.getAgentTabs(
              msg.agentId,
              state.settings.blockedDomains
            ),
            picked_element: msg.pickedElement || null,
          })
        );
        sendResponse({ ok: true });
        return;

      case "ui:chat_cancel":
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "chat_cancel", session_id: msg.sessionId || "" }));
        }
        sendResponse({ ok: true });
        return;

      case "ui:chat_reset":
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "chat_reset", agent_id: msg.agentId }));
        }
        sendResponse({ ok: true });
        return;

      default:
        sendResponse({ ok: false, error: "Unknown message type" });
    }
  })().catch((err) => {
    sendResponse({ ok: false, error: err?.message || String(err) });
  });
  return true;
});

// Initialize on service worker boot
settingsReady.then(() => {
  updateActionBadge();
  if (state.settings.autoConnect && state.settings.hubUrl && state.settings.token) {
    connectToHub();
  }
});
