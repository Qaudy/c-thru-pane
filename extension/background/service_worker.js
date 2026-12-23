// C-Thru Pane MV3 Background Service Worker
// Holds outbound authenticated WebSocket to Pi Hub, enforces zero-trust permissions,
// manages per-agent Tab Groups (with Vivaldi fallback), approval queue, Kill Switch,
// MV3 alarm-based reconnect, and non-blocking CDP execution.

import {
  DEFAULT_AGENTS,
  EXTENSION_VERSION,
  MUTATING_TOOLS,
  PROTOCOL_VERSION,
  applyColorOverrides,
  buildDynamicAgentMeta,
  getColorSwatch,
  isValidAgentSlug,
} from "../shared/constants.js";
import {
  ExtensionRateLimiter,
  appendBoundedStreamText,
  buildApprovalNotificationOptions,
  buildChatTurnNotificationOptions,
  checkUrlAllowed,
  evaluateActionPolicy,
  formatConnectionDiagnostic,
  isBlankOrNewTabUrl,
  isFileUrl,
  isHighRiskApprovalNotification,
  normalizeDialogAccept,
  normalizeSafetyMode,
  parseSemver,
  resolveAvailableUpdate,
  sanitizeReleaseUrl,
  scrubUrl,
  validateBatchSteps,
  validateHubUrl,
} from "../shared/policy.js";
import { CdpEngine, withAbort } from "./cdp_engine.js";
import {
  MAX_RECORDED_STEPS,
  MAX_RECORDING_MS,
  addRecordedStep,
  cleanRecordedStep,
  recordedUrl,
} from "./recording.js";
import { TabGroupManager } from "./tab_groups.js";

const FILE_ACCESS_HINT =
  "To attach local file:// tabs, open chrome://extensions -> C-Thru -> Details and enable 'Allow access to file URLs'.";

async function canAccessFileUrls() {
  if (typeof chrome.extension?.isAllowedFileSchemeAccess !== "function") return false;
  try {
    return Boolean(await chrome.extension.isAllowedFileSchemeAccess());
  } catch {
    return false;
  }
}

const DEFAULT_SETTINGS = {
  hubUrl: "",
  deviceId: "my-browser",
  token: "",
  safetyMode: "work_strict",
  blockedDomains: [],
  autoConnect: false,
  useNativeTabGroups: false,
  agentColors: {},
};

const PANEL_WIN_SESSION_KEY = "cthru_panel_win_id";
const UPDATE_CHECK_URL = "https://api.github.com/repos/Qaudy/c-thru-pane/releases/latest";
const UPDATE_CHECK_INTERVAL_MS = 60 * 1000; // 60-second cooldown (ETag 304s do not count against GitHub's rate limit)
const UPDATE_CHECK_ALARM_MINUTES = 5;
let updateCheckInFlight = null;

const INITIAL_BASE_AGENTS = DEFAULT_AGENTS.map((a) => buildDynamicAgentMeta(a.id, a));

const state = {
  settings: { ...DEFAULT_SETTINGS, agentColors: {} },
  baseAgents: INITIAL_BASE_AGENTS,
  agents: applyColorOverrides(INITIAL_BASE_AGENTS, {}),
  wsStatus: "disconnected", // disconnected | connecting | connected | error
  wsError: "",
  allowChat: true,
  chatHistoryScope: "device", // device | shared (synced with Hub)
  paused: false,
  policyRevision: 0,
  approvedDomains: new Set(), // per-agent session allowlist: `${agentId}:${host}`
  siteNotes: {}, // domain -> { your_note, agent_tips, last_used }
  siteHabits: {}, // domain -> { days, last, agents, can_trust }
  automations: [], // this device's watches and schedules; the Hub runs the timers
  trustedSites: {}, // domain -> day added; only the user can change this
  pendingApprovals: new Map(), // id -> { record, resolve }
  auditLog: [], // bounded ring buffer (max 200)
  hubVersion: "",
  diskVersion: "", // version of the files in the extension's folder, which may be newer than what is running
  latestReleaseVersion: "",
  latestReleaseUrl: "",
  updateCheckAt: 0,
  updateCheckEtag: "",
  dismissedUpdateVersion: "",
};

const tabGroups = new TabGroupManager({ useNativeTabGroups: DEFAULT_SETTINGS.useNativeTabGroups });
tabGroups.registerAgents(state.agents);
const cdp = new CdpEngine();
const rateLimiter = new ExtensionRateLimiter(30);
const chatPostRateLimiter = new ExtensionRateLimiter(10);
const activeRpcs = new Set();
let pickerActiveTabId = null;
let pickerActiveAgentId = null;
const activeApprovalNotifications = new Set();
const reopenedInPanelNotifications = new Set();

function cancelRpcs(reason, matches = () => true) {
  for (const rpc of activeRpcs) {
    if (matches(rpc)) rpc.controller.abort(new Error(reason));
  }
}

const pendingSiteNotesAcks = new Map(); // reqId -> { resolve, timer }

function clearPendingSiteNotesAcks(error = "Connection closed.") {
  for (const [id, entry] of pendingSiteNotesAcks.entries()) {
    clearTimeout(entry.timer);
    pendingSiteNotesAcks.delete(id);
    try { entry.resolve({ ok: false, error }); } catch {}
  }
}

function sendSiteNotesRequest(payload) {
  if (!ws || ws.readyState !== WebSocket.OPEN) {
    return Promise.resolve({ ok: false, error: "Not connected to the Hub." });
  }
  const reqId = `sn_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      pendingSiteNotesAcks.delete(reqId);
      resolve({ ok: false, error: "The Hub didn't answer. It may need updating or restarting." });
    }, 5000);
    pendingSiteNotesAcks.set(reqId, { resolve, timer });
    try {
      ws.send(JSON.stringify({ ...payload, id: reqId }));
    } catch (err) {
      clearTimeout(timer);
      pendingSiteNotesAcks.delete(reqId);
      resolve({ ok: false, error: String(err?.message || err) });
    }
  });
}

function policyChanged(reason) {
  state.policyRevision += 1;
  cdp.clearAllFrameWorlds();
  cdp.setPolicy({
    strict: state.settings.safetyMode === "work_strict",
    extraBlockedDomains: state.settings.blockedDomains,
  });
  clearAllPendingApprovals(reason);
  cancelRpcs(reason);
}

function cancelConnectionWork(reason) {
  cancelRpcs(reason);
  clearAllPendingApprovals(reason);
  clearPendingSiteNotesAcks(reason);
  activeChatAgents.clear();
  activeChatRequests.clear();
  clearAllActiveOverlays("idle");
  cdp.detachAll();
}

// --- Zero-Flicker Overlay State Machine ---
// Keep overlays continuously active between consecutive tool calls (7s grace window),
// and clear immediately on chat completion, Kill Switch, tab detach/close, or blocked nav.
const OVERLAY_IDLE_MS = 7_000;
const MAX_CHAT_HISTORY_PER_AGENT = 80;
const activeOverlays = new Map(); // tabId -> { agentMeta, action, idleTimer }
const activeChatAgents = new Set(); // agentIds currently running a side-panel chat turn
const chatHistoryByAgent = new Map(); // agentId -> Array<{ role, text, tools?, requestId? }>
const activeChatRequests = new Map(); // agentId -> requestId
const MAX_AGENT_HANDOFFS = 3; // in a row, before the user has to send a message themselves
let agentHandoffs = 0;
let chatPersistTimer = null;

function getBgChatHistory(agentId) {
  let list = chatHistoryByAgent.get(agentId);
  if (!list) {
    list = [];
    chatHistoryByAgent.set(agentId, list);
  }
  return list;
}

function scheduleChatHistoryPersist(immediate = false) {
  const flush = () => {
    chatPersistTimer = null;
    const obj = {};
    for (const [aid, entries] of chatHistoryByAgent.entries()) {
      if (Array.isArray(entries) && entries.length > 0) {
        obj[aid] = entries.slice(-MAX_CHAT_HISTORY_PER_AGENT).map((e) => ({
          role: e.role,
          text: e.text || "",
          ...(e.picked ? { picked: e.picked } : {}),
          ...(e.source === "mcp" ? { source: "mcp" } : {}),
          ...(Array.isArray(e.tools) && e.tools.length > 0 ? { tools: e.tools.slice(-60) } : {}),
        }));
      }
    }
    chrome.storage.local.set({ cthru_chat_history: obj }).catch(() => {});
  };
  if (immediate) {
    if (chatPersistTimer) clearTimeout(chatPersistTimer);
    flush();
    return;
  }
  if (!chatPersistTimer) {
    chatPersistTimer = setTimeout(flush, 350);
  }
}

function chatAgentForRequest(requestId) {
  if (!requestId) return null;
  for (const [agentId, activeRequest] of activeChatRequests) {
    if (activeRequest === requestId) return agentId;
  }
  return null;
}

function finishChatRequest(agentId) {
  activeChatAgents.delete(agentId);
  activeChatRequests.delete(agentId);
  for (const [tabId, entry] of activeOverlays) {
    if (entry.agentMeta?.id === agentId) clearOverlayState(tabId, { notify: "idle" });
  }
}

// Cancelled turns never get here: ui:chat_cancel drops the request before its final event arrives.
async function notifyChatTurnEnded(agentId, ev) {
  if (!chrome.notifications) return;
  try {
    const contexts = await chrome.runtime.getContexts?.({ contextTypes: ["TAB", "POPUP", "SIDE_PANEL"] });
    if (contexts?.length) return; // the panel shows it already
  } catch {
    // Unknown UI state: notifying is the safer default.
  }
  const entry = getBgChatHistory(agentId).findLast((e) => e.requestId === ev.request_id);
  const options = buildChatTurnNotificationOptions({
    agentName: resolveAgentMeta(agentId)?.name || agentId,
    event: ev.event,
    text: entry?.text,
    error: ev.error,
  });
  // The chat_ prefix makes a click open the side panel (see notifications.onClicked).
  chrome.notifications.create(`chat_${ev.request_id || Date.now().toString(36)}`, options, () => void chrome.runtime.lastError);
}

function clearCachedChatHistory() {
  if (chatPersistTimer) {
    clearTimeout(chatPersistTimer);
    chatPersistTimer = null;
  }
  chatHistoryByAgent.clear();
  state.siteNotes = {};
  state.trustedSites = {};
  state.siteHabits = {};
  state.automations = [];
  clearPendingSiteNotesAcks("Connection identity changed.");
  chrome.storage.local.remove(["cthru_chat_history"]).catch(() => {});
  broadcastUi({
    type: "ui:chat_history_sync",
    scope: state.chatHistoryScope,
    history: {},
  });
}

function cleanHubEntries(entries) {
  return entries.slice(-MAX_CHAT_HISTORY_PER_AGENT).map((e) => ({
    role: typeof e?.role === "string" ? e.role : "assistant",
    text: typeof e?.text === "string" ? e.text : "",
    ...(e?.picked && typeof e.picked === "object"
      ? {
          picked: {
            tag: String(e.picked.tag || "").slice(0, 32),
            label: String(e.picked.label || "").slice(0, 120),
          },
        }
      : {}),
    ...(e?.source === "mcp" ? { source: "mcp" } : {}),
    ...(Array.isArray(e?.tools) ? { tools: e.tools.filter((t) => typeof t === "string") } : {}),
  }));
}

function applyHubChatHistory(rawHistory, nextScope = null) {
  if (nextScope === "device" || nextScope === "shared") {
    state.chatHistoryScope = nextScope;
  }
  if (rawHistory && typeof rawHistory === "object") {
    chatHistoryByAgent.clear();
    for (const [aid, entries] of Object.entries(rawHistory)) {
      if (isValidAgentSlug(aid) && Array.isArray(entries)) {
        chatHistoryByAgent.set(aid.trim().toLowerCase(), cleanHubEntries(entries));
      }
    }
    scheduleChatHistoryPersist(true);
  }
  const historyObj = {};
  for (const [aid, entries] of chatHistoryByAgent.entries()) {
    historyObj[aid] = entries;
  }
  broadcastUi({
    type: "ui:chat_history_sync",
    scope: state.chatHistoryScope,
    history: historyObj,
  });
}

function applyChatEventToHistory(ev, targetAgent) {
  if (!targetAgent) return;
  const targetEntry = getBgChatHistory(targetAgent).findLast((entry) => entry.requestId === ev.request_id);
  if (!targetEntry) return;

  if (ev.event === "delta" && typeof ev.text === "string") {
    targetEntry.text = appendBoundedStreamText(targetEntry.text, ev.text).text;
    scheduleChatHistoryPersist(false);
  } else if (ev.event === "tool" && ev.tool) {
    if (!Array.isArray(targetEntry.tools)) targetEntry.tools = [];
    targetEntry.tools.push(ev.tool);
    scheduleChatHistoryPersist(false);
  } else if (ev.event === "done") {
    scheduleChatHistoryPersist(true);
  } else if (ev.event === "error") {
    targetEntry.text = (targetEntry.text ? `${targetEntry.text}\n\n` : "") + `Error: ${ev.error || "Unknown error"}`;
    targetEntry.error = ev.error || "Unknown error"; // lets a reopened panel explain it
    scheduleChatHistoryPersist(true);
  }
}

async function markOverlayBusy(tabId, agentMeta, action) {
  const existing = activeOverlays.get(tabId);
  if (existing?.idleTimer) {
    clearTimeout(existing.idleTimer);
  }
  activeOverlays.set(tabId, { agentMeta, action, idleTimer: null });
  await cdp.notifyOverlay(tabId, {
    type: "overlay:busy",
    agent: agentMeta,
    action,
  });
}

function scheduleOverlayIdle(tabId, agentMeta) {
  const entry = activeOverlays.get(tabId);
  if (!entry) return;
  if (entry.idleTimer) {
    clearTimeout(entry.idleTimer);
    entry.idleTimer = null;
  }
  entry.agentMeta = agentMeta || entry.agentMeta;
  // Keep tab highlight continuously active while a side-panel chat turn is still running
  if (entry.agentMeta?.id && activeChatAgents.has(entry.agentMeta.id)) {
    return;
  }
  entry.idleTimer = setTimeout(() => {
    const cur = activeOverlays.get(tabId);
    if (cur && cur.idleTimer) {
      activeOverlays.delete(tabId);
      cdp.notifyOverlay(tabId, { type: "overlay:idle", agent: cur.agentMeta });
    }
  }, OVERLAY_IDLE_MS);
}

function clearOverlayState(tabId, { notify = "clear" } = {}) {
  if (tabId === pickerActiveTabId) {
    pickerActiveTabId = null;
  }
  const entry = activeOverlays.get(tabId);
  if (entry?.idleTimer) {
    clearTimeout(entry.idleTimer);
  }
  activeOverlays.delete(tabId);
  if (notify === "idle") {
    return cdp.notifyOverlay(tabId, { type: "overlay:idle", agent: entry?.agentMeta }, { cleanup: true });
  }
  if (notify === "clear") {
    return cdp.notifyOverlay(tabId, { type: "overlay:clear" }, { cleanup: true });
  }
  return Promise.resolve();
}

function clearAllActiveOverlays(notify = "idle") {
  const tabIds = Array.from(activeOverlays.keys());
  return Promise.all(tabIds.map((tid) => clearOverlayState(tid, { notify })));
}

function sanitizeAgentColors(raw) {
  if (!raw || typeof raw !== "object") return {};
  const clean = {};
  for (const [key, val] of Object.entries(raw)) {
    if (!isValidAgentSlug(key)) continue;
    const swatch = getColorSwatch(val);
    if (swatch) {
      clean[key.trim().toLowerCase()] = swatch.id;
    }
  }
  return clean;
}

function syncAgentsWithColorOverrides() {
  state.agents = applyColorOverrides(state.baseAgents, state.settings.agentColors);
  tabGroups.registerAgents(state.agents);
  return state.agents;
}

function getLiveAgentIds() {
  return state.agents.map((a) => a.id);
}

function applyAgentsList(rawList) {
  if (!Array.isArray(rawList)) return;
  const seen = new Set();
  const next = [];
  for (const item of rawList) {
    const rawId = typeof item === "string" ? item : item?.id;
    if (!isValidAgentSlug(rawId)) continue;
    const id = rawId.trim().toLowerCase();
    if (seen.has(id)) continue;
    seen.add(id);
    next.push(buildDynamicAgentMeta(id, typeof item === "object" && item ? item : {}));
  }
  if (next.length > 0) {
    state.baseAgents = next;
    syncAgentsWithColorOverrides();
  }
}

function resolveAgentMeta(rawAgent, overrideMeta = null) {
  if (!isValidAgentSlug(rawAgent)) return null;
  const id = rawAgent.trim().toLowerCase();
  const idx = state.baseAgents.findIndex((a) => a.id === id);
  const existing = idx >= 0 ? state.baseAgents[idx] : null;
  const hasOverride = overrideMeta && typeof overrideMeta === "object";
  const baseMeta = existing
    ? hasOverride
      ? buildDynamicAgentMeta(id, { ...existing, ...overrideMeta })
      : existing
    : buildDynamicAgentMeta(id, hasOverride ? overrideMeta : {});

  const [meta] = applyColorOverrides([baseMeta], state.settings.agentColors);

  if (idx < 0) {
    state.baseAgents = [...state.baseAgents, baseMeta];
    state.agents = [...state.agents, meta];
    tabGroups.registerAgents([meta]);
  } else if (hasOverride) {
    state.baseAgents = state.baseAgents.map((a, i) => (i === idx ? baseMeta : a));
    state.agents = state.agents.map((a, i) => (i === idx ? meta : a));
    tabGroups.registerAgents([meta]);
  } else if (state.agents[idx]?.color !== meta.color || state.agents[idx]?.chromeColor !== meta.chromeColor) {
    state.agents = state.agents.map((a, i) => (i === idx ? meta : a));
    tabGroups.registerAgents([meta]);
  }
  return meta;
}

let ws = null;
let connectionAttempt = 0;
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

async function resolveTargetNormalWindowId() {
  try {
    const normalWins = await chrome.windows.getAll({ windowTypes: ["normal"] });
    const focused = normalWins.find((w) => w.focused);
    if (focused?.id !== undefined) {
      lastNormalWindowId = focused.id;
      return focused.id;
    }
    if (lastNormalWindowId !== null && normalWins.some((w) => w.id === lastNormalWindowId)) {
      return lastNormalWindowId;
    }
    if (normalWins[0]?.id !== undefined) {
      lastNormalWindowId = normalWins[0].id;
      return normalWins[0].id;
    }
  } catch {
    // fall through
  }
  return null;
}

async function getActiveWebpageTab() {
  const isSelfTab = (t) =>
    typeof t?.url === "string" && t.url.startsWith(chrome.runtime.getURL(""));
  const targetWinId = await resolveTargetNormalWindowId();
  if (targetWinId !== null) {
    try {
      const [t] = await chrome.tabs.query({ active: true, windowId: targetWinId });
      if (t?.id && !isSelfTab(t)) return t;
    } catch {
      lastNormalWindowId = null;
    }
  }
  const [fallback] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  return fallback && !isSelfTab(fallback) ? fallback : null;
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

async function openCThruPanel() {
  let targetWinId = lastNormalWindowId;
  if (targetWinId === null && chrome.windows?.getAll) {
    try {
      const normalWins = await chrome.windows.getAll({ windowTypes: ["normal"] });
      const focused = normalWins.find((w) => w.focused) || normalWins[0];
      if (focused?.id !== undefined) targetWinId = focused.id;
    } catch {}
  }
  if (chrome.sidePanel?.open && targetWinId !== null && targetWinId !== undefined) {
    try {
      await chrome.sidePanel.open({ windowId: targetWinId });
      return;
    } catch {
      // Fall through to Vivaldi popup fallback
    }
  }
  await openVivaldiPopupFallback().catch(() => {});
}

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
  const stored = await chrome.storage.local.get([
    "cthru_settings",
    "cthru_paused",
    "cthru_chat_history",
    "cthru_update_check",
    "cthru_dismissed_update_version",
  ]);
  if (stored.cthru_settings) {
    state.settings = {
      ...DEFAULT_SETTINGS,
      ...stored.cthru_settings,
      safetyMode: normalizeSafetyMode(stored.cthru_settings.safetyMode),
      agentColors: sanitizeAgentColors(stored.cthru_settings.agentColors),
    };
  }
  if (typeof stored.cthru_paused === "boolean") {
    state.paused = stored.cthru_paused;
  }
  if (stored.cthru_update_check && typeof stored.cthru_update_check === "object") {
    if (typeof stored.cthru_update_check.latestVersion === "string") {
      state.latestReleaseVersion = stored.cthru_update_check.latestVersion;
    }
    if (typeof stored.cthru_update_check.releaseUrl === "string") {
      state.latestReleaseUrl = sanitizeReleaseUrl(stored.cthru_update_check.releaseUrl);
    }
    if (typeof stored.cthru_update_check.checkedAt === "number") {
      state.updateCheckAt = stored.cthru_update_check.checkedAt;
    }
    if (typeof stored.cthru_update_check.etag === "string") {
      state.updateCheckEtag = stored.cthru_update_check.etag;
    }
  }
  if (typeof stored.cthru_dismissed_update_version === "string") {
    state.dismissedUpdateVersion = stored.cthru_dismissed_update_version.trim();
  }
  if (stored.cthru_chat_history && typeof stored.cthru_chat_history === "object") {
    for (const [aid, entries] of Object.entries(stored.cthru_chat_history)) {
      if (isValidAgentSlug(aid) && Array.isArray(entries)) {
        chatHistoryByAgent.set(aid.trim().toLowerCase(), cleanHubEntries(entries));
      }
    }
  }
  tabGroups.setUseNativeTabGroups(Boolean(state.settings.useNativeTabGroups));
  syncAgentsWithColorOverrides();
}

const settingsReady = loadSettings();

async function handleWorkerStartup() {
  try {
    chrome.storage?.local?.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});
    await settingsReady;
    updateActionBadge();
    if (state.settings.autoConnect && state.settings.hubUrl && state.settings.token && !intentionalDisconnect) {
      await connectToHub();
    }
  } catch (err) {
    console.error("C-Thru Pane startup failed", err);
  }
}

chrome.runtime.onStartup.addListener(handleWorkerStartup);
chrome.runtime.onInstalled.addListener(handleWorkerStartup);

async function saveSettings(partial) {
  await settingsReady;
  const next = { ...state.settings, ...partial };
  next.safetyMode = normalizeSafetyMode(next.safetyMode);
  next.agentColors = sanitizeAgentColors(next.agentColors);
  next.useNativeTabGroups = Boolean(next.useNativeTabGroups);
  if (JSON.stringify(state.settings) !== JSON.stringify(next)) {
    state.settings = next;
    policyChanged("Settings changed while the action was pending. Retry the action.");
  }
  tabGroups.setUseNativeTabGroups(next.useNativeTabGroups);
  syncAgentsWithColorOverrides();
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
  } else if (recording?.status === "recording") {
    chrome.action.setBadgeText({ text: "REC" }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({ color: "#B91C1C" }).catch(() => {});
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

function getAvailableUpdate() {
  return resolveAvailableUpdate({
    currentVersion: EXTENSION_VERSION,
    latestReleaseVersion: state.latestReleaseVersion,
    hubVersion: state.hubVersion,
    diskVersion: state.diskVersion,
    releaseUrl: state.latestReleaseUrl,
    dismissedVersion: state.dismissedUpdateVersion,
  });
}

async function readDiskVersion() {
  try {
    // For an unpacked extension this reads the folder, not the loaded copy.
    const manifest = await (await fetch(chrome.runtime.getURL("manifest.json"), { cache: "no-store" })).json();
    return String(manifest.version || "");
  } catch {
    return "";
  }
}

async function checkForExtensionUpdate(force = false) {
  await settingsReady;
  if (typeof fetch !== "function") return null;
  const diskVersion = await readDiskVersion();
  if (diskVersion !== state.diskVersion) {
    state.diskVersion = diskVersion;
    await broadcastUiState();
  }
  const now = Date.now();
  if (!force && state.updateCheckAt && now - state.updateCheckAt < UPDATE_CHECK_INTERVAL_MS) {
    return getAvailableUpdate();
  }
  if (updateCheckInFlight) return updateCheckInFlight;

  updateCheckInFlight = (async () => {
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), 5000) : null;
    try {
      const headers = { Accept: "application/vnd.github+json" };
      if (state.updateCheckEtag) {
        headers["If-None-Match"] = state.updateCheckEtag;
      }
      const resp = await fetch(UPDATE_CHECK_URL, {
        method: "GET",
        headers,
        cache: "no-store",
        credentials: "omit",
        ...(controller ? { signal: controller.signal } : {}),
      });
      if (resp.status === 304) {
        state.updateCheckAt = Date.now();
        await chrome.storage.local.set({
          cthru_update_check: {
            latestVersion: state.latestReleaseVersion,
            releaseUrl: state.latestReleaseUrl,
            checkedAt: state.updateCheckAt,
            etag: state.updateCheckEtag,
          },
        }).catch(() => {});
        return { ok: true, update: getAvailableUpdate() };
      }
      if (!resp.ok) return { ok: false, update: getAvailableUpdate() };
      const data = await resp.json();
      const parsed = parseSemver(typeof data?.tag_name === "string" ? data.tag_name : "");
      if (!parsed) return { ok: false, update: getAvailableUpdate() };
      const latestVersion = parsed.join(".");
      const releaseUrl = sanitizeReleaseUrl(data?.html_url);
      const etag = typeof resp.headers?.get === "function" ? (resp.headers.get("etag") || "") : "";
      const changed =
        latestVersion !== state.latestReleaseVersion ||
        releaseUrl !== state.latestReleaseUrl;
      state.latestReleaseVersion = latestVersion;
      state.latestReleaseUrl = releaseUrl;
      state.updateCheckAt = Date.now();
      state.updateCheckEtag = etag;
      await chrome.storage.local.set({
        cthru_update_check: {
          latestVersion,
          releaseUrl,
          checkedAt: state.updateCheckAt,
          etag,
        },
      }).catch(() => {});
      if (changed) {
        await broadcastUiState();
      }
      return { ok: true, update: getAvailableUpdate() };
    } catch {
      // Offline, rate-limited, or timeout: fail silently without disrupting the user.
      return { ok: false, update: getAvailableUpdate() };
    } finally {
      if (timer) clearTimeout(timer);
      updateCheckInFlight = null;
    }
  })();

  const result = await updateCheckInFlight;
  return force ? result : result?.update ?? getAvailableUpdate();
}

async function buildUiStateSnapshot() {
  await settingsReady;
  await recordingReady;
  const agents = syncAgentsWithColorOverrides();
  const attachedTabs = await tabGroups.getAllAttachedSummary(
    getLiveAgentIds(),
    state.settings.blockedDomains
  );
  return {
    settings: {
      ...state.settings,
      hasToken: Boolean(state.settings.token),
      token: "", // never echo raw token to UI
    },
    agents,
    wsStatus: state.wsStatus,
    wsError: state.wsError,
    allowChat: state.allowChat,
    chatHistoryScope: state.chatHistoryScope,
    paused: state.paused,
    approvedDomains: Array.from(state.approvedDomains),
    siteNotes: state.siteNotes || {},
    trustedSites: state.trustedSites || {},
    siteHabits: state.siteHabits || {},
    automations: state.automations,
    recording: publicRecording(),
    attachedTabs,
    pendingApprovals: Array.from(state.pendingApprovals.values()).map((p) => p.record),
    auditLog: state.auditLog.slice(-60),
    extensionVersion: EXTENSION_VERSION,
    updateAvailable: getAvailableUpdate(),
  };
}

async function broadcastUiState() {
  updateActionBadge();
  const snapshot = await buildUiStateSnapshot();
  broadcastUi({ type: "ui:state", state: snapshot });
}

// --- MV3 Keepalive & Alarm-Based Reconnect (survives 30s SW idle suspension) ---

const OFFSCREEN_PATH = "offscreen/offscreen.html";
let offscreenUpdate = Promise.resolve();

async function isOffscreenSender(sender) {
  const url = chrome.runtime.getURL(OFFSCREEN_PATH);
  if (sender.id !== chrome.runtime.id || sender.url !== url || sender.tab) return false;
  if (!chrome.runtime.getContexts) return true;
  if (!sender.documentId) return false;
  const contexts = await chrome.runtime.getContexts({
    contextTypes: ["OFFSCREEN_DOCUMENT"],
    documentUrls: [url],
    documentIds: [sender.documentId],
  });
  return contexts.length > 0;
}

async function hasOffscreenDocument() {
  if (chrome.runtime?.getContexts) {
    const contexts = await chrome.runtime.getContexts({
      contextTypes: ["OFFSCREEN_DOCUMENT"],
      documentUrls: [chrome.runtime.getURL(OFFSCREEN_PATH)],
    });
    return contexts.length > 0;
  }
  if (chrome.offscreen?.hasDocument) {
    return chrome.offscreen.hasDocument();
  }
  return false;
}

function setOffscreenKeepalive(enabled) {
  // Finish an in-flight document operation before starting the next one.
  offscreenUpdate = offscreenUpdate.then(async () => {
    if (!enabled) await chrome.alarms.clear("cthru_keepalive").catch(() => {});
    try {
      if (chrome.offscreen) {
        const open = await hasOffscreenDocument();
        if (enabled && !open) {
          await chrome.offscreen.createDocument({
            url: OFFSCREEN_PATH,
            reasons: ["WORKERS"],
            justification: "Keep C-Thru Pane WebSocket alive while connected to Pi hub",
          });
        } else if (!enabled && open) {
          await chrome.offscreen.closeDocument();
        }
      }
    } catch {
      // The alarm provides a fallback when the offscreen document is unavailable.
    }
    if (enabled && state.wsStatus === "connected") {
      await chrome.alarms.create("cthru_keepalive", { periodInMinutes: 0.5 });
    }
  }).catch(() => {});
  return offscreenUpdate;
}

function scheduleReconnectAlarm() {
  if (intentionalDisconnect) return;
  // Minimum chrome.alarms delay is ~30s in MV3, plus short immediate attempt via 0.1 min
  const delayMin = Math.min(2.0, Math.max(0.1, 0.1 * Math.pow(2, reconnectAttempt)));
  reconnectAttempt = Math.min(reconnectAttempt + 1, 5);
  chrome.alarms.create("cthru_reconnect", { delayInMinutes: delayMin });
}

chrome.alarms.create("cthru_update_check", { periodInMinutes: UPDATE_CHECK_ALARM_MINUTES });

chrome.alarms.onAlarm.addListener(async (alarm) => {
  await settingsReady;
  if (alarm.name === "cthru_update_check") {
    checkForExtensionUpdate(false).catch(() => {});
    return;
  }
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
  for (const entry of state.pendingApprovals.values()) {
    entry.resolve({ approved: false, reason });
  }
}

async function pushStateToHub() {
  const socket = ws;
  if (!socket || socket.readyState !== WebSocket.OPEN) return;
  const attachedTabs = await tabGroups.getAllAttachedSummary(
    getLiveAgentIds(),
    state.settings.blockedDomains
  );
  if (ws !== socket || socket.readyState !== WebSocket.OPEN) return;
  socket.send(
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
  if (!reconnect && (
    state.wsStatus === "connecting" ||
    ws?.readyState === WebSocket.OPEN ||
    ws?.readyState === WebSocket.CONNECTING
  )) return;
  chrome.alarms.clear("cthru_reconnect").catch(() => {});

  if (ws) {
    const oldWs = ws;
    ws = null;
    cancelConnectionWork("Hub socket replaced.");
    setOffscreenKeepalive(false);
    try {
      oldWs.close(1000, "Reconnecting with updated settings");
    } catch {}
  }

  const attempt = ++connectionAttempt;
  const urlCheck = validateHubUrl(state.settings.hubUrl);
  if (!urlCheck.ok) {
    state.wsStatus = "error";
    state.wsError = !state.settings.hubUrl.trim()
      ? formatConnectionDiagnostic({
          hubUrl: state.settings.hubUrl,
          hasToken: Boolean(state.settings.token.trim()),
        })
      : urlCheck.error;
    await broadcastUiState();
    return;
  }
  if (!state.settings.deviceId.trim() || !state.settings.token.trim()) {
    state.wsStatus = "error";
    state.wsError = !state.settings.token.trim()
      ? formatConnectionDiagnostic({
          hubUrl: state.settings.hubUrl,
          hasToken: false,
        })
      : "Device ID and Pairing Token are required.";
    await broadcastUiState();
    return;
  }

  intentionalDisconnect = false;
  state.wsStatus = "connecting";
  state.wsError = "";
  await broadcastUiState().catch(() => {});

  if (attempt !== connectionAttempt) return;
  const boundDeviceId = (state.settings.deviceId || "").trim();
  const boundToken = (state.settings.token || "").trim();
  const boundHubUrl = state.settings.hubUrl;
  let socket;
  try {
    socket = new WebSocket(urlCheck.url);
  } catch (err) {
    state.wsStatus = "error";
    state.wsError = formatConnectionDiagnostic({
      hubUrl: boundHubUrl,
      hasToken: Boolean(boundToken),
      hadOpened: false,
      reason: String(err?.message || err),
    });
    await broadcastUiState();
    scheduleReconnectAlarm();
    return;
  }
  ws = socket;
  let wsHadOpened = false;
  let authRejected = false;
  let sawTransportError = false;

  socket.addEventListener("open", () => {
    if (ws !== socket) return;
    wsHadOpened = true;
    // Security: send token in FIRST WebSocket auth frame, never in URL query string
    socket.send(
      JSON.stringify({
        type: "auth",
        device_id: boundDeviceId,
        token: boundToken,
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
      if (typeof msg.hub_version === "string" && msg.hub_version.trim()) {
        state.hubVersion = msg.hub_version.trim();
      }
      if (Array.isArray(msg.agents)) {
        applyAgentsList(msg.agents);
      }
      if (msg.chat_history_scope || msg.chat_history) {
        applyHubChatHistory(msg.chat_history, msg.chat_history_scope);
      }
      state.siteNotes = msg.site_notes && typeof msg.site_notes === "object" ? msg.site_notes : {};
      state.trustedSites = msg.trusted_sites && typeof msg.trusted_sites === "object" ? msg.trusted_sites : {};
      state.siteHabits = msg.site_habits && typeof msg.site_habits === "object" ? msg.site_habits : {};
      state.automations = Array.isArray(msg.automations) ? msg.automations : [];
      await setOffscreenKeepalive(true);
      if (ws !== socket || state.wsStatus !== "connected") return;
      await pushStateToHub();
      addAudit({ agent: "system", tool: "connect", status: "ok", detail: `Connected as ${msg.device_id}` });
      await broadcastUiState();
      checkForExtensionUpdate().catch(() => {});
    } else if (msg.type === "pong") {
      if (msg.allow_mcp === false) {
        cancelRpcs("MCP control disabled for this device.");
      }
      if (typeof msg.allow_chat === "boolean" && state.allowChat !== msg.allow_chat) {
        state.allowChat = msg.allow_chat;
        await broadcastUiState();
      }
    } else if (msg.type === "cancel_all_rpcs") {
      cancelRpcs(msg.reason || "Action cancelled by Hub.");
    } else if (msg.type === "chat_history_sync") {
      applyHubChatHistory(msg.history, msg.scope);
      await broadcastUiState();
    } else if (msg.type === "automations_sync") {
      state.automations = Array.isArray(msg.automations) ? msg.automations : [];
      await broadcastUiState();
    } else if (msg.type === "automation_alert") {
      // The chat_ prefix makes a click open the side panel.
      chrome.notifications?.create(`chat_auto_${Date.now().toString(36)}`, {
        type: "basic",
        iconUrl: "icons/icon128.png",
        title: `${String(msg.title || "Automation").slice(0, 80)} · C-Thru`,
        message: String(msg.message || "").slice(0, 240),
      }, () => void chrome.runtime.lastError);
    } else if (msg.type === "site_notes_sync") {
      if (msg.site_notes && typeof msg.site_notes === "object") {
        state.siteNotes = msg.site_notes;
        if (msg.trusted_sites && typeof msg.trusted_sites === "object") state.trustedSites = msg.trusted_sites;
        if (msg.site_habits && typeof msg.site_habits === "object") state.siteHabits = msg.site_habits;
        await broadcastUiState();
      }
    } else if (msg.type === "site_notes_ack") {
      const pending = typeof msg.id === "string" ? pendingSiteNotesAcks.get(msg.id) : null;
      if (pending) {
        clearTimeout(pending.timer);
        pendingSiteNotesAcks.delete(msg.id);
        pending.resolve({
          ok: Boolean(msg.ok),
          ...(msg.error ? { error: String(msg.error) } : {}),
          ...(msg.result ? { result: msg.result } : {}),
        });
      }
    } else if (msg.type === "agents_updated") {
      if (Array.isArray(msg.agents)) {
        applyAgentsList(msg.agents);
        await pushStateToHub();
        await broadcastUiState();
      }
    } else if (msg.type === "auth_error") {
      authRejected = true;
      cancelConnectionWork("Hub authentication rejected.");
      clearCachedChatHistory();
      intentionalDisconnect = true;
      state.wsStatus = "error";
      state.wsError = formatConnectionDiagnostic({
        hubUrl: state.settings.hubUrl,
        hasToken: Boolean(state.settings.token.trim()),
        hadOpened: wsHadOpened,
        authError: msg.error || "Authentication rejected",
      });
      setOffscreenKeepalive(false);
      addAudit({ agent: "system", tool: "auth", status: "denied", detail: state.wsError });
      await broadcastUiState();
    } else if (msg.type === "rpc_request") {
      if (state.wsStatus === "connected") {
        handleRpcRequest(msg, socket);
      } else if (msg.id) {
        socket.send(JSON.stringify({
          type: "rpc_result",
          id: msg.id,
          ok: false,
          error: "Extension is still completing connection handshake; retry.",
        }));
      }
    } else if (msg.type === "chat_event") {
      const agentId = chatAgentForRequest(msg.request_id);
      applyChatEventToHistory(msg, agentId);
      if (agentId && (msg.event === "done" || msg.event === "error")) {
        finishChatRequest(agentId);
        notifyChatTurnEnded(agentId, msg).catch(() => {});
      }
      broadcastUi({ type: "ui:chat_event", event: msg });
    }
  });

  socket.addEventListener("error", () => {
    if (ws !== socket) return;
    sawTransportError = true;
    cancelConnectionWork("WebSocket transport error.");
    state.wsStatus = "error";
    if (!authRejected) {
      state.wsError = formatConnectionDiagnostic({
        hubUrl: state.settings.hubUrl,
        hasToken: Boolean(state.settings.token.trim()),
        hadOpened: wsHadOpened,
      });
    }
    setOffscreenKeepalive(false);
    broadcastUiState();
  });

  socket.addEventListener("close", (ev) => {
    if (ws !== socket) return; // stale socket close must not clobber a newer live socket
    ws = null;
    cancelConnectionWork("Disconnected from Pi Hub.");
    setOffscreenKeepalive(false);

    if (authRejected || ev.code === 4001 || ev.code === 4003) {
      clearCachedChatHistory();
      intentionalDisconnect = true;
      state.wsStatus = "error";
      if (!authRejected || !state.wsError) {
        state.wsError = formatConnectionDiagnostic({
          hubUrl: state.settings.hubUrl,
          hasToken: Boolean(state.settings.token.trim()),
          closeCode: ev.code,
          reason: ev.reason || "",
          hadOpened: wsHadOpened,
          authError: authRejected ? "Authentication rejected" : "",
        });
      }
    } else if (ev.code === 4009) {
      // Prevent infinite reconnect ping-pong when two browsers share the same Device ID
      intentionalDisconnect = true;
      state.wsStatus = "error";
      state.wsError = "Replaced by another browser using the same Device ID. Rename one device.";
    } else if (!intentionalDisconnect) {
      state.wsStatus = "disconnected";
      if (!sawTransportError || !state.wsError) {
        state.wsError = formatConnectionDiagnostic({
          hubUrl: state.settings.hubUrl,
          hasToken: Boolean(state.settings.token.trim()),
          closeCode: ev.code,
          reason: ev.reason || "",
          hadOpened: wsHadOpened,
        });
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
  connectionAttempt += 1;
  intentionalDisconnect = true;
  chrome.alarms.clear("cthru_reconnect").catch(() => {});
  cancelConnectionWork("Disconnected by user.");
  if (ws) {
    const oldWs = ws;
    ws = null;
    try {
      oldWs.close(1000, "User disconnected");
    } catch {}
  }
  state.wsStatus = "disconnected";
  state.wsError = "";
  await setOffscreenKeepalive(false);
  await broadcastUiState();
}

// --- Kill Switch / Pause ---

async function setPaused(nextPaused, reason = "User toggled Kill/Pause switch") {
  if (state.paused === Boolean(nextPaused)) return;
  state.paused = Boolean(nextPaused);
  policyChanged(state.paused ? "Paused by Kill Switch." : "Pause state changed.");
  const stored = chrome.storage.local.set({ cthru_paused: state.paused });
  if (state.paused) {
    pickerActiveTabId = null;
    pickerActiveAgentId = null;
    if (ws && ws.readyState === WebSocket.OPEN) {
      for (const [aid, reqId] of activeChatRequests.entries()) {
        ws.send(
          JSON.stringify({
            type: "chat_cancel",
            agent_id: aid,
            request_id: reqId,
            session_id: reqId,
          })
        );
      }
    }
    activeChatAgents.clear();
    activeChatRequests.clear();
    clearAllActiveOverlays("clear");
    cdp.detachAll();
    state.approvedDomains.clear();
    addAudit({ agent: "system", tool: "kill_switch", status: "paused", detail: reason });
  } else {
    rateLimiter.reset();
    chatPostRateLimiter.reset();
    addAudit({ agent: "system", tool: "kill_switch", status: "resumed", detail: "Resumed" });
  }
  await stored;
  await pushStateToHub();
  await broadcastUiState();
}

// --- Approval Queue ---

function clearStaleApprovalNotifications() {
  if (!chrome.notifications?.clear) return;
  for (const notifId of Array.from(activeApprovalNotifications)) {
    if (!state.pendingApprovals.has(notifId)) {
      activeApprovalNotifications.delete(notifId);
      reopenedInPanelNotifications.delete(notifId);
      Promise.resolve(chrome.notifications.clear(notifId)).catch(() => {});
    }
  }
}

async function showApprovalNotification(record) {
  if (!chrome.notifications) return false;
  clearStaleApprovalNotifications();
  try {
    const contexts = await chrome.runtime.getContexts?.({
      contextTypes: ["TAB", "POPUP", "SIDE_PANEL"],
    });
    if (contexts?.length) return false;
  } catch {
    // A failed context lookup still permits desktop approval.
  }
  if (!state.pendingApprovals.has(record.id)) return false;

  const options = buildApprovalNotificationOptions(record);
  try {
    // Use the callback on Chromium versions without promise-based notifications.
    const created = await new Promise((resolve) => {
      chrome.notifications.create(record.id, options, () => resolve(!chrome.runtime.lastError));
    });
    if (created) {
      activeApprovalNotifications.add(record.id);
    }
    return created;
  } catch {
    // The approval remains available through the extension UI.
    return false;
  }
}

chrome.notifications?.onButtonClicked.addListener((id, buttonIndex) => {
  if (buttonIndex !== 0 && buttonIndex !== 1) return;
  const pending = state.pendingApprovals.get(id);
  if (!pending) return;
  if (buttonIndex === 0) {
    if (isHighRiskApprovalNotification(pending.record)) {
      reopenedInPanelNotifications.add(id);
      activeApprovalNotifications.delete(id);
      Promise.resolve(chrome.notifications.clear(id)).catch(() => {});
      openCThruPanel().catch(() => {});
      return;
    }
    pending.resolve({ approved: true, reason: "" });
  } else {
    pending.resolve({ approved: false, reason: "Denied by user" });
  }
});

chrome.notifications?.onClicked?.addListener((id) => {
  if (state.pendingApprovals.has(id)) {
    reopenedInPanelNotifications.add(id);
    activeApprovalNotifications.delete(id);
    Promise.resolve(chrome.notifications.clear(id)).catch(() => {});
    openCThruPanel().catch(() => {});
  } else if (typeof id === "string" && id.startsWith("chat_")) {
    openCThruPanel().catch(() => {});
  }
});

chrome.notifications?.onClosed.addListener((id) => {
  activeApprovalNotifications.delete(id);
  if (reopenedInPanelNotifications.delete(id)) return;
  state.pendingApprovals.get(id)?.resolve({ approved: false, reason: "Approval notification dismissed." });
});

function requestUserApproval(details, rpc) {
  rpc.check();
  // UI approval IDs are unique even if a replacement socket reuses an RPC ID.
  const record = { ...details, id: crypto.randomUUID() };
  return new Promise((resolve) => {
    const finish = (outcome) => {
      if (!state.pendingApprovals.delete(record.id)) return;
      reopenedInPanelNotifications.delete(record.id);
      clearTimeout(timer);
      rpc.signal.removeEventListener("abort", abort);
      notification.then((created) => {
        activeApprovalNotifications.delete(record.id);
        if (created) return chrome.notifications.clear(record.id);
      }).catch(() => {});
      broadcastUiState();
      resolve(outcome);
    };
    const abort = () => finish({ approved: false, reason: rpc.signal.reason.message });
    const timer = setTimeout(
      () => finish({ approved: false, reason: "Approval timed out in browser." }),
      110_000
    );
    state.pendingApprovals.set(record.id, { record, resolve: finish });
    rpc.signal.addEventListener("abort", abort, { once: true });
    const notification = showApprovalNotification(record);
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
    const preview = (probe?.sensitive || probe?.status === "unknown")
      ? "[SENSITIVE INPUT REDACTED]"
      : JSON.stringify(raw); // full text: a cut preview could hide data being sent out
    const target = probe?.label || params.ref;
    const effects = [
      params.clear_first && "[clears field]",
      params.press_enter && "[submits via Enter]",
    ].filter(Boolean);
    return [...effects, `type ${preview}${target ? ` into ${target}` : ""}`].join(" ");
  }
  if (tool === "form_input") {
    const preview = probe?.sensitive || probe?.status === "unknown" ? "[REDACTED]" : JSON.stringify(params.value ?? null);
    return `${probe?.label || params.ref} = ${preview}`;
  }
  if (tool === "file_upload") {
    const files = Array.isArray(params.files) ? params.files : [];
    const desc = files.slice(0, 4).map((f) => {
      const name = String(f?.name || "file").slice(0, 80);
      const mime = typeof f?.mime_type === "string" && f.mime_type.trim() ? f.mime_type.trim().slice(0, 60) : "application/octet-stream";
      const b64Len = typeof f?.content_base64 === "string" ? f.content_base64.replace(/\s+/g, "").length : 0;
      const kb = Math.max(1, Math.round((b64Len * 3) / 4 / 1024));
      return `${name} (${mime}, ~${kb} KB)`;
    }).join(", ") + (files.length > 4 ? `, +${files.length - 4} more` : "");
    const target = probe?.label || params.ref || (Number.isFinite(Number(params.x)) ? `dropzone (${Math.round(params.x)}, ${Math.round(params.y)})` : "target");
    return `upload ${desc || "file(s)"} to ${target}`;
  }
  if (tool === "click") {
    const target = probe?.label ? `${probe.label}${probe.href ? ` (${scrubUrl(probe.href)})` : ""}` : params.ref || `(${params.x}, ${params.y})`;
    return `click ${target}`;
  }
  if (tool === "hover") {
    const target = probe?.label ? `${probe.label}${probe.href ? ` (${scrubUrl(probe.href)})` : ""}` : params.ref || `(${params.x}, ${params.y})`;
    return `hover ${target}`;
  }
  if (tool === "drag") {
    const fromTarget =
      probe?.fromLabel ||
      params.from_ref ||
      (params.from_x !== undefined && params.from_y !== undefined
        ? `(${params.from_x}, ${params.from_y})`
        : "source");
    const toTarget =
      probe?.toLabel ||
      params.to_ref ||
      (params.to_x !== undefined && params.to_y !== undefined
        ? `(${params.to_x}, ${params.to_y})`
        : "target");
    return `drag ${fromTarget} -> ${toTarget}`;
  }
  if (tool === "wait") {
    const secs = params.seconds !== undefined ? Number(params.seconds) : 1;
    return `wait ${Number.isFinite(secs) ? secs : 1}s`;
  }
  if (tool === "zoom_screenshot") {
    if (params.ref) return `zoom_screenshot ${params.ref}`;
    if (params.x !== undefined && params.y !== undefined && params.width !== undefined && params.height !== undefined) {
      return `zoom_screenshot (${params.x}, ${params.y}, ${params.width}x${params.height})`;
    }
    return "zoom_screenshot";
  }
  if (tool === "press_key") {
    return `${(params.modifiers || []).join("+")}${params.modifiers?.length ? "+" : ""}${params.key}`;
  }
  if (tool === "tabs_close") {
    return "";
  }
  if (tool === "scroll") {
    if (params.ref) return `scroll to ${params.ref}`;
    const dir = params.direction || "down";
    const amt = Number(params.amount);
    return Number.isFinite(amt) ? `scroll ${dir} (${Math.round(amt)}px)` : `scroll ${dir}`;
  }
  if (tool === "handle_dialog") {
    const acc = normalizeDialogAccept(params.accept);
    const verb = acc === false ? "dismiss" : "accept";
    return params.prompt_text ? `${verb} dialog with prompt text ${JSON.stringify(String(params.prompt_text))}` : `${verb} dialog`;
  }
  if (tool === "batch") {
    const count = Array.isArray(params.steps) ? params.steps.length : 0;
    const names = Array.isArray(params.steps) ? params.steps.slice(0, 4).map((s) => s?.tool).filter(Boolean) : [];
    return `batch (${count} steps${names.length ? `: ${names.join(" -> ")}${count > 4 ? " ..." : ""}` : ""})`;
  }
  const rest = Object.fromEntries(
    Object.entries(params || {}).filter(([k]) => k !== "tab_id" && k !== "device_id")
  );
  return Object.keys(rest).length > 0 ? JSON.stringify(rest).slice(0, 160) : "";
}

// --- Zero-Trust RPC Execution ---

const SENSITIVE_TARGET_TOOLS = new Set(["click", "hover", "drag", "type_text", "form_input", "file_upload", "press_key"]);

function isCrossOriginNavigation(tool, currentUrl, targetUrl) {
  if (tool !== "navigate" || !targetUrl) return false;
  const low = String(targetUrl).trim().toLowerCase();
  if (low === "back" || low === "forward") return true;
  if (low === "reload") return false;
  if (!currentUrl || isBlankOrNewTabUrl(currentUrl)) return false;
  try {
    return new URL(currentUrl).origin !== new URL(targetUrl).origin;
  } catch {
    return true;
  }
}

function authorizationOrigin(url) {
  if (isBlankOrNewTabUrl(url)) return "";
  const origin = new URL(url).origin;
  return origin === "null" ? url : origin;
}

// Starts a side-panel turn, whether the user typed it or handed a task over.
async function startChatTurn(msg) {
  if (!ws || ws.readyState !== WebSocket.OPEN) {
    return { ok: false, error: "Not connected to Pi Hub." };
  }
  if (!state.allowChat) {
    return { ok: false, error: "Side-panel chat is disabled for this device on the Pi." };
  }
  const chatAgentId = isValidAgentSlug(msg.agentId)
    ? msg.agentId.trim().toLowerCase()
    : state.agents[0]?.id || "antigravity";
  const chatAgentMeta = resolveAgentMeta(chatAgentId);
  activeChatAgents.add(chatAgentId);
  activeChatRequests.set(chatAgentId, msg.requestId);
  const bgHist = getBgChatHistory(chatAgentId);
  const attachedTabs = await tabGroups.getAgentTabs(
    chatAgentId,
    state.settings.blockedDomains,
    chatAgentMeta
  );
  let safePicked = msg.pickedElement || null;
  if (safePicked) {
    const pickedAgent = typeof safePicked.agentId === "string"
      ? safePicked.agentId.trim().toLowerCase()
      : "";
    if (pickedAgent && pickedAgent !== chatAgentId) {
      safePicked = null;
    } else if (Number.isInteger(Number(safePicked.tabId))) {
      const liveTab = await chrome.tabs.get(Number(safePicked.tabId)).catch(() => null);
      const liveOwner = liveTab ? await tabGroups.getTabOwner(liveTab) : null;
      if (!liveTab || (liveOwner && liveOwner !== chatAgentId)) {
        safePicked = null;
      }
    }
  }
  const pickedSummary = safePicked?.element
    ? {
        tag: String(safePicked.element.tag || "").slice(0, 32),
        label: String(
          safePicked.element.text || safePicked.element.ref || ""
        ).slice(0, 120),
      }
    : null;
  bgHist.push(
    {
      role: "user",
      text: String(msg.message || ""),
      ...(pickedSummary ? { picked: pickedSummary } : {}),
    },
    { role: "assistant", text: "", tools: [], requestId: msg.requestId }
  );
  if (bgHist.length > MAX_CHAT_HISTORY_PER_AGENT) {
    bgHist.splice(0, bgHist.length - MAX_CHAT_HISTORY_PER_AGENT);
  }
  scheduleChatHistoryPersist(true);
  const rawModel = typeof msg.model === "string" ? msg.model.trim() : "";
  ws.send(
    JSON.stringify({
      type: "chat_send",
      request_id: msg.requestId,
      agent_id: chatAgentId,
      message: msg.message,
      ...(rawModel ? { model: rawModel.slice(0, 128) } : {}),
      attached_tabs: attachedTabs,
      picked_element: safePicked,
      ...(msg.handoff ? { handoff: msg.handoff } : {}),
      ...(msg.automationId ? { automation_id: msg.automationId } : {}),
      ...(msg.taskValues ? { task_values: msg.taskValues } : {}),
    })
  );
  return { ok: true };
}

async function waitForTabLoad(tabId, signal) {
  const until = performance.now() + 20_000;
  while (performance.now() < until) {
    signal.throwIfAborted();
    const tab = await chrome.tabs.get(tabId);
    if (tab.status === "complete" && !isBlankOrNewTabUrl(tab.url || "")) return tab;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error("The page took too long to load.");
}

function requireAllowedPage(url) {
  const check = checkUrlAllowed(url, state.settings.blockedDomains);
  if (!check.allowed) throw new Error(check.reason);
}

// Opens a page the user chose to watch in a background tab outside every agent's group, reads one element, closes it.
async function runWatchCheck({ url, selector, number }, signal) {
  requireAllowedPage(url);
  const { id: tabId } = await chrome.tabs.create({ url, active: false });
  try {
    const tab = await waitForTabLoad(tabId, signal);
    if (new URL(tab.url).hostname !== new URL(url).hostname) {
      return { error: `The page now opens ${new URL(tab.url).hostname}. Are you still signed in?` };
    }
    // Pages often show a placeholder first, so take the text once it has stopped changing.
    let last = "";
    for (let i = 0; i < 8; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 1200));
      signal.throwIfAborted();
      const [{ result: text = "" } = {}] = await chrome.scripting.executeScript({
        target: { tabId },
        func: (css) => {
          const el = document.querySelector(css);
          return el && !el.matches("input, textarea, select") ? el.innerText.trim().slice(0, 2000) : "";
        },
        args: [String(selector)],
      });
      if (i > 1 && text && text === last && (!number || /\d/.test(text))) return { text };
      last = text;
    }
    return { text: last };
  } finally {
    await chrome.tabs.remove(tabId).catch(() => {});
  }
}

const automationTabs = new Map(); // automation id -> tab it opened last time, reused so tabs don't pile up

// Opens the page the user chose for this automation in a background tab of the agent's group.
async function openAutomationPage(agentId, id, url, signal) {
  requireAllowedPage(url);
  let tab = automationTabs.has(id) ? await chrome.tabs.get(automationTabs.get(id)).catch(() => null) : null;
  if (tab && await tabGroups.getTabOwner(tab) === agentId) {
    await chrome.tabs.update(tab.id, { url });
  } else {
    tab = await chrome.tabs.create({ url, active: false });
    automationTabs.set(id, tab.id);
    await cdp.enqueueTab(tab.id, async () => {
      await tabGroups.attachTab(agentId, tab.id, resolveAgentMeta(agentId));
      await cdp.setTabOwner(tab.id, agentId, url);
    });
  }
  await waitForTabLoad(tab.id, signal);
  await pushStateToHub();
  await broadcastUiState();
}

async function runAutomation(agentId, { id, name, prompt, url }, signal) {
  if (!state.allowChat) throw new Error("Side-panel chat is disabled for this device on the Pi.");
  if (activeChatAgents.has(agentId)) return { status: "busy" };
  if (url) {
    await openAutomationPage(agentId, id, url, signal);
    if (activeChatAgents.has(agentId)) return { status: "busy" };
  }
  const requestId = `req_auto_${crypto.randomUUID()}`;
  const message = `⏱ ${name}: ${prompt}`;
  const started = await startChatTurn({ agentId, requestId, message, automationId: id });
  if (!started.ok) throw new Error(started.error);
  broadcastUi({ type: "ui:turn_started", agentId, requestId, text: message });
  return { status: "started" };
}

// The user pressed Run on a task they recorded. `values` maps a step's index to what they filled in.
async function runTask({ id, agentId, model, values }) {
  const task = state.automations.find((item) => item.kind === "task" && item.id === id);
  if (!task) throw new Error("That task no longer exists.");
  const agent = state.agents.find((a) => a.id === agentId);
  if (!agent || agent.adapter === "mcp") throw new Error("That agent can't chat in the side panel.");
  const requireFree = () => {
    if (state.paused) throw new Error("Agents are paused. Resume them first.");
    if (activeChatAgents.has(agentId)) throw new Error(`${agent.name} is busy. Try again when it has finished.`);
  };
  requireFree();
  if (task.url) {
    await openAutomationPage(agentId, id, task.url, AbortSignal.timeout(45_000));
    requireFree();
  }
  const given = task.steps.flatMap((step, i) => (step.ask ? [`${step.label || `Step ${i + 1}`}: ${values?.[i] || "-"}`] : []));
  const message = [`Run "${task.name}"`, ...given].join("\n");
  const requestId = `req_task_${crypto.randomUUID()}`;
  const started = await startChatTurn({ agentId, requestId, message, model, automationId: id, taskValues: values || {} });
  if (!started.ok) throw new Error(started.error);
  broadcastUi({ type: "ui:turn_started", agentId, requestId, text: message });
}

// --- Show an agent once: records what the user does in one tab ---

// { tabId, status: "recording" | "review", steps, notice, startedAt, lastAt }. In session storage (memory only),
// so it survives a worker restart but not the browser closing.
let recording = null;
const RECORDING_KEY = "cthru_recording";
const recordingReady = chrome.storage.session.get(RECORDING_KEY)
  .then((saved) => { recording ??= saved?.[RECORDING_KEY] || null; })
  .catch(() => {});

function publicRecording() {
  return recording && { status: recording.status, steps: recording.steps, notice: recording.notice };
}

async function setRecording(next) {
  recording = next;
  await (next ? chrome.storage.session.set({ [RECORDING_KEY]: next }) : chrome.storage.session.remove(RECORDING_KEY)).catch(() => {});
  await broadcastUiState();
}

function injectRecorder(tabId) {
  return chrome.scripting.executeScript({
    target: { tabId, allFrames: true }, files: ["content/recorder.js"], injectImmediately: true,
  });
}

async function startRecording() {
  if (recording) throw new Error("You're already showing an agent something. Finish or cancel that first.");
  const tab = await getActiveWebpageTab();
  if (!tab?.id || !/^https?:/i.test(tab.url || "")) throw new Error("Open the page where the task starts, then try again.");
  requireAllowedPage(tab.url);
  const owner = await tabGroups.getTabOwner(tab);
  if (owner && activeChatAgents.has(owner)) throw new Error(`${resolveAgentMeta(owner).name} is working in this tab. Wait until it has finished.`);
  const now = Date.now();
  const steps = [{ do: "open", value: recordedUrl(tab.url, { keepQuery: true }) }];
  await setRecording({ tabId: tab.id, status: "recording", steps, notice: "", startedAt: now, lastAt: now });
  try {
    await injectRecorder(tab.id);
  } catch {
    await setRecording(null);
    throw new Error("C-Thru can't record on this page. Reload it and try again.");
  }
}

async function finishRecording(notice = "") {
  if (recording?.status !== "recording") return;
  const { tabId } = recording;
  // Text still being typed becomes a step first.
  await chrome.scripting.executeScript({ target: { tabId, allFrames: true }, func: () => globalThis.__cthruStopRecording?.() }).catch(() => {});
  await new Promise((resolve) => setTimeout(resolve, 100));
  if (recording) await setRecording({ ...recording, status: "review", notice });
}

async function recordStep(step) {
  if (Date.now() - recording.startedAt > MAX_RECORDING_MS) return finishRecording("Recording stopped after 30 minutes.");
  await setRecording({ ...recording, steps: addRecordedStep(recording.steps, step), lastAt: Date.now() });
  if (recording?.steps.length >= MAX_RECORDED_STEPS) await finishRecording(`Recording stopped at ${MAX_RECORDED_STEPS} steps, the most a task can have.`);
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  await recordingReady;
  if (recording?.status !== "recording" || tabId !== recording.tabId) return;
  const url = changeInfo.url || tab?.url || "";
  if (!checkUrlAllowed(url, state.settings.blockedDomains).allowed) return;
  if (changeInfo.status) injectRecorder(tabId).catch(() => {});
  if (!changeInfo.url) return;
  // A click explains most page changes. A new site long after the last step was typed in the address bar.
  const { lastAt, host = new URL(recording.steps[0].value).host } = recording;
  const next = new URL(url).host;
  recording.host = next;
  if (next !== host && Date.now() - lastAt > 5000) await recordStep({ do: "open", value: recordedUrl(url) });
});

chrome.tabs.onCreated?.addListener(async (tab) => {
  await recordingReady;
  if (recording?.status === "recording" && tab?.openerTabId === recording.tabId) {
    await setRecording({ ...recording, notice: "That opened a new tab. Only the first tab is recorded." });
  }
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  await recordingReady;
  if (recording?.tabId === tabId) await finishRecording("The tab was closed, so recording stopped.");
});

// Moves tabs between agents. All or nothing: if one can't move, the others go back.
async function moveTabs(from, to, tabIds) {
  const target = state.agents.find((a) => a.id === to);
  if (!target || target.adapter === "mcp") throw new Error(`${to} can't chat in the side panel.`);
  if (to === from) throw new Error("Pick a different agent to hand off to.");
  if (activeChatAgents.has(to)) throw new Error(`${target.name} is busy. Try again when it has finished.`);
  const tabs = [];
  for (const id of new Set(tabIds.map(Number))) {
    const tab = await chrome.tabs.get(id).catch(() => null);
    if (!tab) continue; // closed meanwhile
    if (await tabGroups.getTabOwner(tab) !== from) throw new Error(`Tab ${id} is not attached to ${resolveAgentMeta(from).name}.`);
    tabs.push(tab);
  }
  const assign = (agentId, tab) => cdp.enqueueTab(tab.id, async () => {
    await tabGroups.attachTab(agentId, tab.id, resolveAgentMeta(agentId));
    await cdp.setTabOwner(tab.id, agentId, tab.url || "");
  });
  const moved = [];
  try {
    for (const tab of tabs) {
      cancelRpcs("Tab was handed to another agent.", (rpc) => rpc.tabId === tab.id);
      moved.push(tab);
      await assign(to, tab);
    }
  } catch (error) {
    for (const tab of moved) await assign(from, tab).catch(() => {});
    throw error;
  } finally {
    await pushStateToHub();
    await broadcastUiState();
  }
  addAudit({ agent: from, tool: "handoff", status: "ok", detail: `To ${target.name} with ${tabs.length} tab(s)` });
  return tabs.length;
}

async function handleRpcRequest(msg, originSocket) {
  const { id, agent_id: rawAgent, agent_meta: rawAgentMeta, tool, params = {} } = msg;
  const reply = (ok, value) => {
    if (ws !== originSocket || originSocket.readyState !== WebSocket.OPEN) return;
    originSocket.send(JSON.stringify(ok
      ? { type: "rpc_result", id, ok, result: value }
      : { type: "rpc_result", id, ok, error: String(value) }));
  };

  const controller = new AbortController();
  const needsApprovalBudget = tool === "agent_permission" || MUTATING_TOOLS.has(tool) || (tool === "tabs_context" && params.create_if_empty);
  // Leave time to deliver the result before the hub's 35s / 120s deadline.
  const deadline = performance.now() + (needsApprovalBudget ? 118_000 : 33_000);
  const revision = state.policyRevision;
  const safetyMode = state.settings.safetyMode;
  const timeout = () => controller.abort(new Error("Browser RPC timed out."));
  const timer = setTimeout(timeout, deadline - performance.now());
  const rpc = {
    controller,
    tool,
    signal: controller.signal,
    tabId: null,
    agentId: null,
    verifyTab: null,
    check() {
      if (performance.now() >= deadline) timeout();
      controller.signal.throwIfAborted();
      if (state.paused) throw new Error("Device is PAUSED via the Kill/Pause switch.");
      if (ws !== originSocket || originSocket.readyState !== WebSocket.OPEN) {
        throw new Error("Hub connection changed.");
      }
      if (revision !== state.policyRevision || safetyMode !== state.settings.safetyMode) {
        throw new Error("Browser authorization changed. Retry the action.");
      }
    },
  };
  activeRpcs.add(rpc);

  try {
    const result = await withAbort(run(), rpc.signal);
    rpc.check();
    reply(true, result);
  } catch (error) {
    reply(false, error?.message || String(error));
  } finally {
    clearTimeout(timer);
    activeRpcs.delete(rpc);
  }

  async function run() {
    await settingsReady;
    rpc.check();
    if (!isValidAgentSlug(rawAgent)) throw new Error(`Invalid agent_id '${rawAgent}'`);
    // The Hub's own timer, not an agent: must not be registered as one.
    if (tool === "watch_check") return runWatchCheck(params, rpc.signal);
    const agentId = rawAgent.trim().toLowerCase();
    rpc.agentId = agentId;
    const agentMeta = resolveAgentMeta(agentId, rawAgentMeta);

    // Circuit breaker on mutating actions (batch charges per mutating step inside the batch runner)
    if (tool !== "batch" && MUTATING_TOOLS.has(tool) && !rateLimiter.allow(agentId)) {
      await setPaused(true, `Circuit breaker tripped: ${agentMeta.name} exceeded 30 actions/min`);
      throw new Error(`Circuit breaker tripped for ${agentMeta.name}; browser paused automatically.`);
    }

    // The Hub asks before an agent uses its own shell or files in a chat that involves an untrusted site.
    // This applies in every safety mode: it protects the Hub machine, not the page.
    if (tool === "agent_permission") {
      const sites = (Array.isArray(params.sites) ? params.sites : []).map(String);
      const outcome = await requestUserApproval({
        agentId,
        agentName: agentMeta.name,
        agentColor: agentMeta.color,
        tool,
        action: String(params.action || "a tool"),
        summary: String(params.detail || ""),
        reason: [
          params.flagged ? `${agentMeta.name} flagged this as risky: ${String(params.flagged)}.` : "",
          sites.length
            ? `Runs on your Hub machine. This chat involves ${sites.join(", ")}, which you haven't trusted.`
            : "Runs on your Hub machine.",
        ].filter(Boolean).join(" "),
        trustSites: params.can_trust === true ? sites : [],
      }, rpc);
      addAudit({
        agent: agentId,
        tool,
        status: outcome.approved ? "ok" : "denied",
        detail: `${params.action}: ${String(params.detail || "").slice(0, 120)}`,
      });
      return { approved: outcome.approved, trust_sites: outcome.approved && outcome.trustSites === true };
    }

    // Only the Hub's own timers send this; it is not a tool agents can call.
    if (tool === "automation_run") return runAutomation(agentId, params, rpc.signal);

    // Starts another agent with its own powers, so the user approves the full brief in every mode.
    if (tool === "handoff") {
      if (!state.allowChat) throw new Error("Side-panel chat is disabled for this device on the Pi.");
      if (safetyMode === "read_only") throw new Error("Handoff is disabled in Read-Only mode.");
      if (agentHandoffs >= MAX_AGENT_HANDOFFS) {
        throw new Error("Too many handoffs in a row. Ask the user to continue in the side panel.");
      }
      const to = String(params.to_agent || "").trim().toLowerCase();
      const target = state.agents.find((a) => a.id === to && a.adapter !== "mcp");
      if (!target) throw new Error(`Unknown agent '${to}'. Available: ${state.agents.filter((a) => a.adapter !== "mcp").map((a) => a.id).join(", ")}.`);
      const brief = String(params.brief || "").trim().slice(0, 2000);
      if (!brief) throw new Error("Missing non-empty 'brief' parameter.");
      const tabIds = Array.isArray(params.tab_ids) ? params.tab_ids : [];
      const tabs = await Promise.all(tabIds.map((id) => chrome.tabs.get(Number(id)).catch(() => null)));
      for (const tab of tabs) {
        if (!tab || await tabGroups.getTabOwner(tab) !== agentId) throw new Error("You can only hand over tabs attached to you.");
      }
      const outcome = await requestUserApproval({
        agentId,
        agentName: agentMeta.name,
        agentColor: agentMeta.color,
        tool,
        action: target.name,
        summary: brief,
        reason: tabs.length
          ? `${target.name} gets these instructions and takes over: ${tabs.map((t) => `${t.title || "Untitled"} (${URL.parse?.(t.url)?.hostname || "blank"})`).join(", ")}`
          : `${target.name} gets these instructions. No tabs move.`,
      }, rpc);
      if (!outcome.approved) throw new Error("User denied the handoff.");
      rpc.check();
      await moveTabs(agentId, to, tabIds);
      agentHandoffs += 1;
      const requestId = `req_handoff_${crypto.randomUUID()}`;
      const message = `From ${agentMeta.name}: ${brief}`;
      const started = await startChatTurn({ agentId: to, requestId, message, handoff: { from: agentId } });
      if (!started.ok) throw new Error(started.error);
      broadcastUi({ type: "ui:turn_started", agentId: to, requestId, text: message });
      return { status: "started", agent: to, tabs_moved: tabs.length };
    }

    // 0. Handle chat_post (post an agent message into the side-panel chat without touching any webpage)
    if (tool === "chat_post") {
      if (state.paused) {
        throw new Error("Device is PAUSED via the Kill/Pause switch.");
      }
      if (!state.allowChat) {
        throw new Error("Side-panel chat is disabled for this device on the Pi.");
      }
      if (!chatPostRateLimiter.allow(agentId)) {
        throw new Error(`Rate limit exceeded for chat_post (max 10/min for ${agentMeta.name}).`);
      }
      const text = String(params.message || "").trim().slice(0, 16_000);
      if (!text) {
        throw new Error("Missing non-empty 'message' parameter.");
      }
      const switchAgent = params.switch_agent === true;
      const shouldNotify = params.notify !== false;
      const entry = { role: "assistant", text, tools: [], source: "mcp" };
      const bgHist = getBgChatHistory(agentId);
      bgHist.push(entry);
      if (bgHist.length > MAX_CHAT_HISTORY_PER_AGENT) {
        bgHist.splice(0, bgHist.length - MAX_CHAT_HISTORY_PER_AGENT);
      }
      scheduleChatHistoryPersist(true);
      let uiOpen = false;
      try {
        const contexts = await chrome.runtime.getContexts?.({
          contextTypes: ["TAB", "POPUP", "SIDE_PANEL"],
        });
        uiOpen = Boolean(contexts?.length);
      } catch {
        uiOpen = false;
      }
      if (switchAgent && !uiOpen) {
        chrome.storage.local.set({ cthru_selected_agent: agentId }).catch(() => {});
      }
      broadcastUi({
        type: "ui:chat_post",
        agentId,
        entry,
        switchAgent,
      });
      let notified = false;
      if (!uiOpen && shouldNotify && chrome.notifications) {
        const notifId = `chat_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
        try {
          notified = await new Promise((resolve) => {
            chrome.notifications.create(
              notifId,
              {
                type: "basic",
                iconUrl: "icons/icon128.png",
                title: `${agentMeta.name} · C-Thru`,
                message: text.slice(0, 240),
              },
              () => resolve(!chrome.runtime.lastError)
            );
          });
        } catch {
          notified = false;
        }
      }
      addAudit({
        agent: agentId,
        tool,
        status: "ok",
        detail: text.slice(0, 120),
      });
      return { ok: true, agent: agentId, ui_open: uiOpen, notified };
    }

    // 1. Handle tabs_context (read-only list of agent's opted-in tabs)
    if (tool === "tabs_context") {
      let tabs = await tabGroups.getAgentTabs(agentId, state.settings.blockedDomains, agentMeta);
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
          }, rpc);
          if (!outcome.approved) throw new Error(outcome.reason || "Denied by user");
        }
        await tabGroups.createBackgroundTab(agentId, "about:blank", lastNormalWindowId, agentMeta, rpc.check);
        tabs = await tabGroups.getAgentTabs(agentId, state.settings.blockedDomains, agentMeta);
        await pushStateToHub();
        await broadcastUiState();
      }
      addAudit({ agent: agentId, tool, status: "ok", detail: `${tabs.length} tab(s)` });
      return { agent: agentId, tabs };
    }

    // 2. Handle tabs_create (background tab inside agent's group)
    if (tool === "tabs_create") {
      const targetUrl = params.url || "about:blank";
      const policy = evaluateActionPolicy({
        tool,
        agentId,
        safetyMode: state.settings.safetyMode,
        paused: state.paused,
        targetUrl,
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
        }, rpc);
        if (!outcome.approved) {
          addAudit({ agent: agentId, tool, status: "denied", detail: "User denied" });
          throw new Error(outcome.reason || "Action denied by user.");
        }
      }
      const tab = await tabGroups.createBackgroundTab(agentId, targetUrl, lastNormalWindowId, agentMeta, rpc.check);
      await pushStateToHub();
      await broadcastUiState();
      addAudit({ agent: agentId, tool, status: "ok", detail: `tab ${tab.id} (${scrubUrl(targetUrl)})` });
      return { tab_id: tab.id, url: scrubUrl(targetUrl) };
    }

    // 3. All other tools require a tab_id strictly inside this agent's opted-in group!
    const tabId = Number(params.tab_id);
    if (!Number.isInteger(tabId)) {
      throw new Error("Missing or invalid integer 'tab_id'. Call tabs_context first.");
    }
    rpc.tabId = tabId;

    const INTERACTIVE_NAV_TOOLS = new Set(["click", "press_key", "type_text", "form_input", "file_upload", "handle_dialog"]);
    const MAX_BATCH_OUTPUT_CHARS = 48_000;
    const fitStepResultToBudget = (stepResult, remainingChars) => {
      const serialized = JSON.stringify(stepResult);
      if (!serialized || serialized.length <= remainingChars) {
        return { value: stepResult, used: serialized ? serialized.length : 0, truncated: false };
      }
      if (stepResult && typeof stepResult === "object" && !Array.isArray(stepResult)) {
        const clone = { ...stepResult, truncated: true };
        const allowance = Math.max(200, remainingChars - 400);
        for (const field of ["text", "preview"]) {
          if (typeof clone[field] === "string" && clone[field].length > allowance) {
            clone[field] = clone[field].slice(0, allowance) + "\n...[TRUNCATED IN BATCH]";
          }
        }
        const trimmed = JSON.stringify(clone);
        if (trimmed && trimmed.length <= Math.max(remainingChars, 800)) {
          return { value: clone, used: trimmed.length, truncated: true };
        }
      }
      const fallback = { ok: Boolean(stepResult?.ok ?? true), truncated: true, note: "Step output omitted due to batch size budget." };
      return { value: fallback, used: JSON.stringify(fallback).length, truncated: true };
    };

    const executeTabTool = async (stepTool, stepParams, { overlayLabel = null, audit = true, expectedUrl = null } = {}) => {
      if (stepTool === "handle_dialog" && normalizeDialogAccept(stepParams.accept) === null) {
        throw new Error("handle_dialog 'accept' must be a boolean (true or false).");
      }
      const tab = await tabGroups.assertTabOptedIn(agentId, tabId, agentMeta);
      const currentUrl = tab.url || "";
      const strict = safetyMode === "work_strict";
      cdp.setPolicy({ strict, extraBlockedDomains: state.settings.blockedDomains });
      const expectedOrigin = authorizationOrigin(currentUrl);
      const verifyTab = async () => {
        const freshTab = await tabGroups.assertTabOptedIn(agentId, tabId, agentMeta);
        const freshUrl = freshTab.url || "";
        if (authorizationOrigin(freshUrl) !== expectedOrigin) {
          throw new Error("Aborted: tab origin changed while the action was pending.");
        }
        if (expectedUrl && stepTool !== "navigate" && freshUrl && freshUrl !== expectedUrl) {
          throw new Error("Aborted: tab URL changed while the batch step was pending.");
        }
        if (stepTool !== "tabs_close" && !(stepTool === "navigate" && isBlankOrNewTabUrl(freshUrl))) {
          if (isFileUrl(freshUrl) && !(await canAccessFileUrls())) {
            throw new Error(`Aborted: ${FILE_ACCESS_HINT}`);
          }
          const check = checkUrlAllowed(freshUrl, state.settings.blockedDomains, { allowFileScheme: true });
          if (!check.allowed) throw new Error(`Aborted: ${check.reason}`);
        }
        rpc.check();
        return freshUrl;
      };
      rpc.verifyTab = verifyTab;
      const frameOrigin = () => cdp.frameOriginFor(
        tabId,
        stepTool === "drag" ? [stepParams.from_ref, stepParams.to_ref] : [stepParams.ref]
      );
      const evaluate = (url, probe) => evaluateActionPolicy({
        tool: stepTool,
        agentId,
        safetyMode: state.settings.safetyMode,
        paused: state.paused,
        currentUrl: url,
        targetUrl: stepTool === "navigate" ? stepParams.url : undefined,
        isSensitiveTarget: Boolean(probe?.sensitive || probe?.status === "unknown"),
        frameOrigin: frameOrigin(),
        approvedDomains: state.approvedDomains,
        extraBlockedDomains: state.settings.blockedDomains,
      });
      const preliminary = evaluate(currentUrl, {});
      if (preliminary.decision === "deny") throw new Error(preliminary.reason);
      const busyLabel = overlayLabel || `${agentMeta.name}: ${stepTool}`;
      if (preliminary.decision === "allow" && stepTool !== "tabs_close" && !isBlankOrNewTabUrl(currentUrl)) {
        // Show tab border & working notch immediately before CDP attach / sensitive-target probing
        markOverlayBusy(tabId, agentMeta, busyLabel).catch(() => {});
      }

      const inspect = async () => {
        if (!SENSITIVE_TARGET_TOOLS.has(stepTool)) return {};
        if (stepTool === "drag") {
          const [from, to] = await Promise.all([
            cdp.probeSensitiveTarget(tabId, { ref: stepParams.from_ref, x: stepParams.from_x, y: stepParams.from_y }),
            cdp.probeSensitiveTarget(tabId, { ref: stepParams.to_ref, x: stepParams.to_x, y: stepParams.to_y }),
          ]);
          return {
            status: from.status === "unknown" || to.status === "unknown" ? "unknown" : "known",
            sensitive: from.sensitive || to.sensitive,
            fromLabel: from.label,
            toLabel: to.label,
          };
        }
        return cdp.probeSensitiveTarget(tabId, {
          ref: stepTool === "press_key" ? undefined : stepParams.ref,
          x: stepTool === "click" || stepTool === "hover" || stepTool === "file_upload" ? stepParams.x : undefined,
          y: stepTool === "click" || stepTool === "hover" || stepTool === "file_upload" ? stepParams.y : undefined,
          checkActive: stepTool === "press_key" || (stepTool === "type_text" && !stepParams.ref),
        });
      };
      const checkProbe = (probe) => {
        if (strict && probe.status === "unknown") {
          throw new Error("Blocked in Work Strict: could not inspect the input target.");
        }
      };
      const preflight = async () => {
        const url = await verifyTab();
        await cdp.setTabOwner(tabId, agentId, url);
        return inspect();
      };
      const probe = SENSITIVE_TARGET_TOOLS.has(stepTool)
        ? await cdp.enqueueTab(tabId, preflight, rpc)
        : {};
      rpc.check();
      checkProbe(probe);
      const policy = evaluate(currentUrl, probe);
      const approvedFrameOrigin = frameOrigin();

      if (policy.decision === "deny") {
        if (audit) addAudit({ agent: agentId, tool: stepTool, status: "denied", detail: policy.reason });
        throw new Error(policy.reason);
      }

      let allowDomain = "";
      let userApprovedSensitive = false;
      if (policy.decision === "prompt") {
        let domain = "";
        try {
          if (!isBlankOrNewTabUrl(currentUrl)) {
            domain = new URL(approvedFrameOrigin || currentUrl).hostname.toLowerCase().replace(/\.$/, "");
          }
        } catch {}
        const outcome = await requestUserApproval({
          agentId,
          agentName: agentMeta.name,
          agentColor: agentMeta.color,
          tool: stepTool,
          tabId,
          tabTitle: tab.title || "(untitled)",
          tabUrl: scrubUrl(currentUrl),
          summary: summarizeParams(stepTool, stepParams, probe),
          reason: policy.reason,
          risk: policy.risk,
          domain,
          sensitive: Boolean(probe?.sensitive || probe?.status === "unknown"),
          crossOrigin: isCrossOriginNavigation(stepTool, currentUrl, stepParams.url),
          canAllowDomain:
            Boolean(domain) &&
            stepTool !== "javascript_eval" &&
            stepTool !== "navigate" &&
            stepTool !== "tabs_close" &&
            stepTool !== "file_upload" &&
            !probe.sensitive && probe.status !== "unknown" &&
            state.settings.safetyMode === "home_balanced",
        }, rpc);
        if (!outcome.approved) {
          if (audit) addAudit({ agent: agentId, tool: stepTool, status: "denied", detail: "User denied" });
          throw new Error(outcome.reason || "Action denied by user.");
        }
        rpc.check();
        userApprovedSensitive = Boolean(probe?.sensitive || probe?.status === "unknown");
        if (outcome.allowDomain && domain && !probe.sensitive && probe.status !== "unknown" &&
            safetyMode === "home_balanced" && !["javascript_eval", "navigate", "tabs_close", "file_upload"].includes(stepTool)) {
          allowDomain = domain;
        }
      }

      const result = await cdp.enqueueTab(tabId, async () => {
        const liveProbe = await preflight();
        checkProbe(liveProbe);
        if (
          policy.decision === "prompt" &&
          SENSITIVE_TARGET_TOOLS.has(stepTool) &&
          probe?.status === "known" &&
          (liveProbe?.status !== "known" ||
            (probe.label || "") !== (liveProbe?.label || "") ||
            (probe.href || "") !== (liveProbe?.href || ""))
        ) {
          throw new Error("Aborted: target element changed after user approval. Please re-read the page and retry.");
        }
        rpc.check();
        try {
          await markOverlayBusy(tabId, agentMeta, busyLabel);
          const freshUrl = await verifyTab();
          rpc.check();
          if (frameOrigin() !== approvedFrameOrigin) {
            throw new Error("Aborted: embedded frame changed while the action was pending. Call read_page again.");
          }
          const livePolicy = evaluate(freshUrl, liveProbe);
          if (livePolicy.decision === "deny") throw new Error(livePolicy.reason);
          if ((livePolicy.decision === "prompt" && policy.decision !== "prompt") ||
              ((liveProbe.sensitive || liveProbe.status === "unknown") && !userApprovedSensitive)) {
            throw new Error("Authorization changed before execution. Retry for approval.");
          }
          if (allowDomain && liveProbe.status !== "unknown" && !liveProbe.sensitive) {
            state.approvedDomains.add(`${agentId}:${allowDomain}`);
            broadcastUiState();
          }
          switch (stepTool) {
            case "tabs_close":
              await clearOverlayState(tabId, { notify: "none" });
              await cdp.detachTab(tabId);
              cdp.clearTabBuffers(tabId);
              await verifyTab();
              rpc.check();
              rpc.closingTab = true;
              await chrome.tabs.remove(tabId);
              await pushStateToHub();
              await broadcastUiState();
              return { closed: tabId };
            case "read_page":
              return await cdp.readPage(tabId, {
                ...stepParams,
                strict,
                extraBlockedDomains: state.settings.blockedDomains,
              });
            case "get_page_text":
              return await cdp.getPageText(tabId);
            case "find_elements":
              return await cdp.findElements(tabId, stepParams.query);
            case "screenshot":
              return await cdp.screenshot(tabId, stepParams);
            case "zoom_screenshot":
              return await cdp.zoomScreenshot(tabId, stepParams);
            case "navigate":
              return await cdp.navigate(tabId, agentMeta, {
                ...stepParams,
                extraBlockedDomains: state.settings.blockedDomains,
              });
            case "click": {
              const clickTrack = { agentId, agentMeta, openedTabs: [] };
              activeClicksByTab.set(tabId, clickTrack);
              let clickRes;
              try {
                clickRes = await cdp.click(tabId, agentMeta, { ...stepParams, allowSensitive: userApprovedSensitive, strict });
              } finally {
                activeClicksByTab.delete(tabId);
              }
              const interceptedUrls = Array.isArray(clickRes?._interceptedNewTabUrls)
                ? clickRes._interceptedNewTabUrls
                : [];
              if (clickRes && "_interceptedNewTabUrls" in clickRes) {
                delete clickRes._interceptedNewTabUrls;
              }
              if (interceptedUrls.length > 0 || clickTrack.openedTabs.length > 0) {
                const tabExtras = await handleClickOpenedTabs(tabId, agentId, agentMeta, {
                  safetyMode,
                  interceptedUrls,
                  createdTabs: clickTrack.openedTabs,
                });
                if (tabExtras.opened_tabs.length > 0) {
                  clickRes.opened_tabs = tabExtras.opened_tabs;
                  clickRes.hint = "Link opened in background tab(s) attached to your group; pass tab_id to interact with it.";
                }
                if (tabExtras.blocked_new_tabs.length > 0) {
                  clickRes.blocked_new_tabs = tabExtras.blocked_new_tabs;
                }
              }
              return clickRes;
            }
            case "hover":
              return await cdp.hover(tabId, agentMeta, { ...stepParams, allowSensitive: userApprovedSensitive, strict });
            case "drag":
              return await cdp.drag(tabId, agentMeta, { ...stepParams, allowSensitive: userApprovedSensitive, strict });
            case "wait":
              return await cdp.wait(tabId, stepParams);
            case "type_text":
              return await cdp.typeText(tabId, agentMeta, { ...stepParams, allowSensitive: userApprovedSensitive, strict });
            case "press_key":
              return await cdp.pressKey(tabId, agentMeta, { ...stepParams, allowSensitive: userApprovedSensitive, strict });
            case "scroll":
              return await cdp.scroll(tabId, agentMeta, stepParams);
            case "form_input":
              return await cdp.formInput(tabId, agentMeta, { ...stepParams, allowSensitive: userApprovedSensitive, strict });
            case "file_upload":
              return await cdp.fileUpload(tabId, agentMeta, { ...stepParams, allowSensitive: userApprovedSensitive, strict });
            case "handle_dialog":
              return await cdp.handleDialog(tabId, agentMeta, stepParams);
            case "read_console_messages":
              await cdp.ensureAttached(tabId);
              return cdp.readConsoleMessages(tabId, stepParams);
            case "read_network_requests":
              await cdp.ensureAttached(tabId);
              return cdp.readNetworkRequests(tabId, stepParams);
            case "javascript_eval":
              return await cdp.javascriptEval(tabId, stepParams.expression);
            default:
              throw new Error(`Unsupported tool '${stepTool}'`);
          }
        } finally {
          scheduleOverlayIdle(tabId, agentMeta);
        }
      }, rpc);

      if (stepTool === "navigate") {
        await tabGroups.assertTabOptedIn(agentId, tabId, agentMeta);
      } else if (INTERACTIVE_NAV_TOOLS.has(stepTool)) {
        const freshTab = await tabGroups.assertTabOptedIn(agentId, tabId, agentMeta);
        const freshUrl = freshTab.url || "";
        if (!isBlankOrNewTabUrl(freshUrl)) {
          if (isFileUrl(freshUrl) && !(await canAccessFileUrls())) {
            await cdp.detachTab(tabId);
            cdp.clearTabBuffers(tabId);
            await clearOverlayState(tabId, { notify: "clear" });
            throw new Error(`Navigation landed on blocked destination (${FILE_ACCESS_HINT}); debugger detached.`);
          }
          const check = checkUrlAllowed(freshUrl, state.settings.blockedDomains, { allowFileScheme: true });
          if (!check.allowed) {
            await cdp.detachTab(tabId);
            cdp.clearTabBuffers(tabId);
            await clearOverlayState(tabId, { notify: "clear" });
            throw new Error(`Navigation landed on blocked destination (${check.reason}); debugger detached.`);
          }
        }
        if (authorizationOrigin(freshUrl) !== expectedOrigin && result && typeof result === "object") {
          result.navigated = true;
          result.url = scrubUrl(freshUrl);
        }
      } else if (stepTool !== "tabs_close") {
        await verifyTab();
      }
      rpc.check();
      if (audit) {
        addAudit({
          agent: agentId,
          tool: stepTool,
          status: "ok",
          detail: summarizeParams(stepTool, stepParams, probe).slice(0, 160),
        });
      }
      return result;
    };

    if (tool === "batch") {
      if (state.paused) {
        throw new Error("Device is PAUSED via Kill/Pause switch.");
      }
      const validation = validateBatchSteps(params.steps, tabId);
      if (!validation.ok) {
        throw new Error(validation.error);
      }
      const steps = validation.steps;
      const stopOnNav = params.stop_on_navigation !== false;
      const initialTab = await tabGroups.assertTabOptedIn(agentId, tabId, agentMeta);
      let batchExpectedUrl = initialTab.url || "";
      let prevStepWasNav = false;
      const results = [];
      let usedBudget = 0;
      let batchOutputTruncated = false;

      const settleAndStopOnNavigation = async (completedCount, fallbackUrl = "") => {
        let settledTab = await chrome.tabs.get(tabId).catch(() => null);
        const deadline = Date.now() + 3000;
        while (settledTab?.status === "loading" && Date.now() < deadline) {
          rpc.check();
          await withAbort(new Promise((r) => setTimeout(r, 100)), rpc.signal);
          settledTab = await chrome.tabs.get(tabId).catch(() => null);
        }
        const verifiedTab = await tabGroups.assertTabOptedIn(agentId, tabId, agentMeta);
        const finalUrl = verifiedTab.url || settledTab?.url || fallbackUrl || "";
        addAudit({ agent: agentId, tool, status: "ok", detail: `stopped after step ${completedCount}/${steps.length} (navigated)` });
        return {
          ok: true,
          stopped_early: true,
          stopped_reason: "navigation",
          navigated_to: scrubUrl(finalUrl),
          completed_steps: completedCount,
          total_steps: steps.length,
          ...(batchOutputTruncated ? { output_truncated: true } : {}),
          hint: "Page navigated during batch; call read_page before continuing.",
          results,
        };
      };

      for (let i = 0; i < steps.length; i++) {
        rpc.check();
        const step = steps[i];
        const openDlgBefore = cdp.getOpenDialog(tabId);
        if (openDlgBefore && step.tool !== "handle_dialog") {
          addAudit({ agent: agentId, tool, status: "ok", detail: `stopped at step ${i + 1}/${steps.length} (dialog open)` });
          return {
            ok: false,
            stopped_reason: "dialog_opened",
            completed_steps: i,
            total_steps: steps.length,
            failed_step: i,
            failed_tool: step.tool,
            open_dialog: cdp.formatDialogNotice(openDlgBefore),
            ...(batchOutputTruncated ? { output_truncated: true } : {}),
            results,
          };
        }

        const beforeTab = await tabGroups.assertTabOptedIn(agentId, tabId, agentMeta);
        const beforeUrl = beforeTab.url || "";
        if (i > 0 && stopOnNav) {
          if (beforeTab.status === "loading" || (beforeUrl && batchExpectedUrl && beforeUrl !== batchExpectedUrl)) {
            return await settleAndStopOnNavigation(i, beforeUrl);
          }
        }

        // Charge rate limiter per mutating step inside batch (read-only steps charge 0)
        if (MUTATING_TOOLS.has(step.tool) && !rateLimiter.allow(agentId)) {
          await setPaused(true, `Circuit breaker tripped: ${agentMeta.name} exceeded 30 actions/min`);
          return {
            ok: false,
            completed_steps: i,
            total_steps: steps.length,
            failed_step: i,
            failed_tool: step.tool,
            error: `Circuit breaker tripped for ${agentMeta.name}; browser paused automatically.`,
            ...(batchOutputTruncated ? { output_truncated: true } : {}),
            results,
          };
        }

        let stepResult;
        try {
          stepResult = await executeTabTool(
            step.tool,
            { ...step.params, tab_id: tabId },
            {
              overlayLabel: `${agentMeta.name}: batch ${i + 1}/${steps.length} (${step.tool})`,
              audit: false,
              expectedUrl: stopOnNav && step.tool !== "navigate" ? batchExpectedUrl : null,
            }
          );
        } catch (err) {
          addAudit({
            agent: agentId,
            tool,
            status: "error",
            detail: `step ${i + 1}/${steps.length} (${step.tool}): ${String(err?.message || err).slice(0, 100)}`,
          });
          return {
            ok: false,
            completed_steps: i,
            total_steps: steps.length,
            failed_step: i,
            failed_tool: step.tool,
            error: String(err?.message || err),
            ...(batchOutputTruncated ? { output_truncated: true } : {}),
            results,
          };
        }
        const fitted = fitStepResultToBudget(stepResult, Math.max(0, MAX_BATCH_OUTPUT_CHARS - usedBudget));
        usedBudget += fitted.used;
        if (fitted.truncated) batchOutputTruncated = true;
        results.push({
          step: i,
          tool: step.tool,
          ...(fitted.truncated ? { truncated: true } : {}),
          result: fitted.value,
        });

        const afterTab = await chrome.tabs.get(tabId).catch(() => null);
        const afterUrl = afterTab?.url || "";
        prevStepWasNav = step.tool === "navigate";

        if (i + 1 < steps.length) {
          const openDlgAfter = cdp.getOpenDialog(tabId);
          if (openDlgAfter && steps[i + 1].tool !== "handle_dialog") {
            addAudit({ agent: agentId, tool, status: "ok", detail: `stopped after step ${i + 1}/${steps.length} (dialog opened)` });
            return {
              ok: true,
              stopped_early: true,
              stopped_reason: "dialog_opened",
              completed_steps: i + 1,
              total_steps: steps.length,
              open_dialog: cdp.formatDialogNotice(openDlgAfter),
              ...(batchOutputTruncated ? { output_truncated: true } : {}),
              results,
            };
          }

          if (!prevStepWasNav && stopOnNav) {
            const urlChanged = Boolean(afterUrl && beforeUrl && afterUrl !== beforeUrl);
            if (stepResult?.navigated || urlChanged || afterTab?.status === "loading") {
              return await settleAndStopOnNavigation(i + 1, afterUrl || stepResult?.url || "");
            }
          }
        }
        if (afterUrl) {
          batchExpectedUrl = afterUrl;
        }
      }

      addAudit({ agent: agentId, tool, status: "ok", detail: `${steps.length}/${steps.length} steps` });
      return {
        ok: true,
        completed_steps: steps.length,
        total_steps: steps.length,
        ...(batchOutputTruncated ? { output_truncated: true } : {}),
        results,
      };
    }

    return await executeTabTool(tool, params);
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
  if (changeInfo.groupId !== undefined) {
    const owner = await tabGroups.onTabGroupChanged(tab);
    cancelRpcs("Tab ownership changed.", (rpc) => rpc.tabId === tabId && rpc.agentId !== owner && !rpc.closingTab);
    const overlay = activeOverlays.get(tabId);
    if (overlay && overlay.agentMeta?.id !== owner) clearOverlayState(tabId);
    cdp.invalidateTabOwner(tabId, owner).catch(() => {});
  }
  if (changeInfo.url && !isBlankOrNewTabUrl(changeInfo.url)) {
    const check = checkUrlAllowed(changeInfo.url, state.settings.blockedDomains, { allowFileScheme: true });
    if (!check.allowed && (cdp.tabOwners.get(tabId) || activeOverlays.has(tabId))) {
      cancelRpcs("Tab navigated to a blocked destination.", (rpc) => rpc.tabId === tabId);
      cdp.clearTabBuffers(tabId);
      cdp.detachTab(tabId);
      clearOverlayState(tabId);
      addAudit({ agent: "system", tool: "watchdog", status: "denied", detail: `Detached tab ${tabId}: navigated to blocked destination` });
    }
  }
  // 3. Auto-reattach live overlay smoothly after page reload / navigation completes
  if (changeInfo.status === "complete" && activeOverlays.has(tabId) && !state.paused) {
    const url = tab?.url || "";
    if (url && !isBlankOrNewTabUrl(url) && checkUrlAllowed(url, state.settings.blockedDomains, { allowFileScheme: true }).allowed) {
      const entry = activeOverlays.get(tabId);
      if (entry) {
        await cdp.notifyOverlay(tabId, {
          type: "overlay:busy",
          agent: entry.agentMeta,
          action: entry.action,
        });
      }
    } else {
      await clearOverlayState(tabId, { notify: "clear" });
    }
  }
  if (changeInfo.groupId !== undefined || changeInfo.title !== undefined || changeInfo.url !== undefined) {
    scheduleTabSync();
  }
});

const activeClicksByTab = new Map(); // sourceTabId -> { agentId, agentMeta, openedTabs: [{ id, url }] }

async function handleClickOpenedTabs(sourceTabId, agentId, agentMeta, { safetyMode = "work_strict", interceptedUrls = [], createdTabs = [] }) {
  const srcTab = await chrome.tabs.get(sourceTabId).catch(() => null);
  const srcOrigin = (() => {
    try { return new URL(srcTab?.url || "").origin; } catch { return ""; }
  })();
  const requireSameOrigin = safetyMode !== "autonomous";
  const isCrossOriginOrOpaque = (targetOrigin) =>
    !srcOrigin || srcOrigin === "null" || !targetOrigin || targetOrigin === "null" || targetOrigin !== srcOrigin;
  const opened_tabs = [];
  const blocked_new_tabs = [];
  let attachedAny = false;

  for (const rawUrl of interceptedUrls.slice(0, 3)) {
    const check = checkUrlAllowed(rawUrl, state.settings.blockedDomains);
    if (!check.allowed) {
      blocked_new_tabs.push({ url: scrubUrl(rawUrl), reason: check.reason });
      continue;
    }
    const targetOrigin = (() => {
      try { return new URL(rawUrl).origin; } catch { return ""; }
    })();
    if (requireSameOrigin && isCrossOriginOrOpaque(targetOrigin)) {
      blocked_new_tabs.push({
        url: scrubUrl(rawUrl),
        reason: "Cross-origin new tab requires user approval. Call tabs_create(url=...) to request approval.",
      });
      continue;
    }
    try {
      const newTab = await tabGroups.createBackgroundTab(
        agentId,
        rawUrl,
        srcTab?.windowId ?? null,
        agentMeta
      );
      attachedAny = true;
      opened_tabs.push({ tab_id: newTab.id, url: scrubUrl(rawUrl) });
    } catch (err) {
      blocked_new_tabs.push({ url: scrubUrl(rawUrl), reason: err?.message || "Failed to open background tab" });
    }
  }

  for (const created of createdTabs.slice(0, 3)) {
    if (!Number.isInteger(created?.id)) continue;
    const live = await chrome.tabs.get(created.id).catch(() => null);
    if (!live) continue;
    const liveUrl = live.pendingUrl || live.url || created.url || "";
    const isBlank = !liveUrl || liveUrl === "about:blank";
    if (isBlank) {
      if (requireSameOrigin) {
        blocked_new_tabs.push({
          tab_id: live.id,
          url: "about:blank",
          reason: "Blank/delayed popup was not auto-attached outside Autonomous mode.",
        });
        continue;
      }
    } else {
      const check = checkUrlAllowed(liveUrl, state.settings.blockedDomains);
      if (!check.allowed) {
        blocked_new_tabs.push({ tab_id: live.id, url: scrubUrl(liveUrl), reason: check.reason });
        continue;
      }
      const targetOrigin = (() => {
        try { return new URL(liveUrl).origin; } catch { return ""; }
      })();
      if (requireSameOrigin && isCrossOriginOrOpaque(targetOrigin)) {
        blocked_new_tabs.push({
          tab_id: live.id,
          url: scrubUrl(liveUrl),
          reason: "Cross-origin popup was not auto-attached without user approval.",
        });
        continue;
      }
    }
    try {
      await tabGroups.attachTab(agentId, live.id, agentMeta);
      attachedAny = true;
      opened_tabs.push({ tab_id: live.id, url: scrubUrl(liveUrl || "about:blank") });
    } catch {
      // Tab may have closed immediately
    }
  }

  if (attachedAny) {
    await broadcastUiState();
  }
  return { opened_tabs, blocked_new_tabs };
}

chrome.tabs.onCreated?.addListener((tab) => {
  if (!tab || !Number.isInteger(tab.openerTabId)) return;
  const active = activeClicksByTab.get(tab.openerTabId);
  if (!active || active.openedTabs.length >= 3) return;
  active.openedTabs.push({ id: tab.id, url: tab.pendingUrl || tab.url || "" });
});

chrome.tabs.onRemoved.addListener((tabId) => {
  if (tabId === pickerActiveTabId) pickerActiveTabId = null;
  cancelRpcs("Tab closed.", (rpc) => rpc.tabId === tabId && rpc.tool !== "tabs_close");
  clearOverlayState(tabId, { notify: "none" });
  scheduleTabSync();
});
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
      case "offscreen:keepalive":
        if (!(await isOffscreenSender(sender))) {
          sendResponse({ ok: false, error: "Invalid offscreen sender" });
          return;
        }
        if (state.wsStatus === "connected" && ws?.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "ping", ts: Date.now() }));
        }
        sendResponse({ ok: true });
        return;

      case "ui:get_state":
        checkForExtensionUpdate().catch(() => {});
        sendResponse({ ok: true, state: await buildUiStateSnapshot() });
        return;

      case "ui:dismiss_update": {
        const parsed = parseSemver(typeof msg.version === "string" ? msg.version : "");
        const versionToDismiss = parsed
          ? parsed.join(".")
          : getAvailableUpdate()?.version || "";
        if (versionToDismiss) {
          state.dismissedUpdateVersion = versionToDismiss;
          await chrome.storage.local.set({
            cthru_dismissed_update_version: versionToDismiss,
          }).catch(() => {});
        }
        await broadcastUiState();
        sendResponse({ ok: true, state: await buildUiStateSnapshot() });
        return;
      }

      case "ui:reload_extension": {
        sendResponse({ ok: true });
        chrome.runtime.reload();
        return;
      }

      case "ui:check_update": {
        const res = await checkForExtensionUpdate(true);
        const reached = Boolean(res?.ok);
        // Clear any previous dismissal when the user explicitly checks and an update is available
        const rawUpdate = resolveAvailableUpdate({
          currentVersion: EXTENSION_VERSION,
          latestReleaseVersion: state.latestReleaseVersion,
          hubVersion: state.hubVersion,
          diskVersion: state.diskVersion,
          releaseUrl: state.latestReleaseUrl,
          dismissedVersion: "",
        });
        if (rawUpdate && state.dismissedUpdateVersion) {
          state.dismissedUpdateVersion = "";
          await chrome.storage.local.remove("cthru_dismissed_update_version").catch(() => {});
        }
        await broadcastUiState();
        sendResponse({
          ok: true,
          reached,
          currentVersion: EXTENSION_VERSION,
          latestVersion: state.latestReleaseVersion || "",
          updateAvailable: getAvailableUpdate(),
          state: await buildUiStateSnapshot(),
        });
        return;
      }

      case "ui:save_settings": {
        const next = { ...msg.settings };
        const prevUrl = (state.settings.hubUrl || "").trim();
        const prevDevice = (state.settings.deviceId || "").trim();
        const prevToken = (state.settings.token || "").trim();
        const nextUrl = "hubUrl" in next ? String(next.hubUrl || "").trim() : prevUrl;
        const nextDevice = "deviceId" in next ? String(next.deviceId || "").trim() : prevDevice;
        const hasNewToken = Boolean(next.token && String(next.token).trim());
        const hubChanged = nextUrl !== prevUrl || nextDevice !== prevDevice;
        const tokenChanged = hasNewToken && String(next.token).trim() !== prevToken;

        if (hubChanged && !hasNewToken) {
          // Never carry the previous Hub's pairing token to a different Hub URL or Device ID.
          next.token = "";
        } else if (!hasNewToken) {
          delete next.token; // preserve existing saved token when Hub/device did not change
        }
        if ("safetyMode" in next) {
          next.safetyMode = normalizeSafetyMode(next.safetyMode);
        }
        await saveSettings(next);

        if (hubChanged || tokenChanged) {
          state.approvedDomains.clear();
          policyChanged("Hub connection settings changed. Retry the action.");
          if (hubChanged) clearCachedChatHistory();
          if (hubChanged && !hasNewToken) {
            await disconnectFromHub();
            state.wsError = "Hub URL or Device Name changed — enter the new pairing token to connect.";
            await broadcastUiState();
            sendResponse({ ok: true, repairRequired: true, state: await buildUiStateSnapshot() });
            return;
          }
          if (state.wsStatus === "connected" || state.wsStatus === "connecting") {
            await connectToHub({ reconnect: true });
          }
        } else {
          await pushStateToHub();
        }
        sendResponse({ ok: true, state: await buildUiStateSnapshot() });
        return;
      }

      case "ui:set_agent_color": {
        if (!isValidAgentSlug(msg.agentId)) {
          sendResponse({ ok: false, error: "Invalid agentId." });
          return;
        }
        const agentId = msg.agentId.trim().toLowerCase();
        const isReset = msg.colorId === null;
        let swatch = null;
        if (!isReset) {
          swatch = getColorSwatch(msg.colorId);
          if (!swatch) {
            sendResponse({ ok: false, error: "Invalid colorId." });
            return;
          }
        }
        const nextAgentColors = { ...sanitizeAgentColors(state.settings.agentColors) };
        if (isReset) {
          delete nextAgentColors[agentId];
        } else {
          nextAgentColors[agentId] = swatch.id;
        }
        await saveSettings({ agentColors: nextAgentColors });
        const agentMeta = resolveAgentMeta(agentId);
        await tabGroups.updateAgentColor(agentId, agentMeta.chromeColor);
        await broadcastUiState();
        sendResponse({ ok: true, agent: agentMeta });
        return;
      }

      case "ui:connect":
        await saveSettings({ autoConnect: true });
        await connectToHub({ reconnect: Boolean(msg.reconnect) });
        sendResponse({ ok: true });
        return;

      case "ui:disconnect":
        await disconnectFromHub();
        await saveSettings({ autoConnect: false });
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

      case "ui:list_window_tabs": {
        const targetWinId = await resolveTargetNormalWindowId();
        const tabs = targetWinId !== null
          ? await chrome.tabs.query({ windowId: targetWinId })
          : await chrome.tabs.query({ currentWindow: true });
        const selfPrefix = chrome.runtime.getURL("");
        const fileAccessAllowed = await canAccessFileUrls();
        const result = [];
        for (const t of tabs) {
          if (!t?.id) continue;
          const url = t.url || "";
          if (url.startsWith(selfPrefix)) continue;
          const blank = isBlankOrNewTabUrl(url);
          const localFile = isFileUrl(url);
          if (!blank) {
            const check = checkUrlAllowed(url, state.settings.blockedDomains, { allowFileScheme: true });
            if (!check.allowed) continue;
          }
          const owner = await tabGroups.getTabOwner(t);
          let domain = "";
          if (localFile) {
            domain = fileAccessAllowed ? "Local file" : "Local file (enable file access)";
          } else if (!blank && url) {
            try {
              domain = new URL(url).hostname;
            } catch {
              domain = "";
            }
          }
          result.push({
            id: t.id,
            title: (t.title || domain || "New Tab").slice(0, 120),
            domain,
            active: Boolean(t.active),
            attachedTo: owner || null,
          });
        }
        sendResponse({ ok: true, tabs: result });
        return;
      }

      case "ui:attach_tab": {
        const targetTabId = Number(msg.tabId);
        let tab;
        try {
          tab = await chrome.tabs.get(targetTabId);
        } catch {
          sendResponse({ ok: false, error: "Tab no longer exists." });
          return;
        }
        const url = tab.url || "";
        if (!isBlankOrNewTabUrl(url)) {
          if (isFileUrl(url) && !(await canAccessFileUrls())) {
            sendResponse({ ok: false, error: FILE_ACCESS_HINT });
            return;
          }
          const check = checkUrlAllowed(url, state.settings.blockedDomains, { allowFileScheme: true });
          if (!check.allowed) {
            sendResponse({ ok: false, error: `Cannot attach tab: ${check.reason}` });
            return;
          }
        }
        const fallbackId = state.agents[0]?.id || "antigravity";
        const agentId = isValidAgentSlug(msg.agentId)
          ? msg.agentId.trim().toLowerCase()
          : fallbackId;
        const agentMeta = resolveAgentMeta(agentId);
        cancelRpcs("Tab is being reassigned.", (rpc) => rpc.tabId === tab.id);
        await cdp.enqueueTab(tab.id, async () => {
          await tabGroups.attachTab(agentId, tab.id, agentMeta);
          await cdp.setTabOwner(tab.id, agentId, url);
        });
        if (url && !isBlankOrNewTabUrl(url) && chrome.scripting?.executeScript) {
          chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ["content/overlay.js"] }).catch(() => {});
        }
        await pushStateToHub();
        await broadcastUiState();
        addAudit({
          agent: agentId,
          tool: "attach_tab",
          status: "ok",
          detail: tab.title || scrubUrl(url) || `tab ${tab.id}`,
        });
        sendResponse({ ok: true, tabId: tab.id });
        return;
      }

      case "ui:new_attached_tab": {
        const fallbackId = state.agents[0]?.id || "antigravity";
        const agentId = isValidAgentSlug(msg.agentId)
          ? msg.agentId.trim().toLowerCase()
          : fallbackId;
        const agentMeta = resolveAgentMeta(agentId);
        const created = await chrome.tabs.create({ active: true });
        if (!created?.id) {
          sendResponse({ ok: false, error: "Could not open a new tab." });
          return;
        }
        await cdp.enqueueTab(created.id, async () => {
          await tabGroups.attachTab(agentId, created.id, agentMeta);
          await cdp.setTabOwner(created.id, agentId, created.url || "about:blank");
        });
        await pushStateToHub();
        await broadcastUiState();
        addAudit({
          agent: agentId,
          tool: "attach_tab",
          status: "ok",
          detail: "New Tab",
        });
        sendResponse({ ok: true, tabId: created.id });
        return;
      }

      case "ui:attach_current_tab": {
        const active = await getActiveWebpageTab();
        if (!active?.id) {
          sendResponse({ ok: false, error: "No active webpage tab found." });
          return;
        }
        const url = active.url || "";
        if (!isBlankOrNewTabUrl(url)) {
          if (isFileUrl(url) && !(await canAccessFileUrls())) {
            sendResponse({ ok: false, error: FILE_ACCESS_HINT });
            return;
          }
          const check = checkUrlAllowed(url, state.settings.blockedDomains, { allowFileScheme: true });
          if (!check.allowed) {
            sendResponse({ ok: false, error: `Cannot attach tab: ${check.reason}` });
            return;
          }
        }
        const fallbackId = state.agents[0]?.id || "antigravity";
        const agentId = isValidAgentSlug(msg.agentId)
          ? msg.agentId.trim().toLowerCase()
          : fallbackId;
        const agentMeta = resolveAgentMeta(agentId);
        cancelRpcs("Tab is being reassigned.", (rpc) => rpc.tabId === active.id);
        await cdp.enqueueTab(active.id, async () => {
          await tabGroups.attachTab(agentId, active.id, agentMeta);
          await cdp.setTabOwner(active.id, agentId, url);
        });
        if (url && !isBlankOrNewTabUrl(url) && chrome.scripting?.executeScript) {
          chrome.scripting.executeScript({ target: { tabId: active.id }, files: ["content/overlay.js"] }).catch(() => {});
        }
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

      case "ui:detach_tab": {
        const tabId = Number(msg.tabId);
        cancelRpcs("Tab detached by user.", (rpc) => rpc.tabId === tabId);
        let detachResult = { ok: true, ungrouped: true };
        await cdp.enqueueTab(tabId, async () => {
          await cdp.detachTab(tabId);
          await cdp.setTabOwner(tabId, null);
          await clearOverlayState(tabId);
          detachResult = await tabGroups.detachTab(tabId);
        });
        await pushStateToHub();
        await broadcastUiState();
        sendResponse({ ok: true, ...(detachResult?.warning ? { warning: detachResult.warning } : {}) });
        return;
      }

      case "ui:approval_response": {
        const pending = state.pendingApprovals.get(msg.id);
        if (pending) {
          pending.resolve({
            approved: Boolean(msg.approved),
            allowDomain: Boolean(msg.allowDomain),
            trustSites: Boolean(msg.trustSites),
            reason: msg.approved ? "" : "Denied by user",
          });
        }
        sendResponse({ ok: true });
        return;
      }

      case "ui:clear_approved_domains":
        state.approvedDomains.clear();
        policyChanged("Domain approvals cleared. Retry the action.");
        await broadcastUiState();
        sendResponse({ ok: true });
        return;

      case "ui:start_element_picker": {
        const active = await getActiveWebpageTab();
        if (!active?.id) {
          sendResponse({ ok: false, error: "No active webpage tab to pick from." });
          return;
        }
        const activeUrl = active.url || "";
        if (isFileUrl(activeUrl) && !(await canAccessFileUrls())) {
          sendResponse({ ok: false, error: FILE_ACCESS_HINT });
          return;
        }
        const check = checkUrlAllowed(activeUrl, state.settings.blockedDomains, { allowFileScheme: true });
        if (!check.allowed) {
          sendResponse({ ok: false, error: `Element picker blocked on this page: ${check.reason}` });
          return;
        }
        const fallbackId = state.agents[0]?.id || "antigravity";
        const pickerAgentId = isValidAgentSlug(msg.agentId)
          ? msg.agentId.trim().toLowerCase()
          : fallbackId;
        const pickerAgentMeta = resolveAgentMeta(pickerAgentId);
        try {
          await cdp.enqueueTab(active.id, async () => {
            const owner = await tabGroups.getTabOwner(await chrome.tabs.get(active.id));
            if (owner) await cdp.setTabOwner(active.id, owner, active.url || "");
          });
          try {
            await chrome.tabs.sendMessage(active.id, {
              type: "overlay:start_picker",
              agent: pickerAgentMeta,
            });
          } catch {
            if (!chrome.scripting?.executeScript) throw new Error("Scripting unavailable");
            await chrome.scripting.executeScript({
              target: { tabId: active.id },
              files: ["content/overlay.js"],
            });
            await chrome.tabs.sendMessage(active.id, {
              type: "overlay:start_picker",
              agent: pickerAgentMeta,
            });
          }
          pickerActiveTabId = active.id;
          pickerActiveAgentId = pickerAgentId;
          sendResponse({ ok: true });
        } catch {
          sendResponse({
            ok: false,
            error: "Reload this tab once so C-Thru's overlay can attach.",
          });
        }
        return;
      }

      case "overlay:element_picked":
        if (pickerActiveTabId === null || sender.tab?.id !== pickerActiveTabId) {
          sendResponse({ ok: false, error: "Element picker is not active for this tab." });
          return;
        }
        {
          const pickedForAgent = pickerActiveAgentId;
          pickerActiveTabId = null;
          pickerActiveAgentId = null;
          broadcastUi({
            type: "ui:element_picked",
            agentId: pickedForAgent,
            tabId: sender.tab?.id,
            tabTitle: sender.tab?.title || "",
            tabUrl: scrubUrl(sender.tab?.url || ""),
            element: msg.element,
          });
        }
        sendResponse({ ok: true });
        return;

      case "overlay:recorded_step": {
        await recordingReady;
        const step = cleanRecordedStep(msg.step);
        const ok = Boolean(step) && recording?.status === "recording" && sender.tab?.id === recording.tabId
          && checkUrlAllowed(sender.url || "", state.settings.blockedDomains).allowed
          && checkUrlAllowed(sender.tab.url || "", state.settings.blockedDomains).allowed;
        if (ok) await recordStep(step);
        sendResponse({ ok });
        return;
      }

      case "ui:record": {
        await recordingReady;
        if (msg.op === "start") await startRecording();
        else if (msg.op === "done") await finishRecording();
        else if (msg.op === "discard") {
          await finishRecording();
          await setRecording(null);
        }
        sendResponse({ ok: true, recording: publicRecording() });
        return;
      }

      case "ui:run_task": {
        agentHandoffs = 0;
        await runTask(msg);
        sendResponse({ ok: true });
        return;
      }

      case "ui:get_chat_history": {
        const historyObj = {};
        for (const [aid, entries] of chatHistoryByAgent.entries()) {
          historyObj[aid] = entries;
        }
        const activeObj = {};
        for (const [aid, reqId] of activeChatRequests.entries()) {
          activeObj[aid] = reqId;
        }
        sendResponse({
          ok: true,
          scope: state.chatHistoryScope,
          history: historyObj,
          activeRequests: activeObj,
        });
        return;
      }

      case "ui:set_chat_scope": {
        const nextScope = msg.scope === "shared" ? "shared" : "device";
        state.chatHistoryScope = nextScope;
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "set_chat_scope", scope: nextScope }));
        }
        await broadcastUiState();
        sendResponse({ ok: true, scope: nextScope });
        return;
      }

      case "ui:chat_send": {
        agentHandoffs = 0;
        sendResponse(await startChatTurn(msg));
        return;
      }

      case "ui:handoff_tabs": {
        const from = String(msg.from || "");
        if (activeChatAgents.has(from)) {
          sendResponse({ ok: false, error: `${resolveAgentMeta(from).name} is still working. Stop it first.` });
          return;
        }
        try {
          sendResponse({ ok: true, moved: await moveTabs(from, String(msg.to || ""), msg.tabIds || []) });
        } catch (error) {
          sendResponse({ ok: false, error: error.message });
        }
        return;
      }

      case "ui:chat_cancel": {
        let cancelAgentId = "";
        let cancelRequestId = msg.requestId || msg.sessionId || "";
        if (msg.agentId && isValidAgentSlug(msg.agentId)) {
          cancelAgentId = msg.agentId.trim().toLowerCase();
          if (!cancelRequestId) {
            cancelRequestId = activeChatRequests.get(cancelAgentId) || "";
          }
          activeChatAgents.delete(cancelAgentId);
          activeChatRequests.delete(cancelAgentId);
          for (const [tid, entry] of Array.from(activeOverlays.entries())) {
            if (entry.agentMeta?.id === cancelAgentId) {
              clearOverlayState(tid, { notify: "idle" });
            }
          }
        } else {
          activeChatAgents.clear();
          activeChatRequests.clear();
          clearAllActiveOverlays("idle");
        }
        scheduleChatHistoryPersist(true);
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(
            JSON.stringify({
              type: "chat_cancel",
              session_id: cancelRequestId,
              request_id: cancelRequestId,
              ...(cancelAgentId ? { agent_id: cancelAgentId } : {}),
            })
          );
        }
        sendResponse({ ok: true });
        return;
      }

      case "ui:chat_reset": {
        if (!isValidAgentSlug(msg.agentId)) {
          sendResponse({ ok: false, error: "Invalid agentId." });
          return;
        }
        const resetAgentId = msg.agentId.trim().toLowerCase();
        activeChatAgents.delete(resetAgentId);
        activeChatRequests.delete(resetAgentId);
        chatHistoryByAgent.set(resetAgentId, []);
        scheduleChatHistoryPersist(true);
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "chat_reset", agent_id: resetAgentId, discard: msg.discard === true }));
        }
        sendResponse({ ok: true });
        return;
      }

      case "ui:past_chats": {
        const res = await sendSiteNotesRequest({
          type: "past_chats",
          op: msg.op,
          query: String(msg.query || ""),
          past_id: String(msg.pastId || ""),
        });
        if (res.ok && msg.op === "open") {
          const { agent_id: agentId, entries } = res.result || {};
          if (!isValidAgentSlug(agentId) || !Array.isArray(entries)) {
            sendResponse({ ok: false, error: "The Hub sent a chat C-Thru can't read." });
            return;
          }
          // Only this agent's chat: the others may be in the middle of a reply.
          res.result.entries = cleanHubEntries(entries);
          chatHistoryByAgent.set(agentId, res.result.entries);
          scheduleChatHistoryPersist(true);
        }
        sendResponse(res);
        return;
      }

      case "ui:site_notes_set": {
        const domain = typeof msg.domain === "string" ? msg.domain.trim() : "";
        const note = typeof msg.note === "string" ? msg.note : "";
        if (!domain) {
          sendResponse({ ok: false, error: "Domain is required." });
          return;
        }
        const ack = await sendSiteNotesRequest({ type: "site_notes_set", domain, note });
        sendResponse(ack);
        return;
      }

      case "ui:automation": {
        const item = { ...msg.item };
        if (msg.op === "create" && item.tabId) {
          // The panel only has a scrubbed URL; the watch needs the exact one.
          item.url = (await chrome.tabs.get(Number(item.tabId)).catch(() => null))?.url || "";
          delete item.tabId;
        }
        sendResponse(await sendSiteNotesRequest({ type: "automation", op: msg.op, item }));
        return;
      }

      case "ui:site_habits_clear": {
        sendResponse(await sendSiteNotesRequest({ type: "site_habits_clear", domain: "" }));
        return;
      }

      case "ui:trusted_site_set": {
        const ack = await sendSiteNotesRequest({
          type: "trusted_site_set",
          domain: String(msg.domain || ""),
          trusted: msg.trusted === true,
        });
        sendResponse(ack);
        return;
      }

      case "ui:site_notes_tip_delete": {
        const ack = await sendSiteNotesRequest({
          type: "site_notes_tip_delete",
          domain: String(msg.domain || ""),
          tip: String(msg.tip || ""),
        });
        sendResponse(ack);
        return;
      }

      case "ui:site_notes_delete": {
        const domain = typeof msg.domain === "string" ? msg.domain.trim() : "";
        if (!domain) {
          sendResponse({ ok: false, error: "Domain is required." });
          return;
        }
        const ack = await sendSiteNotesRequest({ type: "site_notes_delete", domain });
        sendResponse(ack);
        return;
      }

      default:
        sendResponse({ ok: false, error: "Unknown message type" });
    }
  })().catch((err) => {
    sendResponse({ ok: false, error: err?.message || String(err) });
  });
  return true;
});

// Initialize on worker wakes that do not emit a browser startup or install event.
handleWorkerStartup();
