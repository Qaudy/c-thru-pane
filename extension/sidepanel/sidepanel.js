// C-Thru Pane Side Panel Controller
// Security: strictly uses safe DOM creation, createElementNS for SVG, and textContent.

import {
  COLOR_PALETTE,
  DEFAULT_AGENTS,
  SAFETY_MODES,
  buildDynamicAgentMeta,
} from "../shared/constants.js";
import { validateHubUrl } from "../shared/policy.js";

const SVG_NS = "http://www.w3.org/2000/svg";

const SHORT_MODE_LABELS = {
  work_strict: "Strict",
  home_balanced: "Balanced",
  read_only: "Read-only",
};

function formatToolStep(rawTool) {
  if (!rawTool) return "Browser action";
  const cleaned = String(rawTool)
    .replace(/^mcp[_-]+c[_-]+thru[_-]+pane[_-]+/i, "")
    .replace(/^mcp__[^_]+__/, "");
  const map = {
    ToolSearch: "Loaded browser tools",
    tabs_context: "Checked tabs",
    tabs_create: "Opened tab",
    tabs_close: "Closed tab",
    read_page: "Read page",
    get_page_text: "Read page text",
    find_elements: "Searched page",
    screenshot: "Took screenshot",
    zoom_screenshot: "Zoomed screenshot",
    navigate: "Navigated",
    click: "Clicked element",
    hover: "Hovered element",
    drag: "Dragged element",
    type_text: "Typed text",
    press_key: "Pressed key",
    scroll: "Scrolled page",
    form_input: "Updated form field",
    wait: "Waited",
    read_console_messages: "Read console",
    read_network_requests: "Inspected network",
    javascript_eval: "Ran page script",
  };
  return map[cleaned] || cleaned.replace(/_/g, " ");
}

let currentState = null;
let selectedAgent = DEFAULT_AGENTS[0].id;
let activeView = "chat"; // chat | drawer
let drawerTab = "settings"; // settings | activity
let pickedElement = null;
let settingsDirty = false;
let blockedDomainsDirty = false;
let editingConnection = false;
const savedToastTimers = new Map();
let localErrorText = "";
let dismissedWsError = "";
let lastSeenWsError = "";
let approvalIndex = 0;
let lastRenderedApprovalId = null;
let lastAttachedAgentId = null;
let lastAttachedTabIds = new Set();
let popoverOpen = false;

/** @type {Map<string, { requestId: string, agentId: string, entry: {role:string, text:string, tools:string[]}, bodyEl: HTMLElement|null, toolsEl: HTMLElement|null, streamingEl: HTMLElement|null }>} */
const activeStreamsByAgent = new Map();

/** @type {Map<string, Array<{role:string, text:string, tools?:string[]}>>} */
const chatHistory = new Map();

const $ = (id) => document.getElementById(id);

function getAgentsList() {
  const list = currentState?.agents;
  if (Array.isArray(list) && list.length > 0) {
    return list;
  }
  return DEFAULT_AGENTS;
}

function getAgentMeta(agentId) {
  const list = getAgentsList();
  const found = list.find((a) => a.id === agentId);
  if (found) return found;
  return buildDynamicAgentMeta(agentId);
}

function getAgentHistory(agentId) {
  let list = chatHistory.get(agentId);
  if (!list) {
    list = [];
    chatHistory.set(agentId, list);
  }
  return list;
}

// --- Safe SVG Icon Factory (strict DOM creation, zero Unicode/emoji icons) ---

function createSvgIcon(name, size = 14) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.75");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");

  const add = (tag, attrs) => {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      el.setAttribute(k, String(v));
    }
    svg.appendChild(el);
  };

  switch (name) {
    case "x":
      add("line", { x1: 18, y1: 6, x2: 6, y2: 18 });
      add("line", { x1: 6, y1: 6, x2: 18, y2: 18 });
      break;
    case "check":
      add("polyline", { points: "20 6 9 17 4 12" });
      break;
    case "plus":
      add("line", { x1: 12, y1: 5, x2: 12, y2: 19 });
      add("line", { x1: 5, y1: 12, x2: 19, y2: 12 });
      break;
    case "globe":
      add("circle", { cx: 12, cy: 12, r: 9 });
      add("line", { x1: 3, y1: 12, x2: 21, y2: 12 });
      add("path", { d: "M12 3a14 14 0 0 1 3.5 9A14 14 0 0 1 12 21a14 14 0 0 1-3.5-9A14 14 0 0 1 12 3z" });
      break;
    case "chevron-left":
      add("polyline", { points: "15 18 9 12 15 6" });
      break;
    case "chevron-right":
      add("polyline", { points: "9 18 15 12 9 6" });
      break;
    case "arrow-right":
      add("line", { x1: 5, y1: 12, x2: 19, y2: 12 });
      add("polyline", { points: "13 6 19 12 13 18" });
      break;
    case "spinner":
      add("path", { d: "M21 12a9 9 0 1 1-6.219-8.56" });
      break;
    case "crosshair":
      add("circle", { cx: 12, cy: 12, r: 7 });
      add("line", { x1: 12, y1: 2, x2: 12, y2: 5 });
      add("line", { x1: 12, y1: 19, x2: 12, y2: 22 });
      add("line", { x1: 2, y1: 12, x2: 5, y2: 12 });
      add("line", { x1: 19, y1: 12, x2: 22, y2: 12 });
      break;
    default:
      add("circle", { cx: 12, cy: 12, r: 8 });
      break;
  }
  return svg;
}

function setAgentTheme(agentId) {
  const meta = getAgentMeta(agentId);
  document.documentElement.style.setProperty("--accent", meta.color);
  document.documentElement.style.setProperty("--accent-btn", meta.btnBg || "#1D4ED8");
}

function sendBg(msg) {
  return chrome.runtime.sendMessage(msg);
}

function flashSavedToast(id, label = "Saved") {
  const el = $(id);
  if (!el) return;
  el.textContent = label;
  el.classList.remove("hidden");
  const prev = savedToastTimers.get(id);
  if (prev) clearTimeout(prev);
  savedToastTimers.set(
    id,
    setTimeout(() => {
      savedToastTimers.delete(id);
      el.classList.add("hidden");
    }, 1800)
  );
}

function showLocalError(text) {
  localErrorText = text || "";
  renderErrorBanner();
}

function resizeChatInput() {
  const el = $("chatInput");
  if (!el) return;
  el.style.height = "auto";
  const next = Math.min(148, Math.max(36, el.scrollHeight));
  el.style.height = `${next}px`;
}

// --- View & Drawer Navigation ---

function setDrawerTab(tab) {
  if (tab !== "settings" && tab !== "activity") return;
  drawerTab = tab;

  const isSettings = drawerTab === "settings";
  $("tabSettingsBtn").classList.toggle("active", isSettings);
  $("tabSettingsBtn").setAttribute("aria-selected", String(isSettings));
  $("tabActivityBtn").classList.toggle("active", !isSettings);
  $("tabActivityBtn").setAttribute("aria-selected", String(!isSettings));

  $("pane-settings").classList.toggle("active", isSettings);
  $("pane-activity").classList.toggle("active", !isSettings);
}

function switchView(nextView, targetDrawerTab = null) {
  if (nextView !== "chat" && nextView !== "drawer") return;
  activeView = nextView;
  closeAgentPopover();

  if (nextView === "drawer" && targetDrawerTab) {
    setDrawerTab(targetDrawerTab);
  }

  $("view-chat").classList.toggle("active", activeView === "chat");
  $("view-drawer").classList.toggle("active", activeView === "drawer");

  const drawerBtn = $("drawerNavBtn");
  drawerBtn.classList.toggle("active", activeView === "drawer");
  drawerBtn.setAttribute("aria-pressed", String(activeView === "drawer"));
}

// --- Floating Agent Switcher Popover ---

function positionAgentPopover() {
  const btn = $("agentSwitcherBtn");
  const pop = $("agentPopover");
  if (!btn || !pop) return;
  const rect = btn.getBoundingClientRect();
  const margin = 12;
  const popWidth = pop.offsetWidth || 248;
  const left = Math.max(margin, Math.min(rect.left, window.innerWidth - popWidth - margin));
  const top = rect.bottom + 6;
  pop.style.left = `${Math.round(left)}px`;
  pop.style.top = `${Math.round(top)}px`;
}

function openAgentPopover() {
  const pop = $("agentPopover");
  const btn = $("agentSwitcherBtn");
  renderAgentPopoverList();
  pop.classList.remove("hidden");
  btn.setAttribute("aria-expanded", "true");
  popoverOpen = true;
  positionAgentPopover();
}

function closeAgentPopover() {
  if (!popoverOpen) return;
  const pop = $("agentPopover");
  const btn = $("agentSwitcherBtn");
  pop.classList.add("hidden");
  btn.setAttribute("aria-expanded", "false");
  popoverOpen = false;
}

function toggleAgentPopover() {
  if (popoverOpen) closeAgentPopover();
  else openAgentPopover();
}

function selectAgent(agentId) {
  selectedAgent = agentId;
  chrome.storage.local.set({ cthru_selected_agent: selectedAgent }).catch(() => {});
  setAgentTheme(selectedAgent);
  closeAgentPopover();
  renderTopBar();
  renderContextBar();
  renderChat();
  updateChatComposerControls();
  if (activeView !== "chat") {
    switchView("chat");
  }
}

// --- Renderers (strictly textContent / safe DOM nodes) ---

function updateChatComposerControls() {
  const meta = getAgentMeta(selectedAgent);
  const stream = activeStreamsByAgent.get(selectedAgent);
  const chatDisabled = currentState && currentState.allowChat === false;
  const hasInput = Boolean($("chatInput")?.value.trim());

  const isStreaming = Boolean(stream);
  $("cancelChatBtn").classList.toggle("hidden", !isStreaming);
  $("sendChatBtn").classList.toggle("hidden", isStreaming);
  $("sendChatBtn").disabled = Boolean(isStreaming || chatDisabled || !hasInput);
  $("chatInput").disabled = Boolean(chatDisabled);
  $("chatInput").placeholder = chatDisabled
    ? "Side-panel chat is disabled for this device on the Pi."
    : `Message ${meta.name}...`;
}

function renderTopBar() {
  const meta = getAgentMeta(selectedAgent);
  const attachedCount = (currentState?.attachedTabs?.[selectedAgent] || []).length;

  $("activeAgentDot").style.background = meta.color;
  $("activeAgentName").textContent = meta.name;

  const tabCountEl = $("activeAgentTabCount");
  if (attachedCount > 0) {
    tabCountEl.textContent = String(attachedCount);
    tabCountEl.classList.remove("hidden");
  } else {
    tabCountEl.textContent = "0";
    tabCountEl.classList.add("hidden");
  }

  if (!currentState) return;
  const { settings, wsStatus, paused } = currentState;

  const dot = $("statusDot");
  dot.className = `conn-dot ${wsStatus}`;

  const statusText = {
    connected: "Connected",
    connecting: "Connecting",
    disconnected: "Offline",
    error: "Connection error",
  };
  const deviceName = settings.deviceId || "C-Thru Pane";
  $("drawerNavBtn").title = `Settings & Activity · ${statusText[wsStatus] || wsStatus} (${deviceName})`;

  const killBtn = $("killBtn");
  killBtn.classList.toggle("paused", paused);
  killBtn.setAttribute("aria-pressed", String(paused));
  killBtn.setAttribute("aria-label", paused ? "Resume agents" : "Pause all agents");
  $("killLabel").classList.toggle("hidden", !paused);
  $("killIconPause").classList.toggle("hidden", paused);
  $("killIconPlay").classList.toggle("hidden", !paused);
  killBtn.title = paused
    ? "Agents are paused — click to resume"
    : "Pause all agents and detach debugger";

  const modeKey = settings.safetyMode || "work_strict";
  const mode = SAFETY_MODES[modeKey] || SAFETY_MODES.work_strict;
  $("modeBadge").textContent = SHORT_MODE_LABELS[modeKey] || mode.label;
  $("modeBadgeBtn").title = `${mode.label}: ${mode.description} (click to configure)`;

  const settingsConnMeta = $("settingsConnMeta");
  const connStatusCard = $("connStatusCard");
  const connCardSub = $("connCardSub");
  const connFieldsWrap = $("connFieldsWrap");
  const editConnBtn = $("editConnBtn");
  const cancelEditConnBtn = $("cancelEditConnBtn");
  const connectBtn = $("connectBtn");
  const disconnectBtn = $("disconnectBtn");

  const isConnected = wsStatus === "connected";
  const isConnecting = wsStatus === "connecting";

  if (settingsConnMeta && connStatusCard) {
    const badgeState = paused ? "paused" : wsStatus;
    connStatusCard.className = `conn-card ${badgeState}`;
    settingsConnMeta.textContent = paused
      ? "Paused"
      : isConnected
      ? `Connected · ${deviceName}`
      : isConnecting
      ? `Connecting · ${deviceName}`
      : wsStatus === "error"
      ? "Connection error"
      : "Offline";

    if (connCardSub) {
      if (paused) {
        connCardSub.textContent = "All agents paused. Click Resume in the top bar.";
      } else if (wsStatus === "error" && currentState.wsError) {
        connCardSub.textContent = currentState.wsError;
      } else if (settings.hubUrl) {
        connCardSub.textContent = settings.hubUrl;
      } else {
        connCardSub.textContent = "Enter your Hub URL and pairing token below.";
      }
      connCardSub.title = connCardSub.textContent;
    }
  }

  if (connFieldsWrap) {
    const showFields = !isConnected || editingConnection;
    connFieldsWrap.classList.toggle("hidden", !showFields);
  }
  if (editConnBtn) {
    editConnBtn.classList.toggle("hidden", !isConnected || editingConnection);
  }
  if (cancelEditConnBtn) {
    cancelEditConnBtn.classList.toggle("hidden", !(isConnected && editingConnection));
  }

  if (connectBtn && disconnectBtn) {
    connectBtn.disabled = isConnecting;
    connectBtn.textContent = isConnecting
      ? "Connecting..."
      : isConnected
      ? "Save & Reconnect"
      : "Save & Connect";
    disconnectBtn.classList.toggle("hidden", !isConnected && !isConnecting);
    disconnectBtn.textContent = isConnecting ? "Cancel" : "Disconnect";
  }

  if (popoverOpen) {
    renderAgentPopoverList();
  }
}

function renderErrorBanner() {
  const wsError = currentState?.wsError || "";
  if (wsError !== lastSeenWsError) {
    lastSeenWsError = wsError;
    if (wsError && wsError !== dismissedWsError) {
      dismissedWsError = "";
    }
  }
  const activeWsError = wsError && wsError !== dismissedWsError ? wsError : "";
  const errMsg = localErrorText || activeWsError;

  const toast = $("errorToast");
  const textEl = $("errorBannerText");
  if (errMsg) {
    textEl.textContent = errMsg;
    toast.classList.remove("hidden");
  } else {
    textEl.textContent = "";
    toast.classList.add("hidden");
  }
}

function renderAgentPopoverList() {
  const listEl = $("agentPopoverList");
  listEl.replaceChildren();
  const agents = getAgentsList();
  const attached = currentState?.attachedTabs || {};
  $("agentPopoverCount").textContent = String(agents.length);

  for (const agent of agents) {
    const isSelected = agent.id === selectedAgent;
    const count = (attached[agent.id] || []).length;

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `agent-option${isSelected ? " selected" : ""}`;
    btn.setAttribute("role", "option");
    btn.setAttribute("aria-selected", String(isSelected));

    const left = document.createElement("div");
    left.className = "agent-option-left";

    const dot = document.createElement("span");
    dot.className = "agent-dot";
    dot.style.background = agent.color;

    const metaWrap = document.createElement("div");
    metaWrap.className = "agent-option-meta";

    const nameEl = document.createElement("span");
    nameEl.className = "agent-option-name";
    nameEl.textContent = agent.name;

    const subEl = document.createElement("span");
    subEl.className = "agent-option-sub";
    subEl.textContent = agent.adapter || "Agent";

    metaWrap.append(nameEl, subEl);
    left.append(dot, metaWrap);

    const right = document.createElement("div");
    right.className = "agent-option-right";

    if (count > 0) {
      const badge = document.createElement("span");
      badge.className = "agent-option-tabs";
      badge.textContent = count === 1 ? "1 tab" : `${count} tabs`;
      right.appendChild(badge);
    }

    if (isSelected) {
      const checkWrap = document.createElement("span");
      checkWrap.className = "agent-option-check";
      checkWrap.appendChild(createSvgIcon("check", 14));
      right.appendChild(checkWrap);
    }

    btn.append(left, right);
    btn.addEventListener("click", () => selectAgent(agent.id));
    listEl.appendChild(btn);
  }
}

function renderApprovals() {
  const container = $("approvalsSection");
  container.replaceChildren();
  const pending = currentState?.pendingApprovals || [];

  const jumpBtn = $("approvalJumpBtn");
  if (jumpBtn) {
    if (pending.length > 0) {
      jumpBtn.textContent = pending.length === 1 ? "1 approval" : `${pending.length} approvals`;
      jumpBtn.classList.remove("hidden");
    } else {
      jumpBtn.textContent = "";
      jumpBtn.classList.add("hidden");
    }
  }

  if (pending.length === 0) {
    approvalIndex = 0;
    lastRenderedApprovalId = null;
    container.classList.add("hidden");
    return;
  }

  container.classList.remove("hidden");
  if (approvalIndex >= pending.length) approvalIndex = pending.length - 1;
  if (approvalIndex < 0) approvalIndex = 0;

  const item = pending[approvalIndex];
  const shouldAnimate = item.id !== lastRenderedApprovalId;
  lastRenderedApprovalId = item.id;
  const agentMeta = getAgentMeta(item.agentId);

  const sheet = document.createElement("div");
  sheet.className = shouldAnimate ? "approval-sheet sheet-enter" : "approval-sheet";

  const head = document.createElement("div");
  head.className = "approval-head";

  const titleWrap = document.createElement("div");
  titleWrap.className = "approval-title-wrap";

  const dot = document.createElement("span");
  dot.className = "agent-dot";
  dot.style.background = item.agentColor || agentMeta.color;

  const title = document.createElement("span");
  title.className = "approval-title";
  title.textContent = `${item.agentName || agentMeta.name} wants to ${item.tool}`;
  titleWrap.append(dot, title);
  head.appendChild(titleWrap);

  if (pending.length > 1) {
    const queueNav = document.createElement("div");
    queueNav.className = "queue-nav";

    const prevBtn = document.createElement("button");
    prevBtn.type = "button";
    prevBtn.className = "queue-nav-btn";
    prevBtn.setAttribute("aria-label", "Previous approval");
    prevBtn.appendChild(createSvgIcon("chevron-left", 12));
    prevBtn.addEventListener("click", () => {
      approvalIndex = (approvalIndex - 1 + pending.length) % pending.length;
      renderApprovals();
    });

    const countText = document.createElement("span");
    countText.textContent = `${approvalIndex + 1}/${pending.length}`;

    const nextBtn = document.createElement("button");
    nextBtn.type = "button";
    nextBtn.className = "queue-nav-btn";
    nextBtn.setAttribute("aria-label", "Next approval");
    nextBtn.appendChild(createSvgIcon("chevron-right", 12));
    nextBtn.addEventListener("click", () => {
      approvalIndex = (approvalIndex + 1) % pending.length;
      renderApprovals();
    });

    queueNav.append(prevBtn, countText, nextBtn);
    head.appendChild(queueNav);
  }

  sheet.appendChild(head);

  if (item.tabTitle || item.tabUrl) {
    const targetBox = document.createElement("div");
    targetBox.className = "approval-target";

    const iconWrap = document.createElement("span");
    iconWrap.className = "approval-target-icon";
    iconWrap.appendChild(createSvgIcon("globe", 13));

    const metaCol = document.createElement("div");
    metaCol.className = "approval-target-meta";

    const tabTitleEl = document.createElement("div");
    tabTitleEl.className = "approval-target-title";
    tabTitleEl.textContent = item.tabTitle || "(untitled)";
    tabTitleEl.title = item.tabTitle || "";
    metaCol.appendChild(tabTitleEl);

    if (item.tabUrl) {
      const tabUrlEl = document.createElement("div");
      tabUrlEl.className = "approval-target-url";
      tabUrlEl.textContent = item.tabUrl;
      tabUrlEl.title = item.tabUrl;
      metaCol.appendChild(tabUrlEl);
    }

    targetBox.append(iconWrap, metaCol);
    sheet.appendChild(targetBox);
  }

  if (item.summary) {
    const summary = document.createElement("div");
    summary.className = "approval-summary";
    summary.textContent = item.summary;
    sheet.appendChild(summary);
  }

  if (item.reason) {
    const reason = document.createElement("div");
    reason.className = "approval-reason";
    reason.textContent = item.reason;
    sheet.appendChild(reason);
  }

  const actions = document.createElement("div");
  actions.className = "approval-actions";

  const primaryRow = document.createElement("div");
  primaryRow.className = "approval-actions-row";

  const allowOnce = document.createElement("button");
  allowOnce.type = "button";
  allowOnce.className = "btn btn-ok";
  allowOnce.textContent = "Allow";
  allowOnce.addEventListener("click", () => {
    sendBg({ type: "ui:approval_response", id: item.id, approved: true, allowDomain: false });
  });

  const deny = document.createElement("button");
  deny.type = "button";
  deny.className = "btn btn-danger-soft";
  deny.textContent = "Deny";
  deny.addEventListener("click", () => {
    sendBg({ type: "ui:approval_response", id: item.id, approved: false });
  });

  primaryRow.append(allowOnce, deny);
  actions.appendChild(primaryRow);

  if (item.canAllowDomain && item.domain) {
    const allowDomain = document.createElement("button");
    allowDomain.type = "button";
    allowDomain.className = "approval-domain-link";
    allowDomain.textContent = `Allow on ${item.domain} for this session`;
    allowDomain.addEventListener("click", () => {
      sendBg({ type: "ui:approval_response", id: item.id, approved: true, allowDomain: true });
    });
    actions.appendChild(allowDomain);
  }

  sheet.appendChild(actions);
  container.appendChild(sheet);
}

function renderContextBar() {
  const bar = $("contextBar");
  const tabsList = $("attachedTabsList");
  const pickedWrap = $("pickedChipWrap");

  tabsList.replaceChildren();
  pickedWrap.replaceChildren();

  const tabs = currentState?.attachedTabs?.[selectedAgent] || [];
  const switchedAgent = selectedAgent !== lastAttachedAgentId;
  if (switchedAgent) {
    lastAttachedAgentId = selectedAgent;
    lastAttachedTabIds = new Set(tabs.map((t) => t.tab_id));
  }

  for (const tab of tabs) {
    const isNewChip = !switchedAgent && !lastAttachedTabIds.has(tab.tab_id);
    const chip = document.createElement("span");
    chip.className = `tab-chip${tab.blocked ? " blocked" : ""}${isNewChip ? " chip-enter" : ""}`;
    chip.title = tab.url || tab.title;

    const title = document.createElement("span");
    title.className = "tab-chip-title";
    title.textContent = tab.blocked ? `[Blocked] ${tab.title}` : tab.title;

    const x = document.createElement("button");
    x.type = "button";
    x.className = "tab-chip-x";
    x.title = "Detach tab";
    x.setAttribute("aria-label", `Detach ${tab.title}`);
    x.appendChild(createSvgIcon("x", 11));
    x.addEventListener("click", () => {
      sendBg({ type: "ui:detach_tab", tabId: tab.tab_id });
    });

    chip.append(title, x);
    tabsList.appendChild(chip);
  }
  lastAttachedTabIds = new Set(tabs.map((t) => t.tab_id));

  if (pickedElement) {
    pickedWrap.classList.remove("hidden");
    const chip = document.createElement("span");
    chip.className = "tab-chip picked chip-enter";

    const icon = createSvgIcon("crosshair", 12);

    const label = document.createElement("span");
    label.className = "tab-chip-title";
    label.textContent = `<${pickedElement.element.tag}> ${pickedElement.element.text || pickedElement.element.ref}`;

    const x = document.createElement("button");
    x.type = "button";
    x.className = "tab-chip-x";
    x.setAttribute("aria-label", "Remove picked element");
    x.appendChild(createSvgIcon("x", 11));
    x.addEventListener("click", () => {
      pickedElement = null;
      renderContextBar();
    });

    chip.append(icon, label, x);
    pickedWrap.appendChild(chip);
  } else {
    pickedWrap.classList.add("hidden");
  }

  bar.classList.toggle("hidden", tabs.length === 0 && !pickedElement);
}

function updateToolDisclosure(disclosureEl, summaryLabelEl, tools, isStreaming) {
  const count = tools.length;
  if (count === 0) {
    disclosureEl.classList.add("hidden");
    return;
  }
  disclosureEl.classList.remove("hidden");
  const base = count === 1 ? "1 step" : `${count} steps`;
  if (isStreaming) {
    summaryLabelEl.textContent = `${base} · ${formatToolStep(tools[count - 1])}`;
  } else {
    summaryLabelEl.textContent = base;
  }
}

function appendChatDom(entry, isStreaming = false) {
  const box = $("chatMessages");
  const meta = getAgentMeta(selectedAgent);

  const msgEl = document.createElement("div");
  const shouldAnimate = Boolean(entry._animate);
  if (shouldAnimate) entry._animate = false;
  msgEl.className = `msg ${entry.role}${shouldAnimate ? " msg-enter" : ""}`;

  let workingEl = null;
  let workingTextEl = null;

  if (entry.role !== "user") {
    const header = document.createElement("div");
    header.className = "msg-header";

    if (entry.role === "assistant") {
      const dot = document.createElement("span");
      dot.className = "agent-dot";
      header.appendChild(dot);
    }

    const roleEl = document.createElement("span");
    roleEl.textContent = entry.role === "error" ? "Notice" : meta.name;
    header.appendChild(roleEl);

    msgEl.appendChild(header);
  }

  if (entry.role === "user" && entry.picked) {
    const pickedEl = document.createElement("div");
    pickedEl.className = "msg-picked-chip";
    pickedEl.append(createSvgIcon("crosshair", 12));
    const lbl = document.createElement("span");
    lbl.className = "msg-picked-label";
    lbl.textContent = `<${entry.picked.tag || "el"}> ${entry.picked.label || ""}`.trim();
    pickedEl.appendChild(lbl);
    msgEl.appendChild(pickedEl);
  }

  const bodyEl = document.createElement("div");
  bodyEl.className = "msg-body";
  bodyEl.textContent = entry.text || "";

  // Collapsible steps disclosure (collapsed by default)
  const disclosureEl = document.createElement("details");
  disclosureEl.className = "tool-disclosure hidden";

  const summaryEl = document.createElement("summary");
  summaryEl.className = "tool-summary";
  const chev = createSvgIcon("chevron-right", 13);
  chev.classList.add("tool-chevron");
  const summaryLabelEl = document.createElement("span");
  summaryEl.append(chev, summaryLabelEl);

  const toolsEl = document.createElement("div");
  toolsEl.className = "tool-list";
  const tools = entry.tools || [];
  for (const t of tools) {
    const step = document.createElement("div");
    step.className = "tool-step";
    step.textContent = formatToolStep(t);
    toolsEl.appendChild(step);
  }
  disclosureEl.append(summaryEl, toolsEl);
  updateToolDisclosure(disclosureEl, summaryLabelEl, tools, isStreaming);

  msgEl.append(bodyEl, disclosureEl);

  if (entry.role === "assistant" && isStreaming) {
    workingEl = document.createElement("div");
    workingEl.className = "msg-working-bar";
    const spin = createSvgIcon("spinner", 13);
    spin.classList.add("working-spinner");
    workingTextEl = document.createElement("span");
    const lastTool = tools.length > 0 ? formatToolStep(tools[tools.length - 1]) : "";
    workingTextEl.textContent = lastTool
      ? `${meta.name} is working · ${lastTool}...`
      : `${meta.name} is working...`;
    workingEl.append(spin, workingTextEl);
    msgEl.appendChild(workingEl);
  }

  box.appendChild(msgEl);
  box.scrollTop = box.scrollHeight;
  return { msgEl, bodyEl, toolsEl, disclosureEl, summaryLabelEl, workingEl, workingTextEl };
}

function renderChatEmptyState(box) {
  const meta = getAgentMeta(selectedAgent);
  const tabs = currentState?.attachedTabs?.[selectedAgent] || [];
  const connected = currentState?.wsStatus === "connected";

  const empty = document.createElement("div");
  empty.className = "chat-empty";

  const emblem = document.createElement("div");
  emblem.className = "chat-empty-emblem";
  emblem.textContent = (meta.name || "A").trim().charAt(0).toUpperCase();

  const title = document.createElement("h1");
  title.className = "chat-empty-title";
  title.textContent = `How can ${meta.name} help?`;

  const desc = document.createElement("p");
  desc.className = "chat-empty-desc";
  desc.textContent =
    tabs.length === 0
      ? "Attach a tab so this agent can read, click, and navigate alongside you."
      : `${tabs.length} ${tabs.length === 1 ? "tab" : "tabs"} ready. Ask anything or pick a quick start below.`;

  empty.append(emblem, title, desc);

  const actions = document.createElement("div");
  actions.className = "chat-empty-actions";

  if (tabs.length === 0) {
    const attachBtn = document.createElement("button");
    attachBtn.type = "button";
    attachBtn.className = "btn btn-primary";
    attachBtn.append(createSvgIcon("plus", 14));
    const label = document.createElement("span");
    label.textContent = "Attach current tab";
    attachBtn.appendChild(label);
    attachBtn.addEventListener("click", () => attachCurrentTab());
    actions.appendChild(attachBtn);
  }

  if (!connected) {
    const settingsBtn = document.createElement("button");
    settingsBtn.type = "button";
    settingsBtn.className = "btn btn-secondary";
    settingsBtn.textContent = "Connect Hub";
    settingsBtn.addEventListener("click", () => switchView("drawer", "settings"));
    actions.appendChild(settingsBtn);
  }

  if (actions.childNodes.length > 0) {
    empty.appendChild(actions);
  }

  if (connected && currentState?.allowChat !== false) {
    const starters = [
      { label: "Summarize this page", prompt: "Summarize the main points of the attached page." },
      { label: "Find key links or actions", prompt: "List the main interactive controls and links on this page." },
      { label: "Check for issues on this page", prompt: "Inspect this page and check the console for any errors." },
    ];
    const starterList = document.createElement("div");
    starterList.className = "starter-list";
    for (const s of starters) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "starter-btn";
      const txt = document.createElement("span");
      txt.textContent = s.label;
      btn.append(txt, createSvgIcon("arrow-right", 13));
      btn.addEventListener("click", () => {
        const input = $("chatInput");
        input.value = s.prompt;
        resizeChatInput();
        updateChatComposerControls();
        input.focus();
      });
      starterList.appendChild(btn);
    }
    empty.appendChild(starterList);
  }

  box.appendChild(empty);
}

function renderChat() {
  const box = $("chatMessages");
  box.replaceChildren();
  const entries = getAgentHistory(selectedAgent);
  const activeStream = activeStreamsByAgent.get(selectedAgent);
  if (activeStream) {
    activeStream.bodyEl = null;
    activeStream.toolsEl = null;
    activeStream.disclosureEl = null;
    activeStream.summaryLabelEl = null;
    activeStream.workingEl = null;
    activeStream.workingTextEl = null;
  }

  if (entries.length === 0) {
    renderChatEmptyState(box);
    return;
  }

  for (const e of entries) {
    const isStreamEntry = Boolean(activeStream && activeStream.entry === e);
    const refs = appendChatDom(e, isStreamEntry);
    if (isStreamEntry) {
      activeStream.bodyEl = refs.bodyEl;
      activeStream.toolsEl = refs.toolsEl;
      activeStream.disclosureEl = refs.disclosureEl;
      activeStream.summaryLabelEl = refs.summaryLabelEl;
      activeStream.workingEl = refs.workingEl;
      activeStream.workingTextEl = refs.workingTextEl;
    }
  }
}

function renderAudit() {
  const list = $("auditList");
  list.replaceChildren();
  const entries = [...(currentState?.auditLog || [])].reverse();
  $("auditCount").textContent =
    entries.length === 1 ? "1 event" : `${entries.length} events`;

  if (entries.length === 0) {
    const empty = document.createElement("div");
    empty.className = "audit-empty";
    empty.textContent = "No browser actions recorded yet.";
    list.appendChild(empty);
    return;
  }

  for (const item of entries) {
    const el = document.createElement("div");
    el.className = "audit-item";

    const top = document.createElement("div");
    top.className = "audit-top";

    const left = document.createElement("div");
    left.className = "audit-left";

    const dot = document.createElement("span");
    dot.className = "agent-dot";
    dot.style.background =
      item.agent === "system" ? "#8F8D85" : getAgentMeta(item.agent).color;

    const agentSpan = document.createElement("span");
    agentSpan.className = "audit-agent";
    agentSpan.textContent =
      item.agent === "system" ? "System" : getAgentMeta(item.agent).name;

    const toolSpan = document.createElement("span");
    toolSpan.className = "audit-tool";
    toolSpan.textContent = item.tool || "";

    left.append(dot, agentSpan, toolSpan);

    const right = document.createElement("div");
    right.className = "audit-right";

    const status = document.createElement("span");
    status.className = `audit-status ${item.status || ""}`;
    status.textContent = item.status || "";

    const time = document.createElement("span");
    time.className = "audit-time";
    time.textContent = new Date(item.ts).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });

    right.append(status, time);
    top.append(left, right);
    el.appendChild(top);

    if (item.detail) {
      const detail = document.createElement("div");
      detail.className = "audit-detail";
      detail.textContent = item.detail;
      el.appendChild(detail);
    }

    list.appendChild(el);
  }
}

function renderAgentColors() {
  const list = $("agentColorsList");
  if (!list) return;
  list.replaceChildren();

  const agents = getAgentsList();
  const palette = Array.isArray(COLOR_PALETTE) ? COLOR_PALETTE : [];

  for (const agent of agents) {
    const row = document.createElement("div");
    row.className = "agent-color-row";
    row.setAttribute("role", "listitem");

    const nameEl = document.createElement("span");
    nameEl.className = "agent-color-name";
    nameEl.textContent = agent.name;
    nameEl.title = agent.name;

    const swatchesWrap = document.createElement("div");
    swatchesWrap.className = "agent-color-swatches";
    swatchesWrap.setAttribute("role", "group");
    swatchesWrap.setAttribute("aria-label", `${agent.name} color`);

    for (const swatch of palette) {
      const isSelected = agent.colorId
        ? agent.colorId === swatch.id
        : (agent.color || "").toLowerCase() === (swatch.color || "").toLowerCase();

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `color-swatch${isSelected ? " active" : ""}`;
      btn.style.background = swatch.color;
      btn.title = swatch.label;
      btn.setAttribute("aria-label", `Set ${agent.name} color to ${swatch.label}`);
      btn.setAttribute("aria-pressed", String(isSelected));
      btn.addEventListener("click", async () => {
        const res = await sendBg({
          type: "ui:set_agent_color",
          agentId: agent.id,
          colorId: swatch.id,
        });
        if (res?.state) {
          currentState = res.state;
          renderAll();
          flashSavedToast("colorsSavedToast");
        } else if (res && !res.ok && res.error) {
          showLocalError(res.error);
        }
      });

      swatchesWrap.appendChild(btn);
    }

    row.append(nameEl, swatchesWrap);
    list.appendChild(row);
  }
}

function renderSafetyModeRadios(modeKey) {
  const group = $("safetyModeGroup");
  if (!group) return;
  group.querySelectorAll(".mode-option").forEach((btn) => {
    const active = btn.dataset.mode === modeKey;
    btn.classList.toggle("selected", active);
    btn.setAttribute("aria-checked", String(active));
  });
}

function renderChatScopeRadios(scopeKey) {
  const group = $("chatScopeGroup");
  if (!group) return;
  const eff = scopeKey === "shared" ? "shared" : "device";
  group.querySelectorAll(".mode-option").forEach((btn) => {
    const active = btn.dataset.scope === eff;
    btn.classList.toggle("selected", active);
    btn.setAttribute("aria-checked", String(active));
  });
}

function renderSettings({ force = false } = {}) {
  renderAgentColors();
  if (!currentState) return;
  const s = currentState.settings;
  if (force || !settingsDirty) {
    $("hubUrlInput").value = s.hubUrl || "";
    $("deviceIdInput").value = s.deviceId || "";
    settingsDirty = false;
  }
  if (force || !blockedDomainsDirty) {
    $("blockedDomainsInput").value = (s.blockedDomains || []).join("\n");
    blockedDomainsDirty = false;
    $("saveBlockedBtn")?.classList.add("hidden");
  }
  renderSafetyModeRadios(s.safetyMode || "work_strict");
  renderChatScopeRadios(currentState.chatHistoryScope || "device");

  const tokenPill = $("tokenSavedHint");
  tokenPill.classList.toggle("hidden", !s.hasToken);
  $("tokenInput").placeholder = s.hasToken
    ? "Leave blank to keep saved token"
    : "Paste token from: cthru pair <device>";

  const domList = $("approvedDomainsList");
  domList.replaceChildren();
  const approved = currentState.approvedDomains || [];
  $("clearDomainsBtn").classList.toggle("hidden", approved.length === 0);
  if (approved.length === 0) {
    const hint = document.createElement("span");
    hint.className = "empty-note";
    hint.textContent = "None for this session.";
    domList.appendChild(hint);
  } else {
    for (const d of approved) {
      const chip = document.createElement("span");
      chip.className = "domain-chip";
      chip.textContent = d;
      domList.appendChild(chip);
    }
  }
}

function syncSelectedAgentWithState() {
  const agents = getAgentsList();
  if (agents.length === 0) return;
  const stillExists = agents.some((a) => a.id === selectedAgent);
  if (
    !stillExists &&
    !activeStreamsByAgent.has(selectedAgent) &&
    getAgentHistory(selectedAgent).length === 0
  ) {
    selectedAgent = agents[0].id;
  }
  setAgentTheme(selectedAgent);
}

function renderAll({ forceSettings = false } = {}) {
  syncSelectedAgentWithState();
  renderTopBar();
  renderErrorBanner();
  renderApprovals();
  renderContextBar();
  renderAudit();
  renderSettings({ force: forceSettings });
  updateChatComposerControls();

  if (getAgentHistory(selectedAgent).length === 0) {
    renderChat();
  }
}

// --- Actions ---

async function attachCurrentTab() {
  const res = await sendBg({ type: "ui:attach_current_tab", agentId: selectedAgent });
  if (res && !res.ok && res.error) {
    showLocalError(res.error);
  } else {
    showLocalError("");
  }
}

for (const id of ["hubUrlInput", "deviceIdInput", "tokenInput"]) {
  $(id).addEventListener("input", () => {
    settingsDirty = true;
    if (localErrorText) showLocalError("");
  });
}

$("blockedDomainsInput").addEventListener("input", () => {
  blockedDomainsDirty = true;
  $("saveBlockedBtn")?.classList.remove("hidden");
  if (localErrorText) showLocalError("");
});

function getSelectedSafetyMode() {
  const active = $("safetyModeGroup")?.querySelector(".mode-option.selected");
  return active?.dataset?.mode || currentState?.settings?.safetyMode || "work_strict";
}

async function saveSettingsFromForm({ toastId = "connSavedToast" } = {}) {
  const hubUrl = $("hubUrlInput").value.trim();
  if (hubUrl) {
    const check = validateHubUrl(hubUrl);
    if (!check.ok) {
      showLocalError(check.error);
      return false;
    }
  }
  showLocalError("");
  const blockedDomains = $("blockedDomainsInput")
    .value.split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
  const res = await sendBg({
    type: "ui:save_settings",
    settings: {
      hubUrl,
      deviceId: $("deviceIdInput").value.trim() || "my-browser",
      token: $("tokenInput").value.trim(),
      safetyMode: getSelectedSafetyMode(),
      blockedDomains,
    },
  });
  $("tokenInput").value = "";
  settingsDirty = false;
  blockedDomainsDirty = false;
  if (res?.state) {
    currentState = res.state;
    renderAll({ forceSettings: true });
    if (toastId) flashSavedToast(toastId);
  }
  return Boolean(res?.ok);
}

$("safetyModeGroup").querySelectorAll(".mode-option").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const nextMode = btn.dataset.mode;
    if (!nextMode) return;
    renderSafetyModeRadios(nextMode);
    await saveSettingsFromForm({ toastId: "safetySavedToast" });
  });
});

$("chatScopeGroup").querySelectorAll(".mode-option").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const nextScope = btn.dataset.scope;
    if (!nextScope) return;
    renderChatScopeRadios(nextScope);
    const res = await sendBg({ type: "ui:set_chat_scope", scope: nextScope });
    if (res?.ok) {
      flashSavedToast("chatScopeSavedToast");
    } else if (res?.error) {
      showLocalError(res.error);
    }
  });
});

$("saveBlockedBtn").addEventListener("click", async () => {
  await saveSettingsFromForm({ toastId: "safetySavedToast" });
});

$("useLocalUrlBtn").addEventListener("click", () => {
  $("hubUrlInput").value = "ws://127.0.0.1:8765/ws";
  settingsDirty = true;
  if (localErrorText) showLocalError("");
  $("hubUrlInput").focus();
});

$("editConnBtn").addEventListener("click", () => {
  editingConnection = true;
  renderTopBar();
  $("hubUrlInput").focus();
});

$("cancelEditConnBtn").addEventListener("click", () => {
  editingConnection = false;
  settingsDirty = false;
  $("tokenInput").value = "";
  renderAll({ forceSettings: true });
});

// --- Event Listeners ---

$("agentSwitcherBtn").addEventListener("click", (e) => {
  e.stopPropagation();
  toggleAgentPopover();
});

document.addEventListener("click", (e) => {
  if (!popoverOpen) return;
  const pop = $("agentPopover");
  const btn = $("agentSwitcherBtn");
  if (!pop.contains(e.target) && !btn.contains(e.target)) {
    closeAgentPopover();
  }
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && popoverOpen) {
    closeAgentPopover();
    $("agentSwitcherBtn").focus();
  }
});

window.addEventListener("resize", () => {
  if (popoverOpen) positionAgentPopover();
});

$("killBtn").addEventListener("click", () => sendBg({ type: "ui:toggle_pause" }));

$("drawerNavBtn").addEventListener("click", () => {
  switchView(activeView === "drawer" ? "chat" : "drawer");
});

$("drawerBackBtn").addEventListener("click", () => switchView("chat"));
$("approvalJumpBtn").addEventListener("click", () => switchView("chat"));

$("tabSettingsBtn").addEventListener("click", () => setDrawerTab("settings"));
$("tabActivityBtn").addEventListener("click", () => setDrawerTab("activity"));

$("modeBadgeBtn").addEventListener("click", () => {
  switchView("drawer", "settings");
  $("safetyModeGroup")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
});

$("errorDismissBtn").addEventListener("click", () => {
  localErrorText = "";
  dismissedWsError = currentState?.wsError || "";
  renderErrorBanner();
});

$("attachTabBtn").addEventListener("click", () => attachCurrentTab());

$("pickElemBtn").addEventListener("click", async () => {
  const res = await sendBg({ type: "ui:start_element_picker", agentId: selectedAgent });
  if (res && !res.ok && res.error) {
    showLocalError(res.error);
  } else {
    showLocalError("");
  }
});

$("clearDomainsBtn").addEventListener("click", () => {
  sendBg({ type: "ui:clear_approved_domains" });
});

$("settingsForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (await saveSettingsFromForm({ toastId: "connSavedToast" })) {
    editingConnection = false;
    renderTopBar();
  }
});

$("connectBtn").addEventListener("click", async () => {
  if (await saveSettingsFromForm({ toastId: "connSavedToast" })) {
    editingConnection = false;
    await sendBg({ type: "ui:connect", reconnect: true });
  }
});

$("disconnectBtn").addEventListener("click", () => {
  editingConnection = false;
  sendBg({ type: "ui:disconnect" });
});

// --- Chat Handling ---

$("chatInput").addEventListener("input", () => {
  resizeChatInput();
  updateChatComposerControls();
});

$("chatForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (activeStreamsByAgent.has(selectedAgent)) return;
  const input = $("chatInput");
  const text = input.value.trim();
  if (!text) return;

  const history = getAgentHistory(selectedAgent);
  if (currentState?.wsStatus !== "connected") {
    history.push({
      role: "error",
      text: "Connect to your Hub in Settings first.",
      _animate: true,
    });
    renderChat();
    return;
  }

  const agentForTurn = selectedAgent;
  const requestId = `req_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
  const pickedSummary = pickedElement?.element
    ? {
        tag: String(pickedElement.element.tag || ""),
        label: String(pickedElement.element.text || pickedElement.element.ref || ""),
      }
    : null;
  const userEntry = {
    role: "user",
    text,
    ...(pickedSummary ? { picked: pickedSummary } : {}),
    _animate: true,
  };
  const assistantEntry = { role: "assistant", text: "", tools: [], _animate: true };
  history.push(userEntry, assistantEntry);
  input.value = "";
  resizeChatInput();

  activeStreamsByAgent.set(agentForTurn, {
    requestId,
    agentId: agentForTurn,
    entry: assistantEntry,
    bodyEl: null,
    toolsEl: null,
    disclosureEl: null,
    summaryLabelEl: null,
    workingEl: null,
    workingTextEl: null,
  });
  renderChat();
  updateChatComposerControls();

  const payload = {
    type: "ui:chat_send",
    requestId,
    agentId: agentForTurn,
    message: text,
    pickedElement,
  };
  pickedElement = null;
  renderContextBar();

  const res = await sendBg(payload);
  if (!res?.ok) {
    assistantEntry.text = res?.error || "Failed to send message.";
    activeStreamsByAgent.delete(agentForTurn);
    updateChatComposerControls();
    renderChat();
  }
});

$("chatInput").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    $("chatForm").requestSubmit();
  }
});

$("cancelChatBtn").addEventListener("click", () => {
  const stream = activeStreamsByAgent.get(selectedAgent);
  if (stream) {
    sendBg({ type: "ui:chat_cancel", sessionId: stream.requestId, agentId: selectedAgent });
    if (stream.workingEl) stream.workingEl.remove();
    if (stream.disclosureEl && stream.summaryLabelEl) {
      updateToolDisclosure(stream.disclosureEl, stream.summaryLabelEl, stream.entry.tools, false);
    }
    activeStreamsByAgent.delete(selectedAgent);
    updateChatComposerControls();
  }
});

$("resetChatBtn").addEventListener("click", () => {
  const stream = activeStreamsByAgent.get(selectedAgent);
  if (stream) {
    sendBg({ type: "ui:chat_cancel", sessionId: stream.requestId, agentId: selectedAgent });
    activeStreamsByAgent.delete(selectedAgent);
  }
  chatHistory.set(selectedAgent, []);
  renderChat();
  updateChatComposerControls();
  sendBg({ type: "ui:chat_reset", agentId: selectedAgent });
});

// --- Incoming Events from Background ---

function abortAllStreamsOnDisconnect() {
  if (activeStreamsByAgent.size === 0) return;
  for (const [agentId, stream] of activeStreamsByAgent.entries()) {
    stream.entry.text += (stream.entry.text ? "\n\n" : "") + "Disconnected from Pi Hub.";
    if (agentId === selectedAgent && stream.bodyEl) {
      stream.bodyEl.textContent = stream.entry.text;
    }
    if (stream.workingEl) stream.workingEl.remove();
    if (stream.disclosureEl && stream.summaryLabelEl) {
      updateToolDisclosure(stream.disclosureEl, stream.summaryLabelEl, stream.entry.tools, false);
    }
  }
  activeStreamsByAgent.clear();
  updateChatComposerControls();
}

chrome.runtime.onMessage.addListener((msg) => {
  if (!msg) return;
  if (msg.type === "ui:state") {
    const prevStatus = currentState?.wsStatus;
    currentState = msg.state;
    if (prevStatus === "connected" && currentState.wsStatus !== "connected") {
      abortAllStreamsOnDisconnect();
    }
    renderAll();
  } else if (msg.type === "ui:audit_entry" && msg.entry) {
    if (currentState) {
      currentState.auditLog = [...(currentState.auditLog || []).slice(-59), msg.entry];
      renderAudit();
    }
  } else if (msg.type === "ui:element_picked") {
    pickedElement = msg;
    renderContextBar();
    switchView("chat");
    $("chatInput").focus();
  } else if (msg.type === "ui:chat_history_sync") {
    if (msg.scope && currentState) {
      currentState.chatHistoryScope = msg.scope;
      renderChatScopeRadios(msg.scope);
    }
    if (msg.history && typeof msg.history === "object") {
      chatHistory.clear();
      for (const [aid, entries] of Object.entries(msg.history)) {
        if (Array.isArray(entries)) {
          chatHistory.set(
            aid,
            entries.map((e) => ({
              role: e.role,
              text: e.text || "",
              ...(e.picked ? { picked: e.picked } : {}),
              tools: Array.isArray(e.tools) ? [...e.tools] : [],
              requestId: e.requestId || "",
            }))
          );
        }
      }
      renderChat();
    }
  } else if (msg.type === "ui:chat_post" && msg.agentId && msg.entry) {
    const history = getAgentHistory(msg.agentId);
    history.push({
      role: msg.entry.role || "assistant",
      text: msg.entry.text || "",
      tools: Array.isArray(msg.entry.tools) ? [...msg.entry.tools] : [],
      _animate: true,
    });
    if (msg.switchAgent && msg.agentId !== selectedAgent) {
      selectAgent(msg.agentId);
    } else if (msg.agentId === selectedAgent) {
      renderChat();
    }
  } else if (msg.type === "ui:chat_event" && msg.event) {
    const ev = msg.event;
    let stream = null;
    for (const s of activeStreamsByAgent.values()) {
      if (s.requestId === ev.request_id) {
        stream = s;
        break;
      }
    }
    if (!stream) return;

    if (ev.event === "delta" && typeof ev.text === "string") {
      stream.entry.text += ev.text;
      if (selectedAgent === stream.agentId && stream.bodyEl) {
        stream.bodyEl.textContent = stream.entry.text;
        $("chatMessages").scrollTop = $("chatMessages").scrollHeight;
      }
    } else if (ev.event === "tool" && ev.tool) {
      stream.entry.tools.push(ev.tool);
      if (selectedAgent === stream.agentId) {
        const niceLabel = formatToolStep(ev.tool);
        if (stream.toolsEl) {
          const step = document.createElement("div");
          step.className = "tool-step";
          step.textContent = niceLabel;
          stream.toolsEl.appendChild(step);
        }
        if (stream.disclosureEl && stream.summaryLabelEl) {
          updateToolDisclosure(stream.disclosureEl, stream.summaryLabelEl, stream.entry.tools, true);
        }
        if (stream.workingTextEl) {
          const meta = getAgentMeta(stream.agentId);
          stream.workingTextEl.textContent = `${meta.name} is working · ${niceLabel}...`;
        }
        $("chatMessages").scrollTop = $("chatMessages").scrollHeight;
      }
    } else if (ev.event === "done") {
      if (stream.workingEl) stream.workingEl.remove();
      if (stream.disclosureEl && stream.summaryLabelEl) {
        updateToolDisclosure(stream.disclosureEl, stream.summaryLabelEl, stream.entry.tools, false);
      }
      activeStreamsByAgent.delete(stream.agentId);
      updateChatComposerControls();
    } else if (ev.event === "error") {
      stream.entry.text += (stream.entry.text ? "\n\n" : "") + `Error: ${ev.error}`;
      if (selectedAgent === stream.agentId && stream.bodyEl) {
        stream.bodyEl.textContent = stream.entry.text;
      }
      if (stream.workingEl) stream.workingEl.remove();
      if (stream.disclosureEl && stream.summaryLabelEl) {
        updateToolDisclosure(stream.disclosureEl, stream.summaryLabelEl, stream.entry.tools, false);
      }
      activeStreamsByAgent.delete(stream.agentId);
      updateChatComposerControls();
    }
  }
});

// Boot: restore last selected agent + persistent chat history + active streams
setAgentTheme(selectedAgent);
renderTopBar();
renderContextBar();
renderAgentColors();
renderChat();
updateChatComposerControls();

Promise.all([
  chrome.storage.local.get(["cthru_selected_agent"]).catch(() => ({})),
  sendBg({ type: "ui:get_state" }).catch(() => null),
  sendBg({ type: "ui:get_chat_history" }).catch(() => null),
]).then(([savedUi, stateRes, histRes]) => {
  if (typeof savedUi?.cthru_selected_agent === "string" && savedUi.cthru_selected_agent) {
    selectedAgent = savedUi.cthru_selected_agent;
  }
  if (histRes?.history && typeof histRes.history === "object") {
    for (const [aid, entries] of Object.entries(histRes.history)) {
      if (Array.isArray(entries)) {
        chatHistory.set(
          aid,
          entries.map((e) => ({
            role: e.role,
            text: e.text || "",
            ...(e.picked ? { picked: e.picked } : {}),
            tools: Array.isArray(e.tools) ? [...e.tools] : [],
            requestId: e.requestId || "",
          }))
        );
      }
    }
  }
  if (histRes?.activeRequests && typeof histRes.activeRequests === "object") {
    for (const [aid, reqId] of Object.entries(histRes.activeRequests)) {
      const list = getAgentHistory(aid);
      const entry = [...list].reverse().find((e) => e.requestId === reqId) || list[list.length - 1];
      if (entry && entry.role === "assistant") {
        activeStreamsByAgent.set(aid, {
          requestId: reqId,
          agentId: aid,
          entry,
          bodyEl: null,
          toolsEl: null,
          disclosureEl: null,
          summaryLabelEl: null,
          workingEl: null,
          workingTextEl: null,
        });
      }
    }
  }
  if (stateRes?.state) {
    currentState = stateRes.state;
    renderAll({ forceSettings: true });
  }
  renderChat();
  updateChatComposerControls();
});
