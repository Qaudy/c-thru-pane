// C-Thru Pane Side Panel Controller
// Security: NEVER uses innerHTML for untrusted text (strict DOM creation & textContent).

import { AGENT_ORDER, AGENTS, SAFETY_MODES } from "../shared/constants.js";
import { validateHubUrl } from "../shared/policy.js";

let currentState = null;
let selectedAgent = "antigravity";
let pickedElement = null;
let settingsDirty = false;
let localErrorText = "";

/** @type {Map<string, { requestId: string, agentId: string, entry: {role:string, text:string, tools:string[]}, bodyEl: HTMLElement|null, toolsEl: HTMLElement|null }>} */
const activeStreamsByAgent = new Map();

/** @type {Record<string, Array<{role:string, text:string, tools?:string[]}>>} */
const chatHistory = {
  antigravity: [],
  codex: [],
  claude: [],
  hermes: [],
};

const $ = (id) => document.getElementById(id);

const AGENT_BTN_BG = {
  antigravity: "#1d4ed8",
  codex: "#047857",
  claude: "#c2410c",
  hermes: "#7e22ce",
};

function setAgentTheme(agentId) {
  const meta = AGENTS[agentId] || AGENTS.antigravity;
  document.documentElement.style.setProperty("--accent", meta.color);
  document.documentElement.style.setProperty("--accent-btn", AGENT_BTN_BG[agentId] || "#1d4ed8");
}

function sendBg(msg) {
  return chrome.runtime.sendMessage(msg);
}

function showLocalError(text) {
  localErrorText = text || "";
  renderHeader();
}

function updateChatComposerControls() {
  const stream = activeStreamsByAgent.get(selectedAgent);
  const chatDisabled = currentState && currentState.allowChat === false;
  $("cancelChatBtn").classList.toggle("hidden", !stream);
  $("sendChatBtn").disabled = Boolean(stream || chatDisabled);
  $("chatInput").disabled = Boolean(chatDisabled);
  $("chatInput").placeholder = chatDisabled
    ? "Side-panel chat is disabled for this device on the Pi."
    : `Ask ${AGENTS[selectedAgent].name} to help with your attached tabs...`;
}

// --- Renderers (strictly textContent / safe DOM nodes) ---

function renderHeader() {
  if (!currentState) return;
  const { settings, wsStatus, wsError, paused } = currentState;

  $("deviceLabel").textContent = settings.deviceId || "C-Thru Pane";
  const dot = $("statusDot");
  dot.className = `status-dot ${wsStatus}`;
  dot.title = wsStatus;

  const statusMap = {
    connected: "Connected to Pi Hub",
    connecting: "Connecting...",
    disconnected: "Disconnected",
    error: "Error",
  };
  $("statusText").textContent = paused ? "PAUSED (Kill Switch Active)" : statusMap[wsStatus] || wsStatus;

  const killBtn = $("killBtn");
  killBtn.textContent = paused ? "Resume" : "Pause All";
  killBtn.classList.toggle("paused", paused);

  const quickBtn = $("connectQuickBtn");
  if (wsStatus === "connected") quickBtn.textContent = "Disconnect";
  else if (wsStatus === "connecting") quickBtn.textContent = "Cancel";
  else quickBtn.textContent = "Connect";

  const mode = SAFETY_MODES[settings.safetyMode] || SAFETY_MODES.work_strict;
  $("modeBadge").textContent = mode.label;

  const errMsg = localErrorText || wsError || "";
  const errBanner = $("errorBanner");
  if (errMsg) {
    errBanner.textContent = errMsg;
    errBanner.title = errMsg;
    errBanner.classList.remove("hidden");
  } else {
    errBanner.textContent = "";
    errBanner.classList.add("hidden");
  }
}

function renderApprovals() {
  const container = $("approvalsSection");
  container.replaceChildren();
  const pending = currentState?.pendingApprovals || [];
  if (pending.length === 0) {
    container.classList.add("hidden");
    return;
  }
  container.classList.remove("hidden");

  for (const item of pending) {
    const card = document.createElement("div");
    card.className = "approval-card";

    const head = document.createElement("div");
    head.className = "approval-head";
    const title = document.createElement("span");
    title.textContent = `${item.agentName} wants to run ${item.tool}`;
    const risk = document.createElement("span");
    risk.className = `risk-badge ${item.risk === "high" ? "high" : "medium"}`;
    risk.textContent = item.risk || "medium";
    head.append(title, risk);

    // Always surface the exact tab title + origin so risky prompts cannot hide their target
    if (item.tabTitle || item.tabUrl) {
      const targetMeta = document.createElement("div");
      targetMeta.className = "approval-reason";
      targetMeta.textContent = `Tab: ${item.tabTitle || "(untitled)"}${item.tabUrl ? ` — ${item.tabUrl}` : ""}`;
      card.append(head, targetMeta);
    } else {
      card.append(head);
    }

    const summary = document.createElement("div");
    summary.className = "approval-summary";
    summary.style.maxHeight = "120px";
    summary.style.overflowY = "auto";
    summary.textContent = item.summary || item.tool;

    const reason = document.createElement("div");
    reason.className = "approval-reason";
    reason.textContent = item.reason || "";

    const btns = document.createElement("div");
    btns.className = "approval-buttons";

    const allowOnce = document.createElement("button");
    allowOnce.type = "button";
    allowOnce.className = "btn btn-sm btn-ok";
    allowOnce.textContent = "Allow Once";
    allowOnce.addEventListener("click", () => {
      sendBg({ type: "ui:approval_response", id: item.id, approved: true, allowDomain: false });
    });
    btns.appendChild(allowOnce);

    if (item.canAllowDomain && item.domain) {
      const allowDomain = document.createElement("button");
      allowDomain.type = "button";
      allowDomain.className = "btn btn-sm btn-accent";
      allowDomain.textContent = `Allow ${item.agentName} on ${item.domain} (session)`;
      allowDomain.addEventListener("click", () => {
        sendBg({ type: "ui:approval_response", id: item.id, approved: true, allowDomain: true });
      });
      btns.appendChild(allowDomain);
    }

    const deny = document.createElement("button");
    deny.type = "button";
    deny.className = "btn btn-sm btn-danger";
    deny.textContent = "Deny";
    deny.addEventListener("click", () => {
      sendBg({ type: "ui:approval_response", id: item.id, approved: false });
    });
    btns.appendChild(deny);

    card.append(summary, reason, btns);
    container.appendChild(card);
  }
}

function renderAgentBar() {
  const bar = $("agentBar");
  bar.replaceChildren();
  const attached = currentState?.attachedTabs || {};
  for (const agentId of AGENT_ORDER) {
    const meta = AGENTS[agentId];
    const count = (attached[agentId] || []).length;
    const isActive = agentId === selectedAgent;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `agent-btn${isActive ? " active" : ""}`;
    btn.setAttribute("aria-pressed", String(isActive));
    const dot = document.createElement("span");
    dot.className = "agent-dot";
    dot.style.background = meta.color;
    const label = document.createElement("span");
    label.textContent = count > 0 ? `${meta.name} (${count})` : meta.name;
    btn.append(dot, label);
    btn.addEventListener("click", () => {
      selectedAgent = agentId;
      setAgentTheme(selectedAgent);
      renderAgentBar();
      renderAttachedTabs();
      renderChat();
      updateChatComposerControls();
    });
    bar.appendChild(btn);
  }
}

function renderAttachedTabs() {
  const list = $("attachedTabsList");
  list.replaceChildren();
  const tabs = currentState?.attachedTabs?.[selectedAgent] || [];
  if (tabs.length === 0) {
    const hint = document.createElement("span");
    hint.className = "empty-hint";
    hint.textContent = `No tabs opted in for ${AGENTS[selectedAgent].name}. Click "+ Attach Tab" or drag a tab into its group.`;
    list.appendChild(hint);
    return;
  }

  for (const tab of tabs) {
    const chip = document.createElement("span");
    chip.className = "tab-chip";
    chip.title = tab.url || tab.title;

    const title = document.createElement("span");
    title.className = "tab-chip-title";
    title.textContent = tab.blocked ? `[BLOCKED] ${tab.title}` : tab.title;

    const x = document.createElement("button");
    x.type = "button";
    x.className = "tab-chip-x";
    x.title = "Detach tab from agent";
    x.setAttribute("aria-label", `Detach ${tab.title}`);
    x.textContent = "×";
    x.addEventListener("click", () => {
      sendBg({ type: "ui:detach_tab", tabId: tab.tab_id });
    });

    chip.append(title, x);
    list.appendChild(chip);
  }
}

function renderPickedElement() {
  const wrap = $("pickedChipWrap");
  wrap.replaceChildren();
  if (!pickedElement) {
    wrap.classList.add("hidden");
    return;
  }
  wrap.classList.remove("hidden");
  const chip = document.createElement("span");
  chip.className = "tab-chip";
  const label = document.createElement("span");
  label.className = "tab-chip-title";
  label.textContent = `Picked <${pickedElement.element.tag}> ${pickedElement.element.text || pickedElement.element.ref}`;
  const x = document.createElement("button");
  x.type = "button";
  x.className = "tab-chip-x";
  x.setAttribute("aria-label", "Remove picked element");
  x.textContent = "×";
  x.addEventListener("click", () => {
    pickedElement = null;
    renderPickedElement();
  });
  chip.append(label, x);
  wrap.appendChild(chip);
}

function appendChatDom(entry) {
  const box = $("chatMessages");
  const msgEl = document.createElement("div");
  msgEl.className = `msg ${entry.role}`;

  const roleEl = document.createElement("div");
  roleEl.className = "msg-role";
  roleEl.textContent =
    entry.role === "user"
      ? "You"
      : entry.role === "error"
      ? "Error"
      : AGENTS[selectedAgent].name;

  const bodyEl = document.createElement("div");
  bodyEl.textContent = entry.text || "";

  const toolsEl = document.createElement("div");
  toolsEl.className = "msg-tools";
  for (const t of entry.tools || []) {
    const pill = document.createElement("span");
    pill.className = "tool-pill";
    pill.textContent = t;
    toolsEl.appendChild(pill);
  }

  msgEl.append(roleEl, bodyEl, toolsEl);
  box.appendChild(msgEl);
  box.scrollTop = box.scrollHeight;
  return { msgEl, bodyEl, toolsEl };
}

function renderChat() {
  const box = $("chatMessages");
  box.replaceChildren();
  const entries = chatHistory[selectedAgent] || [];
  const activeStream = activeStreamsByAgent.get(selectedAgent);
  if (activeStream) {
    activeStream.bodyEl = null;
    activeStream.toolsEl = null;
  }
  if (entries.length === 0) {
    const hint = document.createElement("div");
    hint.className = "empty-hint";
    hint.textContent = `Chat with ${AGENTS[selectedAgent].name} about your attached tabs, or drive your browser from your terminal on the Pi. You can keep browsing other tabs freely while it works.`;
    box.appendChild(hint);
    return;
  }
  for (const e of entries) {
    const refs = appendChatDom(e);
    if (activeStream && activeStream.entry === e) {
      // Re-bind live streaming DOM references after switching agents back and forth
      activeStream.bodyEl = refs.bodyEl;
      activeStream.toolsEl = refs.toolsEl;
    }
  }
}

function renderAudit() {
  const list = $("auditList");
  list.replaceChildren();
  const entries = [...(currentState?.auditLog || [])].reverse();
  if (entries.length === 0) {
    const hint = document.createElement("div");
    hint.className = "empty-hint";
    hint.textContent = "No browser actions recorded yet.";
    list.appendChild(hint);
    return;
  }
  for (const item of entries) {
    const el = document.createElement("div");
    el.className = "audit-item";
    const top = document.createElement("div");
    top.className = "audit-top";
    const left = document.createElement("strong");
    const ts = new Date(item.ts).toLocaleTimeString();
    left.textContent = `${ts} · ${item.agent} · ${item.tool}`;
    const status = document.createElement("span");
    status.className = `audit-status ${item.status}`;
    status.textContent = item.status;
    top.append(left, status);

    const detail = document.createElement("div");
    detail.className = "audit-detail";
    detail.textContent = item.detail || "";

    el.append(top, detail);
    list.appendChild(el);
  }
}

function renderSettings({ force = false } = {}) {
  if (!currentState) return;
  const s = currentState.settings;
  // Never overwrite unsaved user edits during background tab-update broadcasts
  if (force || !settingsDirty) {
    $("hubUrlInput").value = s.hubUrl || "";
    $("deviceIdInput").value = s.deviceId || "";
    $("safetyModeSelect").value = s.safetyMode || "work_strict";
    $("blockedDomainsInput").value = (s.blockedDomains || []).join("\n");
    settingsDirty = false;
  }
  $("tokenSavedHint").textContent = s.hasToken ? "(saved — leave blank to keep)" : "";

  const domList = $("approvedDomainsList");
  domList.replaceChildren();
  const approved = currentState.approvedDomains || [];
  if (approved.length === 0) {
    const hint = document.createElement("span");
    hint.className = "empty-hint";
    hint.textContent = "None (prompts active for all domains).";
    domList.appendChild(hint);
  } else {
    for (const d of approved) {
      const chip = document.createElement("span");
      chip.className = "tab-chip";
      chip.textContent = d;
      domList.appendChild(chip);
    }
  }
}

function renderAll({ forceSettings = false } = {}) {
  renderHeader();
  renderApprovals();
  renderAgentBar();
  renderAttachedTabs();
  renderAudit();
  renderSettings({ force: forceSettings });
  updateChatComposerControls();
}

// --- Settings Save Helper (eliminates setTimeout race with Connect) ---

for (const id of ["hubUrlInput", "deviceIdInput", "tokenInput", "safetyModeSelect", "blockedDomainsInput"]) {
  $(id).addEventListener("input", () => {
    settingsDirty = true;
    if (localErrorText) showLocalError("");
  });
}

async function saveSettingsFromForm() {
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
      safetyMode: $("safetyModeSelect").value,
      blockedDomains,
    },
  });
  $("tokenInput").value = "";
  settingsDirty = false;
  if (res?.state) {
    currentState = res.state;
    renderAll({ forceSettings: true });
  }
  return Boolean(res?.ok);
}

// --- Event Listeners ---

document.querySelectorAll(".view-tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    const view = btn.dataset.view;
    document.querySelectorAll(".view-tab").forEach((b) => {
      const active = b === btn;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${view}`));
  });
});

$("killBtn").addEventListener("click", () => sendBg({ type: "ui:toggle_pause" }));

$("connectQuickBtn").addEventListener("click", () => {
  if (currentState?.wsStatus === "connected" || currentState?.wsStatus === "connecting") {
    sendBg({ type: "ui:disconnect" });
  } else {
    if (!currentState?.settings?.hubUrl || !currentState?.settings?.hasToken) {
      document.querySelector('[data-view="settings"]').click();
      return;
    }
    sendBg({ type: "ui:connect" });
  }
});

$("attachTabBtn").addEventListener("click", async () => {
  const res = await sendBg({ type: "ui:attach_current_tab", agentId: selectedAgent });
  if (res && !res.ok && res.error) {
    showLocalError(res.error);
  } else {
    showLocalError("");
  }
});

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
  await saveSettingsFromForm();
});

$("connectBtn").addEventListener("click", async () => {
  if (await saveSettingsFromForm()) {
    await sendBg({ type: "ui:connect", reconnect: true });
  }
});

$("disconnectBtn").addEventListener("click", () => sendBg({ type: "ui:disconnect" }));

// --- Chat Handling ---

$("chatForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (activeStreamsByAgent.has(selectedAgent)) return;
  const input = $("chatInput");
  const text = input.value.trim();
  if (!text) return;
  if (currentState?.wsStatus !== "connected") {
    chatHistory[selectedAgent].push({
      role: "error",
      text: "Connect to your Pi Hub in Settings first.",
    });
    renderChat();
    return;
  }

  const agentForTurn = selectedAgent;
  const requestId = `req_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
  const userEntry = { role: "user", text };
  const assistantEntry = { role: "assistant", text: "", tools: [] };
  chatHistory[agentForTurn].push(userEntry, assistantEntry);
  input.value = "";
  renderChat();

  const box = $("chatMessages");
  const lastMsg = box.lastElementChild;
  activeStreamsByAgent.set(agentForTurn, {
    requestId,
    agentId: agentForTurn,
    entry: assistantEntry,
    bodyEl: lastMsg?.children[1] || null,
    toolsEl: lastMsg?.children[2] || null,
  });
  updateChatComposerControls();

  const payload = {
    type: "ui:chat_send",
    requestId,
    agentId: agentForTurn,
    message: text,
    pickedElement,
  };
  pickedElement = null;
  renderPickedElement();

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
    sendBg({ type: "ui:chat_cancel", sessionId: stream.requestId });
    activeStreamsByAgent.delete(selectedAgent);
    updateChatComposerControls();
  }
});

$("resetChatBtn").addEventListener("click", () => {
  const stream = activeStreamsByAgent.get(selectedAgent);
  if (stream) {
    sendBg({ type: "ui:chat_cancel", sessionId: stream.requestId });
    activeStreamsByAgent.delete(selectedAgent);
  }
  chatHistory[selectedAgent] = [];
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
    renderPickedElement();
    document.querySelector('[data-view="chat"]').click();
    $("chatInput").focus();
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
      if (selectedAgent === stream.agentId && stream.toolsEl) {
        const pill = document.createElement("span");
        pill.className = "tool-pill";
        pill.textContent = ev.tool;
        stream.toolsEl.appendChild(pill);
      }
    } else if (ev.event === "done") {
      activeStreamsByAgent.delete(stream.agentId);
      updateChatComposerControls();
    } else if (ev.event === "error") {
      stream.entry.text += (stream.entry.text ? "\n\n" : "") + `Error: ${ev.error}`;
      if (selectedAgent === stream.agentId && stream.bodyEl) {
        stream.bodyEl.textContent = stream.entry.text;
      }
      activeStreamsByAgent.delete(stream.agentId);
      updateChatComposerControls();
    }
  }
});

// Boot
setAgentTheme(selectedAgent);
sendBg({ type: "ui:get_state" }).then((res) => {
  if (res?.state) {
    currentState = res.state;
    renderAll({ forceSettings: true });
    renderChat();
  }
});
