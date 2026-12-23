// C-Thru Pane Side Panel Controller
// Security: strictly uses safe DOM creation, createElementNS for SVG, and textContent.

import {
  COLOR_PALETTE,
  DEFAULT_AGENTS,
  SAFETY_MODES,
  buildDynamicAgentMeta,
} from "../shared/constants.js";
import { createSvgIcon, handleCopyClick, renderMarkdownInto, setCopyButtonContent } from "./dom.js";
import { initTasks } from "./tasks.js";
import { describeChatError } from "../shared/errors.js";
import { appendBoundedStreamText, validateHubUrl } from "../shared/policy.js";

const APPROVAL_VERBS = {
  tabs_create: "open a tab",
  tabs_close: "close a tab",
  navigate: "navigate",
  click: "click on the page",
  hover: "hover on the page",
  drag: "drag on the page",
  type_text: "type text",
  press_key: "press a key",
  scroll: "scroll the page",
  form_input: "fill a form field",
  file_upload: "upload file(s)",
  handle_dialog: "answer a browser dialog",
  batch: "run a batch of actions",
  javascript_eval: "run JavaScript",
};

function formatApprovalVerb(tool) {
  return APPROVAL_VERBS[tool] || String(tool || "perform an action").replace(/_/g, " ");
}

const SHORT_MODE_LABELS = {
  work_strict: "Strict",
  home_balanced: "Balanced",
  autonomous: "Autonomous",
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
    file_upload: "Uploaded file(s)",
    handle_dialog: "Handled dialog",
    batch: "Ran action batch",
    wait: "Waited",
    read_console_messages: "Read console",
    read_network_requests: "Inspected network",
    site_notes_get: "Read site notes",
    site_notes_set: "Updated site note",
    javascript_eval: "Ran page script",
  };
  return map[cleaned] || cleaned.replace(/_/g, " ");
}

let currentState = null;
let selectedAgent = DEFAULT_AGENTS[0].id;
let activeView = "chat"; // chat | past | drawer
let openedChat = null; // { agentId, at, previous }: a past chat that was just reopened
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
let popoverHighlightIndex = -1;
let tabPickerOpen = false;
let modelPickerOpen = false;
let modePickerOpen = false;
let userScrolledUp = false;
let isRestoringScroll = false;
const scrollStateByAgent = new Map(); // agentId -> { scrollTop: number, nearBottom: boolean }
const unreadAgents = new Set(); // agents that finished while another one was open
const drafts = new Map(); // agentId -> unsent text
const queuedByAgent = new Map(); // agentId -> { text, picked }, sent when the agent finishes
const UNDO_RESET_MS = 8000;
let pendingReset = null; // { agentId, entries, timer }: a cleared chat that can still come back
let expandedApprovalId = null;
const selectedModelsByAgent = new Map(); // agentId -> model string (empty = default)

const MODEL_PRESETS_BY_ADAPTER = {
  claude: [
    { id: "", label: "Default", sub: "Claude CLI default" },
    { id: "sonnet", label: "Sonnet", sub: "Fast & capable" },
    { id: "opus", label: "Opus", sub: "Deep reasoning" },
    { id: "haiku", label: "Haiku", sub: "Fastest" },
  ],
  codex: [
    { id: "", label: "Default", sub: "Codex CLI default" },
    { id: "gpt-6.3-astra", label: "gpt-6.3-astra", sub: "Latest" },
    { id: "gpt-6.2-astra", label: "gpt-6.2-astra", sub: "Default Astra" },
    { id: "gpt-5.4", label: "gpt-5.4", sub: "Flagship" },
    { id: "gpt-5.3-codex", label: "gpt-5.3-codex", sub: "Coding" },
  ],
  antigravity: [
    { id: "", label: "Default", sub: "AGY CLI default" },
    { id: "gemini-4-neon-medium", label: "Gemini 4 Neon (Med)", sub: "Balanced" },
    { id: "gemini-4-neon-high", label: "Gemini 4 Neon (High)", sub: "Deep reasoning" },
    { id: "gemini-4-hydrogen-medium", label: "Gemini 4 Hydrogen", sub: "Fast" },
    { id: "claude-sonnet-5-5-medium", label: "Claude Sonnet 5.5", sub: "Anthropic" },
    { id: "claude-opus-5-5-medium", label: "Claude Opus 5.5", sub: "Deep reasoning" },
  ],
  hermes: [
    { id: "", label: "Default", sub: "Profile default" },
    { id: "anthropic/claude-sonnet-4", label: "Claude Sonnet 4", sub: "Anthropic" },
    { id: "openai/gpt-5.4", label: "GPT-5.4", sub: "OpenAI" },
    { id: "nousresearch/hermes-4-70b", label: "Hermes 4 70B", sub: "Nous" },
  ],
};

function resolveAgentAdapterId(meta, agentId) {
  if (meta?.adapterId && MODEL_PRESETS_BY_ADAPTER[meta.adapterId]) {
    return meta.adapterId;
  }
  const id = String(agentId || meta?.id || "").trim().toLowerCase();
  if (MODEL_PRESETS_BY_ADAPTER[id]) return id;
  const label = String(meta?.adapter || "").trim().toLowerCase();
  if (label.startsWith("hermes") || meta?.profile) return "hermes";
  if (label.includes("claude")) return "claude";
  if (label.includes("codex")) return "codex";
  if (label.includes("antigravity")) return "antigravity";
  return id;
}

function getSelectedModel(agentId) {
  return selectedModelsByAgent.get(agentId) || "";
}

function getAgentModelOptions(meta, agentId) {
  const adapter = resolveAgentAdapterId(meta, agentId);
  const defaultSub = meta?.defaultModel
    ? meta.defaultModel.split("/").pop()
    : (MODEL_PRESETS_BY_ADAPTER[adapter]?.[0]?.sub || "CLI default");
  const defaultOpt = { id: "", label: "Default", sub: defaultSub };

  if (Array.isArray(meta?.models) && meta.models.length > 0) {
    const dynamic = meta.models
      .filter((m) => m && typeof m.id === "string" && m.id.trim())
      .map((m) => ({
        id: m.id.trim(),
        label: String(m.label || m.id).trim(),
        sub: typeof m.sub === "string" ? m.sub.trim() : "",
      }));
    if (dynamic.length > 0) {
      return [defaultOpt, ...dynamic];
    }
  }
  const fallback = MODEL_PRESETS_BY_ADAPTER[adapter] || [defaultOpt];
  return [defaultOpt, ...fallback.filter((o) => o.id)];
}

function formatModelShortLabel(modelId, meta = null, agentId = selectedAgent) {
  if (!modelId) return "Default";
  if (meta) {
    const opts = getAgentModelOptions(meta, agentId);
    const match = opts.find((o) => o.id === modelId);
    if (match && match.label) {
      return match.label.length > 20 ? `${match.label.slice(0, 19)}…` : match.label;
    }
  }
  const slash = modelId.lastIndexOf("/");
  const base = slash >= 0 ? modelId.slice(slash + 1) : modelId;
  return base.length > 18 ? `${base.slice(0, 17)}…` : base;
}

function updateModelPickerButton() {
  const lbl = $("modelPickerLabel");
  const btn = $("modelPickerBtn");
  if (!lbl || !btn) return;
  const meta = getAgentMeta(selectedAgent);
  const cur = getSelectedModel(selectedAgent);
  lbl.textContent = formatModelShortLabel(cur, meta, selectedAgent);
  if (cur) {
    btn.title = `Model: ${cur}`;
  } else if (meta?.defaultModel) {
    btn.title = `Default model: ${meta.defaultModel}`;
  } else {
    btn.title = "Select model for this agent (Default)";
  }
}

function setSelectedModel(agentId, modelId) {
  const clean = String(modelId || "").trim();
  if (clean && clean.toLowerCase() !== "default") {
    selectedModelsByAgent.set(agentId, clean.slice(0, 128));
  } else {
    selectedModelsByAgent.delete(agentId);
  }
  const obj = {};
  for (const [k, v] of selectedModelsByAgent.entries()) {
    if (v) obj[k] = v;
  }
  chrome.storage.local.set({ cthru_agent_models: obj }).catch(() => {});
  updateModelPickerButton();
}

function closeModelPickerPopover() {
  const pop = $("modelPickerPopover");
  const btn = $("modelPickerBtn");
  if (!pop || !btn) return;
  pop.classList.add("hidden");
  btn.setAttribute("aria-expanded", "false");
  modelPickerOpen = false;
}

function positionModelPickerPopover() {
  const btn = $("modelPickerBtn");
  const pop = $("modelPickerPopover");
  if (!btn || !pop) return;
  const composer = $("chatForm") || document.querySelector(".composer-shell") || btn;
  const composerRect = composer.getBoundingClientRect();
  const popWidth = Math.min(256, Math.max(200, composerRect.width));
  const left = Math.max(8, Math.min(composerRect.left, window.innerWidth - popWidth - 8));
  const bottom = Math.max(8, window.innerHeight - composerRect.top + 8);
  pop.style.width = `${Math.round(popWidth)}px`;
  pop.style.left = `${Math.round(left)}px`;
  pop.style.top = "auto";
  pop.style.bottom = `${Math.round(bottom)}px`;
}

function openModelPickerPopover() {
  const pop = $("modelPickerPopover");
  const btn = $("modelPickerBtn");
  const list = $("modelPickerList");
  if (!pop || !btn || !list) return;
  if (popoverOpen) closeAgentPopover();
  if (tabPickerOpen) closeTabPickerPopover();
  if (modePickerOpen) closeModePickerPopover();

  const meta = getAgentMeta(selectedAgent);
  const options = [...getAgentModelOptions(meta, selectedAgent)];
  const currentModel = getSelectedModel(selectedAgent);

  list.replaceChildren();
  if (currentModel && !options.some((o) => o.id === currentModel)) {
    options.push({ id: currentModel, label: currentModel, sub: "Custom" });
  }

  for (const opt of options) {
    const isSelected = opt.id === currentModel;
    const item = document.createElement("button");
    item.type = "button";
    item.className = `agent-option${isSelected ? " selected" : ""}`;
    item.setAttribute("role", "menuitemradio");
    item.setAttribute("aria-checked", String(isSelected));

    const left = document.createElement("div");
    left.className = "agent-option-left";
    const textWrap = document.createElement("div");
    textWrap.className = "agent-option-text";
    const nameEl = document.createElement("span");
    nameEl.className = "agent-option-name";
    nameEl.textContent = opt.label;
    textWrap.appendChild(nameEl);
    if (opt.sub) {
      const subEl = document.createElement("span");
      subEl.className = "agent-option-sub";
      subEl.textContent = opt.sub;
      textWrap.appendChild(subEl);
    }
    left.appendChild(textWrap);

    const right = document.createElement("div");
    right.className = "agent-option-right";
    if (isSelected) {
      const chk = document.createElement("span");
      chk.className = "agent-option-check";
      chk.appendChild(createSvgIcon("check", 13));
      right.appendChild(chk);
    }

    item.append(left, right);
    item.addEventListener("click", () => {
      setSelectedModel(selectedAgent, opt.id);
      closeModelPickerPopover();
    });
    list.appendChild(item);
  }

  positionModelPickerPopover();
  pop.classList.remove("hidden");
  btn.setAttribute("aria-expanded", "true");
  modelPickerOpen = true;
}

const MODE_PICKER_OPTIONS = [
  { id: "work_strict", label: "Work Strict", sub: "Prompt every click, type & nav · JS eval off" },
  { id: "home_balanced", label: "Balanced", sub: "Approve each site once · cross-origin prompts" },
  { id: "autonomous", label: "Autonomous", sub: "Auto-allow on opted-in tabs · JS eval prompts" },
  { id: "read_only", label: "Read-Only", sub: "Inspect & read only · clicks & typing blocked" },
];

function closeModePickerPopover() {
  const pop = $("modePickerPopover");
  const btn = $("modeBadgeBtn");
  if (!pop || !btn) return;
  pop.classList.add("hidden");
  btn.setAttribute("aria-expanded", "false");
  modePickerOpen = false;
}

function positionModePickerPopover() {
  const btn = $("modeBadgeBtn");
  const pop = $("modePickerPopover");
  if (!btn || !pop) return;
  const composer = $("chatForm") || document.querySelector(".composer-shell") || btn;
  const composerRect = composer.getBoundingClientRect();
  const popWidth = Math.min(268, Math.max(210, composerRect.width));
  const left = Math.max(8, Math.min(composerRect.left, window.innerWidth - popWidth - 8));
  const bottom = Math.max(8, window.innerHeight - composerRect.top + 8);
  pop.style.width = `${Math.round(popWidth)}px`;
  pop.style.left = `${Math.round(left)}px`;
  pop.style.top = "auto";
  pop.style.bottom = `${Math.round(bottom)}px`;
}

function openModePickerPopover() {
  const pop = $("modePickerPopover");
  const btn = $("modeBadgeBtn");
  const list = $("modePickerList");
  if (!pop || !btn || !list) return;
  if (popoverOpen) closeAgentPopover();
  if (tabPickerOpen) closeTabPickerPopover();
  if (modelPickerOpen) closeModelPickerPopover();

  const currentMode = currentState?.settings?.safetyMode || "work_strict";
  list.replaceChildren();
  for (const opt of MODE_PICKER_OPTIONS) {
    const isSelected = opt.id === currentMode;
    const item = document.createElement("button");
    item.type = "button";
    item.className = `agent-option${isSelected ? " selected" : ""}`;
    item.setAttribute("role", "menuitemradio");
    item.setAttribute("aria-checked", String(isSelected));

    const left = document.createElement("div");
    left.className = "agent-option-left";
    const textWrap = document.createElement("div");
    textWrap.className = "agent-option-text";
    const nameEl = document.createElement("span");
    nameEl.className = "agent-option-name";
    nameEl.textContent = opt.label;
    const subEl = document.createElement("span");
    subEl.className = "agent-option-sub";
    subEl.textContent = opt.sub;
    textWrap.append(nameEl, subEl);
    left.appendChild(textWrap);

    const right = document.createElement("div");
    right.className = "agent-option-right";
    if (isSelected) {
      const chk = document.createElement("span");
      chk.className = "agent-option-check";
      chk.appendChild(createSvgIcon("check", 13));
      right.appendChild(chk);
    }

    item.append(left, right);
    item.addEventListener("click", async () => {
      closeModePickerPopover();
      if (opt.id === currentMode) return;
      const res = await sendBg({ type: "ui:save_settings", settings: { safetyMode: opt.id } });
      if (res?.state) {
        currentState = res.state;
        renderTopBar();
        renderSettings({ force: true });
      }
    });
    list.appendChild(item);
  }

  positionModePickerPopover();
  pop.classList.remove("hidden");
  btn.setAttribute("aria-expanded", "true");
  modePickerOpen = true;
}

const IS_MAC =
  typeof navigator !== "undefined" &&
  /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || "");

/** @type {Map<string, { requestId: string, agentId: string, entry: {role:string, text:string, tools:string[]}, bodyEl: HTMLElement|null, copyBtnEl: HTMLElement|null, toolsEl: HTMLElement|null, disclosureEl: HTMLElement|null, summaryLabelEl: HTMLElement|null, workingEl: HTMLElement|null, workingTextEl: HTMLElement|null, renderRafId: number|null }>} */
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

const chatAgents = () => getAgentsList().filter((agent) => agent.adapter !== "mcp" && agent.installed !== false);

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

// --- Smart Scroll-to-Bottom ---

function isChatNearBottom(box) {
  if (!box) return true;
  return box.scrollHeight - box.scrollTop - box.clientHeight <= 48;
}

function updateScrollBottomBtn() {
  const box = $("chatMessages");
  const btn = $("scrollToBottomBtn");
  if (!box || !btn) return;
  const hasMessages = getAgentHistory(selectedAgent).length > 0;
  const canScroll = box.scrollHeight > box.clientHeight + 48;
  const shouldShow = hasMessages && canScroll && userScrolledUp;
  btn.classList.toggle("visible", shouldShow);
  btn.tabIndex = shouldShow ? 0 : -1;
}

function scrollChatToBottom({ force = false, smooth = false } = {}) {
  const box = $("chatMessages");
  if (!box) return;
  if (!force && userScrolledUp) {
    updateScrollBottomBtn();
    return;
  }
  userScrolledUp = false;
  if (smooth) {
    box.scrollTo({ top: box.scrollHeight, behavior: "smooth" });
  } else {
    box.scrollTo({ top: box.scrollHeight, behavior: "instant" });
  }
  updateScrollBottomBtn();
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
  const next = Math.min(148, Math.max(24, el.scrollHeight));
  el.style.height = `${next}px`;
}

// --- View & Drawer Navigation ---

function switchView(nextView, section = "settings") {
  activeView = nextView;
  closeAgentPopover();
  closeTabPickerPopover();
  closeModelPickerPopover();
  closeModePickerPopover();
  const inDrawer = nextView === "drawer";
  const inPast = nextView === "past";
  const inTask = nextView === "task";
  $("resetChatBtn").classList.toggle("hidden", inDrawer);
  $("pastChatsBtn").classList.toggle("hidden", inDrawer);
  if (inPast) $("pastChatsBtn").setAttribute("aria-current", "page");
  else $("pastChatsBtn").removeAttribute("aria-current");
  $("view-chat").classList.toggle("active", nextView === "chat");
  $("view-past").classList.toggle("active", inPast);
  $("view-task").classList.toggle("active", inTask);
  $("view-drawer").classList.toggle("active", inDrawer);
  for (const [name, id] of [["settings", "drawerNavBtn"], ["activity", "activityNavBtn"]]) {
    const selected = inDrawer && name === section;
    $("pane-" + name).classList.toggle("active", selected);
    if (selected) $(id).setAttribute("aria-current", "page");
    else $(id).removeAttribute("aria-current");
  }
  if (!inDrawer) renderApprovals(); // it can only be measured while visible
  if (inDrawer) $("drawerBackBtn").focus();
  else if (inPast) $("pastSearch").focus();
  else if (inTask) $("taskPrimaryBtn").focus();
  else $("chatInput").focus();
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

function updatePopoverHighlight(shouldScroll = true) {
  const listEl = $("agentPopoverList");
  const pop = $("agentPopover");
  if (!listEl || !pop) return;
  const items = listEl.children;
  if (items.length === 0) {
    popoverHighlightIndex = -1;
    pop.removeAttribute("aria-activedescendant");
    return;
  }
  if (popoverHighlightIndex < 0 || popoverHighlightIndex >= items.length) {
    popoverHighlightIndex = 0;
  }
  for (let i = 0; i < items.length; i++) {
    const active = i === popoverHighlightIndex;
    items[i].classList.toggle("highlighted", active);
    if (active) {
      pop.setAttribute("aria-activedescendant", items[i].id);
      if (shouldScroll) {
        items[i].scrollIntoView({ block: "nearest" });
      }
    }
  }
}

function openAgentPopover() {
  closeTabPickerPopover();
  closeModelPickerPopover();
  closeModePickerPopover();
  const pop = $("agentPopover");
  const btn = $("agentSwitcherBtn");
  const agents = getAgentsList();
  const selIdx = agents.findIndex((a) => a.id === selectedAgent);
  popoverHighlightIndex = selIdx >= 0 ? selIdx : 0;
  popoverOpen = true;
  renderAgentPopoverList();
  pop.classList.remove("hidden");
  btn.setAttribute("aria-expanded", "true");
  positionAgentPopover();
  updatePopoverHighlight(true);
}

function closeAgentPopover() {
  if (!popoverOpen) return;
  const pop = $("agentPopover");
  const btn = $("agentSwitcherBtn");
  pop.classList.add("hidden");
  pop.removeAttribute("aria-activedescendant");
  btn.setAttribute("aria-expanded", "false");
  popoverOpen = false;
  popoverHighlightIndex = -1;
}

function toggleAgentPopover() {
  if (popoverOpen) closeAgentPopover();
  else openAgentPopover();
}

function selectAgent(agentId) {
  const sameAgent = selectedAgent === agentId;
  const box = $("chatMessages");
  if (!sameAgent && box) {
    scrollStateByAgent.set(selectedAgent, {
      scrollTop: box.scrollTop,
      nearBottom: isChatNearBottom(box),
    });
    pickedElement = null;
  }
  if (!sameAgent) closeHandoff();
  selectedAgent = agentId;
  unreadAgents.delete(agentId);
  chrome.storage.local.set({ cthru_selected_agent: selectedAgent }).catch(() => {});
  setAgentTheme(selectedAgent);
  closeAgentPopover();
  renderTopBar();
  renderContextBar();
  if (activeView !== "chat") {
    switchView("chat");
  }
  if (!sameAgent) {
    setComposerText(agentId, drafts.get(agentId) || "");
    const savedScroll = scrollStateByAgent.get(selectedAgent);
    userScrolledUp = Boolean(savedScroll && !savedScroll.nearBottom);
    isRestoringScroll = true;
    try {
      renderChat();
      if (savedScroll && !savedScroll.nearBottom && box) {
        box.scrollTo({ top: savedScroll.scrollTop, behavior: "instant" });
        updateScrollBottomBtn();
      }
    } finally {
      requestAnimationFrame(() => {
        isRestoringScroll = false;
      });
    }
  }
  updateChatComposerControls();
}

// --- Renderers (strictly textContent / safe DOM nodes) ---

function setComposerText(agentId, text) {
  drafts.set(agentId, text);
  if (agentId === selectedAgent) {
    $("chatInput").value = text;
    resizeChatInput();
    updateChatComposerControls();
  }
  persistDrafts();
}

/** Kept in memory by the browser, never on disk. A queued message is saved too, as unsent text. */
function persistDrafts() {
  const saved = {};
  for (const agentId of new Set([...drafts.keys(), ...queuedByAgent.keys()])) {
    const text = joinTexts(queuedByAgent.get(agentId)?.text, drafts.get(agentId));
    if (text) saved[agentId] = text;
  }
  chrome.storage.session.set({ cthru_drafts: saved }).catch(() => {});
}

function joinTexts(...texts) {
  return texts.filter((t) => t?.trim()).join("\n\n");
}

/** Put a queued message back in the message box, when its turn to be sent won't come. */
function returnQueued(agentId) {
  const queued = queuedByAgent.get(agentId);
  if (!queued) return;
  queuedByAgent.delete(agentId);
  setComposerText(agentId, joinTexts(queued.text, drafts.get(agentId)));
  if (queued.picked && !pickedElement && agentId === selectedAgent) {
    pickedElement = queued.picked;
    renderContextBar();
  }
}

async function sendQueued(agentId) {
  const queued = queuedByAgent.get(agentId);
  if (!queued) return;
  queuedByAgent.delete(agentId);
  if (!(await sendTurn(queued.text, { agentId, picked: queued.picked }))) {
    queuedByAgent.set(agentId, queued);
    returnQueued(agentId);
  }
  persistDrafts();
  updateChatComposerControls();
}

function renderNotices() {
  const queued = queuedByAgent.get(selectedAgent);
  $("queuedBar").classList.toggle("hidden", !queued);
  $("queuedText").textContent = queued ? `Sends next: ${queued.text}` : "";
  $("undoBar").classList.toggle("hidden", !pendingReset);
  $("undoText").textContent = pendingReset ? `${getAgentMeta(pendingReset.agentId).name} chat moved to past chats` : "";
  const opened = openedChat?.agentId === selectedAgent ? openedChat : null;
  $("openedBar").classList.toggle("hidden", !opened);
  $("openedText").textContent = opened ? `From ${chatWhen(opened.at)}` : "";
  $("openedBackBtn").classList.toggle("hidden", !opened?.previous);
}

function updateChatComposerControls() {
  const meta = getAgentMeta(selectedAgent);
  const stream = activeStreamsByAgent.get(selectedAgent);
  const chatDisabled = currentState && currentState.allowChat === false;
  const hasInput = Boolean($("chatInput")?.value.trim());

  const isStreaming = Boolean(stream);
  $("cancelChatBtn").classList.toggle("hidden", !isStreaming);
  $("sendChatBtn").classList.toggle("hidden", isStreaming && !hasInput);
  $("sendChatBtn").disabled = Boolean(chatDisabled || !hasInput);
  $("sendChatBtn").title = isStreaming ? `Send when ${meta.name} finishes` : "Send message";
  $("chatInput").disabled = Boolean(chatDisabled);
  $("chatInput").placeholder = chatDisabled
    ? "Side-panel chat is disabled for this device on the Pi."
    : `Message ${meta.name}...`;
  updateModelPickerButton();
  renderNotices();
}

function renderUnreadDot() {
  const [first] = unreadAgents;
  const dot = $("unreadDot");
  dot.classList.toggle("hidden", !first);
  if (!first) return;
  dot.style.color = getAgentMeta(first).color;
  const label = `New reply from ${[...unreadAgents].map((id) => getAgentMeta(id).name).join(", ")}`;
  dot.title = label;
  dot.setAttribute("aria-label", label);
}

function markUnread(agentId) {
  if (agentId === selectedAgent) return;
  unreadAgents.add(agentId);
  renderUnreadDot();
}

function renderTopBar() {
  renderUnreadDot();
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
    error: "Offline",
  };
  const deviceName = settings.deviceId || "C-Thru";
  $("connectionLabel").textContent = statusText[wsStatus] || wsStatus;
  $("connectionStatus").title = `${$("connectionLabel").textContent} (${deviceName})`;
  $("connectionStatus").classList.toggle("hidden", wsStatus === "connected"); // only worth a place when it's wrong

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
  $("modeBadgeBtn").title = `${mode.label}: ${mode.description} (click to switch)`;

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

function renderUpdateBanner() {
  const banner = $("updateBanner");
  const textEl = $("updateBannerText");
  const linkEl = $("updateBannerLink");
  const verEl = $("extensionVersionLabel");
  if (verEl && currentState?.extensionVersion) {
    verEl.textContent = `v${currentState.extensionVersion}`;
  }
  if (!banner || !textEl || !linkEl) return;
  const info = currentState?.updateAvailable;
  if (info && typeof info.version === "string" && info.version) {
    textEl.textContent = {
      disk: `v${info.version} is ready to load`,
      hub_old: "Your Hub is older than this. Run cthru update on it.",
    }[info.source] || `Update v${info.version} available`;
    textEl.title = textEl.textContent;
    linkEl.classList.toggle("hidden", info.source === "disk" || info.source === "hub_old");
    $("updateReloadBtn").classList.toggle("hidden", info.source !== "disk");
    const href =
      typeof info.releaseUrl === "string" &&
      info.releaseUrl.startsWith("https://github.com/Qaudy/c-thru-pane/releases")
        ? info.releaseUrl
        : "https://github.com/Qaudy/c-thru-pane/releases/latest";
    linkEl.setAttribute("href", href);
    banner.dataset.version = info.version;
    banner.classList.remove("hidden");
  } else {
    banner.dataset.version = "";
    banner.classList.add("hidden");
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

  agents.forEach((agent, idx) => {
    const isSelected = agent.id === selectedAgent;
    const isHighlighted = popoverOpen && idx === popoverHighlightIndex;
    const count = (attached[agent.id] || []).length;
    const isStreaming = activeStreamsByAgent.has(agent.id);
    const savedMsgCount = (chatHistory.get(agent.id) || []).length;

    const btn = document.createElement("button");
    btn.type = "button";
    btn.id = `agent-opt-${idx}`;
    btn.className = `agent-option${isSelected ? " selected" : ""}${isHighlighted ? " highlighted" : ""}`;
    btn.setAttribute("role", "option");
    btn.setAttribute("aria-selected", String(isSelected));

    const left = document.createElement("div");
    left.className = "agent-option-left";

    const dot = document.createElement("span");
    dot.className = "agent-dot";
    dot.style.background = agent.color;
    if (unreadAgents.has(agent.id)) {
      dot.classList.add("unread-dot");
      dot.style.color = agent.color;
      dot.title = "New reply";
      dot.setAttribute("role", "img");
      dot.setAttribute("aria-label", "New reply");
    }

    const nameEl = document.createElement("span");
    nameEl.className = "agent-option-name";
    nameEl.textContent = agent.name;

    left.append(dot, nameEl);

    const right = document.createElement("div");
    right.className = "agent-option-right";

    if (count > 0) {
      const badge = document.createElement("span");
      badge.className = "agent-option-tabs";
      badge.textContent = count === 1 ? "1 tab" : `${count} tabs`;
      right.appendChild(badge);
    }

    if (isStreaming) {
      const live = document.createElement("span");
      live.className = "agent-option-live";
      live.style.color = agent.color;
      live.appendChild(createSvgIcon("spinner", 12));
      live.title = `${agent.name} is replying`;
      live.setAttribute("aria-label", `${agent.name} is replying`);
      right.appendChild(live);
    } else if (savedMsgCount > 0) {
      const chatBadge = document.createElement("span");
      chatBadge.className = "agent-option-chat";
      const label = savedMsgCount === 1 ? "Saved chat (1 message)" : `Saved chat (${savedMsgCount} messages)`;
      chatBadge.title = label;
      chatBadge.setAttribute("aria-label", label);
      chatBadge.appendChild(createSvgIcon("message-square", 12));
      right.appendChild(chatBadge);
    }

    if (isSelected) {
      const checkWrap = document.createElement("span");
      checkWrap.className = "agent-option-check";
      checkWrap.appendChild(createSvgIcon("check", 14));
      right.appendChild(checkWrap);
    }

    btn.append(left, right);
    btn.addEventListener("mouseenter", () => {
      popoverHighlightIndex = idx;
      updatePopoverHighlight(false);
    });
    btn.addEventListener("click", () => selectAgent(agent.id));
    listEl.appendChild(btn);
  });
}

async function setTrustedSite(domain, trusted) {
  const res = await sendBg({ type: "ui:trusted_site_set", domain, trusted });
  if (!res?.ok) showLocalError(res?.error || "Could not update trusted sites.");
  return Boolean(res?.ok);
}

const SUGGEST_TRUST_DAYS = 5;

function renderTrustedSites() {
  const listEl = $("trustedSitesList");
  if (!listEl) return;
  const trusted = currentState?.trustedSites || {};
  const habits = currentState?.siteHabits || {};
  const days = (domain) => Number(habits[domain]?.days) || 0;
  const domains = [...new Set([...Object.keys(trusted), ...Object.keys(habits)])]
    .sort((a, b) => days(b) - days(a) || a.localeCompare(b));
  $("trustedSitesCount").textContent = domains.length ? `(${domains.length})` : "";
  $("clearHabitsBtn").classList.toggle("hidden", !Object.keys(habits).length);
  listEl.replaceChildren(...domains.map((domain) => {
    const isTrusted = domain in trusted;
    const row = document.createElement("div");
    row.className = "site-use-row";
    const name = document.createElement("span");
    name.className = "site-note-domain";
    name.textContent = domain;
    name.title = domain;
    const meta = document.createElement("span");
    meta.className = "hint";
    const [usual] = Object.entries(habits[domain]?.agents || {}).sort((a, b) => b[1].days - a[1].days)[0] || [];
    meta.textContent = [
      days(domain) && `${days(domain)} ${days(domain) === 1 ? "day" : "days"}`,
      usual && getAgentMeta(usual).name,
    ].filter(Boolean).join(" · ");
    row.append(name, meta);
    if (isTrusted || habits[domain]?.can_trust) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "text-action-btn";
      const suggest = !isTrusted && days(domain) >= SUGGEST_TRUST_DAYS;
      btn.textContent = isTrusted ? "Stop trusting" : suggest ? "Trust? Used often" : "Trust";
      btn.setAttribute("aria-label", `${isTrusted ? "Stop trusting" : "Trust"} ${domain}`);
      btn.addEventListener("click", () => setTrustedSite(domain, !isTrusted));
      row.append(btn);
    } else {
      meta.textContent += " · always asks";
    }
    return row;
  }));
}

$("clearHabitsBtn")?.addEventListener("click", async () => {
  const res = await sendBg({ type: "ui:site_habits_clear" });
  if (!res?.ok) showLocalError(res?.error || "Could not clear the history.");
});

$("trustSiteForm")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = $("trustSiteInput");
  const domain = input.value.trim();
  if (domain && await setTrustedSite(domain, true)) input.value = "";
});

function renderSiteNotes() {
  const listEl = $("siteNotesList");
  const countEl = $("siteNotesCount");
  if (!listEl) return;
  const notesObj = currentState?.siteNotes && typeof currentState.siteNotes === "object"
    ? currentState.siteNotes
    : {};
  const entries = Object.entries(notesObj).sort(([a], [b]) => a.localeCompare(b));
  if (countEl) {
    countEl.textContent = entries.length > 0 ? `(${entries.length})` : "";
  }
  listEl.replaceChildren();
  if (entries.length === 0) {
    const empty = document.createElement("p");
    empty.className = "hint site-notes-empty";
    empty.textContent = "No site notes saved yet.";
    listEl.appendChild(empty);
    return;
  }
  for (const [domain, info] of entries) {
    const item = document.createElement("div");
    item.className = "site-note-item";

    const head = document.createElement("div");
    head.className = "site-note-header";

    const domEl = document.createElement("span");
    domEl.className = "site-note-domain";
    domEl.textContent = domain;

    const actions = document.createElement("div");
    actions.className = "site-note-actions";

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "text-action-btn";
    editBtn.textContent = "Edit";
    editBtn.addEventListener("click", () => {
      const domInput = $("siteNoteDomainInput");
      const textInput = $("siteNoteTextInput");
      if (domInput) domInput.value = domain;
      if (textInput) {
        textInput.value = info?.your_note || "";
        textInput.focus();
      }
    });

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "text-action-btn";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", async () => {
      const res = await sendBg({ type: "ui:site_notes_delete", domain });
      if (!res?.ok) {
        showLocalError(res?.error || "Could not delete site note.");
      }
    });

    actions.append(editBtn, delBtn);
    head.append(domEl, actions);

    item.append(head);
    if (info?.your_note) {
      const body = document.createElement("p");
      body.className = "site-note-body";
      body.textContent = info.your_note;
      item.append(body);
    }
    for (const tip of Array.isArray(info?.agent_tips) ? info.agent_tips : []) {
      const row = document.createElement("div");
      row.className = "site-note-tip";
      const text = document.createElement("p");
      text.className = "site-note-body";
      text.textContent = tip.tip;
      const meta = document.createElement("span");
      meta.className = "site-note-meta";
      meta.textContent = ` ${[tip.by, tip.date].filter(Boolean).join(", ")}`;
      text.append(meta);
      const removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.className = "text-action-btn";
      removeBtn.textContent = "Remove";
      removeBtn.setAttribute("aria-label", `Remove tip: ${tip.tip}`);
      removeBtn.addEventListener("click", async () => {
        const res = await sendBg({ type: "ui:site_notes_tip_delete", domain, tip: tip.tip });
        if (!res?.ok) showLocalError(res?.error || "Could not remove tip.");
      });
      row.append(text, removeBtn);
      item.append(row);
    }
    listEl.appendChild(item);
  }
}

$("saveSiteNoteBtn")?.addEventListener("click", async () => {
  const domInput = $("siteNoteDomainInput");
  const textInput = $("siteNoteTextInput");
  const domain = (domInput?.value || "").trim();
  const note = (textInput?.value || "").trim();
  if (!domain) {
    showLocalError("Enter a domain first (e.g. example.com).");
    return;
  }
  const res = await sendBg({ type: "ui:site_notes_set", domain, note });
  if (!res?.ok) {
    showLocalError(res?.error || "Could not save site note.");
    return;
  }
  if (domInput) domInput.value = "";
  if (textInput) textInput.value = "";
  flashSavedToast("siteNotesSavedToast", note ? "Saved" : "Cleared");
});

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
  const verb = item.tool === "agent_permission"
    ? (item.action === "Bash" ? "run a command" : `use ${item.action}`)
    : item.tool === "handoff" ? `hand this to ${item.action}` : formatApprovalVerb(item.tool);
  title.textContent = `${item.agentName || agentMeta.name} wants to ${verb}`;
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
    const rawTitle = (item.tabTitle || "").trim();
    const rawUrl = (item.tabUrl || "").trim();
    const isBlank = ["about:blank", "chrome://newtab/", "chrome://newtab"].includes(rawUrl);
    // The site comes first: a page picks its own title, and the end of the line may be cut.
    const site = URL.canParse(rawUrl) ? new URL(rawUrl).host || rawUrl : rawUrl;
    const target = document.createElement("div");
    target.className = "approval-target";
    target.textContent = isBlank ? "New Tab" : [site, rawTitle].filter(Boolean).join(" · ");
    target.title = isBlank ? "" : [rawTitle, rawUrl].filter(Boolean).join("\n");
    sheet.appendChild(target);
  }

  let summary = null;
  let expandBtn = null;
  if (item.summary) {
    summary = document.createElement("div");
    summary.className = "approval-summary";
    summary.textContent = item.summary;
    summary.classList.toggle("expanded", expandedApprovalId === item.id);
    expandBtn = document.createElement("button");
    expandBtn.type = "button";
    expandBtn.className = "approval-expand hidden";
    expandBtn.addEventListener("click", () => {
      expandedApprovalId = expandedApprovalId === item.id ? null : item.id;
      renderApprovals();
    });
    sheet.append(summary, expandBtn);
  }

  if (item.reason) {
    const reason = document.createElement("div");
    reason.className = "approval-reason";
    reason.textContent = item.reason;
    sheet.appendChild(reason);
  }

  const actions = document.createElement("div");
  actions.className = "approval-actions";

  const allowOnce = document.createElement("button");
  allowOnce.type = "button";
  allowOnce.className = "btn btn-sm btn-ok";
  allowOnce.textContent = "Allow";
  allowOnce.addEventListener("click", () => {
    sendBg({ type: "ui:approval_response", id: item.id, approved: true, allowDomain: false });
  });

  const deny = document.createElement("button");
  deny.type = "button";
  deny.className = "btn btn-sm btn-danger-soft";
  deny.textContent = "Deny";
  deny.addEventListener("click", () => {
    sendBg({ type: "ui:approval_response", id: item.id, approved: false });
  });

  actions.append(allowOnce, deny);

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

  if (item.trustSites?.length) {
    const trust = document.createElement("button");
    trust.type = "button";
    trust.className = "approval-domain-link";
    trust.textContent = `Allow + trust ${item.trustSites.join(", ")}`;
    trust.title = "Allows this, and stops asking on this site until you remove it in Settings";
    trust.addEventListener("click", () => {
      sendBg({ type: "ui:approval_response", id: item.id, approved: true, trustSites: true });
    });
    actions.appendChild(trust);
  }

  sheet.appendChild(actions);
  container.appendChild(sheet);
  if (summary) {
    // Never let a cut-off command look complete.
    const expanded = expandedApprovalId === item.id;
    expandBtn.classList.toggle("hidden", !expanded && summary.scrollHeight <= summary.clientHeight + 1);
    expandBtn.textContent = expanded ? "Show less" : "Show all of it";
    expandBtn.setAttribute("aria-expanded", String(expanded));
  }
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

  if (tabs.length === 1) {
    const tab = tabs[0];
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
  } else if (tabs.length > 1) {
    const primary = tabs[0];
    const extraCount = tabs.length - 1;
    const hasBlocked = tabs.some((t) => t.blocked);
    const isNewChip = !switchedAgent && tabs.some((t) => !lastAttachedTabIds.has(t.tab_id));

    const stackBtn = document.createElement("button");
    stackBtn.type = "button";
    stackBtn.className = `tab-chip tab-stack-chip${hasBlocked ? " blocked" : ""}${isNewChip ? " chip-enter" : ""}`;
    stackBtn.title = tabs.map((t) => t.title || t.url || `Tab ${t.tab_id}`).join("\n");
    stackBtn.setAttribute("aria-label", `${tabs.length} attached tabs — click to manage`);

    const title = document.createElement("span");
    title.className = "tab-chip-title";
    title.textContent = primary.blocked ? `[Blocked] ${primary.title}` : primary.title;

    const countBadge = document.createElement("span");
    countBadge.className = "tab-stack-count";
    countBadge.textContent = `+${extraCount}`;

    stackBtn.append(title, countBadge);
    stackBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      toggleTabPickerPopover();
    });
    tabsList.appendChild(stackBtn);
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
    if (pickedElement.element.selector) {
      const watch = document.createElement("button");
      watch.type = "button";
      watch.className = "tab-chip";
      watch.textContent = "Watch";
      watch.title = "Tell me when this changes";
      watch.addEventListener("click", () => openAutomationForm(pickedElement));
      pickedWrap.appendChild(watch);
    }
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

function renderToolTimeline(toolsEl, tools, isStreaming, notes = []) {
  if (!toolsEl) return;
  toolsEl.replaceChildren();
  const safeNotes = Array.isArray(notes) ? notes : [];
  for (let i = 0; i < tools.length; i++) {
    if (safeNotes[i]) {
      const noteEl = document.createElement("div");
      noteEl.className = "tool-note-item";
      noteEl.textContent = safeNotes[i];
      toolsEl.appendChild(noteEl);
    }
    const isActive = Boolean(isStreaming && i === tools.length - 1);
    const step = document.createElement("div");
    step.className = isActive ? "tool-step active" : "tool-step";

    const node = document.createElement("span");
    node.className = "tool-step-node";
    if (isActive) {
      const spin = createSvgIcon("spinner", 11);
      spin.classList.add("working-spinner");
      node.appendChild(spin);
    } else {
      node.appendChild(createSvgIcon("check", 11));
    }

    const label = document.createElement("span");
    label.className = "tool-step-label";
    label.textContent = formatToolStep(tools[i]);

    step.append(node, label);
    toolsEl.appendChild(step);
  }
}

function scheduleStreamBodyRender(stream) {
  if (!stream || stream.renderRafId != null) return;
  stream.renderRafId = requestAnimationFrame(() => {
    stream.renderRafId = null;
    if (selectedAgent === stream.agentId && stream.bodyEl) {
      renderMarkdownInto(stream.bodyEl, stream.entry.text);
      if (stream.copyBtnEl) {
        stream.copyBtnEl.classList.toggle("hidden", !stream.entry.text.trim());
      }
      scrollChatToBottom({ force: false });
    }
  });
}

function flushStreamBodyRender(stream) {
  if (!stream) return;
  if (stream.renderRafId != null) {
    cancelAnimationFrame(stream.renderRafId);
    stream.renderRafId = null;
  }
  if (selectedAgent === stream.agentId && stream.bodyEl) {
    renderMarkdownInto(stream.bodyEl, stream.entry.text);
    if (stream.copyBtnEl) {
      stream.copyBtnEl.classList.toggle("hidden", !stream.entry.text.trim());
    }
    scrollChatToBottom({ force: false });
  }
}

/** A saved entry for the panel. The error also ends the saved text; here it is shown on its own. */
function entryFromHistory(e) {
  const error = typeof e.error === "string" ? e.error : "";
  const tail = `Error: ${error}`;
  const text = e.text || "";
  return {
    role: e.role,
    text: error && text.endsWith(tail) ? text.slice(0, -tail.length).trimEnd() : text,
    ...(error ? { error } : {}),
    ...(e.picked ? { picked: e.picked } : {}),
    ...(e.source === "mcp" ? { source: "mcp" } : {}),
    tools: Array.isArray(e.tools) ? [...e.tools] : [],
    requestId: e.requestId || "",
  };
}

function renderChatError(entry, isLast, asked) {
  const agentId = selectedAgent;
  const { title, help, actions } = describeChatError(entry.error, getAgentMeta(agentId).name);
  const box = document.createElement("div");
  box.className = "msg-error";
  const titleEl = document.createElement("p");
  titleEl.textContent = title;
  titleEl.title = entry.error;
  const helpEl = document.createElement("p");
  helpEl.className = "msg-error-help";
  helpEl.textContent = help;
  box.append(titleEl, helpEl);

  const run = {
    retry: ["Retry", "Send the same message again", () => {
      if (activeStreamsByAgent.has(agentId)) return;
      sendTurn(asked.text, { picked: asked._picked || null, handoff: asked._handoff || null });
    }],
    stop: ["Stop it", "Stop what it is doing now", () => sendBg({ type: "ui:chat_cancel", agentId })],
    reconnect: ["Reconnect", "Connect to your Hub again", () => sendBg({ type: "ui:connect", reconnect: true })],
    settings: ["Settings", "Check the Hub address and token", () => switchView("drawer", "settings")],
    switch: ["Switch agent", "Pick another agent", (e) => {
      e.stopPropagation(); // the page-wide click handler would close it again
      toggleAgentPopover();
    }],
  };
  const usable = isLast ? actions.filter((key) => key !== "retry" || asked?.role === "user") : [];
  if (usable.length > 0) {
    const row = document.createElement("div");
    row.className = "msg-error-actions";
    for (const key of usable) {
      const [label, hint, onClick] = run[key];
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "msg-error-btn";
      if (key === "retry") btn.appendChild(createSvgIcon("retry", 12));
      btn.append(label);
      btn.title = hint;
      btn.addEventListener("click", onClick);
      row.appendChild(btn);
    }
    box.appendChild(row);
  }
  return box;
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
  let copyBtnEl = null;

  if (entry.role !== "user") {
    const header = document.createElement("div");
    header.className = "msg-header";

    const headerLeft = document.createElement("div");
    headerLeft.className = "msg-header-left";

    if (entry.role === "assistant") {
      const dot = document.createElement("span");
      dot.className = "agent-dot";
      headerLeft.appendChild(dot);
    }

    const roleEl = document.createElement("span");
    roleEl.textContent = entry.role === "error" ? "Notice" : meta.name;
    headerLeft.appendChild(roleEl);

    if (entry.source === "mcp") {
      const sourceBadge = document.createElement("span");
      sourceBadge.className = "msg-source-badge";
      sourceBadge.textContent = "via MCP";
      headerLeft.appendChild(sourceBadge);
    }

    header.appendChild(headerLeft);

    if (entry.role === "assistant") {
      copyBtnEl = document.createElement("button");
      copyBtnEl.type = "button";
      copyBtnEl.className = `msg-copy-btn${!(entry.text || "").trim() ? " hidden" : ""}`;
      copyBtnEl.setAttribute("aria-label", "Copy reply");
      copyBtnEl.title = "Copy reply";
      setCopyButtonContent(copyBtnEl, "copy", "");
      copyBtnEl.addEventListener("click", () => {
        handleCopyClick(copyBtnEl, entry.text || "", "");
      });
      const handoffBtn = document.createElement("button");
      handoffBtn.type = "button";
      handoffBtn.className = "msg-copy-btn msg-handoff-btn";
      handoffBtn.textContent = "Hand off";
      handoffBtn.title = "Continue this with another agent";
      handoffBtn.addEventListener("click", () => openHandoff(entry.text || ""));
      const msgActions = document.createElement("div");
      msgActions.className = "msg-actions";
      msgActions.append(handoffBtn, copyBtnEl);
      header.appendChild(msgActions);
    }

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
  if (entry.role === "assistant") {
    bodyEl.className = "msg-body md-body";
    renderMarkdownInto(bodyEl, entry.text || "");
  } else {
    bodyEl.className = "msg-body";
    bodyEl.textContent = entry.text || "";
  }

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
  const notes = entry.notes || [];
  renderToolTimeline(toolsEl, tools, isStreaming, notes);
  disclosureEl.append(summaryEl, toolsEl);
  updateToolDisclosure(disclosureEl, summaryLabelEl, tools, isStreaming);

  msgEl.append(bodyEl, disclosureEl);

  if (entry.error && !isStreaming) {
    const history = getAgentHistory(selectedAgent);
    msgEl.appendChild(renderChatError(entry, entry === history.at(-1), history.at(-2)));
  }

  if (entry.role === "assistant" && isStreaming) {
    workingEl = document.createElement("div");
    workingEl.className = "msg-working-bar";
    const spin = createSvgIcon("spinner", 13);
    spin.classList.add("working-spinner");
    workingTextEl = document.createElement("span");
    workingEl.append(spin, workingTextEl);
    msgEl.appendChild(workingEl);
  }

  box.appendChild(msgEl);
  return { msgEl, bodyEl, copyBtnEl, toolsEl, disclosureEl, summaryLabelEl, workingEl, workingTextEl };
}

function renderChatEmptyState(box) {
  const tabs = currentState?.attachedTabs?.[selectedAgent] || [];
  const connected = currentState?.wsStatus === "connected";

  const empty = document.createElement("div");
  empty.className = "chat-empty";

  const emblem = document.createElement("div");
  emblem.className = "chat-empty-emblem";
  emblem.setAttribute("aria-hidden", "true");
  for (let i = 0; i < 21; i++) {
    const bar = document.createElement("i");
    bar.style.height = `${7 + 32 * Math.sin(i * 0.24) ** 2}px`;
    bar.style.animationDelay = `${-i * 0.17}s`;
    emblem.appendChild(bar);
  }

  const title = document.createElement("h1");
  title.className = "chat-empty-title";
  title.textContent = "Work with this tab.";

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
        setComposerText(selectedAgent, s.prompt);
        $("chatInput").focus();
      });
      starterList.appendChild(btn);
    }
    empty.appendChild(starterList);
  }

  box.appendChild(empty);
}

function updateWorkingText(stream) {
  if (!stream?.workingTextEl) return;
  const parts = [`${getAgentMeta(stream.agentId).name} is working`];
  if (stream.startedAt) {
    const seconds = Math.max(0, Math.floor((Date.now() - stream.startedAt) / 1000));
    parts.push(`${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`);
  }
  const tool = stream.entry.tools.at(-1);
  if (tool) parts.push(formatToolStep(tool));
  stream.workingTextEl.textContent = `${parts.join(" · ")}...`;
}

setInterval(() => updateWorkingText(activeStreamsByAgent.get(selectedAgent)), 1000);

/** Panel-made request IDs hold their start time, so the timer survives reopening the panel. */
function requestStartedAt(requestId) {
  const match = /^req_([a-z0-9]{8})_/.exec(requestId || "");
  return match ? parseInt(match[1], 36) : null;
}

function renderChat() {
  const box = $("chatMessages");
  box.replaceChildren();
  const entries = getAgentHistory(selectedAgent);
  const activeStream = activeStreamsByAgent.get(selectedAgent);
  if (activeStream) {
    activeStream.bodyEl = null;
    activeStream.copyBtnEl = null;
    activeStream.toolsEl = null;
    activeStream.disclosureEl = null;
    activeStream.summaryLabelEl = null;
    activeStream.workingEl = null;
    activeStream.workingTextEl = null;
  }

  if (entries.length === 0) {
    userScrolledUp = false;
    renderChatEmptyState(box);
    updateScrollBottomBtn();
    return;
  }

  for (const e of entries) {
    const isStreamEntry = Boolean(activeStream && activeStream.entry === e);
    const refs = appendChatDom(e, isStreamEntry);
    if (isStreamEntry) {
      activeStream.bodyEl = refs.bodyEl;
      activeStream.copyBtnEl = refs.copyBtnEl;
      activeStream.toolsEl = refs.toolsEl;
      activeStream.disclosureEl = refs.disclosureEl;
      activeStream.summaryLabelEl = refs.summaryLabelEl;
      activeStream.workingEl = refs.workingEl;
      activeStream.workingTextEl = refs.workingTextEl;
      updateWorkingText(activeStream);
    }
  }
  scrollChatToBottom({ force: !userScrolledUp });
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

const SAFETY_MODE_DESCS = {
  work_strict: "Prompt every click, type & nav · JS eval off.",
  home_balanced: "Prompt once per site · JS eval & cross-origin ask.",
  autonomous: "Auto clicks, typing & nav on opted-in tabs · sensitive & JS ask.",
  read_only: "Inspect & read only · clicks & typing blocked.",
};

const CHAT_SCOPE_DESCS = {
  device: "Saved on Hub per device · keeps work & home separate.",
  shared: "Saved on Hub per agent · same thread on opted-in devices.",
};

function renderSafetyModeRadios(modeKey) {
  const group = $("safetyModeGroup");
  if (!group) return;
  group.querySelectorAll(".mode-option").forEach((btn) => {
    const active = btn.dataset.mode === modeKey;
    btn.classList.toggle("selected", active);
    btn.setAttribute("aria-checked", String(active));
  });
  const desc = $("safetyModeDesc");
  if (desc) {
    desc.textContent = SAFETY_MODE_DESCS[modeKey] || SAFETY_MODE_DESCS.work_strict;
  }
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
  const desc = $("chatScopeDesc");
  if (desc) {
    desc.textContent = CHAT_SCOPE_DESCS[eff];
  }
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
  const nativeGroupsToggle = $("nativeTabGroupsToggle");
  if (nativeGroupsToggle) {
    nativeGroupsToggle.checked = Boolean(s.useNativeTabGroups);
  }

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
  renderUpdateBanner();
  renderApprovals();
  renderSiteNotes();
  renderTrustedSites();
  renderAutomations();
  tasks.render();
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

function positionTabPickerPopover() {
  const btn = $("attachTabBtn");
  const pop = $("tabPickerPopover");
  if (!btn || !pop) return;
  const rect = btn.getBoundingClientRect();
  const composerTop = $("chatForm").getBoundingClientRect().top;
  const margin = 12;
  const popWidth = Math.min(288, window.innerWidth - margin * 2);
  pop.style.width = `${popWidth}px`;
  const left = Math.max(margin, Math.min(rect.left, window.innerWidth - popWidth - margin));
  pop.style.left = `${Math.round(left)}px`;
  pop.style.top = "auto";
  pop.style.bottom = `${Math.round(window.innerHeight - composerTop + 8)}px`;
}

function closeTabPickerPopover() {
  if (!tabPickerOpen) return;
  const pop = $("tabPickerPopover");
  const btn = $("attachTabBtn");
  if (pop) pop.classList.add("hidden");
  if (btn) btn.setAttribute("aria-expanded", "false");
  tabPickerOpen = false;
}

function renderTabPickerList(tabs) {
  const listEl = $("tabPickerList");
  if (!listEl) return;
  listEl.replaceChildren();

  if (!Array.isArray(tabs) || tabs.length === 0) {
    const empty = document.createElement("div");
    empty.className = "tab-picker-empty";
    empty.textContent = "No attachable tabs open in this window.";
    listEl.appendChild(empty);
    return;
  }

  const currentAgentMeta = getAgentMeta(selectedAgent);
  for (const tab of tabs) {
    const isMine = tab.attachedTo === selectedAgent;
    const otherOwner = tab.attachedTo && !isMine ? getAgentMeta(tab.attachedTo) : null;

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `agent-option tab-option${isMine ? " selected" : ""}`;
    btn.setAttribute("role", "menuitemcheckbox");
    btn.setAttribute("aria-checked", String(isMine));

    const left = document.createElement("div");
    left.className = "agent-option-left";

    const dot = document.createElement("span");
    dot.className = "agent-dot tab-option-dot";
    if (isMine) {
      dot.style.background = currentAgentMeta.color;
    } else if (otherOwner) {
      dot.style.background = otherOwner.color;
    } else if (tab.active) {
      dot.style.background = "var(--text)";
    } else {
      dot.style.background = "var(--border-strong)";
    }

    const meta = document.createElement("div");
    meta.className = "agent-option-meta";

    const titleEl = document.createElement("span");
    titleEl.className = "agent-option-name";
    titleEl.textContent = tab.title || "Untitled tab";
    meta.appendChild(titleEl);

    if (tab.domain) {
      const domEl = document.createElement("span");
      domEl.className = "tab-option-domain";
      domEl.textContent = tab.domain;
      meta.appendChild(domEl);
    }

    left.append(dot, meta);

    const right = document.createElement("div");
    right.className = "agent-option-right";

    if (isMine) {
      const checkWrap = document.createElement("span");
      checkWrap.className = "agent-option-check";
      checkWrap.appendChild(createSvgIcon("check", 14));
      right.appendChild(checkWrap);
    } else if (otherOwner) {
      const ownerPill = document.createElement("span");
      ownerPill.className = "tab-option-owner";
      ownerPill.textContent = otherOwner.name;
      right.appendChild(ownerPill);
    }

    btn.append(left, right);
    btn.addEventListener("click", async () => {
      if (isMine) {
        await sendBg({ type: "ui:detach_tab", tabId: tab.id });
      } else {
        const res = await sendBg({
          type: "ui:attach_tab",
          tabId: tab.id,
          agentId: selectedAgent,
        });
        if (res && !res.ok && res.error) {
          showLocalError(res.error);
          return;
        }
        showLocalError("");
      }
      // Refresh list in place so user can toggle multiple tabs cleanly
      const refreshed = await sendBg({ type: "ui:list_window_tabs" });
      if (refreshed?.ok && tabPickerOpen) {
        renderTabPickerList(refreshed.tabs);
      }
    });
    listEl.appendChild(btn);
  }
}

async function openTabPickerPopover() {
  closeAgentPopover();
  const pop = $("tabPickerPopover");
  const btn = $("attachTabBtn");
  if (!pop || !btn) return;
  $("showHowLabel").textContent = `Show ${getAgentMeta(selectedAgent).name} how`;
  const res = await sendBg({ type: "ui:list_window_tabs" });
  renderTabPickerList(res?.ok ? res.tabs : []);
  tabPickerOpen = true;
  pop.classList.remove("hidden");
  btn.setAttribute("aria-expanded", "true");
  positionTabPickerPopover();
}

function toggleTabPickerPopover() {
  if (tabPickerOpen) closeTabPickerPopover();
  else openTabPickerPopover();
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
      useNativeTabGroups: Boolean($("nativeTabGroupsToggle")?.checked),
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

$("chatScopeGroup")?.querySelectorAll(".mode-option").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const nextScope = btn.dataset.scope;
    if (!nextScope) return;
    renderChatScopeRadios(nextScope);
    commitReset(); // before the scope moves to another chat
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

$("nativeTabGroupsToggle")?.addEventListener("change", async () => {
  await saveSettingsFromForm({ toastId: "tabsSavedToast" });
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
  if (popoverOpen) {
    const pop = $("agentPopover");
    const btn = $("agentSwitcherBtn");
    if (!pop.contains(e.target) && !btn.contains(e.target)) {
      closeAgentPopover();
    }
  }
  if (tabPickerOpen) {
    const tabPop = $("tabPickerPopover");
    const tabBtn = $("attachTabBtn");
    if (tabPop && tabBtn && !tabPop.contains(e.target) && !tabBtn.contains(e.target)) {
      closeTabPickerPopover();
    }
  }
  if (modelPickerOpen) {
    const modPop = $("modelPickerPopover");
    const modBtn = $("modelPickerBtn");
    if (modPop && modBtn && !modPop.contains(e.target) && !modBtn.contains(e.target)) {
      closeModelPickerPopover();
    }
  }
  if (modePickerOpen) {
    const mPop = $("modePickerPopover");
    const mBtn = $("modeBadgeBtn");
    if (mPop && mBtn && !mPop.contains(e.target) && !mBtn.contains(e.target)) {
      closeModePickerPopover();
    }
  }
});

document.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "k") {
    e.preventDefault();
    if (activeView !== "chat") switchView("chat");
    toggleAgentPopover();
    return;
  }
  if (modelPickerOpen && e.key === "Escape") {
    e.preventDefault();
    closeModelPickerPopover();
    $("modelPickerBtn")?.focus();
    return;
  }
  if (modePickerOpen && e.key === "Escape") {
    e.preventDefault();
    closeModePickerPopover();
    $("modeBadgeBtn")?.focus();
    return;
  }
  if (tabPickerOpen && e.key === "Escape") {
    e.preventDefault();
    closeTabPickerPopover();
    $("attachTabBtn")?.focus();
    return;
  }
  if (!popoverOpen) return;
  const agents = getAgentsList();
  if (e.key === "Escape") {
    e.preventDefault();
    closeAgentPopover();
    $("agentSwitcherBtn").focus();
  } else if (e.key === "ArrowDown") {
    e.preventDefault();
    if (agents.length > 0) {
      popoverHighlightIndex = (popoverHighlightIndex + 1) % agents.length;
      updatePopoverHighlight(true);
    }
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    if (agents.length > 0) {
      popoverHighlightIndex = (popoverHighlightIndex - 1 + agents.length) % agents.length;
      updatePopoverHighlight(true);
    }
  } else if (e.key === "Enter") {
    e.preventDefault();
    if (popoverHighlightIndex >= 0 && popoverHighlightIndex < agents.length) {
      selectAgent(agents[popoverHighlightIndex].id);
    }
  }
});

$("chatMessages").addEventListener("scroll", () => {
  if (isRestoringScroll) return;
  const box = $("chatMessages");
  userScrolledUp = !isChatNearBottom(box);
  scrollStateByAgent.set(selectedAgent, {
    scrollTop: box.scrollTop,
    nearBottom: !userScrolledUp,
  });
  updateScrollBottomBtn();
});

$("scrollToBottomBtn").addEventListener("click", () => {
  scrollChatToBottom({ force: true, smooth: true });
});

window.addEventListener("resize", () => {
  if (popoverOpen) positionAgentPopover();
});

$("killBtn").addEventListener("click", () => sendBg({ type: "ui:toggle_pause" }));

$("drawerNavBtn").addEventListener("click", () => {
  switchView("drawer", "settings");
});

$("panelTheme").addEventListener("change", async () => {
  const theme = $("panelTheme").value;
  document.documentElement.dataset.theme = theme;
  try {
    await chrome.storage.local.set({ cthru_panel_theme: theme });
  } catch {
    showLocalError("Could not save the appearance preference.");
  }
});

$("drawerBackBtn").addEventListener("click", () => switchView("chat"));
$("approvalJumpBtn").addEventListener("click", () => switchView("chat"));

$("activityNavBtn").addEventListener("click", () => switchView("drawer", "activity"));

$("modeBadgeBtn").addEventListener("click", (e) => {
  e.stopPropagation();
  if (modePickerOpen) closeModePickerPopover();
  else openModePickerPopover();
});

$("errorDismissBtn").addEventListener("click", () => {
  localErrorText = "";
  dismissedWsError = currentState?.wsError || "";
  renderErrorBanner();
});

$("updateDismissBtn")?.addEventListener("click", async () => {
  const banner = $("updateBanner");
  const version = banner?.dataset?.version || currentState?.updateAvailable?.version || "";
  banner?.classList.add("hidden");
  if (currentState) {
    currentState = { ...currentState, updateAvailable: null };
  }
  await sendBg({ type: "ui:dismiss_update", version });
});

$("updateReloadBtn")?.addEventListener("click", () => sendBg({ type: "ui:reload_extension" }));

$("checkUpdateBtn")?.addEventListener("click", async () => {
  const btn = $("checkUpdateBtn");
  const statusEl = $("checkUpdateStatus");
  if (btn) btn.disabled = true;
  if (statusEl) statusEl.textContent = "Checking GitHub Releases…";
  try {
    const res = await sendBg({ type: "ui:check_update" });
    if (res?.state) {
      currentState = res.state;
      renderUpdateBanner();
    }
    if (statusEl) {
      if (res?.updateAvailable?.version) {
        statusEl.textContent = $("updateBannerText").textContent;
      } else if (res?.reached) {
        statusEl.textContent = `Up to date (v${res.currentVersion || currentState?.extensionVersion || ""})`;
      } else {
        statusEl.textContent = "Could not reach GitHub Releases";
      }
    }
  } catch {
    if (statusEl) statusEl.textContent = "Could not reach GitHub Releases";
  } finally {
    if (btn) btn.disabled = false;
  }
});

$("attachTabBtn").addEventListener("click", (e) => {
  e.stopPropagation();
  toggleTabPickerPopover();
});

$("newAttachedTabBtn")?.addEventListener("click", async () => {
  closeTabPickerPopover();
  const res = await sendBg({ type: "ui:new_attached_tab", agentId: selectedAgent });
  if (res && !res.ok && res.error) {
    showLocalError(res.error);
  } else {
    showLocalError("");
  }
});

$("showHowBtn").addEventListener("click", () => {
  closeTabPickerPopover();
  tasks.start();
});

$("modelPickerBtn")?.addEventListener("click", (e) => {
  e.stopPropagation();
  if (modelPickerOpen) closeModelPickerPopover();
  else openModelPickerPopover();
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
  setComposerText(selectedAgent, $("chatInput").value);
});

function beginTurn(agentId, requestId, userEntry) {
  const assistantEntry = { role: "assistant", text: "", tools: [], _animate: true };
  getAgentHistory(agentId).push(userEntry, assistantEntry);
  activeStreamsByAgent.set(agentId, {
    requestId,
    agentId,
    startedAt: Date.now(),
    entry: assistantEntry,
    bodyEl: null,
    copyBtnEl: null,
    toolsEl: null,
    disclosureEl: null,
    summaryLabelEl: null,
    workingEl: null,
    workingTextEl: null,
    renderRafId: null,
  });
  if (agentId === selectedAgent) {
    userScrolledUp = false;
    renderChat();
  }
  updateChatComposerControls();
  return assistantEntry;
}

async function sendTurn(text, { agentId: agentForTurn = selectedAgent, picked = pickedElement, handoff = null } = {}) {
  if (currentState?.wsStatus !== "connected") {
    getAgentHistory(agentForTurn).push({
      role: "error",
      text: "",
      error: "Not connected to Pi Hub.",
      _animate: true,
    });
    renderChat();
    return false;
  }

  if (pendingReset?.agentId === agentForTurn) commitReset(); // clear the old chat first
  if (openedChat?.agentId === agentForTurn) openedChat = null; // carried on, so it is the current chat now
  const requestId = `req_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
  const pickedSummary = picked?.element
    ? {
        tag: String(picked.element.tag || ""),
        label: String(picked.element.text || picked.element.ref || ""),
      }
    : null;
  const assistantEntry = beginTurn(agentForTurn, requestId, {
    role: "user",
    text,
    ...(pickedSummary ? { picked: pickedSummary } : {}),
    _picked: picked, // for Retry
    _handoff: handoff,
    _animate: true,
  });

  const chosenModel = getSelectedModel(agentForTurn);
  const payload = {
    type: "ui:chat_send",
    requestId,
    agentId: agentForTurn,
    message: text,
    ...(chosenModel ? { model: chosenModel } : {}),
    ...(handoff ? { handoff } : {}),
    pickedElement: picked,
  };
  if (picked === pickedElement) {
    pickedElement = null;
    renderContextBar();
  }

  sendBg(payload).then((res) => {
    if (res?.ok) return;
    assistantEntry.error = res?.error || "Failed to send message.";
    activeStreamsByAgent.delete(agentForTurn);
    returnQueued(agentForTurn);
    updateChatComposerControls();
    renderChat();
  });
  return true;
}

$("chatForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const agentId = selectedAgent;
  const text = $("chatInput").value.trim();
  if (!text) return;
  if (activeStreamsByAgent.has(agentId)) {
    const earlier = queuedByAgent.get(agentId);
    queuedByAgent.set(agentId, { text: joinTexts(earlier?.text, text), picked: pickedElement || earlier?.picked || null });
    pickedElement = null;
    renderContextBar();
    setComposerText(agentId, "");
  } else if (await sendTurn(text)) {
    setComposerText(agentId, "");
  }
});

// --- Automations ---

const WEEKDAYS = [0, 1, 2, 3, 4];
const CADENCES = {
  watch: [[5, "Every 5 minutes"], [15, "Every 15 minutes"], [30, "Every 30 minutes"], [60, "Every hour"], [360, "Every 6 hours"], [1440, "Every day"]],
  schedule: [["weekdays", "Weekdays at"], ["daily", "Every day at"], ["weekly", "Every Monday at"], [60, "Every hour"], [360, "Every 6 hours"]],
};
let watchTarget = null; // the picked element while the form makes a watch

function describeAutomation(item) {
  const cadence = item.every
    ? CADENCES.watch.find(([value]) => value === item.every)?.[1] || `Every ${item.every} minutes`
    : `${item.days.length === 7 ? "Every day" : item.days.length === 1 ? "Mondays" : "Weekdays"} ${item.at}`;
  if (item.kind === "schedule") return `${getAgentMeta(item.agent).name} · ${cadence}${item.read_only ? " · read-only" : ""}`;
  const condition = { changes: "changes", below: "below", above: "above", contains: "says", not_contains: "stops saying" }[item.condition];
  return [`${condition} ${item.target}`.trim(), item.value && `now ${item.value.slice(0, 40)}`, cadence].filter(Boolean).join(" · ");
}

async function automationAction(op, item) {
  const res = await sendBg({ type: "ui:automation", op, item });
  if (!res?.ok) showLocalError(res?.error || "Could not update the automation.");
}

function renderAutomations() {
  const items = (currentState?.automations || []).filter((item) => item.kind !== "task"); // those are in Activity
  $("automationsCount").textContent = items.length ? `(${items.length})` : "";
  const open = new Set([...$("automationsList").querySelectorAll("details[open]")].map((el) => el.dataset.id));
  $("automationsList").replaceChildren(...items.map((item) => {
    const row = document.createElement("details");
    row.className = "automation-row";
    row.dataset.id = item.id;
    row.open = open.has(item.id);
    const summary = document.createElement("summary");
    const name = document.createElement("span");
    name.className = "site-note-domain";
    name.textContent = `${item.enabled ? "" : "⏸ "}${item.name}`;
    const meta = document.createElement("span");
    meta.className = "hint";
    meta.textContent = describeAutomation(item);
    meta.title = meta.textContent;
    summary.append(name, meta);
    row.append(summary);
    if (item.status) {
      const status = document.createElement("p");
      status.className = "hint";
      status.textContent = item.status;
      row.append(status);
    }
    for (const entry of [...item.history].reverse().slice(0, 5)) {
      const line = document.createElement("p");
      line.className = "hint";
      line.textContent = `${entry.at.replace("T", " ")}  ${entry.text}`;
      row.append(line);
    }
    const actions = document.createElement("div");
    actions.className = "site-note-form-actions";
    for (const [op, label] of [["run", "Run now"], item.enabled ? ["pause", "Pause"] : ["resume", "Resume"], ["delete", "Delete"]]) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "text-action-btn";
      btn.textContent = label;
      btn.setAttribute("aria-label", `${label}: ${item.name}`);
      btn.addEventListener("click", () => automationAction(op, { id: item.id }));
      actions.append(btn);
    }
    row.append(actions);
    return row;
  }));
}

function updateAutomationForm() {
  const kind = watchTarget ? "watch" : "schedule";
  for (const el of $("automationForm").querySelectorAll(".automation-watch")) el.classList.toggle("hidden", kind !== "watch");
  for (const el of $("automationForm").querySelectorAll(".automation-schedule")) el.classList.toggle("hidden", kind !== "schedule");
  const changes = $("autoCondition").value === "changes";
  $("autoValue").classList.toggle("hidden", kind !== "watch" || changes);
  $("autoFirstWrap").classList.toggle("hidden", kind !== "watch" || !changes);
  $("autoTime").classList.toggle("hidden", /^\d+$/.test($("autoEvery").value));
}

function openAutomationForm(picked) {
  watchTarget = picked;
  const kind = picked ? "watch" : "schedule";
  $("automationForm").reset();
  $("autoError").textContent = "";
  $("autoName").value = picked ? (picked.tabTitle || "").slice(0, 80) : "";
  $("autoTarget").textContent = picked ? `Watching: ${picked.element.text || picked.element.tag}` : "";
  $("autoPrompt").placeholder = picked
    ? "Then ask an agent to… (optional)"
    : "What should the agent do? e.g. Summarise what's new on this page";
  const option = ([value, label]) => {
    const el = document.createElement("option");
    el.value = String(value);
    el.textContent = label;
    return el;
  };
  $("autoEvery").replaceChildren(...CADENCES[kind].map(option));
  if (picked) $("autoEvery").value = "60";
  $("autoAgent").replaceChildren(...chatAgents().map((agent) => option([agent.id, agent.name])));
  $("autoAgent").value = selectedAgent;
  updateAutomationForm();
  switchView("drawer", "settings");
  $("automationsSection").open = true;
  $("automationForm").classList.remove("hidden");
  $("newScheduleBtn").classList.add("hidden");
  $("autoName").focus();
}

function closeAutomationForm() {
  watchTarget = null;
  $("automationForm").classList.add("hidden");
  $("newScheduleBtn").classList.remove("hidden");
}

$("newScheduleBtn").addEventListener("click", () => openAutomationForm(null));
$("autoCancelBtn").addEventListener("click", closeAutomationForm);
$("autoCondition").addEventListener("change", updateAutomationForm);
$("autoEvery").addEventListener("change", updateAutomationForm);

$("automationForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const every = $("autoEvery").value;
  const days = { weekdays: WEEKDAYS, daily: [0, 1, 2, 3, 4, 5, 6], weekly: [0] }[every];
  const item = {
    kind: watchTarget ? "watch" : "schedule",
    name: $("autoName").value,
    prompt: $("autoPrompt").value,
    agent: $("autoAgent").value,
    read_only: $("autoReadOnly").checked,
    ...(days ? { at: $("autoTime").value, days } : { every: Number(every) }),
    ...(watchTarget
      ? {
          tabId: watchTarget.tabId,
          selector: watchTarget.element.selector,
          condition: $("autoCondition").value,
          target: $("autoCondition").value === "changes" ? "" : $("autoValue").value,
          first_change: $("autoFirst").checked,
        }
      : { url: $("autoUrl").value.trim() }),
  };
  const res = await sendBg({ type: "ui:automation", op: "create", item });
  if (!res?.ok) {
    $("autoError").textContent = res?.error || "Could not save.";
    return;
  }
  if (watchTarget) {
    pickedElement = null;
    renderContextBar();
  }
  closeAutomationForm();
});

// --- Handoff ---

function openHandoff(replyText) {
  const from = selectedAgent;
  const targets = getAgentsList().filter((a) => a.id !== from && a.adapter !== "mcp" && a.installed !== false);
  if (!targets.length) {
    showLocalError("No other agent is available to hand off to.");
    return;
  }
  $("handoffTo").replaceChildren(...targets.map((agent) => {
    const busy = activeStreamsByAgent.has(agent.id);
    const option = document.createElement("option");
    option.value = agent.id;
    option.textContent = busy ? `${agent.name} (busy)` : agent.name;
    option.disabled = busy;
    return option;
  }));
  $("handoffTabs").replaceChildren(...(currentState?.attachedTabs?.[from] || []).map((tab) => {
    const label = document.createElement("label");
    label.className = "handoff-check";
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = true;
    box.value = String(tab.tab_id ?? tab.id);
    const title = document.createElement("span");
    title.textContent = tab.title || tab.url || "Tab";
    label.append(box, title);
    return label;
  }));
  const firstLine = replyText.trim().split("\n")[0].slice(0, 160);
  $("handoffBrief").value = `Continue from ${getAgentMeta(from).name}: ${firstLine}`;
  $("handoffReply").checked = true;
  $("handoffError").textContent = "";
  $("handoffForm").dataset.from = from;
  $("handoffForm").classList.remove("hidden");
  $("handoffBrief").focus();
}

function closeHandoff() {
  $("handoffForm").classList.add("hidden");
}

$("handoffCancelBtn").addEventListener("click", closeHandoff);

$("handoffForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const { from } = event.currentTarget.dataset;
  const to = $("handoffTo").value;
  const brief = $("handoffBrief").value.trim();
  if (!to || !brief || $("handoffGoBtn").disabled) return;
  $("handoffGoBtn").disabled = true;
  const tabIds = [...$("handoffTabs").querySelectorAll("input:checked")].map((box) => Number(box.value));
  const res = await sendBg({ type: "ui:handoff_tabs", from, to, tabIds });
  $("handoffGoBtn").disabled = false;
  if (!res?.ok) {
    $("handoffError").textContent = res?.error || "Could not hand off.";
    return;
  }
  closeHandoff();
  selectAgent(to);
  await sendTurn(brief, { handoff: { from, include_reply: $("handoffReply").checked } });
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
    flushStreamBodyRender(stream);
    if (stream.workingEl) stream.workingEl.remove();
    if (stream.toolsEl) {
      renderToolTimeline(stream.toolsEl, stream.entry.tools, false);
    }
    if (stream.disclosureEl && stream.summaryLabelEl) {
      updateToolDisclosure(stream.disclosureEl, stream.summaryLabelEl, stream.entry.tools, false);
    }
    activeStreamsByAgent.delete(selectedAgent);
    returnQueued(selectedAgent);
    updateChatComposerControls();
  }
});

$("queuedEditBtn").addEventListener("click", () => {
  returnQueued(selectedAgent);
  $("chatInput").focus();
});

/** Really clear the chat, here and on the Hub. Until this runs, Undo can bring it back. */
function commitReset() {
  if (!pendingReset) return undefined;
  const { agentId, timer } = pendingReset;
  clearTimeout(timer);
  pendingReset = null;
  renderNotices();
  return sendBg({ type: "ui:chat_reset", agentId }).catch(() => {});
}

// --- Past chats ---

const chatDate = (at) => new Date(at * 1000);
const chatTime = (at) => chatDate(at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

function chatDay(at) {
  const midnight = new Date().setHours(0, 0, 0, 0);
  const days = Math.round((midnight - chatDate(at).setHours(0, 0, 0, 0)) / 86_400_000);
  if (days <= 0) return "Today";
  if (days === 1) return "Yesterday";
  return days < 7 ? "Last 7 days" : "Older";
}

const chatShortDate = (at) => chatDate(at).toLocaleDateString([], { day: "numeric", month: "short" });

const chatWhen = (at) => {
  const day = chatDay(at);
  return `${/day$/.test(day) ? day.toLowerCase() : chatShortDate(at)}, ${chatTime(at)}`;
};

/** Text with every match of the search in bold. */
function appendMatches(el, text, query) {
  const needle = query.toLowerCase();
  let from = 0;
  for (let i; needle && (i = text.toLowerCase().indexOf(needle, from)) >= 0; from = i + needle.length) {
    const hit = document.createElement("b");
    hit.textContent = text.slice(i, i + needle.length);
    el.append(text.slice(from, i), hit);
  }
  el.append(text.slice(from));
}

function pastChatRow(chat, query) {
  const row = document.createElement("button");
  row.type = "button";
  row.className = "past-row";
  const meta = getAgentMeta(chat.agent_id);
  const dot = document.createElement("span");
  dot.className = "agent-dot";
  dot.style.backgroundColor = meta.color;
  dot.setAttribute("role", "img");
  dot.setAttribute("aria-label", meta.name);
  dot.title = meta.name;
  const title = document.createElement("span");
  title.className = "past-title";
  appendMatches(title, chat.title, query);
  const when = document.createElement("span");
  when.className = "hint";
  const day = chatDay(chat.at);
  when.textContent = day === "Today" || (day === "Yesterday" && !query)
    ? chatTime(chat.at)
    : day === "Yesterday" ? day : chatShortDate(chat.at);
  row.append(dot, title, when);
  if (chat.snippet) {
    const snippet = document.createElement("span");
    snippet.className = "past-snippet";
    appendMatches(snippet, chat.snippet, query);
    row.append(snippet);
  }
  row.addEventListener("click", () => openPastChat(chat));
  return row;
}

let pastRequest = 0;
async function renderPastChats() {
  const request = ++pastRequest;
  const query = $("pastSearch").value.trim().replace(/\s+/g, " ");
  const res = await sendBg({ type: "ui:past_chats", op: "list", query }).catch((error) => ({ error: error.message }));
  if (request !== pastRequest) return; // a newer search is on its way
  const chats = res?.result?.chats || [];
  const rows = [];
  let group = "";
  for (const chat of chats) {
    if (!query && chatDay(chat.at) !== group) {
      group = chatDay(chat.at);
      const heading = document.createElement("h2");
      heading.className = "past-day";
      heading.textContent = group;
      rows.push(heading);
    }
    rows.push(pastChatRow(chat, query));
  }
  if (!chats.length) {
    const empty = document.createElement("p");
    empty.className = "past-empty";
    empty.textContent = !res?.ok
      ? res?.error || "Could not load past chats."
      : query ? "No chats match." : "No past chats yet. When you press New chat, the chat you were in is kept here.";
    rows.push(empty);
  }
  $("pastList").replaceChildren(...rows);
  $("pastCount").textContent = query ? `${chats.length} ${chats.length === 1 ? "chat" : "chats"}` : "Kept for 30 days";
  $("pastDeleteAllBtn").classList.toggle("hidden", Boolean(query) || !chats.length);
}

async function openPastChat({ id, at }, { back = false } = {}) {
  await commitReset();
  const res = await sendBg({ type: "ui:past_chats", op: "open", pastId: id }).catch((error) => ({ error: error.message }));
  if (!res?.ok) {
    showLocalError(res?.error || "Could not open that chat.");
    if (activeView === "past") renderPastChats();
    return;
  }
  const { agent_id: agentId, entries, previous } = res.result;
  chatHistory.set(agentId, entries.map(entryFromHistory));
  scrollStateByAgent.delete(agentId);
  openedChat = back ? null : { agentId, at, previous };
  if (agentId !== selectedAgent) selectAgent(agentId);
  else userScrolledUp = false;
  if (activeView !== "chat") switchView("chat");
  renderChat();
  scrollChatToBottom({ force: true });
  updateChatComposerControls();
}

/** Deleting can't be undone, so the button asks once more before it does it. */
function confirmOnSecondClick(button, label, action) {
  const idle = button.textContent;
  let armed = false;
  const reset = () => {
    armed = false;
    button.textContent = idle;
  };
  button.addEventListener("blur", reset);
  button.addEventListener("click", () => {
    if (armed) {
      reset();
      action();
    } else {
      armed = true;
      button.textContent = label;
    }
  });
}

const tasks = initTasks({
  getState: () => currentState,
  getView: () => activeView,
  getAgent: () => getAgentMeta(selectedAgent),
  agents: chatAgents,
  model: getSelectedModel,
  send: sendBg,
  showError: showLocalError,
  switchView,
  selectAgent,
  confirmOnSecondClick,
});

$("pastChatsBtn").addEventListener("click", async () => {
  if (activeView === "past") {
    switchView("chat");
    return;
  }
  $("pastSearch").value = "";
  $("pastList").replaceChildren();
  $("pastCount").textContent = "";
  switchView("past");
  await commitReset(); // so the chat that was just cleared is in the list
  renderPastChats();
});
let pastSearchTimer = 0;
$("pastSearch").addEventListener("input", () => {
  clearTimeout(pastSearchTimer);
  pastSearchTimer = setTimeout(renderPastChats, 200);
});
$("view-past").addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  e.preventDefault();
  switchView("chat");
});
confirmOnSecondClick($("pastDeleteAllBtn"), "Delete all for good?", async () => {
  const res = await sendBg({ type: "ui:past_chats", op: "delete_all" });
  if (!res?.ok) showLocalError(res?.error || "Could not delete the past chats.");
  if (openedChat) openedChat.previous = null;
  renderNotices();
  renderPastChats();
});
confirmOnSecondClick($("openedDeleteBtn"), "Delete for good?", async () => {
  const { agentId, previous } = openedChat;
  openedChat = null;
  await sendBg({ type: "ui:chat_reset", agentId, discard: true });
  chatHistory.set(agentId, []);
  if (previous) await openPastChat({ id: previous }, { back: true });
  else renderChat();
  renderNotices();
});
$("openedBackBtn").addEventListener("click", () => openPastChat({ id: openedChat.previous }, { back: true }));

function undoReset() {
  if (!pendingReset) return;
  const { agentId, entries, timer } = pendingReset;
  clearTimeout(timer);
  pendingReset = null;
  chatHistory.set(agentId, entries);
  if (agentId === selectedAgent) renderChat();
  renderNotices();
}

window.addEventListener("resize", renderApprovals); // what fits in the command box changed
$("undoBtn").addEventListener("click", () => {
  const agentId = pendingReset?.agentId;
  undoReset();
  if (agentId && agentId !== selectedAgent) selectAgent(agentId);
});
window.addEventListener("pagehide", commitReset);

$("resetChatBtn").addEventListener("click", () => {
  const stream = activeStreamsByAgent.get(selectedAgent);
  if (stream) {
    if (stream.renderRafId != null) cancelAnimationFrame(stream.renderRafId);
    sendBg({ type: "ui:chat_cancel", sessionId: stream.requestId, agentId: selectedAgent });
    activeStreamsByAgent.delete(selectedAgent);
  }
  returnQueued(selectedAgent);
  commitReset(); // an earlier one, still waiting
  openedChat = null;
  userScrolledUp = false;
  pendingReset = {
    agentId: selectedAgent,
    entries: getAgentHistory(selectedAgent),
    timer: setTimeout(commitReset, UNDO_RESET_MS),
  };
  if (pendingReset.entries.length === 0) commitReset(); // nothing to bring back
  chatHistory.set(selectedAgent, []);
  renderChat();
  updateChatComposerControls();
});

// --- Incoming Events from Background ---

function abortAllStreamsOnDisconnect() {
  if (activeStreamsByAgent.size === 0) return;
  for (const [, stream] of activeStreamsByAgent.entries()) {
    stream.entry.error = "Disconnected from Pi Hub.";
    flushStreamBodyRender(stream);
    if (stream.workingEl) stream.workingEl.remove();
    if (stream.toolsEl) {
      renderToolTimeline(stream.toolsEl, stream.entry.tools, false);
    }
    if (stream.disclosureEl && stream.summaryLabelEl) {
      updateToolDisclosure(stream.disclosureEl, stream.summaryLabelEl, stream.entry.tools, false);
    }
  }
  const agentIds = [...activeStreamsByAgent.keys()];
  activeStreamsByAgent.clear();
  agentIds.forEach(returnQueued);
  renderChat();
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
      undoReset(); // the Hub's copy replaces everything, and may be another chat scope
      openedChat = null;
      chatHistory.clear();
      for (const [aid, entries] of Object.entries(msg.history)) {
        if (Array.isArray(entries)) {
          chatHistory.set(
            aid,
            entries.map(entryFromHistory)
          );
        }
      }
      renderChat();
      if (popoverOpen) renderAgentPopoverList();
    }
  } else if (msg.type === "ui:turn_started" && msg.agentId && msg.requestId) {
    if (pendingReset?.agentId === msg.agentId) undoReset(); // clearing now would hit this new turn
    beginTurn(msg.agentId, msg.requestId, { role: "user", text: msg.text || "", _animate: true });
  } else if (msg.type === "ui:chat_post" && msg.agentId && msg.entry) {
    if (pendingReset?.agentId === msg.agentId) undoReset();
    markUnread(msg.agentId);
    const history = getAgentHistory(msg.agentId);
    history.push({
      role: msg.entry.role || "assistant",
      text: msg.entry.text || "",
      ...(msg.entry.source === "mcp" ? { source: "mcp" } : {}),
      tools: Array.isArray(msg.entry.tools) ? [...msg.entry.tools] : [],
      _animate: true,
    });
    const composerHasText = Boolean($("chatInput")?.value.trim());
    if (msg.switchAgent && msg.agentId !== selectedAgent && !composerHasText) {
      selectAgent(msg.agentId);
    } else if (msg.agentId === selectedAgent) {
      renderChat();
    }
    if (popoverOpen) renderAgentPopoverList();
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
      stream.entry.text = appendBoundedStreamText(stream.entry.text, ev.text).text;
      if (selectedAgent === stream.agentId && stream.bodyEl) {
        scheduleStreamBodyRender(stream);
      }
    } else if (ev.event === "tool" && ev.tool) {
      const toolIdx = stream.entry.tools.length;
      if (!Array.isArray(stream.entry.notes)) stream.entry.notes = [];
      if (stream.entry.text && stream.entry.text.trim()) {
        stream.entry.notes[toolIdx] = stream.entry.text.trim();
        stream.entry.text = "";
        flushStreamBodyRender(stream);
      }
      stream.entry.tools.push(ev.tool);
      if (selectedAgent === stream.agentId) {
        if (stream.toolsEl) {
          renderToolTimeline(stream.toolsEl, stream.entry.tools, true, stream.entry.notes);
        }
        if (stream.disclosureEl && stream.summaryLabelEl) {
          updateToolDisclosure(stream.disclosureEl, stream.summaryLabelEl, stream.entry.tools, true);
        }
        updateWorkingText(stream);
        scrollChatToBottom({ force: false });
      }
    } else if (ev.event === "done") {
      if (!stream.entry.text.trim() && Array.isArray(stream.entry.notes)) {
        for (let i = stream.entry.notes.length - 1; i >= 0; i--) {
          if (stream.entry.notes[i]) {
            stream.entry.text = stream.entry.notes[i];
            stream.entry.notes[i] = "";
            break;
          }
        }
      }
      flushStreamBodyRender(stream);
      if (stream.workingEl) stream.workingEl.remove();
      if (stream.toolsEl) {
        renderToolTimeline(stream.toolsEl, stream.entry.tools, false, stream.entry.notes);
      }
      if (stream.disclosureEl && stream.summaryLabelEl) {
        updateToolDisclosure(stream.disclosureEl, stream.summaryLabelEl, stream.entry.tools, false);
      }
      activeStreamsByAgent.delete(stream.agentId);
      markUnread(stream.agentId);
      sendQueued(stream.agentId);
      updateChatComposerControls();
      if (popoverOpen) renderAgentPopoverList();
    } else if (ev.event === "error") {
      stream.entry.error = ev.error || "Unknown error";
      flushStreamBodyRender(stream);
      if (stream.workingEl) stream.workingEl.remove();
      if (stream.toolsEl) {
        renderToolTimeline(stream.toolsEl, stream.entry.tools, false, stream.entry.notes);
      }
      if (stream.disclosureEl && stream.summaryLabelEl) {
        updateToolDisclosure(stream.disclosureEl, stream.summaryLabelEl, stream.entry.tools, false);
      }
      activeStreamsByAgent.delete(stream.agentId);
      markUnread(stream.agentId);
      returnQueued(stream.agentId);
      if (stream.agentId === selectedAgent) renderChat(); // shows Retry
      updateChatComposerControls();
      if (popoverOpen) renderAgentPopoverList();
    }
  }
});

// Boot: restore last selected agent + persistent chat history + active streams
if ($("agentShortcutHint")) {
  $("agentShortcutHint").textContent = IS_MAC ? "⌘K" : "Ctrl K";
}
if ($("agentSwitcherBtn")) {
  $("agentSwitcherBtn").title = IS_MAC
    ? "Switch active agent (⌘K)"
    : "Switch active agent (Ctrl+K)";
}
setAgentTheme(selectedAgent);
renderTopBar();
renderContextBar();
renderAgentColors();
renderChat();
updateChatComposerControls();

Promise.all([
  chrome.storage.local.get(["cthru_selected_agent", "cthru_agent_models", "cthru_panel_theme"]).catch(() => ({})),
  sendBg({ type: "ui:get_state" }).catch(() => null),
  sendBg({ type: "ui:get_chat_history" }).catch(() => null),
  chrome.storage.session.get("cthru_drafts").catch(() => ({})),
]).then(([savedUi, stateRes, histRes, savedDrafts]) => {
  const theme = savedUi?.cthru_panel_theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = theme;
  $("panelTheme").value = theme;
  if (typeof savedUi?.cthru_selected_agent === "string" && savedUi.cthru_selected_agent) {
    selectedAgent = savedUi.cthru_selected_agent;
  }
  if (savedUi?.cthru_agent_models && typeof savedUi.cthru_agent_models === "object") {
    for (const [aid, mod] of Object.entries(savedUi.cthru_agent_models)) {
      if (typeof aid === "string" && typeof mod === "string" && mod.trim()) {
        selectedModelsByAgent.set(aid, mod.trim().slice(0, 128));
      }
    }
  }
  if (histRes?.history && typeof histRes.history === "object") {
    for (const [aid, entries] of Object.entries(histRes.history)) {
      if (Array.isArray(entries)) {
        chatHistory.set(
          aid,
          entries.map(entryFromHistory)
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
          startedAt: requestStartedAt(reqId),
          entry,
          bodyEl: null,
          copyBtnEl: null,
          toolsEl: null,
          disclosureEl: null,
          summaryLabelEl: null,
          workingEl: null,
          workingTextEl: null,
          renderRafId: null,
        });
      }
    }
  }
  if (stateRes?.state) {
    currentState = stateRes.state;
    renderAll({ forceSettings: true });
  }
  renderChat();
  updateModelPickerButton();
  for (const [aid, text] of Object.entries(savedDrafts?.cthru_drafts || {})) {
    if (!drafts.get(aid) && typeof text === "string") drafts.set(aid, text);
  }
  setComposerText(selectedAgent, $("chatInput").value || drafts.get(selectedAgent) || "");
});
