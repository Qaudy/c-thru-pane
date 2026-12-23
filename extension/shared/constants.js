// Shared constants and dynamic agent metadata helpers for C-Thru Pane MV3 extension

export const PROTOCOL_VERSION = 1;
export const EXTENSION_VERSION = "1.3.0";

export const AGENT_SLUG_RE = /^[a-z0-9][a-z0-9._-]{0,31}$/;

const VALID_CHROME_GROUP_COLORS = new Set([
  "grey",
  "blue",
  "red",
  "yellow",
  "green",
  "pink",
  "purple",
  "cyan",
  "orange",
]);

const HEX_COLOR_RE = /^#[0-9a-f]{6}$/i;

// Curated WCAG AA-compliant agent color palette.
// Every btnBg has >= 4.5:1 contrast against #FFFFFF text, and every chromeColor
// is a valid Chrome tabGroups color.
export const COLOR_PALETTE = [
  { id: "blue", label: "Blue", color: "#3B82F6", btnBg: "#1D4ED8", chromeColor: "blue" },
  { id: "emerald", label: "Emerald", color: "#10B981", btnBg: "#047857", chromeColor: "green" },
  { id: "terracotta", label: "Terracotta", color: "#F97316", btnBg: "#C2410C", chromeColor: "orange" },
  { id: "purple", label: "Purple", color: "#A855F7", btnBg: "#7E22CE", chromeColor: "purple" },
  { id: "pink", label: "Pink", color: "#EC4899", btnBg: "#BE185D", chromeColor: "pink" },
  { id: "cyan", label: "Cyan", color: "#06B6D4", btnBg: "#0E7490", chromeColor: "cyan" },
  { id: "amber", label: "Amber", color: "#EAB308", btnBg: "#A16207", chromeColor: "yellow" },
  { id: "rose", label: "Rose", color: "#F43F5E", btnBg: "#BE123C", chromeColor: "red" },
  { id: "slate", label: "Slate", color: "#94A3B8", btnBg: "#475569", chromeColor: "grey" },
];

const COLOR_PALETTE_BY_ID = Object.fromEntries(COLOR_PALETTE.map((swatch) => [swatch.id, swatch]));

export function getColorSwatch(colorId) {
  if (typeof colorId !== "string") return null;
  const key = colorId.trim().toLowerCase();
  return COLOR_PALETTE_BY_ID[key] || null;
}

function inferColorId(agent) {
  if (!agent || typeof agent !== "object") return null;
  const existing = getColorSwatch(agent.colorId);
  if (existing) return existing.id;
  const hex = typeof agent.color === "string" ? agent.color.trim().toLowerCase() : "";
  if (hex) {
    const byHex = COLOR_PALETTE.find((s) => s.color.toLowerCase() === hex);
    if (byHex) return byHex.id;
  }
  const chromeColor = String(agent.chromeColor ?? agent.chrome_color ?? "").trim().toLowerCase();
  if (chromeColor) {
    const byChrome = COLOR_PALETTE.find((s) => s.chromeColor === chromeColor);
    if (byChrome) return byChrome.id;
  }
  return null;
}

export function applyColorOverrides(agents, agentColors = {}) {
  if (!Array.isArray(agents)) return [];
  const overrides = agentColors && typeof agentColors === "object" ? agentColors : {};
  return agents.map((agent) => {
    if (!agent || typeof agent !== "object") return agent;
    const id = typeof agent.id === "string" ? agent.id.trim().toLowerCase() : "";
    const swatch = id ? getColorSwatch(overrides[id]) : null;
    if (swatch) {
      return {
        ...agent,
        color: swatch.color,
        btnBg: swatch.btnBg,
        btn_bg: swatch.btnBg,
        chromeColor: swatch.chromeColor,
        chrome_color: swatch.chromeColor,
        colorId: swatch.id,
      };
    }
    const btnBg = agent.btnBg || agent.btn_bg || "#1D4ED8";
    const chromeColor = agent.chromeColor || agent.chrome_color || "blue";
    return {
      ...agent,
      btnBg,
      btn_bg: btnBg,
      chromeColor,
      chrome_color: chromeColor,
      colorId: inferColorId(agent),
    };
  });
}

// Curated palette for deterministic dynamic agent styling.
const DYNAMIC_AGENT_PALETTE = COLOR_PALETTE;

export const DEFAULT_AGENTS = [
  {
    id: "antigravity",
    name: "Antigravity",
    short: "AGY",
    color: "#3B82F6",
    btnBg: "#1D4ED8",
    chromeColor: "blue",
    adapter: "CLI",
  },
  {
    id: "codex",
    name: "Codex",
    short: "CDX",
    color: "#10B981",
    btnBg: "#047857",
    chromeColor: "green",
    adapter: "CLI",
  },
  {
    id: "claude",
    name: "Claude",
    short: "CLD",
    color: "#F97316",
    btnBg: "#C2410C",
    chromeColor: "orange",
    adapter: "CLI",
  },
  {
    id: "hermes",
    name: "Hermes",
    short: "HRM",
    color: "#A855F7",
    btnBg: "#7E22CE",
    chromeColor: "purple",
    adapter: "Hermes",
  },
];

// Backwards-compatible map & default order for built-in agents
export const AGENTS = Object.fromEntries(DEFAULT_AGENTS.map((a) => [a.id, a]));
export const AGENT_ORDER = DEFAULT_AGENTS.map((a) => a.id);

export function isValidAgentSlug(value) {
  return typeof value === "string" && AGENT_SLUG_RE.test(value.trim().toLowerCase());
}

function hashAgentSlug(slug) {
  let h = 2166136261;
  for (let i = 0; i < slug.length; i += 1) {
    h ^= slug.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function formatAgentDisplayName(slug) {
  const parts = slug
    .split(/[-_.\s]+/)
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0) return "Agent";
  return parts.map((p) => p.charAt(0).toUpperCase() + p.slice(1)).join(" ");
}

function formatAdapterLabel(rawAdapter, profile = null) {
  if (typeof rawAdapter !== "string" || !rawAdapter.trim()) {
    return profile ? "Hermes profile" : "Agent";
  }
  const val = rawAdapter.trim();
  const key = val.toLowerCase();
  if (key === "hermes_profile" || key === "hermes-profile") return "Hermes profile";
  if (key === "hermes") return profile ? "Hermes profile" : "Hermes CLI";
  if (key === "claude" || key === "codex" || key === "antigravity" || key === "cli") return "CLI";
  if (key === "mcp") return "MCP";
  return val;
}

/**
 * Deterministically build normalized agent metadata for any agent slug
 * (built-ins like claude/codex/antigravity/hermes, Hermes profiles like ivy/kei/athena,
 * or arbitrary custom/MCP agents like my-bot).
 */
export function buildDynamicAgentMeta(agentId, override = {}) {
  const raw =
    typeof agentId === "string" && agentId.trim()
      ? agentId
      : typeof override?.id === "string" && override.id.trim()
      ? override.id
      : "antigravity";
  const id = raw.trim().toLowerCase();

  const builtin = AGENTS[id];
  const paletteEntry = builtin || DYNAMIC_AGENT_PALETTE[hashAgentSlug(id) % DYNAMIC_AGENT_PALETTE.length];

  const overrideColor = typeof override?.color === "string" && HEX_COLOR_RE.test(override.color.trim())
    ? override.color.trim()
    : "";
  const rawBtnBg = override?.btnBg ?? override?.btn_bg;
  const overrideBtnBg = typeof rawBtnBg === "string" && HEX_COLOR_RE.test(rawBtnBg.trim())
    ? rawBtnBg.trim()
    : "";
  const rawChromeColor = String(override?.chromeColor ?? override?.chrome_color ?? "").trim().toLowerCase();
  const chromeColor = VALID_CHROME_GROUP_COLORS.has(rawChromeColor)
    ? rawChromeColor
    : paletteEntry.chromeColor;

  const rawName = typeof override?.name === "string" && override.name.trim()
    ? override.name.trim()
    : builtin?.name || formatAgentDisplayName(id);

  const rawShort = typeof override?.short === "string" && override.short.trim()
    ? override.short.trim().slice(0, 4).toUpperCase()
    : builtin?.short || id.replace(/[^a-z0-9]/gi, "").slice(0, 3).toUpperCase() || "AGT";

  const rawAdapter = override?.adapter ?? builtin?.adapter ?? "mcp";
  const normalizedAdapterId = (() => {
    const a = String(rawAdapter || "").trim().toLowerCase();
    if (["claude", "codex", "antigravity", "hermes"].includes(a)) return a;
    if (a.startsWith("hermes") || override?.profile) return "hermes";
    if (["claude", "codex", "antigravity", "hermes"].includes(id)) return id;
    return a || "mcp";
  })();
  const profile = typeof override?.profile === "string" && override.profile.trim()
    ? override.profile.trim()
    : null;

  const color = overrideColor || paletteEntry.color;
  const btnBg = overrideBtnBg || paletteEntry.btnBg;
  const colorId = inferColorId({ colorId: override?.colorId, color, chromeColor });

  return {
    id,
    name: rawName,
    short: rawShort,
    color,
    btnBg,
    btn_bg: btnBg,
    chromeColor,
    chrome_color: chromeColor,
    colorId,
    adapterId: normalizedAdapterId,
    adapter: formatAdapterLabel(rawAdapter, profile),
    profile,
    installed: typeof override?.installed === "boolean" ? override.installed : true,
    defaultModel: typeof override?.default_model === "string" ? override.default_model : "",
    models: Array.isArray(override?.models) ? override.models : null,
  };
}

export const SAFETY_MODES = {
  work_strict: {
    id: "work_strict",
    label: "Work Strict",
    description: "Read-only auto; prompt on every click/type/nav; JS eval disabled.",
  },
  home_balanced: {
    id: "home_balanced",
    label: "Home Balanced",
    description: "Reads & scrolls auto; prompt once per domain; JS eval & cross-origin always prompt.",
  },
  autonomous: {
    id: "autonomous",
    label: "Autonomous",
    description: "Auto-allows clicks, typing & nav on opted-in tabs; sensitive fields, JS eval & blocklists stay protected.",
  },
  read_only: {
    id: "read_only",
    label: "Read-Only",
    description: "Inspection only; all clicking, typing, and navigation blocked.",
  },
};

export const READ_ONLY_TOOLS = new Set([
  "tabs_context",
  "read_page",
  "get_page_text",
  "find_elements",
  "screenshot",
  "zoom_screenshot",
  "wait",
  "read_console_messages",
  "read_network_requests",
]);

export const MUTATING_TOOLS = new Set([
  "handoff",
  "tabs_create",
  "tabs_close",
  "navigate",
  "click",
  "hover",
  "drag",
  "type_text",
  "press_key",
  "form_input",
  "file_upload",
  "scroll",
  "handle_dialog",
  "batch",
  "javascript_eval",
]);

export const MAX_BATCH_STEPS = 15;

export const BATCH_ALLOWED_TOOLS = new Set([
  "click",
  "hover",
  "drag",
  "type_text",
  "press_key",
  "scroll",
  "form_input",
  "wait",
  "navigate",
  "handle_dialog",
  "read_page",
  "get_page_text",
  "find_elements",
]);

export const DEFAULT_BLOCKED_DOMAINS = [
  "chromewebstore.google.com",
  "chrome.google.com",
  "1password.com",
  "my.1password.com",
  "vault.bitwarden.com",
  "bitwarden.com",
  "lastpass.com",
  "dashlane.com",
  "keepassxc.org",
  "passwords.google.com",
];

export const SENSITIVE_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "api-key",
  "x-auth-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-session-token",
]);
