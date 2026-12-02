// Shared constants for Chrome Bridge MV3 extension

export const PROTOCOL_VERSION = 1;
export const EXTENSION_VERSION = "0.1.0";

export const AGENTS = {
  antigravity: {
    id: "antigravity",
    name: "Antigravity",
    short: "AGY",
    color: "#3B82F6",
    chromeColor: "blue",
  },
  codex: {
    id: "codex",
    name: "Codex",
    short: "CDX",
    color: "#10B981",
    chromeColor: "green",
  },
  claude: {
    id: "claude",
    name: "Claude",
    short: "CLD",
    color: "#F97316",
    chromeColor: "orange",
  },
  hermes: {
    id: "hermes",
    name: "Hermes",
    short: "HRM",
    color: "#A855F7",
    chromeColor: "purple",
  },
};

export const AGENT_ORDER = ["antigravity", "codex", "claude", "hermes"];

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
  "read_console_messages",
  "read_network_requests",
]);

export const MUTATING_TOOLS = new Set([
  "tabs_create",
  "tabs_close",
  "navigate",
  "click",
  "type_text",
  "press_key",
  "form_input",
  "scroll",
  "javascript_eval",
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
