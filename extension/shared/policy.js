// Zero-trust policy engine enforced locally inside the browser (never blindly trusts the Pi hub)

import {
  BATCH_ALLOWED_TOOLS,
  DEFAULT_BLOCKED_DOMAINS,
  MAX_BATCH_STEPS,
  READ_ONLY_TOOLS,
  SENSITIVE_HEADERS,
} from "./constants.js";

export const ALLOWED_SAFETY_MODES = new Set([
  "work_strict",
  "home_balanced",
  "autonomous",
  "read_only",
]);

export function normalizeSafetyMode(mode) {
  return typeof mode === "string" && ALLOWED_SAFETY_MODES.has(mode)
    ? mode
    : "work_strict";
}

export function normalizeDialogAccept(val) {
  if (val === undefined) return true;
  if (typeof val === "boolean") return val;
  return null;
}

export function validateBatchSteps(steps, expectedTabId = undefined) {
  if (!Array.isArray(steps) || steps.length === 0) {
    return { ok: false, error: "batch requires a non-empty 'steps' array." };
  }
  if (steps.length > MAX_BATCH_STEPS) {
    return { ok: false, error: `batch supports at most ${MAX_BATCH_STEPS} steps per call.` };
  }
  const normalized = [];
  for (let i = 0; i < steps.length; i++) {
    const step = steps[i];
    if (!step || typeof step !== "object" || Array.isArray(step)) {
      return { ok: false, error: `batch step ${i} must be an object with { tool, params }.` };
    }
    const tool = typeof step.tool === "string" ? step.tool.trim() : "";
    if (!tool) {
      return { ok: false, error: `batch step ${i} is missing a valid 'tool' name.` };
    }
    if (tool === "batch") {
      return { ok: false, error: `batch step ${i}: nested 'batch' calls are not allowed.` };
    }
    if (!BATCH_ALLOWED_TOOLS.has(tool)) {
      return {
        ok: false,
        error: `batch step ${i}: tool '${tool}' is not allowed inside batch. Call '${tool}' directly instead.`,
      };
    }
    if (step.params !== undefined && (step.params === null || typeof step.params !== "object" || Array.isArray(step.params))) {
      return { ok: false, error: `batch step ${i}: 'params' must be an object when provided.` };
    }
    const stepParams = step.params ? { ...step.params } : {};
    if (expectedTabId !== undefined && "tab_id" in stepParams && stepParams.tab_id !== expectedTabId) {
      return {
        ok: false,
        error: `batch step ${i}: nested 'tab_id' (${stepParams.tab_id}) conflicts with batch tab_id (${expectedTabId}).`,
      };
    }
    if (tool === "handle_dialog" && normalizeDialogAccept(stepParams.accept) === null) {
      return { ok: false, error: `batch step ${i}: handle_dialog 'accept' must be a boolean.` };
    }
    normalized.push({ tool, params: stepParams });
  }
  return { ok: true, steps: normalized };
}

export const MAX_STREAM_CHARS = 512 * 1024;
export const STREAM_TRUNCATED_SUFFIX = "\n\n[Output truncated]";

export function appendBoundedStreamText(current, delta, maxChars = MAX_STREAM_CHARS) {
  const base = typeof current === "string" ? current : "";
  const chunk = typeof delta === "string" ? delta : "";
  if (!chunk) return { text: base, truncated: false };
  if (base.endsWith(STREAM_TRUNCATED_SUFFIX)) {
    return { text: base, truncated: true };
  }
  const remaining = maxChars - base.length;
  if (remaining <= 0) {
    return {
      text: base.slice(0, maxChars) + STREAM_TRUNCATED_SUFFIX,
      truncated: true,
    };
  }
  if (chunk.length <= remaining) {
    return { text: base + chunk, truncated: false };
  }
  return {
    text: base + chunk.slice(0, remaining) + STREAM_TRUNCATED_SUFFIX,
    truncated: true,
  };
}

const HIGH_RISK_NOTIFICATION_TOOLS = new Set([
  "handoff",
  "agent_permission",
  "javascript_eval",
  "type_text",
  "form_input",
  "file_upload",
]);

export function isHighRiskApprovalNotification(record) {
  if (!record || typeof record !== "object") return true;
  if (HIGH_RISK_NOTIFICATION_TOOLS.has(record.tool)) return true;
  if (record.sensitive === true) return true;
  if (record.tool === "navigate" && record.crossOrigin === true) return true;
  return false;
}

export function buildApprovalNotificationOptions(record) {
  const summary =
    (typeof record?.summary === "string" ? record.summary.trim() : "") ||
    (typeof record?.domain === "string" ? record.domain.trim() : "") ||
    record?.tool ||
    "Action";
  const agentName = record?.agentName || "Agent";
  const toolName = record?.tool || "action";
  const message = `${agentName} requests ${toolName}\n${summary}`;
  // Never offer one-click Allow on a request the notification cannot show in full.
  const highRisk = isHighRiskApprovalNotification(record) || message.length > 240;
  return {
    type: "basic",
    iconUrl: "icons/icon128.png",
    title: "C-Thru approval required",
    message: message.slice(0, 240),
    buttons: highRisk
      ? [{ title: "Open C-Thru" }, { title: "Deny" }]
      : [{ title: "Allow" }, { title: "Deny" }],
    requireInteraction: true,
  };
}

// Desktop notification for a side-panel chat turn that ended while the panel was closed.
export function buildChatTurnNotificationOptions({ agentName, event, text, error } = {}) {
  const name = agentName || "Agent";
  const failed = event === "error";
  const body = String((failed ? error : text) || "").replace(/\s+/g, " ").trim();
  return {
    type: "basic",
    iconUrl: "icons/icon128.png",
    title: failed ? `${name} hit an error` : `${name} finished`,
    message: (body || (failed ? "Unknown error" : "Reply ready in C-Thru.")).slice(0, 240),
  };
}

const SENSITIVE_HEADER_SUBSTRINGS = [
  "authorization",
  "cookie",
  "token",
  "secret",
  "api-key",
  "apikey",
  "auth",
  "session",
  "credential",
  "password",
  "private-key",
];

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "auth",
  "authorization",
  "api_key",
  "api-key",
  "apikey",
  "key",
  "secret",
  "password",
  "passwd",
  "code",
  "session",
  "session_id",
  "sid",
  "jwt",
  "sig",
  "signature",
]);

const SENSITIVE_QUERY_SUBSTRINGS = [
  "token",
  "secret",
  "password",
  "apikey",
  "api_key",
  "api-key",
  "oauth",
  "auth_key",
  "auth-key",
  "auth_code",
  "auth-code",
  "authorization",
  "session",
];

const SENSITIVE_PATH_PREFIX_RE = /(\/(?:reset|oauth\/callback|magic-link|verify)\/)([^/?#]+)/gi;

export function isBlankOrNewTabUrl(rawUrl) {
  const u = String(rawUrl || "").trim().toLowerCase();
  return (
    u === "" ||
    u === "about:blank" ||
    u === "chrome://newtab/" ||
    u === "chrome://newtab" ||
    u === "vivaldi://startpage/" ||
    u === "vivaldi://startpage" ||
    u === "edge://newtab/" ||
    u === "brave://newtab/"
  );
}

/**
 * Validate Hub WebSocket URL: reject plaintext ws:// for any non-localhost host.
 */
export function validateHubUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { ok: false, error: "Hub URL is required." };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: "Invalid Hub URL syntax." };
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]";
  if (parsed.protocol === "wss:") {
    return { ok: true, url: parsed.toString() };
  }
  if (parsed.protocol === "ws:" && isLocal) {
    return { ok: true, url: parsed.toString() };
  }
  return {
    ok: false,
    error: "Security policy: remote Hub URLs must use wss:// (Tailscale Serve / TLS). Only localhost allows ws://.",
  };
}

/**
 * Redact token-shaped strings, auth headers, URL credentials, and sensitive query params
 * so secrets can never leak into connection diagnostics or logs.
 */
export function redactTokenLike(text) {
  if (typeof text !== "string" || !text) return "";
  return text
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^/\s@]+)@/gi, "$1[REDACTED]@")
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, "$1 [REDACTED]")
    .replace(/(?<![A-Za-z0-9_-])(?:ctmcp|ctadm|ctdev|ctc|cts|ct)_[A-Za-z0-9._-]+/gi, "[REDACTED]")
    .replace(
      /((?:^|[?&;,\s(])(?:access_token|refresh_token|id_token|api[_-]?key|token|secret|password|passwd|auth|authorization|session(?:_id)?|sid)=)[^&#\s)\]},;'"]+/gi,
      "$1[REDACTED]"
    );
}

/**
 * Format a concise, actionable, secret-safe connection diagnostic for the extension UI.
 */
export function formatConnectionDiagnostic({
  hubUrl = "",
  hasToken = true,
  closeCode = 0,
  reason = "",
  hadOpened = false,
  authError = "",
} = {}) {
  const rawUrl = typeof hubUrl === "string" ? hubUrl.trim() : "";
  if (!rawUrl || !hasToken) {
    return "Not configured — enter your Hub URL and pairing token in Settings.";
  }

  const hasAuthError = Boolean(
    (typeof authError === "string" && authError.trim()) ||
    closeCode === 4001 ||
    closeCode === 4003
  );
  if (hasAuthError) {
    return "Pairing token rejected or device revoked — re-pair with 'cthru pair <device>' and paste the new token in Settings.";
  }

  let host = "";
  let isLoopback = false;
  let isValidUrl = false;
  try {
    const parsed = new URL(rawUrl);
    host = parsed.host;
    const hostname = parsed.hostname.toLowerCase();
    isLoopback =
      hostname === "127.0.0.1" ||
      hostname === "localhost" ||
      hostname === "::1" ||
      hostname === "[::1]";
    isValidUrl = Boolean(host);
  } catch {
    isValidUrl = false;
  }

  // Scrub any unused reason text in case callers rely on sanitization; never embed raw secrets.
  void redactTokenLike(reason);

  if (isValidUrl) {
    if (!hadOpened && isLoopback) {
      return redactTokenLike(
        `Cannot reach Hub at ${host} — check that 'cthru serve' is running (or your SSH tunnel is active), then run 'cthru doctor'.`
      );
    }
    if (!hadOpened) {
      return redactTokenLike(
        `Cannot reach remote Hub at ${host} — check your Tailscale Serve / TLS proxy and that 'cthru serve' is running ('cthru doctor').`
      );
    }
    return redactTokenLike(
      `Connection to ${host} dropped — reconnecting... (check 'cthru serve' or your tunnel if this persists).`
    );
  }

  return redactTokenLike(
    `Connection closed (${closeCode || "network error"}) — check 'cthru doctor'.`
  );
}

export function isFileUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) return false;
  try {
    return new URL(rawUrl.trim()).protocol === "file:";
  } catch {
    return false;
  }
}

/**
 * Check if a tab/navigation URL is permitted by hard-coded & user-configured domain blocklists.
 * By default only http(s) URLs are allowed; pass `{ allowFileScheme: true }` ONLY for
 * user-explicitly-attached local `file://` tabs (never for agent-initiated navigate/tabs_create).
 */
export function checkUrlAllowed(rawUrl, extraBlockedDomains = [], { allowFileScheme = false } = {}) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    return { allowed: false, reason: "Empty URL" };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { allowed: false, reason: "Malformed URL" };
  }
  if (parsed.protocol === "file:") {
    if (allowFileScheme) {
      return { allowed: true, host: "", origin: "null", isLocalFile: true };
    }
    return {
      allowed: false,
      reason: `Blocked browser-internal or non-HTTP scheme '${parsed.protocol}'`,
    };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      allowed: false,
      reason: `Blocked browser-internal or non-HTTP scheme '${parsed.protocol}'`,
    };
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const allBlocked = new Set([
    ...DEFAULT_BLOCKED_DOMAINS,
    ...extraBlockedDomains
      .map((d) => String(d || "").trim().toLowerCase().replace(/\.$/, ""))
      .filter(Boolean),
  ]);
  for (const domain of allBlocked) {
    if (host === domain || host.endsWith(`.${domain}`)) {
      return { allowed: false, reason: `Domain '${host}' is on the sensitive blocklist` };
    }
  }
  return { allowed: true, host, origin: parsed.origin };
}

/**
 * Scrub sensitive auth/cookie/token headers BEFORE data leaves the browser.
 */
export function scrubHeaders(headersObj) {
  if (!headersObj || typeof headersObj !== "object") return {};
  const clean = {};
  for (const [k, v] of Object.entries(headersObj)) {
    const kl = k.toLowerCase();
    if (SENSITIVE_HEADERS.has(kl) || SENSITIVE_HEADER_SUBSTRINGS.some((s) => kl.includes(s))) {
      clean[k] = "[REDACTED]";
    } else {
      clean[k] = String(v).slice(0, 512);
    }
  }
  return clean;
}

function scrubKvString(raw) {
  if (!raw || !raw.includes("=")) return { value: raw, changed: false };
  const params = new URLSearchParams(raw);
  let changed = false;
  for (const [k] of Array.from(params.entries())) {
    const kl = k.toLowerCase();
    if (
      SENSITIVE_QUERY_KEYS.has(kl) ||
      /(?:^|[_-])sid$/.test(kl) ||
      SENSITIVE_QUERY_SUBSTRINGS.some((s) => kl.includes(s))
    ) {
      params.set(k, "[REDACTED]");
      changed = true;
    }
  }
  return { value: changed ? params.toString() : raw, changed };
}

/**
 * Scrub URL userinfo, sensitive path tokens, and sensitive query/fragment params before leaving browser.
 */
export function scrubUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl) return "";
  try {
    const parsed = new URL(rawUrl);
    let changed = false;
    if (parsed.username || parsed.password) {
      parsed.username = "";
      parsed.password = "";
      changed = true;
    }
    if (parsed.pathname) {
      const nextPath = parsed.pathname.replace(SENSITIVE_PATH_PREFIX_RE, "$1[REDACTED]");
      if (nextPath !== parsed.pathname) {
        parsed.pathname = nextPath;
        changed = true;
      }
    }
    if (parsed.search) {
      const q = scrubKvString(parsed.search.slice(1));
      if (q.changed) {
        parsed.search = q.value ? `?${q.value}` : "";
        changed = true;
      }
    }
    if (parsed.hash && parsed.hash.includes("=")) {
      const rawHash = parsed.hash.slice(1);
      const qIdx = rawHash.indexOf("?");
      if (qIdx >= 0) {
        const prefix = rawHash.slice(0, qIdx + 1);
        const f = scrubKvString(rawHash.slice(qIdx + 1));
        if (f.changed) {
          parsed.hash = `#${prefix}${f.value}`;
          changed = true;
        }
      } else {
        const f = scrubKvString(rawHash);
        if (f.changed) {
          parsed.hash = `#${f.value}`;
          changed = true;
        }
      }
    }
    return (changed ? parsed.toString() : rawUrl).slice(0, 1024);
  } catch {
    return rawUrl.slice(0, 1024);
  }
}

/**
 * Classify an action against the active safety mode & per-agent session domain approvals.
 * Returns: { decision: "allow" | "prompt" | "deny", reason: string, risk: "low" | "medium" | "high" }
 */
export function evaluateActionPolicy({
  tool,
  agentId = "antigravity",
  safetyMode,
  paused,
  currentUrl,
  targetUrl,
  isSensitiveTarget = false,
  frameOrigin = "", // set when the target is inside a cross-origin iframe ("null" if opaque)
  approvedDomains = new Set(),
  extraBlockedDomains = [],
}) {
  if (paused) {
    return { decision: "deny", reason: "Device is PAUSED via Kill/Pause switch.", risk: "high" };
  }

  if (typeof safetyMode !== "string" || !ALLOWED_SAFETY_MODES.has(safetyMode)) {
    return {
      decision: "deny",
      reason: `Unknown safety mode '${String(safetyMode)}'; failing closed.`,
      risk: "high",
    };
  }

  // Always allow checking/closing tabs regardless of current URL (subject to safetyMode below)
  const allowBlankCurrent =
    tool === "tabs_close" ||
    (tool === "navigate" && isBlankOrNewTabUrl(currentUrl));

  if (currentUrl && tool !== "tabs_context" && tool !== "tabs_create" && !allowBlankCurrent) {
    const curCheck = checkUrlAllowed(currentUrl, extraBlockedDomains, { allowFileScheme: true });
    if (!curCheck.allowed) {
      return { decision: "deny", reason: curCheck.reason, risk: "high" };
    }
  }

  const createsBlankTab = tool === "tabs_create" && (!targetUrl || targetUrl === "about:blank");

  // Check target URL for navigate / tabs_create
  if ((tool === "navigate" || tool === "tabs_create") && targetUrl && !createsBlankTab) {
    const low = String(targetUrl).toLowerCase();
    if (!["back", "forward", "reload"].includes(low)) {
      const targetCheck = checkUrlAllowed(targetUrl, extraBlockedDomains);
      if (!targetCheck.allowed) {
        return { decision: "deny", reason: targetCheck.reason, risk: "high" };
      }
    }
  }

  // Read-only tools are auto-allowed on opted-in tabs
  if (READ_ONLY_TOOLS.has(tool)) {
    return { decision: "allow", reason: "Read-only inspection on opted-in tab", risk: "low" };
  }

  if (safetyMode === "read_only") {
    return {
      decision: "deny",
      reason: `Tool '${tool}' blocked in Read-Only safety mode.`,
      risk: "high",
    };
  }

  if (tool === "file_upload" && isFileUrl(currentUrl)) {
    return {
      decision: "deny",
      reason: "file_upload is disabled on local file:// tabs.",
      risk: "high",
    };
  }

  if (tool === "javascript_eval") {
    if (isFileUrl(currentUrl)) {
      return {
        decision: "deny",
        reason: "javascript_eval is disabled on local file:// tabs.",
        risk: "high",
      };
    }
    if (safetyMode === "work_strict") {
      return {
        decision: "deny",
        reason: "javascript_eval is hard-disabled in Work Strict mode.",
        risk: "high",
      };
    }
    return {
      decision: "prompt",
      reason: "Arbitrary JavaScript evaluation always requires explicit approval.",
      risk: "high",
    };
  }

  if (isSensitiveTarget) {
    if (safetyMode === "work_strict") {
      return {
        decision: "deny",
        reason: "Interacting with password/payment/OTP fields is blocked in Work Strict mode.",
        risk: "high",
      };
    }
    return {
      decision: "prompt",
      reason: "Target looks like a password, OTP, or payment field.",
      risk: "high",
    };
  }

  // Autonomous mode auto-allows clicks, typing, navigation, and tab creation/closing on
  // opted-in tabs while preserving pause/kill switch, URL blocklists, sensitive-field/
  // payment-iframe prompts, and javascript_eval prompts (all enforced above).
  if (safetyMode === "autonomous") {
    return {
      decision: "allow",
      reason: `Auto-allowed in Autonomous mode on opted-in tab.`,
      risk: "medium",
    };
  }

  if (safetyMode === "home_balanced" && createsBlankTab) {
    return { decision: "allow", reason: "Blank background tab allowed in Home Balanced mode.", risk: "low" };
  }

  // History navigation (back/forward) can cross origins or hit blocked domains -> always prompt
  if (tool === "navigate" && targetUrl) {
    const low = String(targetUrl).toLowerCase();
    if (low === "back" || low === "forward") {
      return {
        decision: "prompt",
        reason: `History navigation ('${low}') may leave the current origin.`,
        risk: "high",
      };
    }
    if (low !== "reload" && currentUrl && !isBlankOrNewTabUrl(currentUrl)) {
      try {
        const curOrigin = new URL(currentUrl).origin;
        const nextOrigin = new URL(targetUrl).origin;
        if (curOrigin !== nextOrigin) {
          return {
            decision: "prompt",
            reason: `Cross-origin navigation from ${curOrigin} to ${nextOrigin}.`,
            risk: "high",
          };
        }
      } catch {
        return { decision: "prompt", reason: "Navigation requires confirmation.", risk: "medium" };
      }
    }
  }

  let currentHost = "";
  if (currentUrl && !isBlankOrNewTabUrl(currentUrl)) {
    try {
      // An embedded site needs its own approval; the outer page's approval never covers it.
      currentHost = new URL(frameOrigin || currentUrl).hostname.toLowerCase().replace(/\.$/, "");
    } catch {
      currentHost = "";
    }
  }

  if ((tool === "scroll" || tool === "hover") && safetyMode === "home_balanced") {
    return {
      decision: "allow",
      reason: `${tool === "hover" ? "Hover" : "Scroll"} allowed in Home Balanced mode.`,
      risk: "low",
    };
  }

  // Per-agent domain approval key: `${agentId}:${host}` (also accept legacy bare host for tests)
  const scopedKey = currentHost ? `${agentId}:${currentHost}` : "";
  const isApprovedDomain =
    Boolean(currentHost) &&
    (approvedDomains.has(scopedKey) || approvedDomains.has(currentHost));

  if (safetyMode === "home_balanced" && isApprovedDomain && tool !== "tabs_create" && tool !== "file_upload") {
    return {
      decision: "allow",
      reason: `Domain '${currentHost}' approved for ${agentId} this session.`,
      risk: "low",
    };
  }

  return {
    decision: "prompt",
    reason:
      safetyMode === "work_strict"
        ? `Work Strict requires confirmation before '${tool}'.`
        : `Confirm '${tool}' on ${currentHost || "this tab"}.`,
    risk: tool === "tabs_close" || tool === "navigate" || tool === "file_upload" ? "high" : "medium",
  };
}

/**
 * Per-agent sliding-window rate limiter (circuit breaker) inside the browser.
 */
export class ExtensionRateLimiter {
  constructor(maxPerMinute = 30) {
    this.maxPerMinute = maxPerMinute;
    this.buckets = new Map();
  }

  allow(agentId, nowMs = Date.now()) {
    const list = this.buckets.get(agentId) || [];
    const cutoff = nowMs - 60_000;
    const recent = list.filter((ts) => ts >= cutoff);
    if (recent.length >= this.maxPerMinute) {
      this.buckets.set(agentId, recent);
      return false;
    }
    recent.push(nowMs);
    this.buckets.set(agentId, recent);
    return true;
  }

  reset(agentId) {
    if (agentId) this.buckets.delete(agentId);
    else this.buckets.clear();
  }
}

export const DEFAULT_RELEASES_URL = "https://github.com/Qaudy/c-thru-pane/releases/latest";
const ALLOWED_RELEASES_PREFIX = "https://github.com/Qaudy/c-thru-pane/releases";

export function parseSemver(raw) {
  if (typeof raw !== "string") return null;
  const cleaned = raw.trim().replace(/^v/i, "");
  const m = cleaned.match(/^(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 3; i += 1) {
    if (pa[i] !== pb[i]) return pa[i] > pb[i] ? 1 : -1;
  }
  return 0;
}

export function sanitizeReleaseUrl(rawUrl) {
  if (typeof rawUrl === "string") {
    const trimmed = rawUrl.trim();
    if (trimmed.startsWith(ALLOWED_RELEASES_PREFIX)) {
      return trimmed;
    }
  }
  return DEFAULT_RELEASES_URL;
}

/**
 * Determine whether a newer C-Thru version is available and not dismissed by the user.
 * Considers GitHub Releases, the connected Hub's version, and the extension's own folder on disk:
 * `source: "disk"` only needs a reload, `source: "hub_old"` means the Hub is the one behind.
 */
export function resolveAvailableUpdate({
  currentVersion = "",
  latestReleaseVersion = "",
  hubVersion = "",
  diskVersion = "",
  releaseUrl = "",
  dismissedVersion = "",
} = {}) {
  const current = parseSemver(currentVersion);
  if (!current) return null;

  let bestVersion = "";
  let source = "";

  const candidates = [
    { raw: diskVersion, source: "disk" }, // first, so it wins ties: a reload beats a download
    { raw: latestReleaseVersion, source: "github" },
    { raw: hubVersion, source: "hub" },
  ];
  for (const c of candidates) {
    const parsed = parseSemver(c.raw);
    if (!parsed) continue;
    const normalized = parsed.join(".");
    if (compareSemver(normalized, currentVersion) > 0) {
      if (!bestVersion || compareSemver(normalized, bestVersion) > 0) {
        bestVersion = normalized;
        source = c.source;
      }
    }
  }

  if (!bestVersion && compareSemver(hubVersion, currentVersion) < 0) {
    bestVersion = current.join(".");
    source = "hub_old";
  }
  if (!bestVersion) return null;

  const dismissedParsed = parseSemver(dismissedVersion);
  if (dismissedParsed && dismissedParsed.join(".") === bestVersion) {
    return null;
  }

  return {
    version: bestVersion,
    releaseUrl: sanitizeReleaseUrl(releaseUrl),
    source,
  };
}
