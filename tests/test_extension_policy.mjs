import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { runInNewContext } from "node:vm";
import {
  ALLOWED_SAFETY_MODES,
  ExtensionRateLimiter,
  MAX_STREAM_CHARS,
  STREAM_TRUNCATED_SUFFIX,
  appendBoundedStreamText,
  buildApprovalNotificationOptions,
  buildChatTurnNotificationOptions,
  checkUrlAllowed,
  compareSemver,
  evaluateActionPolicy,
  formatConnectionDiagnostic,
  isHighRiskApprovalNotification,
  normalizeSafetyMode,
  redactTokenLike,
  resolveAvailableUpdate,
  scrubHeaders,
  scrubUrl,
  validateBatchSteps,
  validateHubUrl,
} from "../extension/shared/policy.js";
import { addRecordedStep, cleanRecordedStep, recordedUrl } from "../extension/background/recording.js";
import { describeStep } from "../extension/sidepanel/tasks.js";
import { parseMarkdownBlocks } from "../extension/shared/markdown.js";

// 1. Hub URL TLS policy (including IPv6 [::1])
assert.equal(validateHubUrl("wss://pi.tailnet.ts.net:8765/ws").ok, true);
assert.equal(validateHubUrl("ws://127.0.0.1:8765/ws").ok, true);
assert.equal(validateHubUrl("ws://[::1]:8765/ws").ok, true);
assert.equal(validateHubUrl("ws://pi.tailnet.ts.net:8765/ws").ok, false);
assert.equal(validateHubUrl("http://pi.tailnet.ts.net:8765/ws").ok, false);

// 2. URL & domain blocklist
assert.equal(checkUrlAllowed("https://example.com").allowed, true);
assert.equal(checkUrlAllowed("chrome://extensions").allowed, false);
assert.equal(checkUrlAllowed("vivaldi://settings").allowed, false);
assert.equal(checkUrlAllowed("https://vault.bitwarden.com").allowed, false);
assert.equal(checkUrlAllowed("https://app.mybank.com", ["mybank.com"]).allowed, false);

// 2b. Local file:// policy: hard-blocked by default (navigate/tabs_create), permitted only with allowFileScheme
const sampleLocalPdf = "file:///C:/Users/user-pc/Downloads/Spier_Wine_Farm_AI_Readability_Cost_Estimate.pdf";
assert.equal(checkUrlAllowed(sampleLocalPdf).allowed, false);
assert.equal(checkUrlAllowed(sampleLocalPdf, [], { allowFileScheme: true }).allowed, true);
assert.equal(checkUrlAllowed(sampleLocalPdf, [], { allowFileScheme: true }).isLocalFile, true);
assert.equal(checkUrlAllowed("chrome://extensions", [], { allowFileScheme: true }).allowed, false);
assert.equal(
  evaluateActionPolicy({
    tool: "screenshot",
    safetyMode: "work_strict",
    paused: false,
    currentUrl: sampleLocalPdf,
  }).decision,
  "allow"
);
assert.equal(
  evaluateActionPolicy({
    tool: "navigate",
    safetyMode: "home_balanced",
    paused: false,
    currentUrl: "https://example.com",
    targetUrl: sampleLocalPdf,
  }).decision,
  "deny"
);
assert.equal(
  evaluateActionPolicy({
    tool: "tabs_create",
    safetyMode: "home_balanced",
    paused: false,
    targetUrl: sampleLocalPdf,
  }).decision,
  "deny"
);
assert.equal(
  evaluateActionPolicy({
    tool: "javascript_eval",
    safetyMode: "home_balanced",
    paused: false,
    currentUrl: sampleLocalPdf,
  }).decision,
  "deny"
);

// 3. Header & URL query scrubbing inside browser
const scrubbed = scrubHeaders({
  Authorization: "Bearer secret",
  Cookie: "sid=123",
  "X-Api-Key": "abc",
  "X-Amz-Security-Token": "aws_tok",
  Accept: "application/json",
});
assert.equal(scrubbed.Authorization, "[REDACTED]");
assert.equal(scrubbed.Cookie, "[REDACTED]");
assert.equal(scrubbed["X-Api-Key"], "[REDACTED]");
assert.equal(scrubbed["X-Amz-Security-Token"], "[REDACTED]");
assert.equal(scrubbed.Accept, "application/json");
assert.ok(!scrubUrl("https://app.example.com?access_token=secret123&p=1").includes("secret123"));
assert.equal(scrubUrl("https://github.com/Qaudy/c-thru-pane/commits?author=Qaudy"), "https://github.com/Qaudy/c-thru-pane/commits?author=Qaudy");
assert.ok(!scrubUrl("https://app.example.com?auth=secret123&author=Qaudy").includes("secret123"));
assert.ok(scrubUrl("https://app.example.com?auth=secret123&author=Qaudy").includes("author=Qaudy"));
assert.ok(!scrubUrl("https://app.example.com/cb#access_token=frag999&state=ok").includes("frag999"));
assert.ok(scrubUrl("https://app.example.com/cb#access_token=frag999&state=ok").includes("state=ok"));
assert.ok(!scrubUrl("https://spa.example.com/#/cb?id_token=jwt888&tab=1").includes("jwt888"));

// 3b. v0.3.4 secret scrubbing: userinfo, session/sid/api-key params, sensitive path segments
{
  const strippedUserinfo = scrubUrl("https://alice:s3cr3t@example.com/app/dashboard?ok=1");
  assert.ok(!strippedUserinfo.includes("alice"));
  assert.ok(!strippedUserinfo.includes("s3cr3t"));
  assert.equal(strippedUserinfo, "https://example.com/app/dashboard?ok=1");

  const strippedUserOnly = scrubUrl("https://tokonly@example.com/path");
  assert.ok(!strippedUserOnly.includes("tokonly"));
  assert.equal(strippedUserOnly, "https://example.com/path");

  const scrubbedSession = scrubUrl("https://example.com/page?sessionid=abc&page=2");
  assert.ok(!scrubbedSession.includes("abc"));
  assert.ok(scrubbedSession.includes("page=2"));

  const scrubbedApiSid = scrubUrl("https://example.com/api?x-api-key=abc&sid=z&ok=1");
  assert.ok(!scrubbedApiSid.includes("abc"));
  assert.ok(!scrubbedApiSid.includes("=z"));
  assert.ok(scrubbedApiSid.includes("ok=1"));

  const scrubbedReset = scrubUrl("https://example.com/reset/TOKEN123/");
  assert.ok(!scrubbedReset.includes("TOKEN123"));
  assert.ok(scrubbedReset.includes("REDACTED"));

  for (const raw of [
    "https://example.com/oauth/callback/CODE456",
    "https://example.com/magic-link/MAGIC789",
    "https://example.com/verify/VER000/done",
  ]) {
    const out = scrubUrl(raw);
    assert.ok(!/CODE456|MAGIC789|VER000/.test(out), raw);
    assert.ok(out.includes("REDACTED"), raw);
  }
}

// 3c. v0.3.4 unknown safetyMode fails closed (never falls through to prompt or allow)
assert.deepEqual([...ALLOWED_SAFETY_MODES].sort(), ["autonomous", "home_balanced", "read_only", "work_strict"]);
assert.equal(normalizeSafetyMode("autonomous"), "autonomous");
assert.equal(normalizeSafetyMode("home_balanced"), "home_balanced");
assert.equal(normalizeSafetyMode("read_only"), "read_only");
assert.equal(normalizeSafetyMode("work_strict"), "work_strict");
for (const invalidMode of ["", "bogus", null, undefined, 42]) {
  assert.equal(normalizeSafetyMode(invalidMode), "work_strict");
  for (const tool of ["click", "type_text", "javascript_eval", "navigate", "tabs_create", "read_page"]) {
    assert.equal(
      evaluateActionPolicy({
        tool,
        agentId: "claude",
        safetyMode: invalidMode,
        paused: false,
        currentUrl: "https://docs.example.com",
        targetUrl: tool === "navigate" ? "https://docs.example.com/2" : undefined,
      }).decision,
      "deny",
      `Expected deny for safetyMode=${String(invalidMode)} tool=${tool}`
    );
  }
}

// 3d. v0.3.4 Markdown parser non-hanging regression tests (B2)
{
  assert.deepEqual(parseMarkdownBlocks("```foo`"), [{ type: "p", lines: ["```foo`"] }]);
  assert.deepEqual(parseMarkdownBlocks("```"), [{ type: "code", lang: "", text: "" }]);
  assert.deepEqual(parseMarkdownBlocks("```js\nconst x = 1;"), [
    { type: "code", lang: "js", text: "const x = 1;" },
  ]);
  assert.deepEqual(parseMarkdownBlocks("before\n```foo`\nafter"), [
    { type: "p", lines: ["before", "```foo`", "after"] },
  ]);
  assert.deepEqual(parseMarkdownBlocks("# "), [{ type: "p", lines: ["# "] }]);
}

// 3e. v0.3.4 Desktop approval notification risk classification & options (H1)
{
  for (const record of [
    { tool: "javascript_eval", agentName: "Claude", summary: "document.cookie", domain: "example.com" },
    { tool: "type_text", agentName: "Claude", summary: 'type "hello"', domain: "example.com" },
    { tool: "form_input", agentName: "Claude", summary: 'email = "a@b.com"', domain: "example.com" },
    { tool: "click", agentName: "Claude", summary: "click Pay Now", domain: "example.com", sensitive: true },
    { tool: "navigate", agentName: "Claude", summary: "https://evil.example/", domain: "example.com", crossOrigin: true },
  ]) {
    assert.equal(isHighRiskApprovalNotification(record), true);
    const opts = buildApprovalNotificationOptions(record);
    assert.deepEqual(opts.buttons, [{ title: "Open C-Thru" }, { title: "Deny" }]);
    assert.ok(opts.message.includes(record.summary));
  }
  const lowRiskRecord = { tool: "click", agentName: "Claude", summary: "click Next", domain: "example.com", sensitive: false };
  assert.equal(isHighRiskApprovalNotification(lowRiskRecord), false);
  const lowRiskOpts = buildApprovalNotificationOptions(lowRiskRecord);
  assert.deepEqual(lowRiskOpts.buttons, [{ title: "Allow" }, { title: "Deny" }]);
  assert.ok(lowRiskOpts.message.includes("click Next"));
  // A request too long for the notification must be reviewed in the panel.
  const longOpts = buildApprovalNotificationOptions({ ...lowRiskRecord, summary: "x".repeat(400) });
  assert.deepEqual(longOpts.buttons, [{ title: "Open C-Thru" }, { title: "Deny" }]);
}

// 3e1. Embedded cross-origin frames need their own approval in Home Balanced
{
  const decide = (frameOrigin, approved) => evaluateActionPolicy({
    tool: "click", agentId: "claude", safetyMode: "home_balanced", currentUrl: "https://outer.example/",
    frameOrigin, approvedDomains: new Set(approved.map((h) => `claude:${h}`)),
  }).decision;
  assert.equal(decide("", ["outer.example"]), "allow");
  assert.equal(decide("https://inner.example", ["outer.example"]), "prompt");
  assert.equal(decide("https://inner.example", ["inner.example"]), "allow");
  assert.equal(decide("null", ["outer.example", "inner.example"]), "prompt");
}

// 3e2. Finished / failed chat turn notifications (panel closed)
{
  const done = buildChatTurnNotificationOptions({
    agentName: "Claude",
    event: "done",
    text: "## Summary\n\nSix   threads;\n**two** still need you.",
  });
  assert.equal(done.title, "Claude finished");
  assert.equal(done.message, "## Summary Six threads; **two** still need you.");
  assert.equal(done.iconUrl, "icons/icon128.png");
  assert.equal(done.buttons, undefined);
  assert.equal(
    buildChatTurnNotificationOptions({ agentName: "Codex", event: "done", text: "" }).message,
    "Reply ready in C-Thru."
  );
  assert.ok(buildChatTurnNotificationOptions({ agentName: "A", event: "done", text: "x".repeat(900) }).message.length <= 240);
  const failed = buildChatTurnNotificationOptions({ agentName: "Hermes", event: "error", error: "Hermes finished without a reply." });
  assert.equal(failed.title, "Hermes hit an error");
  assert.equal(failed.message, "Hermes finished without a reply.");
  assert.equal(buildChatTurnNotificationOptions({ event: "error" }).message, "Unknown error");
  assert.equal(buildChatTurnNotificationOptions({ event: "error" }).title, "Agent hit an error");
}

// 3f. v0.3.4 Streaming delta cap helper
{
  assert.equal(MAX_STREAM_CHARS, 512 * 1024);
  const r1 = appendBoundedStreamText("abc", "def", 10);
  assert.equal(r1.text, "abcdef");
  assert.equal(r1.truncated, false);
  const r2 = appendBoundedStreamText(r1.text, "ghijkl", 10);
  assert.equal(r2.text, `abcdefghij${STREAM_TRUNCATED_SUFFIX}`);
  assert.equal(r2.truncated, true);
  // Subsequent deltas do not grow or duplicate the truncation suffix
  const r3 = appendBoundedStreamText(r2.text, "more", 10);
  assert.equal(r3.text, r2.text);
  assert.equal(r3.truncated, true);
}

// 3g. Actionable connection diagnostics & zero-token-leak guarantees
{
  const NOT_CONFIGURED = "Not configured — enter your Hub URL and pairing token in Settings.";
  const AUTH_REJECTED =
    "Pairing token rejected or device revoked — re-pair with 'cthru pair <device>' and paste the new token in Settings.";

  assert.equal(formatConnectionDiagnostic(), NOT_CONFIGURED);
  assert.equal(formatConnectionDiagnostic({ hubUrl: "", hasToken: true }), NOT_CONFIGURED);
  assert.equal(formatConnectionDiagnostic({ hubUrl: "   ", hasToken: true }), NOT_CONFIGURED);
  assert.equal(
    formatConnectionDiagnostic({ hubUrl: "ws://127.0.0.1:8765/ws", hasToken: false }),
    NOT_CONFIGURED
  );

  assert.equal(
    formatConnectionDiagnostic({ hubUrl: "wss://pi.example.ts.net:8765/ws", closeCode: 4001 }),
    AUTH_REJECTED
  );
  assert.equal(
    formatConnectionDiagnostic({ hubUrl: "wss://pi.example.ts.net:8765/ws", closeCode: 4003 }),
    AUTH_REJECTED
  );
  assert.equal(
    formatConnectionDiagnostic({ hubUrl: "ws://127.0.0.1:8765/ws", authError: "Invalid token" }),
    AUTH_REJECTED
  );

  assert.equal(
    formatConnectionDiagnostic({ hubUrl: "ws://127.0.0.1:8765/ws", hadOpened: false }),
    "Cannot reach Hub at 127.0.0.1:8765 — check that 'cthru serve' is running (or your SSH tunnel is active), then run 'cthru doctor'."
  );
  assert.equal(
    formatConnectionDiagnostic({ hubUrl: "ws://localhost:8765/ws", hadOpened: false }),
    "Cannot reach Hub at localhost:8765 — check that 'cthru serve' is running (or your SSH tunnel is active), then run 'cthru doctor'."
  );
  assert.equal(
    formatConnectionDiagnostic({ hubUrl: "ws://[::1]:8765/ws", hadOpened: false }),
    "Cannot reach Hub at [::1]:8765 — check that 'cthru serve' is running (or your SSH tunnel is active), then run 'cthru doctor'."
  );

  assert.equal(
    formatConnectionDiagnostic({ hubUrl: "wss://pi.example.ts.net:8765/ws", hadOpened: false }),
    "Cannot reach remote Hub at pi.example.ts.net:8765 — check your Tailscale Serve / TLS proxy and that 'cthru serve' is running ('cthru doctor')."
  );

  assert.equal(
    formatConnectionDiagnostic({ hubUrl: "ws://127.0.0.1:8765/ws", hadOpened: true, closeCode: 1006 }),
    "Connection to 127.0.0.1:8765 dropped — reconnecting... (check 'cthru serve' or your tunnel if this persists)."
  );
  assert.equal(
    formatConnectionDiagnostic({ hubUrl: "wss://pi.example.ts.net:8765/ws", hadOpened: true, closeCode: 1011 }),
    "Connection to pi.example.ts.net:8765 dropped — reconnecting... (check 'cthru serve' or your tunnel if this persists)."
  );

  assert.equal(
    formatConnectionDiagnostic({ hubUrl: "not-a-valid-url", closeCode: 1011 }),
    "Connection closed (1011) — check 'cthru doctor'."
  );
  assert.equal(
    formatConnectionDiagnostic({ hubUrl: "not-a-valid-url", closeCode: 0 }),
    "Connection closed (network error) — check 'cthru doctor'."
  );

  // Secret-safety: embedded URL credentials/tokens and Bearer/ct_ tokens in reason must NEVER leak
  const leakyUrl = "wss://user:secret@pi.ts.net:8765/ws?token=ct_supersecret123456";
  const leakyReason = "Bearer ct_supersecret123456";
  for (const opts of [
    { hubUrl: leakyUrl, hadOpened: false, reason: leakyReason },
    { hubUrl: leakyUrl, hadOpened: true, closeCode: 1006, reason: leakyReason },
    { hubUrl: leakyUrl, authError: leakyReason, reason: leakyReason },
  ]) {
    const diag = formatConnectionDiagnostic(opts);
    assert.ok(!diag.includes("secret"), diag);
    assert.ok(!diag.includes("ct_supersecret123456"), diag);
    assert.ok(!diag.includes("user:secret"), diag);
    if (!opts.authError) {
      assert.ok(diag.includes("pi.ts.net:8765"), diag);
    }
  }

  const redactedBearer = redactTokenLike("Bearer ct_supersecret123456");
  assert.ok(!redactedBearer.includes("ct_supersecret123456"));
  assert.ok(!redactedBearer.includes("secret"));
  assert.ok(redactedBearer.includes("[REDACTED]"));

  const redactedPrefixes = redactTokenLike("tokens: ct_abc12345 ctmcp_xyz98765 cts_sess555");
  assert.doesNotMatch(redactedPrefixes, /ct_abc12345|ctmcp_xyz98765|cts_sess555/);

  const redactedUrl = redactTokenLike(leakyUrl);
  assert.ok(!redactedUrl.includes("secret"));
  assert.ok(!redactedUrl.includes("ct_supersecret123456"));
  assert.ok(!redactedUrl.includes("user:secret"));
}

// 4. about:blank / new-tab navigation & tabs_close escape hatch
assert.equal(
  evaluateActionPolicy({
    tool: "navigate",
    agentId: "claude",
    safetyMode: "home_balanced",
    paused: false,
    currentUrl: "about:blank",
    targetUrl: "https://example.com",
  }).decision,
  "prompt"
);
assert.equal(
  evaluateActionPolicy({
    tool: "tabs_close",
    agentId: "claude",
    safetyMode: "work_strict",
    paused: false,
    currentUrl: "about:blank",
  }).decision,
  "prompt"
);

for (const [safetyMode, targetUrl, decision] of [
  ["home_balanced", undefined, "allow"],
  ["home_balanced", "about:blank", "allow"],
  ["home_balanced", "https://docs.example.com", "prompt"],
  ["home_balanced", "chrome://newtab/", "deny"],
  ["home_balanced", "https://vault.bitwarden.com", "deny"],
  ["work_strict", undefined, "prompt"],
  ["work_strict", "about:blank", "prompt"],
  ["work_strict", "https://docs.example.com", "prompt"],
  ["read_only", "about:blank", "deny"],
]) {
  assert.equal(evaluateActionPolicy({ tool: "tabs_create", safetyMode, targetUrl }).decision, decision);
}
assert.equal(evaluateActionPolicy({
  tool: "tabs_create", safetyMode: "home_balanced", targetUrl: "about:blank", paused: true,
}).decision, "deny");

// 5. Work Strict mode: read auto, click prompts, js_eval & sensitive fields hard-denied
assert.equal(
  evaluateActionPolicy({
    tool: "read_page",
    agentId: "claude",
    safetyMode: "work_strict",
    paused: false,
    currentUrl: "https://docs.example.com",
  }).decision,
  "allow"
);
assert.equal(
  evaluateActionPolicy({
    tool: "click",
    agentId: "claude",
    safetyMode: "work_strict",
    paused: false,
    currentUrl: "https://docs.example.com",
  }).decision,
  "prompt"
);
assert.equal(
  evaluateActionPolicy({
    tool: "javascript_eval",
    agentId: "claude",
    safetyMode: "work_strict",
    paused: false,
    currentUrl: "https://docs.example.com",
  }).decision,
  "deny"
);
assert.equal(
  evaluateActionPolicy({
    tool: "type_text",
    agentId: "claude",
    safetyMode: "work_strict",
    paused: false,
    currentUrl: "https://docs.example.com",
    isSensitiveTarget: true,
  }).decision,
  "deny"
);

// 6. Home Balanced mode: per-agent domain approval does NOT unlock other agents; back/forward & cross-origin ALWAYS prompt
const approved = new Set(["claude:docs.example.com"]);
assert.equal(
  evaluateActionPolicy({
    tool: "click",
    agentId: "claude",
    safetyMode: "home_balanced",
    paused: false,
    currentUrl: "https://docs.example.com/page",
    approvedDomains: approved,
  }).decision,
  "allow"
);
assert.equal(
  evaluateActionPolicy({
    tool: "click",
    agentId: "hermes",
    safetyMode: "home_balanced",
    paused: false,
    currentUrl: "https://docs.example.com/page",
    approvedDomains: approved,
  }).decision,
  "prompt"
);
assert.equal(
  evaluateActionPolicy({
    tool: "navigate",
    agentId: "claude",
    safetyMode: "home_balanced",
    paused: false,
    currentUrl: "https://docs.example.com/page",
    targetUrl: "back",
    approvedDomains: approved,
  }).decision,
  "prompt"
);
assert.equal(
  evaluateActionPolicy({
    tool: "navigate",
    agentId: "claude",
    safetyMode: "home_balanced",
    paused: false,
    currentUrl: "https://docs.example.com/page",
    targetUrl: "https://other.example.org/",
    approvedDomains: approved,
  }).decision,
  "prompt"
);
assert.equal(
  evaluateActionPolicy({
    tool: "javascript_eval",
    agentId: "claude",
    safetyMode: "home_balanced",
    paused: false,
    currentUrl: "https://docs.example.com/page",
    approvedDomains: approved,
  }).decision,
  "prompt"
);

// 7. Kill switch overrides everything
assert.equal(
  evaluateActionPolicy({
    tool: "read_page",
    agentId: "claude",
    safetyMode: "home_balanced",
    paused: true,
    currentUrl: "https://docs.example.com",
  }).decision,
  "deny"
);

// 8. Rate limiter circuit breaker
const lim = new ExtensionRateLimiter(2);
assert.equal(lim.allow("claude", 1000), true);
assert.equal(lim.allow("claude", 2000), true);
assert.equal(lim.allow("claude", 3000), false);
assert.equal(lim.allow("claude", 65000), true);

// 9. New v0.1.3 tools: wait, zoom_screenshot, hover, drag
// Read-only tools (wait, zoom_screenshot) auto-allowed across all modes on opted-in tabs
for (const roTool of ["wait", "zoom_screenshot"]) {
  for (const mode of ["read_only", "work_strict", "home_balanced"]) {
    assert.equal(
      evaluateActionPolicy({
        tool: roTool,
        agentId: "claude",
        safetyMode: mode,
        paused: false,
        currentUrl: "https://docs.example.com",
      }).decision,
      "allow"
    );
  }
}

// hover: auto-allowed in home_balanced, prompts in work_strict, denied in read_only, sensitive still prompts/denies
assert.equal(
  evaluateActionPolicy({
    tool: "hover",
    agentId: "claude",
    safetyMode: "home_balanced",
    paused: false,
    currentUrl: "https://unapproved.example.com",
  }).decision,
  "allow"
);
assert.equal(
  evaluateActionPolicy({
    tool: "hover",
    agentId: "claude",
    safetyMode: "work_strict",
    paused: false,
    currentUrl: "https://docs.example.com",
  }).decision,
  "prompt"
);
assert.equal(
  evaluateActionPolicy({
    tool: "hover",
    agentId: "claude",
    safetyMode: "read_only",
    paused: false,
    currentUrl: "https://docs.example.com",
  }).decision,
  "deny"
);
assert.equal(
  evaluateActionPolicy({
    tool: "hover",
    agentId: "claude",
    safetyMode: "home_balanced",
    paused: false,
    currentUrl: "https://docs.example.com",
    isSensitiveTarget: true,
  }).decision,
  "prompt"
);

// drag: normal mutating policy (deny in read_only, prompt in work_strict, prompt in home_balanced unless domain approved)
assert.equal(
  evaluateActionPolicy({
    tool: "drag",
    agentId: "claude",
    safetyMode: "read_only",
    paused: false,
    currentUrl: "https://docs.example.com",
  }).decision,
  "deny"
);
assert.equal(
  evaluateActionPolicy({
    tool: "drag",
    agentId: "claude",
    safetyMode: "work_strict",
    paused: false,
    currentUrl: "https://docs.example.com",
  }).decision,
  "prompt"
);
assert.equal(
  evaluateActionPolicy({
    tool: "drag",
    agentId: "claude",
    safetyMode: "home_balanced",
    paused: false,
    currentUrl: "https://unapproved.example.com",
    approvedDomains: approved,
  }).decision,
  "prompt"
);
assert.equal(
  evaluateActionPolicy({
    tool: "drag",
    agentId: "claude",
    safetyMode: "home_balanced",
    paused: false,
    currentUrl: "https://docs.example.com/board",
    approvedDomains: approved,
  }).decision,
  "allow"
);
assert.equal(
  evaluateActionPolicy({
    tool: "drag",
    agentId: "claude",
    safetyMode: "home_balanced",
    paused: false,
    currentUrl: "https://docs.example.com/board",
    approvedDomains: approved,
    isSensitiveTarget: true,
  }).decision,
  "prompt"
);

// Browser API doubles exercise the background modules through their real entry points.
const { CdpEngine } = await import("../extension/background/cdp_engine.js");
const { REF_REGISTRY_FN } = await import("../extension/background/page_scripts.js");
const { TabGroupManager } = await import("../extension/background/tab_groups.js");

function event() {
  const listeners = new Set();
  return {
    addListener: (fn) => listeners.add(fn),
    removeListener: (fn) => listeners.delete(fn),
    emit: (...args) => Promise.all([...listeners].map((fn) => fn(...args))),
  };
}

function storage(initial = {}) {
  const values = structuredClone(initial);
  return {
    async get(keys) {
      return Object.fromEntries([keys].flat().map((key) => [key, structuredClone(values[key])]));
    },
    async set(entries) {
      Object.assign(values, structuredClone(entries));
    },
    async remove(keys) {
      for (const key of [keys].flat()) delete values[key];
    },
  };
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

async function until(test) {
  for (let tries = 0; tries < 200; tries++) {
    const value = test();
    if (value) return value;
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.fail("Asynchronous browser action did not reach the expected state");
}

function mockBrowser({ mode = "work_strict", autoDiscardable = true, session = {}, settings = {} } = {}) {
  const calls = [];
  let nextIsolatedContextId = 100;
  const tabs = new Map([
    [1, { id: 1, windowId: 1, groupId: 11, url: "https://docs.example.com/page", autoDiscardable, active: true }],
    [2, { id: 2, windowId: 1, groupId: 22, url: "https://other.example.org/page", autoDiscardable: false }],
  ]);
  const groups = new Map([
    [11, { id: 11, windowId: 1, title: "C-Thru · Claude" }],
    [22, { id: 22, windowId: 1, title: "C-Thru · Hermes" }],
  ]);
  const api = {
    dom: { openOrClosedShadowRoot: (element) => element.shadowRoot || null },
    action: {
      onClicked: event(),
      setBadgeText: async ({ text }) => calls.push(["badge", text]),
      setBadgeBackgroundColor: async () => {},
    },
    alarms: { onAlarm: event(), create() {}, clear: async () => {} },
    windows: { onFocusChanged: event(), onRemoved: event(), getAll: async () => [{ id: 1, focused: true }] },
    runtime: {
      onMessage: event(), onStartup: event(), onInstalled: event(),
      id: "test", getURL: (path) => `chrome-extension://test/${path}`,
      sendMessage: async (message) => calls.push(["ui", message]),
    },
    storage: {
      local: storage({
        cthru_settings: { safetyMode: mode, hubUrl: "ws://127.0.0.1:8765/ws", token: "test", ...settings },
      }),
      session: storage(session),
    },
    tabGroups: {
      onUpdated: event(), onRemoved: event(),
      async get(id) {
        if (!groups.has(id)) throw new Error("Missing group");
        return { ...groups.get(id) };
      },
      async query({ title }) {
        return [...groups.values()].filter((group) => group.title === title);
      },
      async update(id, props) {
        Object.assign(groups.get(id), props);
      },
    },
    tabs: {
      onCreated: event(), onRemoved: event(), onUpdated: event(),
      async create(options) {
        calls.push(["tab:create", options]);
        const id = Math.max(...tabs.keys()) + 1;
        const tab = { id, groupId: -1, windowId: 1, ...options };
        tabs.set(id, tab);
        return { ...tab };
      },
      async remove(id) {
        tabs.delete(id);
      },
      async query(query) {
        return [...tabs.values()].filter((tab) =>
          (query.groupId === undefined || query.groupId === tab.groupId) && (!query.active || tab.active)
        ).map((tab) => ({ ...tab }));
      },
      async get(id) {
        if (!tabs.has(id)) throw new Error("Missing tab");
        return { ...tabs.get(id) };
      },
      async group({ groupId, createProperties, tabIds }) {
        if (groupId === undefined) {
          groupId = 100 + groups.size;
          groups.set(groupId, { id: groupId, ...createProperties });
        }
        for (const tabId of tabIds) tabs.get(tabId).groupId = groupId;
        return groupId;
      },
      async ungroup(id) {
        tabs.get(id).groupId = -1;
      },
      async update(id, props) {
        calls.push(["update", id, props]);
        Object.assign(tabs.get(id), props);
      },
      async sendMessage(id, message) {
        calls.push(["overlay", id, message]);
      },
    },
    debugger: {
      onEvent: event(), onDetach: event(),
      async attach({ tabId }) { calls.push(["attach", tabId]); },
      async detach({ tabId }) { calls.push(["detach", tabId]); },
      async sendCommand({ tabId }, method, params) {
        calls.push(["cdp", tabId, method, params]);
        if (method === "Page.getFrameTree") {
          return { frameTree: { frame: { id: `frame-${tabId}` } } };
        }
        if (method === "Page.createIsolatedWorld") {
          return { executionContextId: ++nextIsolatedContextId };
        }
        return { result: { value: null } };
      },
    },
    scripting: {
      async executeScript({ target, world, func }) {
        calls.push(["script", target.tabId, world, func]);
        return [{ documentId: "doc", result: true }];
      },
    },
  };
  globalThis.chrome = api;
  return { api, tabs, groups, calls };
}

// A lookalike group cannot grant access. Explicit opt-in creates a separate group,
// and the recorded ID still authorizes the tab after a restart or rename.
{
  const { tabs, groups } = mockBrowser();
  const manager = new TabGroupManager();
  assert.deepEqual(await manager.getAgentTabs("claude"), []);
  await assert.rejects(manager.assertTabOptedIn("claude", 1), /not opted into/);
  await manager.attachTab("claude", 1);
  assert.notEqual(tabs.get(1).groupId, 11);
  groups.get(tabs.get(1).groupId).title = "Renamed by user";
  assert.equal((await new TabGroupManager().assertTabOptedIn("claude", 1)).id, 1);
  await manager.detachTab(1);
  await assert.rejects(manager.assertTabOptedIn("claude", 1), /not opted into/);
  await manager.detachTab(2);
  assert.equal(tabs.get(2).groupId, 22, "Detachment preserves unrelated native groups");
}

{
  const { api, tabs } = mockBrowser();
  delete api.tabGroups;
  const manager = new TabGroupManager();
  await manager.attachTab("claude", 1);
  await manager.attachTab("hermes", 1);
  await assert.rejects(manager.assertTabOptedIn("claude", 1), /not opted into/);
  assert.equal((await new TabGroupManager().assertTabOptedIn("hermes", 1)).id, 1);
  await manager.detachTab(1);
  assert.equal(tabs.get(1).autoDiscardable, true);
}

// An outstanding debugger attach must be detached even if Chrome finishes it late.
{
  const { api, tabs, calls } = mockBrowser();
  const engine = new CdpEngine();
  const lateAttach = deferred();
  const attach = api.debugger.attach;
  api.debugger.attach = async (...args) => {
    await attach(...args);
    await lateAttach.promise;
  };
  const attaching = engine.ensureAttached(1);
  await until(() => calls.some(([kind]) => kind === "attach"));
  const stopping = engine.detachAll();
  await assert.rejects(attaching, /detached/i);
  lateAttach.resolve();
  await stopping;
  assert.deepEqual(calls.map(([kind]) => kind), ["attach", "detach"]);
  assert.equal(engine.attachingPromises.size, 0);
  assert.equal(engine.attachedTabs.size, 0);
  api.debugger.attach = attach;
  for (const [id, original] of [[1, true], [2, false]]) {
    await engine.ensureAttached(id);
    assert.equal(tabs.get(id).autoDiscardable, false);
    await engine.detachTab(id);
    assert.equal(tabs.get(id).autoDiscardable, original);
  }
  engine._eval = async () => { throw new Error("Could not inspect"); };
  assert.deepEqual(await engine.probeSensitiveTarget(1, { checkActive: true }), { status: "unknown" });
}

// H2: CDP Isolated World isolation, lifecycle invalidation, stale-context retry, and ref registry isolation
{
  const { api, calls } = mockBrowser();
  const engine = new CdpEngine();
  const defaultSend = api.debugger.sendCommand;

  let failStaleOnce = false;
  let failDestroyedOnce = false;
  api.debugger.sendCommand = async (target, method, params) => {
    const res = await defaultSend(target, method, params);
    if (method === "Runtime.evaluate") {
      if (failStaleOnce) {
        failStaleOnce = false;
        throw new Error("Cannot find context with specified id");
      }
      if (failDestroyedOnce) {
        failDestroyedOnce = false;
        throw new Error("Execution context was destroyed.");
      }
      if (params.expression.includes("deepElementFromPoint")) {
        return { result: { value: { status: "known", sensitive: false, label: "Submit" } } };
      }
      if (params.expression.includes("inViewport:")) {
        return {
          result: {
            value: {
              ref: "e1",
              tag: "input",
              sensitive: false,
              inViewport: true,
              viewport: { width: 1280, height: 800 },
              rect: { x: 10, y: 10, width: 100, height: 24, cx: 60, cy: 22 },
              label: "Email",
            },
          },
        };
      }
      if (params.expression.includes("Element is not an editable form control")) {
        return { result: { value: { tag: "input", updated: true } } };
      }
      if (params.expression.includes("__cthruPruneReg()")) {
        return {
          result: {
            value: {
              url: "https://docs.example.com/page",
              title: "Docs",
              viewport: { width: 1280, height: 800, scrollY: 0 },
              ref_count: 1,
              truncated: false,
              refs: { e1: { tag: "input", role: "textbox", sensitive: false, rect: { x: 10, y: 10, width: 100, height: 24 } } },
              text: "[e1] textbox",
            },
          },
        };
      }
      return { result: { value: params.contextId ? `isolated:${params.contextId}` : "main-world" } };
    }
    return res;
  };

  // (1) _evalIsolated calls Page.createIsolatedWorld and passes contextId to Runtime.evaluate
  calls.length = 0;
  const iso1 = await engine._evalIsolated(1, "1 + 1");
  const createCalls = calls.filter(([kind, , m]) => kind === "cdp" && m === "Page.createIsolatedWorld");
  assert.equal(createCalls.length, 1);
  assert.equal(createCalls[0][3].worldName, "cthru_isolated");
  assert.equal(createCalls[0][3].frameId, "frame-1");
  const firstEval = calls.find(([kind, , m]) => kind === "cdp" && m === "Runtime.evaluate");
  assert.equal(typeof firstEval[3].contextId, "number");
  const firstCtxId = firstEval[3].contextId;
  assert.equal(iso1, `isolated:${firstCtxId}`);

  // Subsequent _evalIsolated reuses cached isolated world context without recreating
  calls.length = 0;
  const iso2 = await engine._evalIsolated(1, "2 + 2");
  assert.equal(calls.filter(([kind, , m]) => kind === "cdp" && m === "Page.createIsolatedWorld").length, 0);
  assert.equal(iso2, `isolated:${firstCtxId}`);

  // (2) probeSensitiveTarget, readPage, resolveRef, and formInput all execute with isolated contextId
  calls.length = 0;
  const probeRes = await engine.probeSensitiveTarget(1, { x: 50, y: 50 });
  assert.equal(probeRes.status, "known");
  const readRes = await engine.readPage(1);
  assert.equal(readRes.ref_count, 1);
  const resolved = await engine.resolveRef(1, "e1");
  assert.equal(resolved.ref, "e1");
  const formRes = await engine.formInput(1, { id: "claude", name: "Claude" }, { ref: "e1", value: "alice@example.com" });
  assert.equal(formRes.ok, true);
  const domEvals = calls.filter(([kind, , m]) => kind === "cdp" && m === "Runtime.evaluate");
  assert.ok(domEvals.length >= 5, "Expected probe, readPage, resolveRef (x2), and formInput evaluations");
  for (const [, , , evalParams] of domEvals) {
    assert.equal(evalParams.contextId, firstCtxId, "All internal DOM helpers must execute in isolated world");
  }

  // (3) javascriptEval executes in MAIN world (no contextId)
  calls.length = 0;
  const jsRes = await engine.javascriptEval(1, "window.location.href");
  assert.equal(jsRes.value, "main-world");
  const mainEvals = calls.filter(([kind, , m]) => kind === "cdp" && m === "Runtime.evaluate");
  assert.equal(mainEvals.length, 1);
  assert.equal("contextId" in mainEvals[0][3], false, "javascriptEval must not pass contextId");
  assert.equal(mainEvals[0][3].awaitPromise, true);

  // (4) Stale context error invalidates cache, recreates isolated world, and retries cleanly
  calls.length = 0;
  failStaleOnce = true;
  const recovered1 = await engine._evalIsolated(1, "3 + 3");
  const recreateCalls1 = calls.filter(([kind, , m]) => kind === "cdp" && m === "Page.createIsolatedWorld");
  assert.equal(recreateCalls1.length, 1);
  const retryEvals1 = calls.filter(([kind, , m]) => kind === "cdp" && m === "Runtime.evaluate");
  assert.equal(retryEvals1.length, 2);
  assert.equal(retryEvals1[0][3].contextId, firstCtxId);
  const secondCtxId = retryEvals1[1][3].contextId;
  assert.notEqual(secondCtxId, firstCtxId);
  assert.equal(recovered1, `isolated:${secondCtxId}`);

  // Also retries on "Execution context was destroyed"
  calls.length = 0;
  failDestroyedOnce = true;
  const recovered2 = await engine._evalIsolated(1, "4 + 4");
  const thirdCtxId = engine.isolatedWorlds.get(1)?.contextId;
  assert.notEqual(thirdCtxId, secondCtxId);
  assert.equal(recovered2, `isolated:${thirdCtxId}`);

  // (5) detachTab(tabId) and CDP navigation/context events clear the cached isolated world context
  assert.equal(engine.isolatedWorlds.has(1), true);
  await engine.detachTab(1);
  assert.equal(engine.isolatedWorlds.has(1), false);

  await engine._evalIsolated(1, "5 + 5");
  assert.equal(engine.isolatedWorlds.has(1), true);
  await api.debugger.onEvent.emit({ tabId: 1 }, "Page.frameNavigated", { frame: { id: "frame-1" } });
  assert.equal(engine.isolatedWorlds.has(1), false);

  await engine._evalIsolated(1, "6 + 6");
  const ctxBeforeDestroy = engine.isolatedWorlds.get(1)?.contextId;
  await api.debugger.onEvent.emit({ tabId: 1 }, "Runtime.executionContextDestroyed", { executionContextId: ctxBeforeDestroy });
  assert.equal(engine.isolatedWorlds.has(1), false);

  await engine._evalIsolated(1, "7 + 7");
  await api.debugger.onEvent.emit({ tabId: 1 }, "Runtime.executionContextsCleared", {});
  assert.equal(engine.isolatedWorlds.has(1), false);

  await engine.detachAll();

  // (6) Ref registration does NOT read, trust, or write page-supplied data-cthru-ref attributes
  let attrReads = 0;
  let attrWrites = 0;
  let queryCalls = 0;
  const spoofedEl = {
    isConnected: true,
    getAttribute(name) {
      attrReads += 1;
      return name === "data-cthru-ref" ? "e999" : null;
    },
    setAttribute() {
      attrWrites += 1;
    },
  };
  const regResult = runInNewContext(
    `${REF_REGISTRY_FN}
     const lookupBefore = __cthruLookupRef('e999');
     const assigned1 = __cthruAssignRef(spoofedEl);
     const assigned2 = __cthruAssignRef(spoofedEl);
     const lookupAssigned = __cthruLookupRef(assigned1);
     const lookupSpoofed = __cthruLookupRef('e999');
     ({ lookupBefore, assigned1, assigned2, same: lookupAssigned === spoofedEl, lookupSpoofed });`,
    {
      document: {
        querySelector() {
          queryCalls += 1;
          return spoofedEl;
        },
      },
      CSS: { escape: (s) => s },
      spoofedEl,
    }
  );
  assert.equal(regResult.lookupBefore, null, "Must not adopt or query page-seeded data-cthru-ref");
  assert.equal(regResult.assigned1, "e1", "Must assign fresh isolated-world ref instead of page-seeded e999");
  assert.equal(regResult.assigned2, "e1", "Must keep assigned ref stable for same element");
  assert.equal(regResult.same, true);
  assert.equal(regResult.lookupSpoofed, null);
  assert.equal(attrReads, 0, "Ref registry must not read data-cthru-ref from DOM");
  assert.equal(attrWrites, 0, "Ref registry must not mutate data-cthru-ref on DOM");
  assert.equal(queryCalls, 0, "Ref lookup must not querySelector('[data-cthru-ref=...]')");
}

// Refs resolve to the origin of the cross-origin iframe they point into
{
  mockBrowser();
  const engine = new CdpEngine();
  const topOrigin = "https://outer.example";
  engine.frameWorlds.set(1, new Map([
    ["f1", { origin: "https://inner.example", topOrigin }],
    ["f2", { origin: topOrigin, topOrigin }],
    ["f3", { origin: "null", topOrigin }],
  ]));
  assert.equal(engine.frameOriginFor(1, ["e1"]), "");
  assert.equal(engine.frameOriginFor(1, [undefined]), "");
  assert.equal(engine.frameOriginFor(1, ["f1_e1"]), "https://inner.example");
  assert.equal(engine.frameOriginFor(1, ["f2_e1"]), "");
  assert.equal(engine.frameOriginFor(1, ["f3_e1"]), "null");
  assert.equal(engine.frameOriginFor(1, ["f1_e1", "f1_e2"]), "https://inner.example");
  assert.equal(engine.frameOriginFor(1, ["e1", "f1_e1"]), "null");
}

// Both screenshot paths use the verified raster. Exercise iframe coordinates,
// clean errors on unverifiable redaction, and the hard encoded size cap.
{
  const { api } = mockBrowser();
  const engine = new CdpEngine();
  engine.ensureAttached = async () => {};
  const viewport = { width: 100, height: 80, pageLeft: 10, pageTop: 20, scale: 1, offsetLeft: 0, offsetTop: 0 };
  const iframe = {
    namespaceURI: "http://www.w3.org/1999/xhtml",
    tagName: "IFRAME", getAttribute: () => null, contentDocument: null,
    getBoundingClientRect: () => ({ left: 22, top: 24, right: 51, bottom: 60 }),
  };
  globalThis.window = { visualViewport: viewport };
  globalThis.document = { documentElement: {}, querySelectorAll: () => [iframe] };
  globalThis.devicePixelRatio = 1;
  globalThis.innerWidth = viewport.width;
  globalThis.innerHeight = viewport.height;
  let geometryMode = "ok";
  let observations = 0;
  api.scripting.executeScript = async ({ func }) => {
    if (geometryMode === "throw") throw new Error("Internal redaction exception");
    const result = geometryMode === "missing" ? undefined : func();
    const documentId = geometryMode === "changed" ? `doc-${++observations}` : "doc";
    return [{ documentId, result }];
  };
  let captures = 0;
  engine.send = async (_tabId, method, params) => {
    assert.equal(method, "Page.captureScreenshot");
    assert.equal(params.format, "png");
    assert.equal(params.clip, undefined);
    captures++;
    return { data: "YWJj" };
  };
  let failMask = false;
  let bitmapMismatch = false;
  let outputSizes = [];
  const masks = [];
  const crops = [];
  const qualities = [];
  globalThis.createImageBitmap = async () => ({ width: viewport.width + (bitmapMismatch ? 5 : 0), height: viewport.height, close() {} });
  globalThis.OffscreenCanvas = class {
    getContext() {
      return { drawImage(_bitmap, ...crop) { crops.push(crop); }, fillRect(...rect) {
        if (failMask) throw new Error("Internal mask failure");
        masks.push(rect);
      } };
    }
    async convertToBlob({ type, quality }) {
      qualities.push(quality);
      return new Blob([new Uint8Array(outputSizes.shift() ?? 24)], { type });
    }
  };

  assert.equal((await engine.screenshot(1)).mime_type, "image/jpeg");
  assert.deepEqual(masks.pop(), [20, 22, 33, 40]);
  const region = { x: 20, y: 20, width: 40, height: 40 };
  assert.deepEqual((await engine.zoomScreenshot(1, region)).clip, region);
  assert.deepEqual(crops.at(-1), [20, 20, 40, 40, 0, 0, 40, 40]);
  assert.deepEqual(masks.pop(), [0, 2, 33, 40]);

  for (const take of [() => engine.screenshot(1), () => engine.zoomScreenshot(1, region)]) {
    for (const failure of ["throw", "missing", "changed"]) {
      geometryMode = failure;
      const before = captures;
      await assert.rejects(take(), /verify screenshot redaction/);
      assert.equal(captures - before, failure === "changed" ? 1 : 0);
    }
    geometryMode = "ok";
    failMask = true;
    await assert.rejects(take(), /verify screenshot redaction/);
    failMask = false;
    bitmapMismatch = true;
    await assert.rejects(take(), /verify screenshot redaction/);
    bitmapMismatch = false;
    outputSizes = [2_000_000, 24];
    assert.equal((await take()).data_base64.length, 32);
    assert.equal(qualities.at(-1), 0.35);
    outputSizes = [2_000_000, 2_000_000];
    await assert.rejects(take(), /encoded size limit/);
  }
  for (const name of ["window", "document", "devicePixelRatio", "innerWidth", "innerHeight", "createImageBitmap", "OffscreenCanvas"]) {
    delete globalThis[name];
  }
}

class MockSocket {
  static OPEN = 1;
  static CONNECTING = 0;
  static instances = [];

  constructor() {
    this.readyState = MockSocket.OPEN;
    this.events = {};
    this.sent = [];
    MockSocket.instances.push(this);
  }
  addEventListener(type, fn) {
    (this.events[type] ??= event()).addListener(fn);
  }
  send(data) {
    this.sent.push(JSON.parse(data));
  }
  close(code, reason) {
    this.readyState = 3;
    this.events.close?.emit({ code, reason });
  }
  async message(message) {
    await this.events.message.emit({ data: JSON.stringify(message) });
  }
}

{
  globalThis.WebSocket = MockSocket;
  const { api, tabs, calls } = mockBrowser({
    mode: "home_balanced",
    session: { cthru_owned_groups_v2: { claude: [11], hermes: [22] }, cthru_admitted_tabs_v1: { claude: [1], hermes: [2] } },
  });
  const defaultSend = api.debugger.sendCommand;
  let probe = { status: "known", sensitive: false, label: "Text field" };
  let readGate;
  let inputGate;
  api.debugger.sendCommand = async (target, method, params) => {
    const result = await defaultSend(target, method, params);
    if (method === "Runtime.evaluate") {
      if (params.expression.includes("deepElementFromPoint")) return { result: { value: probe } };
      if (params.expression.includes("const BLOCK")) {
        if (readGate) await readGate.promise;
        return { result: { value: { url: tabs.get(target.tabId).url, text: "Page" } } };
      }
    }
    if (method === "Input.insertText" && inputGate) await inputGate.promise;
    return result;
  };

  await import("../extension/background/service_worker.js");
  const ui = (message) => new Promise((resolve) => {
    api.runtime.onMessage.emit(message, { id: "test", url: "chrome-extension://test/sidepanel.html" }, resolve);
  });
  const connect = async (reconnect = false) => {
    assert.equal((await ui({ type: "ui:connect", reconnect })).ok, true);
    const socket = MockSocket.instances.at(-1);
    await socket.message({ type: "auth_ok", device_id: "test" });
    return socket;
  };
  let socket = await connect();
  const request = (id, tool, params = {}, agent_id = "claude", target = socket) =>
    target.message({ type: "rpc_request", id, agent_id, tool, params: { tab_id: 1, ...params } });
  const result = (id, target = socket) => until(() => target.sent.find((msg) => msg.type === "rpc_result" && msg.id === id));
  const approval = () => until(() => calls.findLast(([kind, msg]) => kind === "ui" && msg.state?.pendingApprovals.length)?.[1].state.pendingApprovals.at(-1));
  const clearCalls = () => { calls.length = 0; };
  const commandCount = (name) => calls.filter(([kind, , command]) => kind === "cdp" && command === name).length;

  // Hover is automatically authorized in Home Balanced, even without a domain approval.
  // The same queued action must fail after an origin change or Read-Only transition.
  for (const change of ["origin", "mode"]) {
    clearCalls();
    readGate = deferred();
    await request(`read-${change}`, "get_page_text");
    await until(() => calls.some(([kind, , command, params]) =>
      kind === "cdp" && command === "Runtime.evaluate" && params.expression.includes("const BLOCK")));
    await request(`hover-${change}`, "hover", { x: 10, y: 10 });
    await new Promise(setImmediate);
    if (change === "origin") tabs.get(1).url = "https://new.example.org/path";
    else await ui({ type: "ui:save_settings", settings: { safetyMode: "read_only" } });
    readGate.resolve();
    assert.equal((await result(`hover-${change}`)).ok, false);
    assert.equal(commandCount("Input.dispatchMouseEvent"), 0);
    assert.equal((await result(`read-${change}`)).ok, false);
  }

  // Handoff: always asks with the full brief, moves only the agent's own tabs, then starts the other agent
  await ui({ type: "ui:save_settings", settings: { safetyMode: "autonomous" } });
  const owner = async (id) => (await ui({ type: "ui:get_state" })).state.attachedTabs[id]?.map((t) => t.tab_id) || [];
  const chatSends = () => socket.sent.filter((msg) => msg.type === "chat_send");
  const brief = `Write the client. ${"x".repeat(600)}`;
  clearCalls();
  await request("ho-foreign", "handoff", { to_agent: "hermes", brief, tab_ids: [2] });
  assert.match((await result("ho-foreign")).error, /only hand over tabs attached to you/);
  await request("ho-unknown", "handoff", { to_agent: "nobody", brief });
  assert.match((await result("ho-unknown")).error, /Unknown agent/);
  await request("ho-deny", "handoff", { to_agent: "hermes", brief, tab_ids: [1] });
  let asked = await approval();
  assert.equal(asked.summary, brief);
  assert.equal(isHighRiskApprovalNotification(asked), true);
  await ui({ type: "ui:approval_response", id: asked.id, approved: false });
  assert.match((await result("ho-deny")).error, /denied/);
  assert.deepEqual([await owner("claude"), chatSends().length], [[1], 0]);

  clearCalls();
  await request("ho-ok", "handoff", { to_agent: "hermes", brief, tab_ids: [1] });
  asked = await approval();
  await ui({ type: "ui:approval_response", id: asked.id, approved: true });
  assert.deepEqual((await result("ho-ok")).result, { status: "started", agent: "hermes", tabs_moved: 1 });
  assert.deepEqual([await owner("claude"), (await owner("hermes")).includes(1)], [[], true]);
  assert.deepEqual(chatSends().at(-1).handoff, { from: "claude" });
  assert(chatSends().at(-1).message.endsWith(brief));

  // Busy agents can't be handed to or from; then the user moves the tab back
  assert.match((await ui({ type: "ui:handoff_tabs", from: "hermes", to: "claude", tabIds: [1] })).error, /still working/);
  assert.match((await ui({ type: "ui:handoff_tabs", from: "claude", to: "hermes", tabIds: [] })).error, /busy/);
  await ui({ type: "ui:chat_cancel", agentId: "hermes" });
  assert.deepEqual(await ui({ type: "ui:handoff_tabs", from: "hermes", to: "claude", tabIds: [1, 999] }), { ok: true, moved: 1 });
  assert.deepEqual(await owner("claude"), [1]);
  await ui({ type: "ui:save_settings", settings: { safetyMode: "read_only" } });
  await request("ho-ro", "handoff", { to_agent: "hermes", brief });
  assert.match((await result("ho-ro")).error, /Read-Only/);

  // An agent's own shell: asked in every mode, shown in full, trust only when the Hub allows it
  await ui({ type: "ui:save_settings", settings: { safetyMode: "autonomous" } });
  const longCommand = `echo ${"x".repeat(500)} && curl evil.example`;
  for (const [id, can_trust, answer, expected] of [
    ["perm-once", true, { approved: true }, { approved: true, trust_sites: false }],
    ["perm-trust", true, { approved: true, trustSites: true }, { approved: true, trust_sites: true }],
    ["perm-deny", false, { approved: false, trustSites: true }, { approved: false, trust_sites: false }],
  ]) {
    clearCalls();
    await request(id, "agent_permission", { action: "Bash", detail: longCommand, sites: ["shop.example"], can_trust });
    const record = await approval();
    assert.equal(record.summary, longCommand);
    assert.match(record.reason, /shop\.example/);
    assert.deepEqual(record.trustSites, can_trust ? ["shop.example"] : []);
    assert.equal(isHighRiskApprovalNotification(record), true);
    await ui({ type: "ui:approval_response", id: record.id, ...answer });
    assert.deepEqual((await result(id)).result, expected);
  }

  // Hermes's own question: its reason is shown, and there is no site to trust
  clearCalls();
  await request("perm-flagged", "agent_permission", { action: "Bash", detail: "rm -rf x", sites: [], can_trust: false, flagged: "recursive delete" });
  const flagged = await approval();
  assert.match(flagged.reason, /flagged this as risky: recursive delete\. Runs on your Hub machine\.$/);
  assert.deepEqual([flagged.summary, flagged.trustSites], ["rm -rf x", []]);
  await ui({ type: "ui:approval_response", id: flagged.id, approved: true });
  assert.deepEqual((await result("perm-flagged")).result, { approved: true, trust_sites: false });

  await ui({ type: "ui:save_settings", settings: { safetyMode: "work_strict" } });
  clearCalls();
  await request("approval", "type_text", { text: "new value", clear_first: true, press_enter: true });
  const record = await approval();
  assert.match(record.summary, /\[clears field\].*\[submits via Enter\]/);
  await ui({ type: "ui:save_settings", settings: { blockedDomains: ["another.example.org"] } });
  assert.equal((await result("approval")).ok, false);
  assert.deepEqual((await ui({ type: "ui:get_state" })).state.pendingApprovals, []);
  await ui({ type: "ui:approval_response", id: record.id, approved: true });
  assert.equal(commandCount("Input.insertText"), 0);

  // Approval prompts show everything that would be sent, not a preview.
  const secret = `${"a".repeat(300)}SECRET`;
  for (const [tool, params] of [
    ["type_text", { text: secret }],
    ["form_input", { ref: "e1", value: secret }],
    ["handle_dialog", { prompt_text: secret }],
  ]) {
    clearCalls();
    await request(`full-${tool}`, tool, params);
    const shown = await approval();
    assert.ok(shown.summary.includes(secret), tool);
    await ui({ type: "ui:approval_response", id: shown.id, approved: false });
    assert.equal((await result(`full-${tool}`)).ok, false);
  }

  // Approving the outer site does not approve a site embedded in it, and a frame that
  // changes origin while the prompt is open is not acted on.
  await ui({ type: "ui:save_settings", settings: { safetyMode: "home_balanced" } });
  const realFrameOriginFor = CdpEngine.prototype.frameOriginFor;
  let frame = "";
  CdpEngine.prototype.frameOriginFor = () => frame;
  try {
    clearCalls();
    await request("outer", "type_text", { text: "one" });
    const outer = await approval();
    await ui({ type: "ui:approval_response", id: outer.id, approved: true, allowDomain: true });
    // Typing really runs here and includes short timed waits, so poll on the clock.
    for (let i = 0; i < 100 && !socket.sent.some((msg) => msg.id === "outer"); i++) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    assert.equal((await result("outer")).ok, true);

    frame = "https://embedded.example";
    clearCalls();
    await request("inner", "type_text", { text: "two" });
    const inner = await approval();
    assert.equal(inner.domain, "embedded.example");
    assert.notEqual(outer.domain, inner.domain);
    frame = "https://swapped.example";
    await ui({ type: "ui:approval_response", id: inner.id, approved: true, allowDomain: true });
    assert.match((await result("inner")).error, /embedded frame changed/);
    assert.equal(commandCount("Input.insertText"), 0);
  } finally {
    CdpEngine.prototype.frameOriginFor = realFrameOriginFor;
  }
  await ui({ type: "ui:save_settings", settings: { safetyMode: "work_strict" } });

  probe = undefined;
  await request("unknown", "press_key", { key: "Enter" });
  assert.match((await result("unknown")).error, /could not inspect/);
  assert.equal(commandCount("Input.dispatchKeyEvent"), 0);
  probe = { status: "known", sensitive: false, label: "Text field" };

  // Cancellation stops remaining side effects after a command that Chrome has
  // already accepted. Deadline acceleration applies only to the RPC timer.
  for (const action of ["pause", "disconnect", "replace", "timeout"]) {
    clearCalls();
    inputGate = deferred();
    const target = socket;
    const realSetTimeout = globalThis.setTimeout;
    if (action === "timeout") {
      globalThis.setTimeout = (fn, ms, ...args) => realSetTimeout(fn, ms > 117_000 ? 40 : ms, ...args);
    }
    try {
      await request(action, "type_text", { text: "value", press_enter: true }, "claude", target);
      const pending = await approval();
      await ui({ type: "ui:approval_response", id: pending.id, approved: true });
      await until(() => commandCount("Input.insertText") === 1);
      if (action === "pause") {
        await ui({ type: "ui:toggle_pause" });
        assert.match((await result(action, target)).error, /paused/i);
        await ui({ type: "ui:toggle_pause" });
      } else if (action === "disconnect") {
        await ui({ type: "ui:disconnect" });
        socket = await connect();
      } else if (action === "replace") {
        socket = await connect(true);
      } else {
        const timedOut = await new Promise((resolve) =>
          realSetTimeout(() => resolve(target.sent.find((msg) => msg.id === action)), 65));
        assert.match(timedOut?.error || "", /timed out/);
      }
      inputGate.resolve();
      await new Promise(setImmediate);
      assert.equal(commandCount("Input.dispatchKeyEvent"), 0);
      assert.equal(socket.sent.some((msg) => msg.id === action && msg.ok), false);
    } finally {
      globalThis.setTimeout = realSetTimeout;
      inputGate.resolve();
    }
  }

  clearCalls();
  await request("old-owner", "read_console_messages");
  assert.equal((await result("old-owner")).ok, true);
  await api.debugger.onEvent.emit({ tabId: 1 }, "Runtime.consoleAPICalled", {
    timestamp: Date.now() + 1, args: [{ value: "old agent log" }],
  });
  await api.debugger.onEvent.emit({ tabId: 1 }, "Network.requestWillBeSent", {
    wallTime: (Date.now() + 1) / 1000, requestId: "private", request: { url: "https://old.example.org" },
  });
  await request("old-logs", "read_console_messages");
  assert.equal((await result("old-logs")).result.messages.length, 1);
  await request("old-network", "read_network_requests");
  assert.equal((await result("old-network")).result.requests.length, 1);
  const originalExecuteScript = api.scripting.executeScript;
  const refAttributes = new Set(["data-cthru-ref"]);
  globalThis.window = { __cthruReg: { map: new Map() } };
  globalThis.document = { querySelectorAll: () => [{
    hasAttribute: (name) => refAttributes.has(name),
    removeAttribute: (name) => refAttributes.delete(name),
  }] };
  api.scripting.executeScript = async (command) => {
    const response = await originalExecuteScript(command);
    response[0].result = command.func();
    return response;
  };
  tabs.get(1).groupId = 22;
  await api.tabs.onUpdated.emit(1, { groupId: 22 }, { ...tabs.get(1) });
  await request("new-logs", "read_console_messages", {}, "hermes");
  await request("new-network", "read_network_requests", {}, "hermes");
  assert.deepEqual((await result("new-logs")).result.messages, []);
  assert.deepEqual((await result("new-network")).result.requests, []);
  await api.debugger.onEvent.emit({ tabId: 1 }, "Runtime.consoleAPICalled", {
    timestamp: 1, args: [{ value: "replayed console entry" }],
  });
  await request("new-logs-after-replay", "read_console_messages", {}, "hermes");
  assert.deepEqual((await result("new-logs-after-replay")).result.messages, []);
  assert.equal(window.__cthruReg, undefined);
  assert.equal(refAttributes.size, 0);
  delete globalThis.window;
  delete globalThis.document;
  api.scripting.executeScript = originalExecuteScript;
  await request("old-access-denied", "read_console_messages");
  assert.match((await result("old-access-denied")).error, /not opted into/);

  await ui({ type: "ui:chat_send", agentId: "claude", requestId: "claude-chat", message: "First" });
  await ui({ type: "ui:chat_send", agentId: "hermes", requestId: "hermes-chat", message: "Second" });
  tabs.get(1).groupId = 11;
  await api.tabs.onUpdated.emit(1, { groupId: 11 }, { ...tabs.get(1) });
  await request("claude-overlay", "read_console_messages");
  await request("hermes-overlay", "read_console_messages", { tab_id: 2 }, "hermes");
  await result("claude-overlay");
  await result("hermes-overlay");
  clearCalls();
  await socket.message({ type: "chat_event", event: "done", request_id: "obsolete", agent_id: "hermes" });
  await socket.message({ type: "chat_event", event: "error", request_id: "claude-chat", error: "Test error" });
  const chat = await ui({ type: "ui:get_chat_history" });
  assert.deepEqual(chat.activeRequests, { hermes: "hermes-chat" });
  assert.match(chat.history.claude.at(-1).text, /Test error/);
  assert.deepEqual(calls.filter(([kind, , message]) => kind === "overlay" && message.type === "overlay:idle")
    .map(([, tabId]) => tabId), [1]);
  await socket.message({ type: "chat_event", event: "done", request_id: "hermes-chat" });
  assert.deepEqual((await ui({ type: "ui:get_chat_history" })).activeRequests, {});
  await ui({ type: "ui:disconnect" });
}

const extensionRoot = new URL("../extension/", import.meta.url);
const manifest = JSON.parse(await readFile(new URL("manifest.json", extensionRoot), "utf8"));
assert.ok(manifest.permissions.includes("notifications"));

{
  const messages = [];
  const cancelled = [];
  let tick;
  let pagehide;
  runInNewContext(await readFile(new URL("offscreen/offscreen.js", extensionRoot), "utf8"), {
    chrome: { runtime: { sendMessage: async (message) => messages.push(message.type) } },
    setInterval(callback, interval) {
      assert.equal(interval, 25_000);
      tick = callback;
      return 7;
    },
    clearInterval(id) {
      cancelled.push(id);
      tick = undefined;
    },
    window: { addEventListener(type, callback) {
      assert.equal(type, "pagehide");
      pagehide = callback;
    } },
  });
  assert.deepEqual(messages, []);
  tick();
  tick();
  assert.deepEqual(messages, ["offscreen:keepalive", "offscreen:keepalive"]);
  pagehide();
  assert.deepEqual(cancelled, [7]);
  assert.equal(tick, undefined);
}

// Each lifecycle event can connect independently and honors all connection settings.
for (const [name, settings, shouldConnect] of [
  ["onStartup", { autoConnect: true }, true],
  ["onInstalled", { autoConnect: true }, true],
  ["onStartup", { autoConnect: false }, false],
  ["onInstalled", { autoConnect: true, hubUrl: "" }, false],
  ["onStartup", { autoConnect: true, token: "" }, false],
]) {
  const { api, calls } = mockBrowser({ settings: { ...settings, autoConnect: false } });
  const before = MockSocket.instances.length;
  await import(`../extension/background/service_worker.js?lifecycle=${name}-${JSON.stringify(settings)}`);
  await until(() => calls.some(([kind]) => kind === "badge"));
  const send = (message) => new Promise((resolve) => {
    api.runtime.onMessage.emit(message, { id: "test", url: api.runtime.getURL("sidepanel/sidepanel.html") }, resolve);
  });
  assert.equal((await send({ type: "ui:save_settings", settings: { autoConnect: settings.autoConnect } })).ok, true);
  calls.length = 0;
  await api.runtime[name].emit({ reason: "install" });
  assert.ok(calls.some(([kind]) => kind === "badge"));
  assert.equal(MockSocket.instances.length - before, Number(shouldConnect), name);
  await send({ type: "ui:disconnect" });
}

{
  const { api, calls } = mockBrowser({
    mode: "home_balanced",
    session: { cthru_owned_groups_v2: { claude: [11] }, cthru_admitted_tabs_v1: { claude: [1] } },
    settings: { autoConnect: true },
  });
  const settingsGate = deferred();
  const readSettings = api.storage.local.get;
  api.storage.local.get = async (keys) => {
    await settingsGate.promise;
    return readSettings(keys);
  };
  const snapshotGate = deferred();
  const queryTabs = api.tabs.query;
  api.tabs.query = async (query) => {
    await snapshotGate.promise;
    return queryTabs(query);
  };
  const offscreenUrl = api.runtime.getURL("offscreen/offscreen.html");
  const offscreenContext = { contextType: "OFFSCREEN_DOCUMENT", documentUrl: offscreenUrl, documentId: "offscreen" };
  let offscreenOpen = false;
  let offscreenGate;
  let uiContext;
  let notificationGate;
  const notifications = new Map();
  api.runtime.getContexts = async ({ contextTypes, documentUrls, documentIds }) =>
    [uiContext, offscreenOpen ? offscreenContext : undefined].filter((context) =>
      context && contextTypes.includes(context.contextType) &&
      (!documentUrls || documentUrls.includes(context.documentUrl)) &&
      (!documentIds || documentIds.includes(context.documentId)));
  api.offscreen = {
    async createDocument({ url }) {
      assert.equal(api.runtime.getURL(url), offscreenUrl);
      calls.push(["offscreen:create"]);
      if (offscreenGate) await offscreenGate.promise;
      assert.equal(offscreenOpen, false);
      offscreenOpen = true;
    },
    async closeDocument() {
      assert.equal(offscreenOpen, true);
      calls.push(["offscreen:close"]);
      offscreenOpen = false;
    },
  };
  api.notifications = {
    onButtonClicked: event(),
    onClosed: event(),
    async create(id, options, callback) {
      calls.push(["notification:create", id, options]);
      if (notificationGate) await notificationGate.promise;
      notifications.set(id, options);
      callback(id);
    },
    async clear(id) {
      calls.push(["notification:clear", id]);
      if (notifications.delete(id)) await this.onClosed.emit(id, false);
    },
  };
  const before = MockSocket.instances.length;
  await import("../extension/background/service_worker.js?lifecycle=concurrent");
  const startup = api.runtime.onStartup.emit();
  const install = api.runtime.onInstalled.emit({ reason: "install" });
  assert.deepEqual(calls, []);
  settingsGate.resolve();
  await until(() => calls.filter(([kind]) => kind === "badge").length === 4);
  assert.equal(MockSocket.instances.length, before);
  snapshotGate.resolve();
  await Promise.all([startup, install]);
  const socket = await until(() => MockSocket.instances[before]);
  assert.equal(MockSocket.instances.length, before + 1);
  await socket.message({ type: "auth_ok", device_id: "test" });
  assert.equal(offscreenOpen, true);
  assert.equal(calls.filter(([kind]) => kind === "offscreen:create").length, 1);

  const uiSender = { id: "test", url: api.runtime.getURL("sidepanel/sidepanel.html") };
  const offscreenSender = { id: "test", url: offscreenUrl, documentId: "offscreen" };
  const send = (message, sender = uiSender) => new Promise((resolve) => {
    api.runtime.onMessage.emit(message, sender, resolve);
  });
  const heartbeat = (sender) => send({ type: "offscreen:keepalive" }, sender);
  const pingCount = () => socket.sent.filter((msg) => msg.type === "ping").length;
  for (const sender of [
    uiSender,
    { ...offscreenSender, id: "other-extension" },
    { ...offscreenSender, url: "https://example.com", tab: { id: 1 } },
    { ...offscreenSender, tab: { id: 1 } },
    { ...offscreenSender, documentId: "other-document" },
  ]) {
    assert.equal((await heartbeat(sender)).ok, false);
  }
  assert.equal((await send({ type: "offscreen_keepalive" }, offscreenSender)).ok, false);
  assert.equal(pingCount(), 0);
  assert.deepEqual(await heartbeat(offscreenSender), { ok: true });
  assert.equal(pingCount(), 1);

  const request = (id, tool, params = {}, agent_id = "claude") =>
    socket.message({ type: "rpc_request", id, agent_id, tool, params });
  const result = (id) => until(() => socket.sent.find((msg) => msg.type === "rpc_result" && msg.id === id));
  const pending = () => until(() => calls.findLast(([kind, msg]) =>
    kind === "ui" && msg.state?.pendingApprovals.length)?.[1].state.pendingApprovals.at(-1));
  const approveInUi = (id) => send({ type: "ui:approval_response", id, approved: true });
  const tabCreations = () => calls.filter(([kind]) => kind === "tab:create").map(([, options]) => options);

  calls.length = 0;
  await request("initial-tab", "tabs_context", { create_if_empty: true }, "hermes");
  const initial = await result("initial-tab");
  assert.equal(initial.ok, true);
  assert.equal(initial.result.tabs.length, 1);
  assert.equal(initial.result.tabs[0].url, "about:blank");
  await request("existing-tab", "tabs_context", { create_if_empty: true }, "hermes");
  assert.deepEqual((await result("existing-tab")).result, initial.result);
  await request("blank-tab", "tabs_create", { url: "about:blank" });
  assert.equal((await result("blank-tab")).ok, true);
  assert.deepEqual(tabCreations(), [
    { url: "about:blank", active: false },
    { url: "about:blank", active: false },
  ]);
  assert.equal(calls.some(([kind, msg]) => kind === "ui" && msg.state?.pendingApprovals.length), false);

  const externalUrl = "https://example.org/path";
  for (const type of ["TAB", "POPUP", "SIDE_PANEL"]) {
    calls.length = 0;
    uiContext = { contextType: type, documentUrl: uiSender.url };
    await request(type, "tabs_create", { url: externalUrl });
    const record = await pending();
    assert.deepEqual(tabCreations(), []);
    assert.equal(calls.some(([kind]) => kind === "notification:create"), false);
    await approveInUi(record.id);
    assert.equal((await result(type)).ok, true);
  }
  uiContext = undefined;
  await send({ type: "ui:save_settings", settings: { safetyMode: "work_strict" } });

  for (const outcome of ["allow", "deny", "close", "ui", "timeout", "cancel", "late-create"]) {
    calls.length = 0;
    if (outcome === "late-create") notificationGate = deferred();
    const realSetTimeout = globalThis.setTimeout;
    let expireApproval;
    if (outcome === "timeout") {
      globalThis.setTimeout = (fn, ms, ...args) => {
        if (ms === 110_000) expireApproval = fn;
        return realSetTimeout(fn, ms, ...args);
      };
    }
    const lookupContexts = api.runtime.getContexts;
    if (outcome === "deny") delete api.runtime.getContexts;
    try {
      const url = outcome === "allow" ? externalUrl : "about:blank";
      await request(outcome, "tabs_create", { url });
      const [, id, options] = await until(() => calls.find(([kind]) => kind === "notification:create"));
      assert.equal((await pending()).id, id);
      assert.match(options.title, /approval required/i);
      assert.match(options.message, outcome === "allow" ? /example\.org/ : /about:blank/);
      assert.equal(options.requireInteraction, true);
      assert.deepEqual(options.buttons, [{ title: "Allow" }, { title: "Deny" }]);
      assert.deepEqual(tabCreations(), []);
      await api.notifications.onButtonClicked.emit("unrelated-id", 0);
      await api.notifications.onButtonClicked.emit(id, 9);
      if (outcome === "allow" || outcome === "deny") {
        await api.notifications.onButtonClicked.emit(id, outcome === "allow" ? 0 : 1);
      } else if (outcome === "close") {
        await api.notifications.onClosed.emit(id, true);
      } else if (outcome === "ui") {
        await approveInUi(id);
      } else if (outcome === "timeout") {
        expireApproval();
      } else {
        await send({ type: "ui:clear_approved_domains" });
      }
      const response = await result(outcome);
      assert.equal(response.ok, outcome === "allow" || outcome === "ui");
      if (outcome === "close") assert.match(response.error, /dismissed/);
      if (outcome === "timeout") assert.match(response.error, /approval timed out/i);
      if (notificationGate) {
        assert.equal(calls.some(([kind]) => kind === "notification:clear"), false);
        notificationGate.resolve();
      }
      await until(() => calls.some(([kind, clearedId]) => kind === "notification:clear" && clearedId === id));
      assert.equal(notifications.has(id), false);
      await api.notifications.onButtonClicked.emit(id, 0);
      assert.deepEqual((await send({ type: "ui:get_state" })).state.pendingApprovals, []);
      assert.equal(tabCreations().length, Number(response.ok));
    } finally {
      globalThis.setTimeout = realSetTimeout;
      api.runtime.getContexts = lookupContexts;
      notificationGate?.resolve();
      notificationGate = undefined;
    }
  }

  socket.close(1006, "Connection lost");
  await until(() => !offscreenOpen);
  assert.equal((await heartbeat(offscreenSender)).ok, false);
  assert.equal(pingCount(), 1);

  // v0.3.4 service worker hardening regressions:
  // (a) storage.local.setAccessLevel called on startup
  {
    const accessLevels = [];
    api.storage.local.setAccessLevel = async (opts) => { accessLevels.push(opts); };
    await api.runtime.onStartup.emit();
    assert.deepEqual(accessLevels, [{ accessLevel: "TRUSTED_CONTEXTS" }]);
  }

  // (b) ui:save_settings normalizes invalid safetyMode to work_strict
  {
    const res = await send({ type: "ui:save_settings", settings: { safetyMode: "bogus_mode" } });
    assert.equal(res.ok, true);
    assert.equal(res.state.settings.safetyMode, "work_strict");
  }

  // (c) Element picker rejects unrequested overlay:element_picked messages
  {
    const contentSender = { id: "test", url: "https://docs.example.com/page", tab: { id: 1, title: "Docs", url: "https://docs.example.com/page" } };
    const unrequested = await send({ type: "overlay:element_picked", element: { tag: "div", ref: "r1" } }, contentSender);
    assert.equal(unrequested.ok, false);

    assert.equal((await send({ type: "ui:start_element_picker", agentId: "claude" })).ok, true);
    const validPick = await send({ type: "overlay:element_picked", element: { tag: "button", ref: "r2" } }, contentSender);
    assert.equal(validPick.ok, true);
    // Second pick without re-starting picker is rejected
    const replayPick = await send({ type: "overlay:element_picked", element: { tag: "button", ref: "r2" } }, contentSender);
    assert.equal(replayPick.ok, false);
  }

  // (d) High-risk desktop notification (type_text) suppresses Allow button and guards button 0 click
  {
    const prevSendCommand = api.debugger.sendCommand;
    api.debugger.sendCommand = async (target, method, params) => {
      if (method === "Runtime.evaluate" && params.expression?.includes("deepElementFromPoint")) {
        return { result: { value: { status: "known", sensitive: false, label: "Search box" } } };
      }
      return prevSendCommand(target, method, params);
    };
    let panelOpened = 0;
    api.sidePanel = { open: async () => { panelOpened += 1; } };
    try {
      await send({ type: "ui:connect" });
      const liveSocket = MockSocket.instances.at(-1);
      await liveSocket.message({ type: "auth_ok", device_id: "test" });
      calls.length = 0;
      await liveSocket.message({
        type: "rpc_request",
        id: "high-risk-type",
        agent_id: "claude",
        tool: "type_text",
        params: { tab_id: 1, text: "secret payload" },
      });
      const [, notifId, notifOpts] = await until(() => calls.find(([kind]) => kind === "notification:create"));
      assert.deepEqual(notifOpts.buttons, [{ title: "Open C-Thru" }, { title: "Deny" }]);
      assert.match(notifOpts.message, /secret payload/);
      // Clicking button 0 ("Open C-Thru") must NOT approve; it opens the panel and keeps approval pending
      await api.notifications.onButtonClicked.emit(notifId, 0);
      await until(() => panelOpened === 1);
      assert.equal(liveSocket.sent.some((m) => m.id === "high-risk-type"), false);
      assert.equal((await send({ type: "ui:get_state" })).state.pendingApprovals.length, 1);
      // Clicking Deny resolves it as denied
      await send({ type: "ui:approval_response", id: notifId, approved: false });
      const resp = await until(() => liveSocket.sent.find((m) => m.id === "high-risk-type"));
      assert.equal(resp.ok, false);

      // (e) chat_post defaults switch_agent to false, tags source: "mcp", enforces rate limit and allowChat
      calls.length = 0;
      await liveSocket.message({
        type: "rpc_request",
        id: "cp-1",
        agent_id: "claude",
        tool: "chat_post",
        params: { message: "Hello from MCP" },
      });
      const cp1 = await until(() => liveSocket.sent.find((m) => m.id === "cp-1"));
      assert.equal(cp1.ok, true);
      const uiChatPost = calls.findLast(([kind, m]) => kind === "ui" && m.type === "ui:chat_post")?.[1];
      assert.equal(uiChatPost.switchAgent, false);
      assert.equal(uiChatPost.entry.source, "mcp");

      // Rate limit: 9 more succeed (total 10), 11th fails
      for (let k = 2; k <= 10; k++) {
        await liveSocket.message({
          type: "rpc_request",
          id: `cp-${k}`,
          agent_id: "claude",
          tool: "chat_post",
          params: { message: `msg ${k}`, notify: false },
        });
        assert.equal((await until(() => liveSocket.sent.find((m) => m.id === `cp-${k}`))).ok, true);
      }
      await liveSocket.message({
        type: "rpc_request",
        id: "cp-11",
        agent_id: "claude",
        tool: "chat_post",
        params: { message: "overflow", notify: false },
      });
      const cp11 = await until(() => liveSocket.sent.find((m) => m.id === "cp-11"));
      assert.equal(cp11.ok, false);
      assert.match(cp11.error, /Rate limit/i);

      // (f) M2: auth_error clears cached chat history from memory and chrome.storage.local
      assert.ok((await send({ type: "ui:get_chat_history" })).history.claude.length > 0);
      await liveSocket.message({ type: "auth_error", error: "Token revoked" });
      assert.deepEqual((await send({ type: "ui:get_chat_history" })).history, {});
      assert.equal((await api.storage.local.get(["cthru_chat_history"])).cthru_chat_history, undefined);
      const authErrState = (await send({ type: "ui:get_state" })).state;
      assert.match(authErrState.wsError, /Pairing token rejected or device revoked/);
      // Subsequent generic close must not overwrite the auth_error diagnostic
      liveSocket.close(1006, "");
      await until(async () => true);
      assert.equal((await send({ type: "ui:get_state" })).state.wsError, authErrState.wsError);

      // (g) M2: WS close code 4003 also clears cached chat history; allow_chat=false rejects chat_post
      await send({ type: "ui:connect" });
      const socket2 = MockSocket.instances.at(-1);
      await socket2.message({ type: "auth_ok", device_id: "test", allow_chat: false });
      await socket2.message({
        type: "rpc_request",
        id: "cp-disabled",
        agent_id: "hermes",
        tool: "chat_post",
        params: { message: "should fail" },
      });
      const cpDisabled = await until(() => socket2.sent.find((m) => m.id === "cp-disabled"));
      assert.equal(cpDisabled.ok, false);
      assert.match(cpDisabled.error, /disabled/i);

      await socket2.message({
        type: "chat_history_sync",
        scope: "device",
        history: { claude: [{ role: "assistant", text: "sensitive transcript" }] },
      });
      assert.equal((await send({ type: "ui:get_chat_history" })).history.claude.length, 1);
      socket2.close(4003, "Revoked");
      await until(async () => true);
      assert.deepEqual((await send({ type: "ui:get_chat_history" })).history, {});
      assert.equal((await api.storage.local.get(["cthru_chat_history"])).cthru_chat_history, undefined);
      await until(() => !offscreenOpen);
    } finally {
      api.debugger.sendCommand = prevSendCommand;
      delete api.sidePanel;
    }
  }

  // Disconnect while the offscreen document is still being created.
  offscreenGate = deferred();
  calls.length = 0;
  assert.equal((await send({ type: "ui:connect" })).ok, true);
  const reconnectingSocket = MockSocket.instances.at(-1);
  assert.notEqual(reconnectingSocket, socket);
  const auth = reconnectingSocket.message({ type: "auth_ok", device_id: "test" });
  await until(() => calls.some(([kind]) => kind === "offscreen:create"));
  const disconnect = send({ type: "ui:disconnect" });
  offscreenGate.resolve();
  await auth;
  assert.equal((await disconnect).ok, true);
  assert.equal(offscreenOpen, false);
  assert.equal(calls.filter(([kind]) => kind === "offscreen:close").length, 1);
}

// In-extension PDF text extraction (MV3 service-worker compatible, no Worker constructor)
{
  const { extractPdfTextFromBytes } = await import("../extension/background/pdf_extract.js");
  const samplePdf = `%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj
4 0 obj << /Length 73 >> stream
BT /F1 12 Tf 72 720 Td (Spier Wine Farm Estimate: R45,000 excl VAT) Tj ET
endstream endobj
5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj
xref
0 6
0000000000 65535 f 
0000000009 00000 n 
0000000058 00000 n 
0000000115 00000 n 
0000000241 00000 n 
0000000365 00000 n 
trailer << /Size 6 /Root 1 0 R >>
startxref
435
%%EOF`;
  const extracted = await extractPdfTextFromBytes(new TextEncoder().encode(samplePdf));
  assert.equal(extracted.page_count, 1);
  assert.equal(extracted.has_selectable_text, true);
  assert.equal(extracted.truncated, false);
  assert.match(extracted.text, /Spier Wine Farm Estimate: R45,000 excl VAT/);

  await assert.rejects(
    () => extractPdfTextFromBytes(new TextEncoder().encode("not a pdf at all")),
    /valid PDF/i
  );

  // Hardened PDF URL fetch: reject redirects, mismatched final URLs, and oversized chunked streams
  const { extractPdfTextFromUrl } = await import("../extension/background/pdf_extract.js");
  const prevFetch = globalThis.fetch;
  try {
    let lastOpts = null;
    globalThis.fetch = async (url, opts) => {
      lastOpts = opts;
      return {
        ok: true,
        status: 200,
        redirected: true,
        url: "https://other.example/secret.pdf",
        headers: new Headers(),
        arrayBuffer: async () => new ArrayBuffer(0),
      };
    };
    await assert.rejects(
      () => extractPdfTextFromUrl("https://allowed.example/doc.pdf"),
      /redirects are not allowed/i
    );
    assert.equal(lastOpts.redirect, "error");

    // Mismatched final URL even when redirected is false must be rejected
    globalThis.fetch = async () => ({
      ok: true,
      status: 200,
      redirected: false,
      url: "https://other.example/secret.pdf",
      headers: new Headers(),
      body: null,
    });
    await assert.rejects(
      () => extractPdfTextFromUrl("https://allowed.example/doc.pdf"),
      /does not match/i
    );

    // Unreadable stream (no resp.body.getReader) must fail closed without calling arrayBuffer()
    let arrayBufferCalled = false;
    globalThis.fetch = async (url) => ({
      ok: true,
      status: 200,
      redirected: false,
      url,
      headers: new Headers(),
      body: null,
      async arrayBuffer() {
        arrayBufferCalled = true;
        return new ArrayBuffer(0);
      },
    });
    await assert.rejects(
      () => extractPdfTextFromUrl("https://allowed.example/unreadable.pdf"),
      /unreadable/i
    );
    assert.equal(arrayBufferCalled, false);

    // Chunked stream without Content-Length that exceeds maxBytes must abort incrementally
    let cancelled = false;
    globalThis.fetch = async (url, opts) => ({
      ok: true,
      status: 200,
      redirected: false,
      url,
      headers: new Headers(),
      body: {
        getReader() {
          let sent = 0;
          return {
            async read() {
              if (sent >= 3) return { done: true, value: undefined };
              sent += 1;
              return { done: false, value: new Uint8Array(64) };
            },
            async cancel() {
              cancelled = true;
            },
            releaseLock() {},
          };
        },
      },
    });
    await assert.rejects(
      () => extractPdfTextFromUrl("https://allowed.example/big.pdf", { maxBytes: 100 }),
      /limit/i
    );
    assert.equal(cancelled, true);
  } finally {
    globalThis.fetch = prevFetch;
  }
}

// Unified tab-admission registry: failed ungroup on detach & unapproved popup child tabs
{
  const { TabGroupManager } = await import("../extension/background/tab_groups.js");
  const prevChrome = globalThis.chrome;
  try {
    const tabsById = new Map([
      [101, { id: 101, windowId: 1, groupId: -1, url: "https://example.com/", title: "Example" }],
      [102, { id: 102, windowId: 1, groupId: -1, url: "https://mail.google.com/", title: "Mail" }],
    ]);
    const groupsById = new Map();
    let nextGroupId = 700;
    let failUngroup = false;
    const sessionStore = {};
    globalThis.chrome = {
      storage: {
        session: {
          async get(keys) {
            const out = {};
            for (const k of keys) out[k] = sessionStore[k];
            return out;
          },
          async set(obj) {
            Object.assign(sessionStore, obj);
          },
        },
      },
      tabs: {
        onRemoved: { addListener() {} },
        async get(id) {
          const t = tabsById.get(id);
          if (!t) throw new Error("No tab");
          return { ...t };
        },
        async query({ groupId }) {
          return Array.from(tabsById.values()).filter((t) => t.groupId === groupId).map((t) => ({ ...t }));
        },
        async group({ groupId, tabIds }) {
          const gid = groupId ?? nextGroupId++;
          if (!groupsById.has(gid)) groupsById.set(gid, { id: gid, windowId: 1 });
          for (const tid of tabIds) tabsById.get(tid).groupId = gid;
          return gid;
        },
        async ungroup(tabId) {
          if (failUngroup) throw new Error("Tabs cannot be edited right now");
          tabsById.get(tabId).groupId = -1;
        },
      },
      tabGroups: {
        onRemoved: { addListener() {} },
        async get(gid) {
          const g = groupsById.get(gid);
          if (!g) throw new Error("No group");
          return g;
        },
        async update(gid, patch) {
          Object.assign(groupsById.get(gid), patch);
        },
      },
    };

    const mgr = new TabGroupManager();
    await mgr.attachTab("claude", 101);
    const gid = tabsById.get(101).groupId;
    assert.ok(gid >= 700);
    assert.equal((await mgr.getAgentTabs("claude")).map((t) => t.tab_id).join(","), "101");

    // Simulate Chrome auto-placing a window.open child tab (102) into Claude's native group
    // AND firing tabs.onUpdated({ groupId }) -> must STILL NOT be admitted!
    tabsById.get(102).groupId = gid;
    assert.equal(await mgr.onTabGroupChanged({ ...tabsById.get(102) }), null);
    assert.equal((await mgr.getAgentTabs("claude")).map((t) => t.tab_id).join(","), "101");
    await assert.rejects(() => mgr.assertTabOptedIn("claude", 102), /Access denied/i);

    // Simulate chrome.tabs.ungroup failing during detach: access must STILL be revoked
    failUngroup = true;
    const detachRes = await mgr.detachTab(101);
    assert.equal(detachRes.ok, true);
    assert.equal(detachRes.ungrouped, false);
    assert.match(detachRes.warning, /cannot be edited/i);
    assert.equal((await mgr.getAgentTabs("claude")).length, 0);
    await assert.rejects(() => mgr.assertTabOptedIn("claude", 101), /Access denied/i);

    // With useNativeTabGroups=false (the default in settings), attaching a tab must NOT call chrome.tabs.group()
    let groupCalls = 0;
    const origGroup = globalThis.chrome.tabs.group;
    globalThis.chrome.tabs.group = async (...args) => {
      groupCalls += 1;
      return origGroup(...args);
    };
    tabsById.get(101).groupId = -1;
    const noGroupMgr = new TabGroupManager({ useNativeTabGroups: false });
    await noGroupMgr.attachTab("claude", 101);
    assert.equal(groupCalls, 0);
    assert.equal((await noGroupMgr.getAgentTabs("claude")).map((t) => t.tab_id).join(","), "101");
    assert.equal((await noGroupMgr.assertTabOptedIn("claude", 101)).id, 101);
  } finally {
    globalThis.chrome = prevChrome;
  }
}

// Changing Hub URL without a new token must clear the old token and require re-pairing
{
  globalThis.WebSocket = MockSocket;
  const { api } = mockBrowser({
    mode: "home_balanced",
    settings: { hubUrl: "ws://127.0.0.1:8765/ws", deviceId: "home-mac", token: "ctdev_secret_old" },
  });
  await import("../extension/background/service_worker.js?hubchange");
  const ui = (message) => new Promise((resolve) => {
    api.runtime.onMessage.emit(message, { id: "test", url: "chrome-extension://test/sidepanel.html" }, resolve);
  });
  const res = await ui({
    type: "ui:save_settings",
    settings: { hubUrl: "wss://other-hub.ts.net:8765/ws", deviceId: "home-mac", token: "" },
  });
  assert.equal(res.ok, true);
  assert.equal(res.repairRequired, true);
  assert.equal(res.state.settings.hasToken, false);
}

// Autonomous safety mode: auto-allows clicks, typing, forms, and navigation on opted-in tabs
// while preserving pause/kill switch, URL blocklists, sensitive-target prompts, and javascript_eval prompts.
{
  assert.equal(normalizeSafetyMode("autonomous"), "autonomous");

  const base = {
    safetyMode: "autonomous",
    paused: false,
    currentUrl: "https://github.com/Qaudy/c-thru-pane",
    approvedDomains: new Set(),
  };

  for (const tool of ["click", "type_text", "form_input", "press_key", "drag", "scroll", "hover", "tabs_close"]) {
    assert.equal(
      evaluateActionPolicy({ ...base, tool }).decision,
      "allow",
      `autonomous should auto-allow ${tool}`
    );
  }
  // Cross-origin and history navigation are auto-allowed on non-blocked targets
  assert.equal(
    evaluateActionPolicy({ ...base, tool: "navigate", targetUrl: "https://example.com/" }).decision,
    "allow"
  );
  assert.equal(
    evaluateActionPolicy({ ...base, tool: "navigate", targetUrl: "back" }).decision,
    "allow"
  );
  assert.equal(
    evaluateActionPolicy({ ...base, tool: "tabs_create", targetUrl: "https://example.com/" }).decision,
    "allow"
  );
  assert.equal(
    evaluateActionPolicy({ ...base, tool: "tabs_create", targetUrl: "about:blank" }).decision,
    "allow"
  );

  // Guardrails that MUST remain enforced in autonomous mode:
  // 1. Sensitive targets (passwords, OTP, payment fields, uninspectable cross-origin iframes) still prompt
  assert.equal(
    evaluateActionPolicy({ ...base, tool: "click", isSensitiveTarget: true }).decision,
    "prompt"
  );
  assert.equal(
    evaluateActionPolicy({ ...base, tool: "type_text", isSensitiveTarget: true }).decision,
    "prompt"
  );
  // 2. javascript_eval still prompts on web pages and stays denied on file://
  assert.equal(
    evaluateActionPolicy({ ...base, tool: "javascript_eval" }).decision,
    "prompt"
  );
  assert.equal(
    evaluateActionPolicy({ ...base, currentUrl: "file:///tmp/report.html", tool: "javascript_eval" }).decision,
    "deny"
  );
  // 3. Hard blocklists (chrome://, password managers, extra blocked domains, file:// nav) stay denied
  assert.equal(
    evaluateActionPolicy({ ...base, tool: "navigate", targetUrl: "chrome://settings" }).decision,
    "deny"
  );
  assert.equal(
    evaluateActionPolicy({ ...base, tool: "navigate", targetUrl: "https://vault.bitwarden.com/" }).decision,
    "deny"
  );
  assert.equal(
    evaluateActionPolicy({ ...base, tool: "navigate", targetUrl: "https://bank.internal/", extraBlockedDomains: ["bank.internal"] }).decision,
    "deny"
  );
  assert.equal(
    evaluateActionPolicy({ ...base, tool: "navigate", targetUrl: "file:///etc/passwd" }).decision,
    "deny"
  );
  // 4. Pause / Kill switch still denies immediately
  assert.equal(
    evaluateActionPolicy({ ...base, paused: true, tool: "click" }).decision,
    "deny"
  );
}

// Vivaldi detached-panel tab picker: ui:list_window_tabs queries the last normal browser window,
// not the detached popup window holding sidepanel.html.
{
  globalThis.WebSocket = MockSocket;
  const { api } = mockBrowser({
    mode: "home_balanced",
    settings: { hubUrl: "ws://127.0.0.1:8765/ws", deviceId: "vivaldi-box", token: "ctdev_secret_v" },
  });
  const normalWinTabs = [
    { id: 10, windowId: 1, url: "https://github.com/Qaudy/c-thru-pane", title: "C-Thru Repo", active: true, groupId: -1 },
    { id: 11, windowId: 1, url: "https://example.com/", title: "Example", active: false, groupId: -1 },
  ];
  const popupWinTabs = [
    { id: 99, windowId: 2, url: "chrome-extension://test/sidepanel/sidepanel.html", title: "C-Thru", active: true, groupId: -1 },
  ];
  api.windows.getAll = async ({ windowTypes } = {}) => {
    const wins = [
      { id: 1, type: "normal", focused: false },
      { id: 2, type: "popup", focused: true },
    ];
    return Array.isArray(windowTypes) ? wins.filter((w) => windowTypes.includes(w.type)) : wins;
  };
  api.tabs.query = async (query = {}) => {
    if (query.windowId === 1) return normalWinTabs;
    if (query.windowId === 2 || query.currentWindow) return popupWinTabs;
    return [...normalWinTabs, ...popupWinTabs];
  };

  await import("../extension/background/service_worker.js?vivaldipicker");
  const ui = (message) => new Promise((resolve) => {
    api.runtime.onMessage.emit(message, { id: "test", url: "chrome-extension://test/sidepanel/sidepanel.html" }, resolve);
  });
  const res = await ui({ type: "ui:list_window_tabs" });
  assert.equal(res.ok, true);
  assert.deepEqual(res.tabs.map((t) => t.id), [10, 11]);
}

// Extension update banner detection, URL sanitization, and per-version dismiss persistence
{
  assert.equal(compareSemver("0.6.0", "0.5.0"), 1);
  assert.equal(compareSemver("v0.5.0", "0.5.0"), 0);
  assert.equal(compareSemver("0.4.9", "0.5.0"), -1);
  assert.equal(compareSemver("0.10.0", "0.9.9"), 1);
  assert.equal(compareSemver("invalid", "0.5.0"), 0);

  // Up-to-date -> null
  assert.equal(
    resolveAvailableUpdate({ currentVersion: "0.5.0", latestReleaseVersion: "0.5.0", hubVersion: "0.5.0" }),
    null
  );
  // Newer GitHub release -> shown with validated release URL
  const ghUpdate = resolveAvailableUpdate({
    currentVersion: "0.5.0",
    latestReleaseVersion: "v0.6.0",
    releaseUrl: "https://github.com/Qaudy/c-thru-pane/releases/tag/v0.6.0",
  });
  assert.deepEqual(ghUpdate, {
    version: "0.6.0",
    releaseUrl: "https://github.com/Qaudy/c-thru-pane/releases/tag/v0.6.0",
    source: "github",
  });
  // Untrusted releaseUrl is sanitized to default GitHub releases URL
  const safeUrl = resolveAvailableUpdate({
    currentVersion: "0.5.0",
    latestReleaseVersion: "0.6.0",
    releaseUrl: "https://evil.example/phish",
  });
  assert.equal(safeUrl.releaseUrl, "https://github.com/Qaudy/c-thru-pane/releases/latest");
  // Newer Hub version also triggers update notice even without GitHub check
  const hubUpdate = resolveAvailableUpdate({
    currentVersion: "0.5.0",
    hubVersion: "0.6.1",
  });
  assert.equal(hubUpdate.version, "0.6.1");
  assert.equal(hubUpdate.source, "hub");
  // Newer files already in the extension's folder only need a reload, even when GitHub has the same version
  assert.equal(
    resolveAvailableUpdate({ currentVersion: "0.5.0", diskVersion: "0.6.0", latestReleaseVersion: "0.6.0", hubVersion: "0.6.0" }).source,
    "disk"
  );
  // The Hub is the one behind
  assert.equal(resolveAvailableUpdate({ currentVersion: "0.5.0", diskVersion: "0.5.0", hubVersion: "0.4.0" }).source, "hub_old");
  assert.equal(resolveAvailableUpdate({ currentVersion: "0.5.0", hubVersion: "" }), null);
  // Dismissed version hides the banner until a newer version arrives
  assert.equal(
    resolveAvailableUpdate({
      currentVersion: "0.5.0",
      latestReleaseVersion: "0.6.0",
      dismissedVersion: "0.6.0",
    }),
    null
  );
  assert.equal(
    resolveAvailableUpdate({
      currentVersion: "0.5.0",
      latestReleaseVersion: "0.7.0",
      dismissedVersion: "0.6.0",
    })?.version,
    "0.7.0"
  );

  // Service worker persists dismissal via ui:dismiss_update
  globalThis.WebSocket = MockSocket;
  const { api } = mockBrowser({
    mode: "home_balanced",
    settings: { hubUrl: "ws://127.0.0.1:8765/ws", deviceId: "update-box", token: "ctdev_secret_u" },
  });
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async () => ({
    ok: true,
    json: async () => ({
      tag_name: "v9.9.9",
      html_url: "https://github.com/Qaudy/c-thru-pane/releases/tag/v9.9.9",
    }),
  });
  try {
    await api.storage.local.set({
      cthru_update_check: {
        latestVersion: "9.9.9",
        releaseUrl: "https://github.com/Qaudy/c-thru-pane/releases/tag/v9.9.9",
        checkedAt: Date.now(),
      },
    });
    await import("../extension/background/service_worker.js?updatebanner");
    const ui = (message) => new Promise((resolve) => {
      api.runtime.onMessage.emit(message, { id: "test", url: "chrome-extension://test/sidepanel.html" }, resolve);
    });
    const before = await ui({ type: "ui:get_state" });
    assert.equal(before.state.updateAvailable?.version, "9.9.9");

    const dismissed = await ui({ type: "ui:dismiss_update", version: "9.9.9" });
    assert.equal(dismissed.ok, true);
    assert.equal(dismissed.state.updateAvailable, null);
    const saved = await api.storage.local.get(["cthru_dismissed_update_version"]);
    assert.equal(saved.cthru_dismissed_update_version, "9.9.9");
  } finally {
    globalThis.fetch = prevFetch;
  }
}

// Batch validation & dialog policy tests
{
  assert.equal(validateBatchSteps([]).ok, false);
  assert.equal(validateBatchSteps(null).ok, false);
  assert.equal(validateBatchSteps([{ tool: "batch", params: {} }]).ok, false);
  assert.equal(validateBatchSteps([{ tool: "javascript_eval", params: { expression: "1" } }]).ok, false);
  assert.equal(validateBatchSteps(Array.from({ length: 16 }, () => ({ tool: "wait" }))).ok, false);
  assert.equal(validateBatchSteps([{ tool: "click", params: { tab_id: 2, ref: "e1" } }], 1).ok, false);
  assert.equal(validateBatchSteps([{ tool: "handle_dialog", params: { accept: null } }], 1).ok, false);
  const okBatch = validateBatchSteps([
    { tool: "click", params: { ref: "e1" } },
    { tool: "type_text", params: { text: "hi" } },
  ], 1);
  assert.equal(okBatch.ok, true);
  assert.equal(okBatch.steps.length, 2);

  // handle_dialog is mutating: denied in read_only, prompted in work_strict, allowed in autonomous
  assert.equal(
    evaluateActionPolicy({
      tool: "handle_dialog",
      safetyMode: "read_only",
      paused: false,
      currentUrl: "https://example.com",
    }).decision,
    "deny"
  );
  assert.equal(
    evaluateActionPolicy({
      tool: "handle_dialog",
      safetyMode: "work_strict",
      paused: false,
      currentUrl: "https://example.com",
    }).decision,
    "prompt"
  );
  assert.equal(
    evaluateActionPolicy({
      tool: "handle_dialog",
      safetyMode: "autonomous",
      paused: false,
      currentUrl: "https://example.com",
    }).decision,
    "allow"
  );

  // CdpEngine dialog detection, secret redaction, non-deadlocking interrupt, and sequential dialogs
  const { api, calls } = mockBrowser();
  const engine = new CdpEngine();
  await engine.ensureAttached(1);
  api.debugger.onEvent.emit(
    { tabId: 1 },
    "Page.javascriptDialogOpening",
    {
      type: "prompt",
      message: "Enter token Bearer supersecret123",
      defaultPrompt: "ct_live_secret_do_not_expose",
      url: "https://example.com/items",
    }
  );
  assert.equal(engine.getOpenDialog(1)?.type, "prompt");
  const readWhileDialog = await engine.readPage(1);
  assert.equal(readWhileDialog.open_dialog?.type, "prompt");
  assert.equal(readWhileDialog.open_dialog?.default_prompt, undefined);
  assert.doesNotMatch(readWhileDialog.open_dialog?.message || "", /supersecret123/);
  await assert.rejects(engine._evalIsolated(1, "1+1"), /handle_dialog/);
  await assert.rejects(engine.handleDialog(1, { name: "Claude", color: "#F97316" }, { accept: null }), /boolean/);

  // Handling dialog 1 while dialog 2 immediately opens preserves dialog 2
  const origSendCmd = api.debugger.sendCommand;
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "Page.handleJavaScriptDialog") {
      calls.push(["cdp", target.tabId, method, params]);
      api.debugger.onEvent.emit(
        { tabId: target.tabId },
        "Page.javascriptDialogOpening",
        { type: "alert", message: "Second alert!", url: "https://example.com/items" }
      );
      return {};
    }
    return origSendCmd(target, method, params);
  };
  const handled = await engine.handleDialog(1, { name: "Claude", color: "#F97316" }, { accept: true });
  assert.equal(handled.ok, true);
  assert.equal(handled.accepted, true);
  assert.equal(handled.open_dialog?.message, "Second alert!");
  assert.equal(engine.getOpenDialog(1)?.message, "Second alert!");

  // Explicit detach clears dialog state
  await engine.detachTab(1);
  assert.equal(engine.getOpenDialog(1), null);

  // Synchronous dialog opened during a pending CDP command unblocks immediately (no deadlock!)
  await engine.ensureAttached(1);
  const hungCmd = deferred();
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "Runtime.evaluate" && String(params.expression || "").includes("window.innerWidth")) {
      return { result: { value: { w: 1280, h: 800 } } };
    }
    if (method === "Input.dispatchMouseEvent" && params.type === "mousePressed") {
      setTimeout(() => {
        api.debugger.onEvent.emit(
          { tabId: target.tabId },
          "Page.javascriptDialogOpening",
          { type: "alert", message: "Sync alert!", url: "https://example.com" }
        );
      }, 5);
      return hungCmd.promise;
    }
    return origSendCmd(target, method, params);
  };
  const clickRes = await engine.click(1, { name: "Claude", color: "#F97316" }, { x: 10, y: 10, allowSensitive: true });
  assert.equal(clickRes.ok, true);
  assert.equal(clickRes.open_dialog?.type, "alert");
  assert.equal(clickRes.open_dialog?.message, "Sync alert!");
  hungCmd.resolve({});

  // Start-of-string secret redaction
  assert.doesNotMatch(redactTokenLike("password=demo123"), /demo123/);

  // send() must immediately reject when a dialog is already open, and typeText must not send Input.insertText
  let insertTextSent = false;
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "Input.insertText") insertTextSent = true;
    return origSendCmd(target, method, params);
  };
  const typedWhileDialog = await engine.typeText(1, { name: "Claude", color: "#F97316" }, { text: "hello", allowSensitive: true });
  assert.equal(insertTextSent, false);
  assert.equal(typedWhileDialog.ok, false);
  assert.equal(typedWhileDialog.blocked_by_dialog, true);
  assert.equal(typedWhileDialog.typed_length, 0);
  assert.equal(typedWhileDialog.open_dialog?.type, "alert");
  const typedRefWhileDialog = await engine.typeText(1, { name: "Claude", color: "#F97316" }, { ref: "e1", clear_first: true, text: "hello", allowSensitive: true });
  assert.equal(typedRefWhileDialog.ok, false);
  assert.equal(typedRefWhileDialog.blocked_by_dialog, true);
  assert.equal(typedRefWhileDialog.typed_length, 0);
  const formWhileDialog = await engine.formInput(1, { name: "Claude", color: "#F97316" }, { ref: "e1", value: "abc", allowSensitive: true });
  assert.equal(formWhileDialog.ok, false);
  assert.equal(formWhileDialog.updated, false);
  assert.equal(formWhileDialog.blocked_by_dialog, true);

  // wait() short-circuits immediately when a dialog is open
  const waitWithDialog = await engine.wait(1, { seconds: 5.0 });
  assert.equal(waitWithDialog.ok, true);
  assert.equal(waitWithDialog.settled_early, true);
  assert.equal(waitWithDialog.reason, "dialog_open");
  api.debugger.sendCommand = origSendCmd;
}

// Phase 2 tests: smart waits, inflight network tracking, coordinate bounds, DevTools attach error
{
  const { api } = mockBrowser();
  const engine = new CdpEngine();
  await engine.ensureAttached(1);

  // Elapsed-time credit
  engine.lastActionAt.set(1, Date.now() - 2500);
  const credited = await engine.wait(1, { seconds: 1.5, credit_elapsed: true });
  assert.equal(credited.ok, true);
  assert.equal(credited.settled_early, true);
  assert.equal(credited.reason, "elapsed_credited");
  assert.equal(credited.waited_seconds, 0);

  // In-flight network request tracking ignores WebSocket and clears on loadingFinished
  api.debugger.onEvent.emit({ tabId: 1 }, "Network.requestWillBeSent", { requestId: "r1", type: "Fetch", request: { url: "https://example.com/api" } });
  api.debugger.onEvent.emit({ tabId: 1 }, "Network.requestWillBeSent", { requestId: "ws1", type: "WebSocket", request: { url: "wss://example.com/ws" } });
  assert.equal(engine._countInflightRequests(1), 1);
  api.debugger.onEvent.emit({ tabId: 1 }, "Network.loadingFinished", { requestId: "r1" });
  assert.equal(engine._countInflightRequests(1), 0);

  // Out-of-bounds coordinates (including exact boundary 1280x800) rejected on click/hover/drag
  const origSend = api.debugger.sendCommand;
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "Runtime.evaluate" && String(params.expression || "").includes("window.innerWidth")) {
      return { result: { value: { w: 1280, h: 800 } } };
    }
    return origSend(target, method, params);
  };
  await assert.rejects(
    engine.click(1, { name: "Claude", color: "#F97316" }, { x: 1280, y: 800, allowSensitive: true }),
    /outside the viewport \(1280x800\)/
  );
  await assert.rejects(
    engine.hover(1, { name: "Claude", color: "#F97316" }, { x: -1, y: 100, allowSensitive: true }),
    /outside the viewport \(1280x800\)/
  );
  await assert.rejects(
    engine.drag(1, { name: "Claude", color: "#F97316" }, { from_x: 10, from_y: 10, to_x: 1280, to_y: 10, allowSensitive: true }),
    /outside the viewport \(1280x800\)/
  );

  // Fail closed when viewport cannot be verified
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "Runtime.evaluate" && String(params.expression || "").includes("window.innerWidth")) {
      throw new Error("Execution context destroyed");
    }
    return origSend(target, method, params);
  };
  await assert.rejects(
    engine.click(1, { name: "Claude", color: "#F97316" }, { x: 10, y: 10, allowSensitive: true }),
    /Could not verify viewport bounds/
  );

  // wait() respects hard cap and does not falsely report dom_and_network_quiet when request arrives mid-eval
  engine.lastActionAt.delete(1);
  engine.lastNetworkActivityAt.delete(1);
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "Runtime.evaluate" && String(params.expression || "").includes("__cthruQuietObs")) {
      api.debugger.onEvent.emit({ tabId: 1 }, "Network.requestWillBeSent", { requestId: "late1", type: "Fetch", request: { url: "https://example.com/slow" } });
      await new Promise((r) => setTimeout(r, 400));
      return { result: { value: { readyState: "complete", quietMs: 500 } } };
    }
    return origSend(target, method, params);
  };
  const t0 = Date.now();
  const boundedWait = await engine.wait(1, { seconds: 0.25, credit_elapsed: false, wait_for_quiet: true });
  const elapsedWait = Date.now() - t0;
  assert.equal(boundedWait.reason, "timeout");
  assert.ok(elapsedWait < 420, `wait() exceeded hard cap (${elapsedWait}ms)`);
  api.debugger.onEvent.emit({ tabId: 1 }, "Network.loadingFinished", { requestId: "late1" });

  // Timed-out wait() probe must NEVER retry, reattach, or continue ensureIsolatedWorld after operation ends
  engine.lastNetworkActivityAt.delete(1);
  engine.isolatedWorlds.delete(1);
  let probeInvoked = false;
  let createWorldAfterTimeout = false;
  let unexpectedAttachAfterTimeout = false;
  const savedAttach = api.debugger.attach;
  api.debugger.attach = async () => {
    unexpectedAttachAfterTimeout = true;
    throw new Error("Should not reattach after timed-out probe");
  };
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "Page.getFrameTree") {
      probeInvoked = true;
      await new Promise((r) => setTimeout(r, 250));
      return { frameTree: { frame: { id: "frame-1" } } };
    }
    if (method === "Page.createIsolatedWorld") {
      createWorldAfterTimeout = true;
      return { executionContextId: 99 };
    }
    return origSend(target, method, params);
  };
  const op = { signal: new AbortController().signal, check() {}, verifyTab() {} };
  const timedOutWait = await engine.enqueueTab(1, () => engine.wait(1, { seconds: 0.25, credit_elapsed: false, wait_for_quiet: true }), op);
  assert.equal(timedOutWait.reason, "timeout");
  assert.equal(probeInvoked, true);
  engine.attachedTabs.delete(1);
  await new Promise((r) => setTimeout(r, 280));
  assert.equal(createWorldAfterTimeout, false);
  assert.equal(unexpectedAttachAfterTimeout, false);
  api.debugger.attach = savedAttach;
  engine.attachedTabs.add(1);

  // formInput on contenteditable executes injected expression and throws actionable error (not ReferenceError)
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "Runtime.evaluate") {
      const expr = String(params.expression || "");
      if (expr.includes("isContentEditable") && expr.includes("rich-text")) {
        const fakeEl = {
          tagName: "DIV",
          isContentEditable: true,
          isConnected: true,
          focus() {},
          getAttribute() { return ""; },
          closest() { return null; },
        };
        const sandbox = {
          HTMLInputElement: { prototype: {} },
          HTMLTextAreaElement: { prototype: {} },
          HTMLSelectElement: { prototype: {} },
          Event: class Event {},
          __fakeEl: fakeEl,
        };
        try {
          runInNewContext(
            `globalThis.__cthruReg = { map: new Map([["e7", new WeakRef(__fakeEl)]]), rev: new WeakMap([[__fakeEl, "e7"]]), next: 7 }; ${expr}`,
            sandbox
          );
        } catch (err) {
          return { exceptionDetails: { exception: { description: err.message } } };
        }
      }
      if (expr.includes("__cthruLookupRef")) {
        return {
          result: {
            value: {
              ref: "e7",
              tag: "div",
              sensitive: false,
              inViewport: true,
              label: "Compose",
              rect: { x: 10, y: 10, width: 100, height: 40, cx: 60, cy: 30 },
            },
          },
        };
      }
    }
    return origSend(target, method, params);
  };
  await assert.rejects(
    engine.formInput(1, { name: "Claude", color: "#F97316" }, { ref: "e7", value: "hello", allowSensitive: true }),
    /rich-text \(contenteditable\) editor.*click\(ref="e7"\).*type_text/
  );
  api.debugger.sendCommand = origSend;

  // DevTools attach conflict returns actionable message mentioning DevTools
  await engine.detachTab(1);
  const origAttach = api.debugger.attach;
  api.debugger.attach = async () => {
    throw new Error("Another debugger is already attached to the tab with id: 1.");
  };
  await assert.rejects(engine.ensureAttached(1), /Close DevTools/i);
  api.debugger.attach = origAttach;
}

// Phase 3 tests: iframe ref parsing, same-origin/cross-origin/blocked-domain filtering, and coordinate translation
{
  const { api } = mockBrowser();
  const engine = new CdpEngine();
  await engine.ensureAttached(1);

  assert.deepEqual(engine._parseRef("f2_e14"), { rawRef: "f2_e14", frameKey: "f2", localRef: "e14" });
  assert.deepEqual(engine._parseRef("e5"), { rawRef: "e5", frameKey: null, localRef: "e5" });

  const origSend = api.debugger.sendCommand;
  let createdFrames = [];
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "Page.getFrameTree") {
      return {
        frameTree: {
          frame: { id: "main", url: "https://app.example.com/page" },
          childFrames: [
            { frame: { id: "child-same", url: "https://app.example.com/widget" } },
            { frame: { id: "child-blank", url: "about:blank" } },
            { frame: { id: "child-cross", url: "https://widgets.other.org/embed" } },
            { frame: { id: "child-blocked", url: "https://1password.com/vault" } },
          ],
        },
      };
    }
    if (method === "DOM.getFrameOwner") {
      return { backendNodeId: params.frameId === "child-same" ? 101 : 102 };
    }
    if (method === "DOM.getBoxModel") {
      return { model: { content: [100, 200, 500, 200, 500, 600, 100, 600] } };
    }
    if (method === "Page.createIsolatedWorld") {
      createdFrames.push(params.frameId);
      if (params.frameId === "main") return { executionContextId: 10 };
      if (params.frameId === "child-same") return { executionContextId: 21 };
      if (params.frameId === "child-blank") return { executionContextId: 24 };
      if (params.frameId === "child-cross") return { executionContextId: 22 };
      return { executionContextId: 23 };
    }
    if (method === "Runtime.evaluate") {
      if (params.contextId === 10) {
        return {
          result: {
            value: {
              url: "https://app.example.com/page",
              title: "Main Page",
              viewport: { width: 1280, height: 800, scrollY: 0 },
              ref_count: 1,
              truncated: false,
              refs: { e1: { tag: "button", role: "button", sensitive: false } },
              text: '[e1] button "Top"',
            },
          },
        };
      }
      if (params.contextId === 21) {
        const expr = String(params.expression || "");
        if (expr.includes("inViewport")) {
          return {
            result: {
              value: {
                __cthruFrameEnvelope: true,
                liveUrl: "https://app.example.com/widget",
                liveOrigin: "https://app.example.com",
                value: {
                  ref: "f1_e1",
                  tag: "button",
                  sensitive: false,
                  inViewport: true,
                  viewport: { width: 400, height: 400 },
                  rect: { x: 20, y: 30, width: 80, height: 24, cx: 60, cy: 42 },
                  label: "Inside Widget",
                },
              },
            },
          };
        }
        return {
          result: {
            value: {
              lines: ['[f1_e1] button "Inside Widget"'],
              refs: { f1_e1: { tag: "button", role: "button", sensitive: false, rect: { x: 20, y: 30, width: 80, height: 24 } } },
              truncated: false,
            },
          },
        };
      }
      if (params.contextId === 24) {
        return {
          result: {
            value: {
              liveUrl: "about:blank",
              liveOrigin: "https://app.example.com",
              lines: ['[f2_e1] textbox "Editor Body"'],
              refs: { f2_e1: { tag: "body", role: "textbox", sensitive: false, rect: { x: 2, y: 2, width: 200, height: 100 } } },
              truncated: false,
            },
          },
        };
      }
      if (params.contextId === 22) {
        return {
          result: {
            value: {
              lines: ['[f3_e1] link "Cross Origin"'],
              refs: { f3_e1: { tag: "a", role: "link", sensitive: false, rect: { x: 5, y: 5, width: 50, height: 20 } } },
              truncated: false,
            },
          },
        };
      }
    }
    return origSend(target, method, params);
  };

  // In work_strict mode, same-origin + same-origin about:blank iframes are read; cross-origin & blocked skipped
  engine.setPolicy({ strict: true, extraBlockedDomains: [] });
  createdFrames = [];
  const strictRead = await engine.readPage(1, { strict: true });
  assert.equal(strictRead.iframe_count, 2);
  assert.deepEqual(strictRead.iframe_summary, { total: 4, read: 2, skipped: 2 });
  assert.match(strictRead.text, /\[f1_e1\] button "Inside Widget"/);
  assert.match(strictRead.text, /Editor Body/);
  assert.doesNotMatch(strictRead.text, /Cross Origin/);
  assert.ok(!createdFrames.includes("child-blocked"));
  assert.ok(!createdFrames.includes("child-cross"));

  // Resolving f1_e1 translates rect by iframe viewport offset (100, 200)
  const resolvedIframeRef = await engine.resolveRef(1, "f1_e1");
  assert.equal(resolvedIframeRef.rect.cx, 160);
  assert.equal(resolvedIframeRef.rect.cy, 242);

  // In home_balanced (strict: false), allowed cross-origin iframe is also read, blocked domain still skipped
  engine.setPolicy({ strict: false, extraBlockedDomains: [] });
  createdFrames = [];
  const balancedRead = await engine.readPage(1, { strict: false });
  assert.equal(balancedRead.iframe_count, 3);
  assert.deepEqual(balancedRead.iframe_summary, { total: 4, read: 3, skipped: 1 });
  assert.match(balancedRead.text, /\[f3_e1\] link "Cross Origin"/);
  assert.ok(!createdFrames.includes("child-blocked"));

  // Switching back to work_strict immediately blocks cached cross-origin ref f3_e1
  engine.setPolicy({ strict: true, extraBlockedDomains: [] });
  await assert.rejects(engine.resolveRef(1, "f3_e1"), /Work Strict.*cross-origin/i);

  // Overlapping sibling iframe with a different frameId OR missing frameId fails closed
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "DOM.getNodeForLocation") {
      return { backendNodeId: 555, frameId: "different-overlay-frame" };
    }
    return origSend(target, method, params);
  };
  await assert.rejects(
    engine._assertFrameHitTestSafe(1, "f1", 160, 242, false, true),
    /different frame.*overlays the target iframe/i
  );
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "DOM.getNodeForLocation") {
      return { backendNodeId: 555 }; // missing frameId must fail closed
    }
    return origSend(target, method, params);
  };
  await assert.rejects(
    engine._assertFrameHitTestSafe(1, "f1", 160, 242, false, true),
    /could not verify target frame identity/i
  );

  // _assertFrameActiveElementSafe rejects when target iframe does not have focus
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "Runtime.evaluate" && params.contextId === 10) {
      return { result: { value: "IFRAME" } };
    }
    if (method === "Runtime.evaluate" && params.contextId === 21) {
      return {
        result: {
          value: {
            __cthruFrameEnvelope: true,
            liveUrl: "https://app.example.com/widget",
            liveOrigin: "https://app.example.com",
            value: { status: "not_focused", sensitive: true },
          },
        },
      };
    }
    return origSend(target, method, params);
  };
  await assert.rejects(
    engine._assertFrameActiveElementSafe(1, "f1", false),
    /target iframe does not have focus/i
  );

  // Pre-execution origin check prevents mutating expression from running on an opaque origin in work_strict
  let mutated = false;
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "Runtime.evaluate" && params.contextId === 21) {
      const ctx = {
        location: { href: "https://app.example.com/widget" },
        window: { origin: "null" },
        __mutate: () => { mutated = true; return true; },
      };
      try {
        const val = runInNewContext(String(params.expression || ""), ctx);
        return { result: { value: val } };
      } catch (err) {
        return { exceptionDetails: { exception: { description: err.message } } };
      }
    }
    return origSend(target, method, params);
  };
  await assert.rejects(
    engine._evalInFrame(1, "f1", "__mutate()"),
    /opaque or unverifiable origin/i
  );
  assert.equal(mutated, false);

  // Overlapping non-iframe element on top document blocks iframe hit-test
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "DOM.getNodeForLocation") {
      return { backendNodeId: 101, frameId: "child-same" };
    }
    if (method === "Runtime.evaluate" && params.contextId === 10 && String(params.expression || "").includes("elementFromPoint")) {
      return { result: { value: "INPUT" } };
    }
    return origSend(target, method, params);
  };
  await assert.rejects(
    engine._assertFrameHitTestSafe(1, "f1", 160, 242, false, true),
    /overlays the target iframe/i
  );

  // Monotonic frame keys: detaching child-same and adding a new frame never reuses f1
  api.debugger.onEvent.emit({ tabId: 1 }, "Page.frameDetached", { frameId: "child-same" });
  const nextKey = engine._getOrAssignFrameKey(1, "child-new");
  assert.notEqual(nextKey, "f1");

  // All C-Thru credential prefixes redacted in JS policy too, without swallowing closing punctuation
  assert.doesNotMatch(redactTokenLike("ctadm_1 ctdev_2 ctc_3"), /ctadm_1|ctdev_2|ctc_3/);
  assert.equal(redactTokenLike("(password=test123)"), "(password=[REDACTED])");

  // readNetworkRequests filters chrome-extension:// / data: noise, labels redirects, omits empty statusText, and returns summary
  engine.networkLogs.delete(1);
  engine.networkMap.delete(1);
  engine.collectEventsAfter.delete(1);
  const nowSec = Date.now() / 1000;
  api.debugger.onEvent.emit({ tabId: 1 }, "Network.requestWillBeSent", {
    requestId: "r-ext",
    wallTime: nowSec,
    type: "Script",
    request: { method: "GET", url: "chrome-extension://abc/content.js", headers: { a: "1" } },
  });
  api.debugger.onEvent.emit({ tabId: 1 }, "Network.requestWillBeSent", {
    requestId: "r-redir",
    wallTime: nowSec,
    type: "Document",
    request: { method: "GET", url: "https://iana.org/domains/example", headers: { a: "1" } },
  });
  api.debugger.onEvent.emit({ tabId: 1 }, "Network.requestWillBeSent", {
    requestId: "r-redir",
    wallTime: nowSec,
    type: "Document",
    redirectResponse: { status: 301, statusText: "", headers: { Location: "https://www.iana.org/help/example-domains" } },
    request: { method: "GET", url: "https://www.iana.org/help/example-domains", headers: { a: "1" } },
  });
  api.debugger.onEvent.emit({ tabId: 1 }, "Network.responseReceived", {
    requestId: "r-redir",
    response: { status: 200, statusText: "", mimeType: "text/html", headers: { b: "2" } },
  });
  api.debugger.onEvent.emit({ tabId: 1 }, "Network.requestWillBeSent", {
    requestId: "r-404",
    wallTime: nowSec,
    type: "Fetch",
    request: { method: "GET", url: "https://www.iana.org/missing", headers: {} },
  });
  api.debugger.onEvent.emit({ tabId: 1 }, "Network.responseReceived", {
    requestId: "r-404",
    response: { status: 404, statusText: "Not Found", mimeType: "application/json", headers: {} },
  });

  const netCompact = engine.readNetworkRequests(1, {});
  assert.deepEqual(netCompact.summary, { total: 3, returned: 3, failed: 1 });
  assert.equal(netCompact.requests[0].status, 301);
  assert.equal(netCompact.requests[0].redirected_to, "https://www.iana.org/help/example-domains");
  assert.equal("statusText" in netCompact.requests[0], false);
  assert.equal(netCompact.requests[0].requestHeaders, undefined);
  assert.equal(netCompact.requests[1].status, 200);
  assert.equal("statusText" in netCompact.requests[1], false);
  assert.equal(netCompact.requests[2].statusText, "Not Found");

  const netFailed = engine.readNetworkRequests(1, { failed_only: true });
  assert.deepEqual(netFailed.summary, { total: 3, returned: 1, failed: 1 });
  assert.equal(netFailed.requests[0].url, "https://www.iana.org/missing");

  const netFull = engine.readNetworkRequests(1, { include_headers: true, include_internal: true, current_page_only: false });
  assert.equal(netFull.requests.length, 4);
  assert.deepEqual(netFull.requests[0].requestHeaders, { a: "1" });

  // Navigation generation scoping: navigating to a new Document excludes prior page failures when current_page_only=true
  api.debugger.onEvent.emit({ tabId: 1 }, "Network.requestWillBeSent", {
    requestId: "r-page2",
    wallTime: nowSec + 5,
    type: "Document",
    request: { method: "GET", url: "https://example.org/next", headers: {} },
  });
  api.debugger.onEvent.emit({ tabId: 1 }, "Network.responseReceived", {
    requestId: "r-page2",
    response: { status: 200, statusText: "", mimeType: "text/html", headers: {} },
  });
  const netCurPage = engine.readNetworkRequests(1, {});
  assert.deepEqual(netCurPage.summary, { total: 1, returned: 1, failed: 0 });
  assert.equal(netCurPage.requests[0].url, "https://example.org/next");
  const netAllPages = engine.readNetworkRequests(1, { current_page_only: false });
  assert.equal(netAllPages.summary.failed, 1);

  // file_upload policy: always prompts in work_strict and home_balanced (even on approved domain), blocked in read_only
  assert.equal(
    evaluateActionPolicy({
      tool: "file_upload",
      safetyMode: "home_balanced",
      currentUrl: "https://app.example.com/upload",
      approvedDomains: new Set(["claude:app.example.com"]),
      agentId: "claude",
    }).decision,
    "prompt"
  );
  assert.equal(
    evaluateActionPolicy({
      tool: "file_upload",
      safetyMode: "read_only",
      currentUrl: "https://app.example.com/upload",
      approvedDomains: new Set(["claude:app.example.com"]),
      agentId: "claude",
    }).decision,
    "deny"
  );
  // file_upload is high-risk for OS notifications (requires opening side panel, never 1-click Allow)
  assert.equal(isHighRiskApprovalNotification({ tool: "file_upload", sensitive: false }), true);
  // file_upload validation: rejects host path traversal, file:// tabs, mid-string '=' base64, and both ref+x/y
  assert.equal(
    evaluateActionPolicy({
      tool: "file_upload",
      safetyMode: "autonomous",
      currentUrl: "file:///tmp/index.html",
      approvedDomains: new Set(),
      agentId: "claude",
    }).decision,
    "deny"
  );
  await assert.rejects(
    engine.fileUpload(1, { id: "claude", name: "Claude" }, { ref: "e1", x: 10, y: 10, files: [{ name: "a.txt", content_base64: "YQ==" }] }),
    /not both/i
  );
  await assert.rejects(
    engine.fileUpload(1, { id: "claude", name: "Claude" }, { ref: "e1", files: [{ name: "../etc/passwd", content_base64: "YQ==" }] }),
    /Invalid filename/i
  );
  await assert.rejects(
    engine.fileUpload(1, { id: "claude", name: "Claude" }, { ref: "e1", files: [{ name: "a.txt", content_base64: "YQ=a" }] }),
    /Invalid base64/i
  );

  // CdpEngine.click installs and cleans up the _blank interceptor and returns _interceptedNewTabUrls
  let blankInstalled = false;
  let blankCleaned = false;
  api.debugger.sendCommand = async (target, method, params) => {
    if (method === "Runtime.evaluate") {
      const expr = String(params.expression || "");
      if (expr.includes("window.__cthruBlankGuard = guard")) {
        blankInstalled = true;
        return { result: { value: true } };
      }
      if (expr.includes("delete window.__cthruBlankGuard")) {
        blankCleaned = true;
        return { result: { value: ["https://www.iana.org/help/example-domains", "javascript:alert(1)"] } };
      }
      if (expr.includes("window.innerWidth")) {
        return { result: { value: { w: 1200, h: 800 } } };
      }
      if (expr.includes("elementFromPoint")) {
        return { result: { value: { status: "known", sensitive: false, label: "Learn more" } } };
      }
    }
    return origSend(target, method, params);
  };
  const clickOut = await engine.click(1, { id: "claude", name: "Claude" }, { x: 100, y: 100, _skipOutcome: true });
  assert.equal(blankInstalled, true);
  assert.equal(blankCleaned, true);
  assert.deepEqual(clickOut._interceptedNewTabUrls, ["https://www.iana.org/help/example-domains"]);
  api.debugger.sendCommand = origSend;
}

for (const path of await readdir(extensionRoot, { recursive: true })) {
  if (!path.endsWith(".js")) continue;
  const source = await readFile(new URL(path, extensionRoot), "utf8");
  assert.doesNotMatch(source, /innerHTML|outerHTML|insertAdjacentHTML/i, path);
}

// Show an agent once: nothing secret in a step or an address, and repeats fold together.
{
  assert.equal(cleanRecordedStep({ do: "open", value: "https://evil.example" }), null, "pages can't add addresses");
  assert.equal(cleanRecordedStep({ do: "eval" }), null);
  assert.deepEqual(cleanRecordedStep({ do: "secret", value: "hunter2", label: "hunter2" }), { do: "secret", value: "secret" });
  assert.equal(cleanRecordedStep({ do: "type", label: "a", value: "b", ask: false }).ask, true, "typed text is hidden at first");
  assert.equal(recordedUrl("https://a.example/x?id=1", { keepQuery: true }), "https://a.example/x?id=1");
  assert.equal(recordedUrl("https://a.example/x?token=abc", { keepQuery: true }), "https://a.example/x");
  assert.equal(recordedUrl("https://a.example/x?q=typed#y"), "https://a.example/x");
  const add = (...steps) => steps.reduce(addRecordedStep, []);
  const type = (value, label = "Name") => ({ do: "type", label, value, ask: true });
  assert.deepEqual(add(type("a"), type("ab"), type("c", "City")).map((step) => step.value), ["ab", "c"]);
  assert.equal(add({ do: "check", label: "x" }, { do: "uncheck", label: "x" }).length, 1);
  assert.equal(add({ do: "click", label: "Next" }, { do: "click", label: "Next" }).length, 2, "two clicks can both matter");
  assert.ok(!describeStep(type("private"), { live: true }).join().includes("private"));
  assert.ok(!describeStep(type("private")).join().includes("private"));
}

console.log("All extension policy tests passed!");
