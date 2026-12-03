import assert from "node:assert/strict";
import {
  ExtensionRateLimiter,
  checkUrlAllowed,
  evaluateActionPolicy,
  scrubHeaders,
  scrubUrl,
  validateHubUrl,
} from "../extension/shared/policy.js";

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
assert.ok(!scrubUrl("https://app.example.com/cb#access_token=frag999&state=ok").includes("frag999"));
assert.ok(scrubUrl("https://app.example.com/cb#access_token=frag999&state=ok").includes("state=ok"));
assert.ok(!scrubUrl("https://spa.example.com/#/cb?id_token=jwt888&tab=1").includes("jwt888"));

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

console.log("All extension policy tests passed!");
