import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { runInNewContext } from "node:vm";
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
      onRemoved: event(), onUpdated: event(),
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
    session: { cthru_owned_groups_v2: { claude: [11], hermes: [22] } },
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
    session: { cthru_owned_groups_v2: { claude: [11] } },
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

for (const path of await readdir(extensionRoot, { recursive: true })) {
  if (!path.endsWith(".js")) continue;
  const source = await readFile(new URL(path, extensionRoot), "utf8");
  assert.doesNotMatch(source, /innerHTML|outerHTML|insertAdjacentHTML/i, path);
}

console.log("All extension policy tests passed!");
