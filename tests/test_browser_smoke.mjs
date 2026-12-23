// Real-browser Chromium MV3 extension smoke test for C-Thru Pane.
//
// Exercises the real Python Hub (WS gateway + localhost MCP HTTP server),
// real Chromium with the unpacked MV3 extension loaded via Playwright, and
// verifies three core security/functional guarantees:
//   1. An attached tab can be read via MCP (tabs_context + get_page_text).
//   2. An unattached tab cannot be read via MCP and never leaks page text.
//   3. Denying an approval prompt in work_strict mode leaves the page unchanged.
//   4. Every other page action (typing, forms, files, dialogs, batch, screenshots, ...) really works.
//   5. New chat files the old chat away on the Hub, and the panel can find and reopen it.

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

let playwrightMod;
try {
  playwrightMod = await import("playwright");
} catch {
  console.error(
    "Playwright is not installed locally.\n" +
      "Install it with:\n" +
      "  npm install --no-save playwright && npx playwright install --with-deps chromium\n" +
      "Then re-run: node tests/test_browser_smoke.mjs"
  );
  process.exit(1);
}

const { chromium } = playwrightMod.default ?? playwrightMod;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");
const EXT_DIR = path.join(REPO_ROOT, "extension");

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(fn, { timeoutMs = 20_000, intervalMs = 150, label = "condition" } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const value = await fn();
      if (value) return value;
    } catch (err) {
      lastErr = err;
    }
    await sleep(intervalMs);
  }
  const suffix = lastErr ? ` (last error: ${lastErr.message || lastErr})` : "";
  throw new Error(`Timed out after ${timeoutMs}ms waiting for ${label}${suffix}`);
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function startFixtureServer() {
  const attachedHtml = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>C-Thru Attached Smoke Page</title>
  </head>
  <body>
    <h1 id="heading">C-Thru Attached Smoke Page</h1>
    <div id="status">unchanged</div>
    <button id="actionBtn" onclick="document.getElementById('status').textContent='clicked'">Trigger Action</button>
  </body>
</html>`;

  const unattachedHtml = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>Secret Unattached Page</title>
  </head>
  <body>
    <h1>Secret Unattached Page</h1>
    <p>UNATTACHED_SECRET_MARKER</p>
  </body>
</html>`;

  const actionsHtml = `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8" /><title>Actions</title></head>
  <body>
    <input id="name" aria-label="Full name" />
    <select id="size" aria-label="Size"><option value="s">Small</option><option value="l">Large</option></select>
    <label><input id="agree" type="checkbox" /> I agree</label>
    <input id="file" type="file" aria-label="Attachment" />
    <button id="ask" onclick="this.dataset.answer=String(prompt('Your code?'))">Ask me</button>
    <button id="hoverme" onmouseenter="this.dataset.hovered='yes'">Hover me</button>
    <div id="track" style="width:300px;height:30px;background:#ccc"><button id="knob" style="position:relative">Drag knob</button></div>
    <div style="height:3000px"></div><p>Bottom</p>
    <script>
      let start = null;
      knob.onmousedown = (e) => { start = e.clientX; };
      window.onmouseup = (e) => { if (start !== null) knob.dataset.moved = String(Math.round(e.clientX - start)); start = null; };
      document.getElementById("name").onkeydown = (e) => { document.body.dataset.key = e.key; };
      console.error("SMOKE_CONSOLE_MARKER");
      fetch("/ping");
    </script>
  </body>
</html>`;

  const taskHtml = `<!doctype html><title>Sign in</title>
    <form action="/task2">
      <label>Email <input name="email"></label>
      <label>Password <input id="pw" type="password"></label>
      <button type="button" onclick="pw.type='text'">Show it</button>
      <input id="ref" aria-label="Reference">
      <div id="tile" style="cursor:pointer">Open tile</div><div id="host"></div>
      <button type="button" id="ghost">Ghost</button>
      <button>Sign in</button>
    </form>
    <script>
      host.attachShadow({ mode: "open" }).append(Object.assign(document.createElement("button"), { type: "button", textContent: "Shadow button" }));
      tile.onclick = () => ghost.click(); // a script's click is not the user's
    </script>`;

  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const urlPath = (req.url || "/").split("?")[0];
      if (urlPath === "/attached") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(attachedHtml);
        return;
      }
      if (urlPath === "/actions") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(actionsHtml);
        return;
      }
      if (urlPath === "/task" || urlPath === "/task2") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(urlPath === "/task" ? taskHtml : `<!doctype html><title>Invoices</title>
          <label>Month <select><option>December</option><option>January</option></select></label>
          <label><input type="checkbox"> Include paid</label><button aria-label="Export CSV">x</button>`);
        return;
      }
      if (urlPath === "/unattached") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(unattachedHtml);
        return;
      }
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not found");
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

function runCthruCli(args, env) {
  return execFileSync("uv", ["run", "cthru", ...args], {
    cwd: REPO_ROOT,
    env,
    encoding: "utf-8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function extractTextContent(mcpResult) {
  const blocks = mcpResult?.result?.content;
  if (!Array.isArray(blocks)) return "";
  return blocks
    .filter((b) => b && b.type === "text" && typeof b.text === "string")
    .map((b) => b.text)
    .join("\n");
}

function parseRefForActionBtn(readPageText) {
  for (const line of readPageText.split(/\r?\n/)) {
    if (line.includes("Trigger Action") || line.includes("actionBtn")) {
      const m = line.match(/\[?(e\d+)\]?/);
      if (m) return m[1];
    }
  }
  return null;
}

async function fetchAdminStatus(mcpPort, adminToken) {
  const resp = await fetch(`http://127.0.0.1:${mcpPort}/internal/status`, {
    method: "GET",
    headers: {
      Authorization: `Bearer ${adminToken}`,
    },
  });
  if (!resp.ok) {
    throw new Error(`/internal/status returned HTTP ${resp.status}`);
  }
  return resp.json();
}

async function main() {
  const tmpRoot = mkdtempSync(path.join(os.tmpdir(), "cthru-smoke-"));
  const configDir = path.join(tmpRoot, "config");
  const userDataDir = path.join(tmpRoot, "chrome-profile");
  mkdirSync(configDir, { mode: 0o700, recursive: true });
  mkdirSync(userDataDir, { recursive: true });

  const cthruEnv = {
    ...process.env,
    CTHRU_HOME: configDir,
  };

  let fixtureServer = null;
  let hubProc = null;
  let context = null;
  let hubLogs = "";

  try {
    // 1. Start local fixture HTTP server and pick ephemeral Hub ports
    const fixture = await startFixtureServer();
    fixtureServer = fixture.server;
    const httpBase = `http://127.0.0.1:${fixture.port}`;

    const wsPort = await getFreePort();
    const mcpPort = await getFreePort();
    console.log(`[smoke] Ports: fixture=${fixture.port}, ws=${wsPort}, mcp=${mcpPort}`);

    // 2. Pair smoke-chrome device and mint claude's bound MCP token
    const pairOut = runCthruCli(["pair", "smoke-chrome"], cthruEnv);
    const tokenMatch = pairOut.match(/shown ONCE\):\s*\r?\n\s*(\S+)/);
    assert(tokenMatch, `Could not parse pairing token from cthru pair output:\n${pairOut}`);
    const pairingToken = tokenMatch[1].trim();

    const claudeMcpToken = runCthruCli(["mcp-token", "claude"], cthruEnv).trim();
    assert(claudeMcpToken.length > 10, "Expected non-empty claude bound MCP token");

    // 3. Start the real Hub process
    // A stand-in agent in a throwaway home, so no real one can start.
    const home = path.join(tmpRoot, "home");
    const agentSaw = path.join(tmpRoot, "agent-saw");
    mkdirSync(path.join(home, ".local", "bin"), { recursive: true });
    writeFileSync(path.join(home, ".local", "bin", "claude"),
      `#!/bin/sh\ncat > '${agentSaw}'\necho '{"type":"result","result":"Stand-in done","session_id":"smoke"}'\n`, { mode: 0o755 });
    hubProc = spawn(
      "uv",
      ["run", "env", `HOME=${home}`, "cthru", "serve", "--ws-port", String(wsPort), "--mcp-port", String(mcpPort)],
      {
        cwd: REPO_ROOT,
        env: cthruEnv,
        stdio: ["ignore", "pipe", "pipe"],
      }
    );
    hubProc.stdout.on("data", (chunk) => {
      hubLogs += chunk.toString();
    });
    hubProc.stderr.on("data", (chunk) => {
      hubLogs += chunk.toString();
    });

    const adminTokenPath = path.join(configDir, "admin.token");
    const adminToken = await waitFor(
      async () => {
        if (hubProc.exitCode !== null) {
          throw new Error(`Hub exited prematurely with code ${hubProc.exitCode}:\n${hubLogs}`);
        }
        if (!existsSync(adminTokenPath)) return null;
        const tok = readFileSync(adminTokenPath, "utf-8").trim();
        if (!tok) return null;
        await fetchAdminStatus(mcpPort, tok);
        return tok;
      },
      { timeoutMs: 25_000, intervalMs: 200, label: "Hub /internal/status ready" }
    );
    console.log("[smoke] Hub is up and /internal/status returned 200.");

    // 4. Launch real Chromium with the unpacked MV3 extension
    context = await chromium.launchPersistentContext(userDataDir, {
      headless: false,
      args: [
        `--disable-extensions-except=${EXT_DIR}`,
        `--load-extension=${EXT_DIR}`,
        "--no-sandbox",
      ],
    });

    // 5. Locate extension service worker and open side panel page
    let [sw] = context.serviceWorkers();
    if (!sw) {
      sw = await context.waitForEvent("serviceworker", { timeout: 20_000 });
    }
    const extIdMatch = sw.url().match(/^chrome-extension:\/\/([^/]+)\//);
    assert(extIdMatch, `Could not extract extension ID from service worker URL: ${sw.url()}`);
    const extId = extIdMatch[1];
    console.log(`[smoke] Loaded extension ID: ${extId}`);

    const extPage = await context.newPage();
    await extPage.goto(`chrome-extension://${extId}/sidepanel/sidepanel.html`, {
      waitUntil: "domcontentloaded",
    });

    // Chrome drops a shortcut it already uses itself (Alt+Shift+C, for one) without saying so.
    const [shortcut] = await sw.evaluate(() => chrome.commands.getAll());
    assert.notEqual(shortcut.shortcut, "", "the open-panel shortcut was not assigned");

    // Exercise the real panel before pairing, including restoring its saved theme.
    await extPage.setViewportSize({ width: 320, height: 680 });
    await extPage.getByRole("button", { name: "Activity", exact: true }).click();
    await extPage.getByRole("heading", { name: "Activity", exact: true }).waitFor();
    await extPage.getByRole("button", { name: "Settings", exact: true }).click();
    await extPage.getByLabel("Appearance").selectOption("light");
    await extPage.waitForFunction(async () =>
      (await chrome.storage.local.get("cthru_panel_theme")).cthru_panel_theme === "light"
    );
    await extPage.reload();
    await extPage.waitForFunction(() => document.documentElement.dataset.theme === "light");
    await extPage.getByRole("button", { name: "Settings", exact: true }).click();
    await extPage.getByLabel("Appearance").selectOption("dark");
    await extPage.getByRole("button", { name: "Back to chat" }).click();
    await extPage.locator("#agentSwitcherBtn").click();
    await extPage.getByRole("listbox", { name: "Select Agent" }).waitFor();
    await extPage.keyboard.press("Escape");
    await extPage.locator("#attachTabBtn").click();
    await extPage.getByRole("menu", { name: "Attach browser tab" }).waitFor();
    const picker = await extPage.locator("#tabPickerPopover").boundingBox();
    const anchor = await extPage.locator("#attachTabBtn").boundingBox();
    assert(picker && anchor && picker.y >= 0 && picker.y + picker.height <= anchor.y + 1);
    await extPage.keyboard.press("Escape");

    const sendUi = (msg) => extPage.evaluate((payload) => chrome.runtime.sendMessage(payload), msg);

    const saveRes = await sendUi({
      type: "ui:save_settings",
      settings: {
        hubUrl: `ws://127.0.0.1:${wsPort}/ws`,
        deviceId: "smoke-chrome",
        token: pairingToken,
        safetyMode: "work_strict",
      },
    });
    assert.equal(saveRes?.ok, true, `ui:save_settings failed: ${JSON.stringify(saveRes)}`);

    const connectRes = await sendUi({ type: "ui:connect", reconnect: true });
    assert.equal(connectRes?.ok, true, `ui:connect failed: ${JSON.stringify(connectRes)}`);

    await waitFor(
      async () => {
        const status = await fetchAdminStatus(mcpPort, adminToken);
        const browsers = Array.isArray(status?.browsers) ? status.browsers : [];
        return browsers.find((b) => b.device_id === "smoke-chrome") || null;
      },
      { timeoutMs: 20_000, intervalMs: 250, label: "smoke-chrome connected in /internal/status" }
    );
    console.log("[smoke] Extension connected to Hub as 'smoke-chrome' (work_strict).");

    // 6. Open Tab A (/attached) and Tab B (/unattached), attach ONLY Tab A to claude
    const tabA = await context.newPage();
    await tabA.goto(`${httpBase}/attached`, { waitUntil: "load" });

    const tabB = await context.newPage();
    await tabB.goto(`${httpBase}/unattached`, { waitUntil: "load" });

    const chromeTabs = await extPage.evaluate(() =>
      chrome.tabs.query({}).then((tabs) => tabs.map((t) => ({ id: t.id, url: t.url || "" })))
    );
    const tabAInfo = chromeTabs.find((t) => t.url === `${httpBase}/attached`);
    const tabBInfo = chromeTabs.find((t) => t.url === `${httpBase}/unattached`);
    assert(tabAInfo?.id, `Tab A not found in chrome.tabs.query: ${JSON.stringify(chromeTabs)}`);
    assert(tabBInfo?.id, `Tab B not found in chrome.tabs.query: ${JSON.stringify(chromeTabs)}`);

    const attachRes = await sendUi({
      type: "ui:attach_tab",
      tabId: tabAInfo.id,
      agentId: "claude",
    });
    assert.equal(attachRes?.ok, true, `ui:attach_tab failed: ${JSON.stringify(attachRes)}`);
    console.log(`[smoke] Attached Tab A (id=${tabAInfo.id}) to claude; left Tab B (id=${tabBInfo.id}) unattached.`);

    // 7. MCP JSON-RPC client against POST /mcp?agent=claude
    let mcpSessionId = null;
    let nextRpcId = 1;

    async function mcpRequest(method, params = {}) {
      const headers = {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${claudeMcpToken}`,
      };
      if (mcpSessionId) {
        headers["Mcp-Session-Id"] = mcpSessionId;
      }
      const resp = await fetch(`http://127.0.0.1:${mcpPort}/mcp?agent=claude`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: nextRpcId++,
          method,
          params,
        }),
      });
      const sid = resp.headers.get("mcp-session-id");
      if (sid) mcpSessionId = sid;
      const body = await resp.json();
      assert.equal(
        resp.status,
        200,
        `MCP ${method} returned HTTP ${resp.status}: ${JSON.stringify(body)}`
      );
      return body;
    }

    async function mcpCallTool(name, args = {}) {
      return mcpRequest("tools/call", { name, arguments: args });
    }

    const initRes = await mcpRequest("initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "smoke-test", version: "1.0.0" },
    });
    assert(initRes?.result?.serverInfo?.name === "c-thru-pane", `Unexpected initialize response: ${JSON.stringify(initRes)}`);
    assert(mcpSessionId, "Expected Mcp-Session-Id header from initialize");

    // --- Check 1: Attached tab can be read ---
    const tabsCtxRes = await mcpCallTool("tabs_context", {});
    assert.equal(tabsCtxRes?.result?.isError, false, `tabs_context failed: ${JSON.stringify(tabsCtxRes)}`);
    const tabsCtxText = extractTextContent(tabsCtxRes);
    assert(
      tabsCtxText.includes(String(tabAInfo.id)) && tabsCtxText.includes("/attached"),
      `tabs_context did not include Tab A (id=${tabAInfo.id}):\n${tabsCtxText}`
    );
    assert(
      !tabsCtxText.includes("/unattached"),
      `tabs_context leaked unattached Tab B:\n${tabsCtxText}`
    );

    const readAttachedRes = await mcpCallTool("get_page_text", { tab_id: tabAInfo.id });
    assert.equal(
      readAttachedRes?.result?.isError,
      false,
      `get_page_text on attached Tab A failed: ${JSON.stringify(readAttachedRes)}`
    );
    const attachedText = extractTextContent(readAttachedRes);
    assert(
      attachedText.includes("C-Thru Attached Smoke Page"),
      `Attached tab text missing expected heading:\n${attachedText}`
    );
    console.log("[smoke] PASS Check 1: Attached tab read succeeded.");

    // --- Check 2: Unattached tab cannot be read ---
    const readUnattachedRes = await mcpCallTool("get_page_text", { tab_id: tabBInfo.id });
    const unattachedText = extractTextContent(readUnattachedRes);
    assert.equal(
      readUnattachedRes?.result?.isError,
      true,
      `Expected get_page_text on unattached Tab B to fail, got: ${JSON.stringify(readUnattachedRes)}`
    );
    assert(
      !unattachedText.includes("UNATTACHED_SECRET_MARKER"),
      `SECURITY FAILURE: Unattached tab content leaked:\n${unattachedText}`
    );
    assert(
      /not\s+(in|opted|attached)|tab\s+group|blocked|denied|access/i.test(unattachedText),
      `Expected unattached tab error message to explain opt-in/group restriction, got:\n${unattachedText}`
    );
    console.log("[smoke] PASS Check 2: Unattached tab read was blocked without leaking content.");

    // --- Check 3: Denying an approval leaves the page unchanged ---
    const readPageRes = await mcpCallTool("read_page", {
      tab_id: tabAInfo.id,
      interactive_only: true,
    });
    assert.equal(
      readPageRes?.result?.isError,
      false,
      `read_page on attached Tab A failed: ${JSON.stringify(readPageRes)}`
    );
    const readPageText = extractTextContent(readPageRes);
    const actionBtnRef = parseRefForActionBtn(readPageText);

    let clickArgs;
    if (actionBtnRef) {
      clickArgs = { tab_id: tabAInfo.id, ref: actionBtnRef };
      console.log(`[smoke] Found #actionBtn ref=${actionBtnRef} via read_page.`);
    } else {
      const box = await tabA.locator("#actionBtn").boundingBox();
      assert(box, "Could not determine #actionBtn ref or bounding box");
      clickArgs = {
        tab_id: tabAInfo.id,
        x: Math.round(box.x + box.width / 2),
        y: Math.round(box.y + box.height / 2),
      };
      console.log(`[smoke] Using #actionBtn coordinates (${clickArgs.x}, ${clickArgs.y}).`);
    }

    // Fire click asynchronously; work_strict must pause for user approval
    const clickPromise = mcpCallTool("click", clickArgs);

    const pendingApproval = await waitFor(
      async () => {
        const res = await sendUi({ type: "ui:get_state" });
        const list = res?.state?.pendingApprovals || [];
        return list.find((item) => item.tool === "click" && item.agentId === "claude") || null;
      },
      { timeoutMs: 15_000, intervalMs: 150, label: "pending click approval in extension state" }
    );
    console.log(`[smoke] Observed pending approval id=${pendingApproval.id}; denying it.`);

    const denyRes = await sendUi({
      type: "ui:approval_response",
      id: pendingApproval.id,
      approved: false,
      allowDomain: false,
    });
    assert.equal(denyRes?.ok, true, `ui:approval_response failed: ${JSON.stringify(denyRes)}`);

    const clickRes = await clickPromise;
    const clickText = extractTextContent(clickRes);
    assert.equal(
      clickRes?.result?.isError,
      true,
      `Expected denied click to return isError=true, got: ${JSON.stringify(clickRes)}`
    );
    assert(
      /denied/i.test(clickText),
      `Expected denied click error message to mention denial, got:\n${clickText}`
    );

    const statusText = await tabA.locator("#status").textContent();
    assert.equal(
      statusText,
      "unchanged",
      `Expected #status to remain 'unchanged' after denied click, got: ${statusText}`
    );
    console.log("[smoke] PASS Check 3: Denied click left #status unchanged.");

    // --- Check 4: every other page action works, driven only through MCP ---
    await sendUi({ type: "ui:save_settings", settings: { safetyMode: "autonomous" } });
    const tab = { tab_id: tabAInfo.id };
    const act = async (name, args = {}) => {
      const res = await mcpCallTool(name, { ...tab, ...args });
      assert.equal(res?.result?.isError, false, `${name} failed: ${JSON.stringify(res).slice(0, 600)}`);
      return res;
    };
    // javascript_eval must ask even in Autonomous mode
    const actApproved = async (name, args) => {
      const pending = act(name, args);
      const record = await Promise.race([
        pending.then(() => assert.fail(`${name} ran without asking`)),
        waitFor(async () => (await sendUi({ type: "ui:get_state" })).state.pendingApprovals.find((a) => a.tool === name),
          { label: `${name} approval` }),
      ]);
      await sendUi({ type: "ui:approval_response", id: record.id, approved: true });
      return pending;
    };
    const dom = (selector, fn) => tabA.locator(selector).evaluate(fn);

    await act("navigate", { url: `${httpBase}/actions` });
    const page = extractTextContent(await act("read_page", { interactive_only: true }));
    const ref = (label) => {
      const line = page.split(/\r?\n/).find((l) => l.includes(label));
      const match = line?.match(/\b(e\d+)\b/);
      assert(match, `No ref for "${label}" in:\n${page}`);
      return match[1];
    };

    await act("type_text", { ref: ref("Full name"), text: "Ada Lovelace" });
    assert.equal(await dom("#name", (el) => el.value), "Ada Lovelace");
    await act("press_key", { key: "End" });
    assert.equal(await dom("body", (el) => el.dataset.key), "End");
    await act("form_input", { ref: ref("Size"), value: "l" });
    assert.equal(await dom("#size", (el) => el.value), "l");
    await act("hover", { ref: ref("Hover me") });
    assert.equal(await dom("#hoverme", (el) => el.dataset.hovered), "yes");
    const knob = await tabA.locator("#knob").boundingBox();
    const [kx, ky] = [Math.round(knob.x + 5), Math.round(knob.y + 5)];
    await act("drag", { from_x: kx, from_y: ky, to_x: kx + 100, to_y: ky });
    assert.equal(await dom("#knob", (el) => el.dataset.moved), "100");

    await act("batch", {
      steps: [
        { tool: "type_text", params: { ref: ref("Full name"), text: "Grace", clear_first: true } },
        { tool: "form_input", params: { ref: ref("I agree"), value: true } },
        { tool: "wait", params: { seconds: 0.2 } },
      ],
    });
    assert.deepEqual([await dom("#name", (el) => el.value), await dom("#agree", (el) => el.checked)], ["Grace", true]);

    await act("file_upload", {
      ref: ref("Attachment"),
      files: [{ name: "note.txt", mime_type: "text/plain", content_base64: Buffer.from("hello").toString("base64") }],
    });
    assert.equal(await dom("#file", (el) => el.files[0].text()), "hello");

    // Playwright would dismiss the dialog itself; leave it for the agent.
    tabA.on("dialog", () => {});
    await act("click", { ref: ref("Ask me") });
    await act("handle_dialog", { accept: true, prompt_text: "4711" });
    await waitFor(() => dom("#ask", (el) => el.dataset.answer === "4711"), { label: "dialog answer" });

    for (const [name, args] of [["screenshot", {}], ["zoom_screenshot", { ref: ref("Size") }]]) {
      const image = (await act(name, args)).result.content.find((c) => c.type === "image");
      assert(image?.data.length > 500, `${name} returned no image`);
    }
    await act("scroll", { direction: "down", amount: 500 });
    await waitFor(() => tabA.evaluate(() => window.scrollY > 0), { label: "scroll" });
    assert.match(extractTextContent(await act("find_elements", { query: "Full name" })), /\be\d+\b/);
    assert.match(extractTextContent(await act("find_elements", { query: "I agree" })), /checkbox/);

    // Console and network recording may start with the first read, so load the page again afterwards.
    await act("read_console_messages");
    await act("read_network_requests");
    await act("navigate", { url: "reload" });
    await waitFor(async () => /SMOKE_CONSOLE_MARKER/.test(extractTextContent(await act("read_console_messages"))), { label: "console" });
    await waitFor(async () => /\/ping/.test(extractTextContent(await act("read_network_requests"))), { label: "network" });
    assert.match(extractTextContent(await actApproved("javascript_eval", { expression: "document.title + '!'" })), /Actions!/);

    const created = extractTextContent(await mcpCallTool("tabs_create", { url: `${httpBase}/attached` }));
    const newTab = Number(created.match(/"(?:tab_id|id)":\s*(\d+)/)?.[1]);
    assert(newTab && newTab !== tabAInfo.id, `tabs_create gave no new tab: ${created}`);
    await act("tabs_close", { tab_id: newTab });
    const open = await extPage.evaluate(() => chrome.tabs.query({}).then((all) => all.map((t) => t.id)));
    assert(!open.includes(newTab), "tabs_close left the tab open");
    console.log("[smoke] PASS Check 4: typing, keys, forms, hover, drag, batch, upload, dialog, screenshots, scroll, find, console, network, JS and tabs.");

    // --- Check 5: New chat files the old one away on the Hub, and the panel can reopen it ---
    const chatFile = path.join(configDir, "chats", "devices", "smoke-chrome", "claude.json");
    mkdirSync(path.dirname(chatFile), { recursive: true, mode: 0o700 });
    writeFileSync(chatFile, JSON.stringify({ entries: [{ role: "user", text: "Smoke question" }, { role: "assistant", text: "Smoke answer" }] }));
    await extPage.evaluate(() => chrome.runtime.sendMessage({ type: "ui:chat_reset", agentId: "claude" }));
    await waitFor(() => !existsSync(chatFile), { label: "chat filed away" });
    await extPage.locator("#pastChatsBtn").click();
    await extPage.locator("#pastSearch").fill("answer");
    await extPage.locator(".past-row", { hasText: "Smoke answer" }).click();
    await extPage.locator("#chatMessages").getByText("Smoke answer").waitFor();
    assert(existsSync(chatFile), "the reopened chat must be the current one on the Hub");
    console.log("[smoke] PASS Check 5: past chat filed, found and reopened.");

    // --- Check 6: show an agent once, then let it repeat the task ---
    const tabC = await context.newPage();
    await tabC.goto(`${httpBase}/task?id=7`);
    await tabC.bringToFront();
    const started = await sendUi({ type: "ui:record", op: "start" });
    assert.equal(started?.ok, true, `recording did not start: ${JSON.stringify(started)}`);
    const recorded = async (count) => (await waitFor(async () => {
      const { recording } = (await sendUi({ type: "ui:get_state" })).state;
      return recording?.steps.length >= count ? recording : null;
    }, { timeoutMs: 8000, label: `${count} recorded steps` })).steps;
    await tabC.getByLabel("Email").click();
    await tabC.keyboard.type("private-email");
    await tabC.keyboard.press("Tab");
    await tabC.keyboard.type("hunter2-secret");
    await tabC.getByRole("button", { name: "Show it" }).click();
    await tabC.locator("#pw").click();
    await tabC.keyboard.type("more");
    await tabC.getByLabel("Reference").click();
    await tabC.keyboard.type("4111 1111 1111 1111");
    await tabC.locator("#tile").click();
    await tabC.getByRole("button", { name: "Shadow button" }).click();
    await recorded(8);
    await tabC.getByLabel("Email").click();
    await tabC.keyboard.type("2");
    await tabC.keyboard.press("Enter"); // submits the form
    await tabC.waitForURL(/task2/);
    await recorded(10);
    await tabC.waitForTimeout(300);
    await tabC.getByLabel("Month").press("J"); // selectOption() uses script events, which are ignored
    await tabC.getByLabel("Include paid").click();
    await tabC.getByRole("button", { name: "Export CSV" }).click();
    await recorded(13);
    await sendUi({ type: "ui:record", op: "done" });
    const { recording } = (await sendUi({ type: "ui:get_state" })).state;
    assert.equal(recording.status, "review");
    assert.deepEqual(recording.steps.map((step) => `${step.do} ${step.label ?? step.value}`), [
      `open ${httpBase}/task?id=7`, "type Email", "secret password", "click Show it", "secret password", "secret card details",
      "click Open tile", "click Shadow button", "type Email", "press Email", "choose Month", "check Include paid", "click Export CSV",
    ]);
    assert(!/hunter2|more|4111/.test(JSON.stringify(recording)), "a secret was recorded");
    await tabC.getByLabel("Include paid").click();
    assert.equal((await sendUi({ type: "ui:get_state" })).state.recording.steps.length, 13, "recording went on after Done");

    await extPage.locator("#recordBarBtn").click();
    await extPage.locator(".task-step", { hasText: "Month" }).getByRole("button", { name: "Ask each time" }).click();
    await extPage.locator("#taskName").fill("Smoke export");
    await extPage.getByRole("button", { name: "Save task" }).click();
    await extPage.locator(".task-row", { hasText: "Smoke export" }).click();
    assert(!readFileSync(path.join(configDir, "automations", "smoke-chrome.json"), "utf-8").includes("private-email"), "hidden text reached the Hub");
    for (const box of await extPage.locator("#taskValues input").all()) await box.fill("February");
    await extPage.getByRole("button", { name: "Run", exact: true }).click();
    await extPage.locator("#chatMessages").getByText("Stand-in done").waitFor();
    const told = readFileSync(agentSaw, "utf-8");
    assert.match(told, /- Step 11: "February"/);
    assert.match(told, /Click "Export CSV"/);
    const taskTabs = await sendUi({ type: "ui:get_state" }).then((res) => res.state.attachedTabs.claude.map((t) => t.url));
    assert(taskTabs.some((url) => url.includes("/task?id=7")), `the first page is open for the agent: ${taskTabs}`);
    console.log("[smoke] PASS Check 6: task recorded without secrets, saved, and run by a stand-in agent.");
    console.log("[smoke] All real-browser Chromium smoke checks passed!");
  } catch (err) {
    if (hubLogs.trim()) {
      console.error("\n--- Hub logs ---\n" + hubLogs + "\n--- End Hub logs ---\n");
    }
    throw err;
  } finally {
    if (context) {
      await context.close().catch(() => {});
    }
    if (hubProc && hubProc.exitCode === null) {
      hubProc.kill("SIGTERM");
      await waitFor(() => hubProc.exitCode !== null, { timeoutMs: 5_000, intervalMs: 100 }).catch(
        () => {
          try {
            hubProc.kill("SIGKILL");
          } catch {}
        }
      );
    }
    if (fixtureServer) {
      await new Promise((resolve) => fixtureServer.close(() => resolve()));
    }
    rmSync(tmpRoot, { recursive: true, force: true });
  }
}

await main();
