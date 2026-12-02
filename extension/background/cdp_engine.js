// Non-blocking background-tab Chrome DevTools Protocol (CDP) engine.
// NEVER steals window focus or switches the user's active tab.

import { checkUrlAllowed, scrubHeaders, scrubUrl } from "../shared/policy.js";

const CDP_VERSION = "1.3";
const MAX_RING_ITEMS = 150;
const MAX_SCREENSHOT_B64_CHARS = 2_600_000; // stay safely below 4 MiB WS payload cap

const MODIFIER_BITS = {
  Alt: 1,
  Control: 2,
  Meta: 4,
  Shift: 8,
};

const KEY_CODES = {
  Enter: { keyCode: 13, code: "Enter", text: "\r" },
  Tab: { keyCode: 9, code: "Tab" },
  Escape: { keyCode: 27, code: "Escape" },
  Backspace: { keyCode: 8, code: "Backspace" },
  Delete: { keyCode: 46, code: "Delete" },
  ArrowUp: { keyCode: 38, code: "ArrowUp" },
  ArrowDown: { keyCode: 40, code: "ArrowDown" },
  ArrowLeft: { keyCode: 37, code: "ArrowLeft" },
  ArrowRight: { keyCode: 39, code: "ArrowRight" },
  Home: { keyCode: 36, code: "Home" },
  End: { keyCode: 35, code: "End" },
  PageUp: { keyCode: 33, code: "PageUp" },
  PageDown: { keyCode: 34, code: "PageDown" },
  " ": { keyCode: 32, code: "Space", text: " " },
};

const BUTTON_MASKS = { left: 1, right: 2, middle: 4 };

// Unified sensitive-field detector injected into page evaluations
const IS_SENSITIVE_FN = `
function __cthruIsSensitive(el) {
  if (!el || el.nodeType !== Node.ELEMENT_NODE) return false;
  const type = (el.getAttribute('type') || '').toLowerCase();
  const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
  const meta = (
    (el.getAttribute('name') || '') + ' ' +
    (el.getAttribute('id') || '') + ' ' +
    (el.getAttribute('aria-label') || '') + ' ' +
    (el.getAttribute('placeholder') || '')
  ).toLowerCase();
  return type === 'password'
    || /(password|cc-number|cc-csc|cc-exp|one-time-code|otp)/.test(ac)
    || /(password|passcode|credit.?card|card.?number|cvv|cvc|ssn|one.?time|otp|secret.?key|api.?key)/.test(meta);
}
`;

export class CdpEngine {
  constructor() {
    /** @type {Set<number>} */
    this.attachedTabs = new Set();
    /** @type {Map<number, Array<object>>} */
    this.consoleLogs = new Map();
    /** @type {Map<number, Map<string, object>>} */
    this.networkMap = new Map();
    /** @type {Map<number, Array<object>>} */
    this.networkLogs = new Map();
    /** @type {Map<number, Map<string, object>>} tabId -> (ref -> metadata) */
    this.refCache = new Map();
    /** @type {Map<number, Promise<any>>} per-tab async queue */
    this.tabQueues = new Map();

    chrome.debugger.onEvent.addListener((source, method, params) => {
      if (source.tabId !== undefined) {
        this._handleCdpEvent(source.tabId, method, params || {});
      }
    });

    chrome.debugger.onDetach.addListener((source) => {
      if (source.tabId !== undefined) {
        this.attachedTabs.delete(source.tabId);
      }
    });

    chrome.tabs.onRemoved.addListener((tabId) => {
      this.attachedTabs.delete(tabId);
      this.clearTabBuffers(tabId);
      this.tabQueues.delete(tabId);
    });
  }

  clearTabBuffers(tabId) {
    this.consoleLogs.delete(tabId);
    this.networkMap.delete(tabId);
    this.networkLogs.delete(tabId);
    this.refCache.delete(tabId);
  }

  /**
   * Serialize commands on the same tab while allowing different tabs to run in parallel.
   */
  enqueueTab(tabId, fn) {
    const prev = this.tabQueues.get(tabId) || Promise.resolve();
    const next = prev.then(fn, fn);
    this.tabQueues.set(
      tabId,
      next.catch(() => {})
    );
    return next;
  }

  _pushRing(map, tabId, entry) {
    let arr = map.get(tabId);
    if (!arr) {
      arr = [];
      map.set(tabId, arr);
    }
    arr.push(entry);
    if (arr.length > MAX_RING_ITEMS) {
      arr.splice(0, arr.length - MAX_RING_ITEMS);
    }
  }

  _handleCdpEvent(tabId, method, params) {
    if (method === "Runtime.consoleAPICalled") {
      const text = (params.args || [])
        .map((a) => (a.value !== undefined ? String(a.value) : a.description || a.type))
        .join(" ")
        .slice(0, 2000);
      this._pushRing(this.consoleLogs, tabId, {
        ts: Date.now(),
        level: params.type || "log",
        text,
      });
    } else if (method === "Runtime.exceptionThrown") {
      const details = params.exceptionDetails || {};
      const desc = details.exception?.description || details.text || "Uncaught exception";
      this._pushRing(this.consoleLogs, tabId, {
        ts: Date.now(),
        level: "error",
        text: String(desc).slice(0, 2000),
      });
    } else if (method === "Network.requestWillBeSent") {
      let byId = this.networkMap.get(tabId);
      if (!byId) {
        byId = new Map();
        this.networkMap.set(tabId, byId);
      }
      const entry = {
        ts: Date.now(),
        requestId: params.requestId,
        method: params.request?.method || "GET",
        url: scrubUrl(String(params.request?.url || "")),
        type: params.type || "Other",
        requestHeaders: scrubHeaders(params.request?.headers),
        status: null,
        statusText: "",
        responseHeaders: {},
        failed: false,
      };
      byId.set(params.requestId, entry);
      this._pushRing(this.networkLogs, tabId, entry);
      if (byId.size > MAX_RING_ITEMS * 2) {
        const firstKey = byId.keys().next().value;
        byId.delete(firstKey);
      }
    } else if (method === "Network.responseReceived") {
      const entry = this.networkMap.get(tabId)?.get(params.requestId);
      if (entry && params.response) {
        entry.status = params.response.status;
        entry.statusText = params.response.statusText || "";
        entry.mimeType = params.response.mimeType || "";
        entry.responseHeaders = scrubHeaders(params.response.headers);
      }
    } else if (method === "Network.loadingFailed") {
      const entry = this.networkMap.get(tabId)?.get(params.requestId);
      if (entry) {
        entry.failed = true;
        entry.errorText = params.errorText || "Failed";
      }
    }
  }

  async ensureAttached(tabId) {
    if (this.attachedTabs.has(tabId)) return;
    await chrome.debugger.attach({ tabId }, CDP_VERSION);
    try {
      // Keep attached tabs alive in background without switching focus
      try {
        await chrome.tabs.update(tabId, { autoDiscardable: false });
      } catch {
        // ignore
      }
      await this.send(tabId, "Runtime.enable");
      await this.send(tabId, "Network.enable", { maxPostDataSize: 0 });
      await this.send(tabId, "Page.enable");
      // Only mark attached AFTER attach + domain enables all succeed
      this.attachedTabs.add(tabId);
    } catch (err) {
      this.attachedTabs.delete(tabId);
      try {
        await chrome.debugger.detach({ tabId });
      } catch {}
      throw err;
    }
  }

  async send(tabId, method, params = {}) {
    try {
      return await chrome.debugger.sendCommand({ tabId }, method, params);
    } catch (err) {
      if (String(err?.message || err).includes("not attached")) {
        this.attachedTabs.delete(tabId);
      }
      throw err;
    }
  }

  async detachTab(tabId) {
    if (!this.attachedTabs.has(tabId)) return;
    this.attachedTabs.delete(tabId);
    try {
      await chrome.debugger.detach({ tabId });
    } catch {
      // already detached
    }
  }

  async detachAll() {
    const ids = Array.from(this.attachedTabs);
    await Promise.all(ids.map((id) => this.detachTab(id)));
  }

  async notifyOverlay(tabId, payload) {
    try {
      await chrome.tabs.sendMessage(tabId, payload);
    } catch {
      // Tab may not have content script ready yet — non-fatal
    }
  }

  async _eval(tabId, expression, awaitPromise = false) {
    await this.ensureAttached(tabId);
    const res = await this.send(tabId, "Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise,
    });
    if (res.exceptionDetails) {
      const msg =
        res.exceptionDetails.exception?.description ||
        res.exceptionDetails.text ||
        "Evaluation error";
      throw new Error(msg);
    }
    return res.result?.value;
  }

  /**
   * Live DOM sensitivity probe BEFORE policy evaluation (prevents cold-cache,
   * find_elements overwrite, coordinate-click, and activeElement bypasses).
   */
  async probeSensitiveTarget(tabId, { ref, x, y, checkActive = false } = {}) {
    try {
      const safeRef = ref ? String(ref).replace(/[^a-zA-Z0-9_-]/g, "") : "";
      const nx = Number.isFinite(Number(x)) ? Number(x) : null;
      const ny = Number.isFinite(Number(y)) ? Number(y) : null;
      const res = await this._eval(
        tabId,
        `(() => {
          ${IS_SENSITIVE_FN}
          let el = null;
          if (${JSON.stringify(safeRef)}) {
            el = document.querySelector('[data-cthru-ref="' + ${JSON.stringify(safeRef)} + '"]');
          } else if (${nx !== null && ny !== null}) {
            el = document.elementFromPoint(${nx ?? -1}, ${ny ?? -1});
          } else if (${Boolean(checkActive)}) {
            el = document.activeElement;
          }
          if (!el) return { sensitive: false, label: "" };
          const sensitive = __cthruIsSensitive(el) || Boolean(el.closest && el.closest('input[type="password"]'));
          const label = sensitive
            ? "[SENSITIVE FIELD]"
            : (el.getAttribute?.('aria-label') || el.innerText || el.getAttribute?.('placeholder') || el.tagName || '').replace(/\\s+/g, ' ').trim().slice(0, 80);
          return { sensitive, label, href: el.tagName === 'A' ? String(el.href || '').slice(0, 160) : '' };
        })()`
      );
      return res || { sensitive: false, label: "", href: "" };
    } catch {
      return { sensitive: false, label: "", href: "" };
    }
  }

  /**
   * Look up an element ref and refresh its current viewport bounding rect + live sensitivity.
   */
  async resolveRef(tabId, ref) {
    const safeRef = String(ref || "").replace(/[^a-zA-Z0-9_-]/g, "");
    if (!safeRef) throw new Error("Invalid ref ID");
    const info = await this._eval(
      tabId,
      `(() => {
        ${IS_SENSITIVE_FN}
        const el = document.querySelector('[data-cthru-ref="${safeRef}"]');
        if (!el) return null;
        const r = el.getBoundingClientRect();
        const cx = r.left + r.width / 2;
        const cy = r.top + r.height / 2;
        const sensitive = __cthruIsSensitive(el);
        return {
          ref: "${safeRef}",
          tag: el.tagName.toLowerCase(),
          sensitive,
          inViewport: r.width > 0 && r.height > 0 && cx >= 0 && cx <= window.innerWidth && cy >= 0 && cy <= window.innerHeight,
          rect: { x: r.left, y: r.top, width: r.width, height: r.height, cx, cy },
          label: sensitive ? "[SENSITIVE FIELD]" : (el.getAttribute('aria-label') || el.innerText || el.getAttribute('placeholder') || el.tagName).replace(/\\s+/g, ' ').trim().slice(0, 80)
        };
      })()`
    );
    if (!info) {
      throw new Error(`Element ref '${safeRef}' was not found on the page. Call read_page again.`);
    }
    return info;
  }

  async readPage(tabId, { interactive_only = false, max_depth = 12 } = {}) {
    const data = await this._eval(
      tabId,
      `(() => {
        ${IS_SENSITIVE_FN}
        const INTERACTIVE = new Set(['A','BUTTON','INPUT','SELECT','TEXTAREA','SUMMARY','OPTION']);
        const ROLES = new Set(['button','link','textbox','checkbox','radio','combobox','menuitem','tab','switch','searchbox','slider']);
        const MAX_NODES = 350;
        const MAX_DEPTH = ${Math.min(Math.max(Math.round(Number(max_depth)) || 12, 1), 25)};
        const INTERACTIVE_ONLY = ${Boolean(interactive_only)};
        document.querySelectorAll('[data-cthru-ref]').forEach((n) => n.removeAttribute('data-cthru-ref'));
        let counter = 0;
        const lines = [];
        const refs = {};

        function getLabel(el, interactive, directText) {
          const explicit = el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.getAttribute('title');
          if (explicit) return explicit;
          if (el.id) {
            try {
              const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
              if (lbl && lbl.innerText) return lbl.innerText;
            } catch {}
          }
          if (directText) return directText;
          if (interactive && el.innerText) return el.innerText;
          return '';
        }

        function walk(node, depth) {
          if (lines.length >= MAX_NODES || depth > MAX_DEPTH) return;
          if (node.nodeType !== Node.ELEMENT_NODE) return;
          const tag = node.tagName;
          if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'SVG') return;
          if (node.id === '__cthru_overlay_host__') return;

          const style = window.getComputedStyle(node);
          if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) === 0) return;

          const r = node.getBoundingClientRect();
          const hasBox = r.width > 0 || r.height > 0;

          const role = (node.getAttribute('role') || '').toLowerCase();
          const interactive = INTERACTIVE.has(tag)
            || ROLES.has(role)
            || node.isContentEditable
            || node.getAttribute('tabindex') === '0'
            || typeof node.onclick === 'function';

          const isHeading = /^H[1-6]$/.test(tag);
          const isLandmark = ['MAIN','NAV','HEADER','FOOTER','FORM','SECTION','ARTICLE','DIALOG'].includes(tag);
          const directText = Array.from(node.childNodes)
            .filter((n) => n.nodeType === Node.TEXT_NODE)
            .map((n) => n.textContent.trim())
            .filter(Boolean)
            .join(' ')
            .slice(0, 140);

          const shouldEmit = hasBox && (interactive || (!INTERACTIVE_ONLY && (isHeading || isLandmark || directText)));
          if (shouldEmit) {
            let refPart = '';
            const sensitive = __cthruIsSensitive(node);
            if (interactive || isHeading) {
              counter += 1;
              const ref = 'e' + counter;
              node.setAttribute('data-cthru-ref', ref);
              refs[ref] = {
                tag: tag.toLowerCase(),
                role: role || tag.toLowerCase(),
                sensitive,
                rect: { x: Math.round(r.left), y: Math.round(r.top), width: Math.round(r.width), height: Math.round(r.height) },
              };
              refPart = '[' + ref + '] ';
            }
            const indent = '  '.repeat(Math.min(depth, 8));
            const label = getLabel(node, interactive, directText).replace(/\\s+/g, ' ').trim().slice(0, 120);
            const extras = [];
            if (tag === 'A' && node.href) {
              const safeHref = String(node.href).replace(/([?&#](?:[^=&]*?(?:token|secret|password|apikey|api_key|auth|code|session)[^=&]*)=)[^&#]*/gi, '$1[REDACTED]');
              extras.push('href=' + safeHref.slice(0, 120));
            }
            if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') {
              const t = (node.getAttribute('type') || tag.toLowerCase()).toLowerCase();
              extras.push('type=' + t);
              if (sensitive) {
                extras.push('value=[REDACTED]');
                extras.push('SENSITIVE');
              } else if (t === 'checkbox' || t === 'radio') {
                extras.push('checked=' + Boolean(node.checked));
              } else if (node.value) {
                extras.push('value=' + JSON.stringify(String(node.value).slice(0, 80)));
              }
            }
            const desc = role || tag.toLowerCase();
            const line = indent + refPart + desc + (label ? ' ' + JSON.stringify(label) : '') + (extras.length ? ' (' + extras.join(', ') + ')' : '');
            lines.push(line);
          }

          // Always recurse even through display:contents or 0x0 portal wrappers
          for (const child of node.children) {
            walk(child, depth + 1);
            if (lines.length >= MAX_NODES) break;
          }
        }

        if (document.body) walk(document.body, 0);
        window.__cthruRefCounter = counter;
        return {
          url: location.href,
          title: document.title,
          viewport: { width: window.innerWidth, height: window.innerHeight, scrollY: Math.round(window.scrollY) },
          ref_count: counter,
          truncated: lines.length >= MAX_NODES,
          refs,
          text: lines.join('\\n'),
        };
      })()`
    );

    const cache = new Map();
    for (const [k, v] of Object.entries(data.refs || {})) {
      cache.set(k, v);
    }
    this.refCache.set(tabId, cache);

    return {
      url: scrubUrl(data.url),
      title: data.title,
      viewport: data.viewport,
      ref_count: data.ref_count,
      truncated: data.truncated,
      text: data.text,
    };
  }

  async getPageText(tabId) {
    // Walk live connected DOM so display:none / visibility:hidden text is NOT leaked
    // and sensitive input values are never included.
    const res = await this._eval(
      tabId,
      `(() => {
        ${IS_SENSITIVE_FN}
        if (!document.body) return { url: location.href, title: document.title, text: '' };
        const BLOCK = new Set(['P','DIV','SECTION','ARTICLE','LI','TR','H1','H2','H3','H4','H5','H6','BR','HEADER','FOOTER','MAIN','NAV','BLOCKQUOTE','PRE']);
        const out = [];
        let total = 0;
        function walk(node) {
          if (total >= 50000) return;
          if (node.nodeType === Node.TEXT_NODE) {
            const t = node.textContent.replace(/\\s+/g, ' ').trim();
            if (t) {
              out.push(t);
              total += t.length + 1;
            }
            return;
          }
          if (node.nodeType !== Node.ELEMENT_NODE) return;
          const tag = node.tagName;
          if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') return;
          if (node.id === '__cthru_overlay_host__') return;
          const style = window.getComputedStyle(node);
          if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) === 0) return;
          if (tag === 'INPUT' || tag === 'TEXTAREA') {
            if (__cthruIsSensitive(node)) {
              out.push('[REDACTED]');
            }
            return;
          }
          if (BLOCK.has(tag)) out.push('\\n');
          for (const child of node.childNodes) {
            walk(child);
            if (total >= 50000) break;
          }
          if (BLOCK.has(tag)) out.push('\\n');
        }
        walk(document.body);
        const text = out.join(' ').replace(/ *\\n */g, '\\n').replace(/\\n{3,}/g, '\\n\\n').trim().slice(0, 50000);
        return { url: location.href, title: document.title, text };
      })()`
    );
    return { ...res, url: scrubUrl(res.url) };
  }

  async findElements(tabId, query) {
    const qJson = JSON.stringify(String(query || ""));
    const res = await this._eval(
      tabId,
      `(() => {
        ${IS_SENSITIVE_FN}
        const raw = ${qJson}.trim();
        const q = raw.toLowerCase();
        const matches = [];
        const cssSet = new Set();
        try {
          document.querySelectorAll(raw).forEach((el) => cssSet.add(el));
        } catch {}

        const all = document.querySelectorAll('a,button,input,textarea,select,[role],[aria-label],h1,h2,h3,h4,label,li,div,span');
        let nextIdx = Number(window.__cthruRefCounter || 0);
        for (const el of all) {
          if (matches.length >= 25) break;
          if (el.id === '__cthru_overlay_host__') continue;
          const style = window.getComputedStyle(el);
          if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) === 0) continue;
          const r = el.getBoundingClientRect();
          if (r.width === 0 && r.height === 0) continue;

          const label = (el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.innerText || '').trim();
          const role = (el.getAttribute('role') || el.tagName).toLowerCase();
          const hit = cssSet.has(el)
            || (q && label.toLowerCase().includes(q))
            || (q && role === q);
          if (!hit) continue;

          let ref = el.getAttribute('data-cthru-ref');
          if (!ref) {
            nextIdx += 1;
            ref = 'e' + nextIdx;
            el.setAttribute('data-cthru-ref', ref);
          }
          const sensitive = __cthruIsSensitive(el);
          matches.push({
            ref,
            tag: el.tagName.toLowerCase(),
            role,
            sensitive,
            label: sensitive ? '[SENSITIVE FIELD]' : label.replace(/\\s+/g, ' ').slice(0, 120),
            rect: { x: Math.round(r.left), y: Math.round(r.top), width: Math.round(r.width), height: Math.round(r.height) },
          });
        }
        window.__cthruRefCounter = nextIdx;
        return { url: location.href, matches };
      })()`
    );
    let cache = this.refCache.get(tabId);
    if (!cache) {
      cache = new Map();
      this.refCache.set(tabId, cache);
    }
    for (const m of res.matches || []) {
      cache.set(m.ref, m);
    }
    return { ...res, url: scrubUrl(res.url) };
  }

  async screenshot(tabId, { quality = 70 } = {}) {
    await this.ensureAttached(tabId);
    const clampedQuality = Math.min(Math.max(Math.round(Number(quality)) || 70, 20), 90);
    // Hide our own overlay momentarily so screenshots capture the clean webpage
    await this.notifyOverlay(tabId, { type: "overlay:hide_for_shot" });
    let data;
    try {
      const cap = (q) =>
        Promise.race([
          this.send(tabId, "Page.captureScreenshot", { format: "jpeg", quality: q }),
          new Promise((_, rej) =>
            setTimeout(() => rej(new Error("Screenshot timed out (tab may be minimized or unrendered)")), 15_000)
          ),
        ]);
      ({ data } = await cap(clampedQuality));
      if (data.length > MAX_SCREENSHOT_B64_CHARS && clampedQuality > 35) {
        ({ data } = await cap(35));
      }
    } finally {
      await this.notifyOverlay(tabId, { type: "overlay:restore_after_shot" });
    }
    const tab = await chrome.tabs.get(tabId);
    return {
      url: scrubUrl(tab.url || ""),
      title: tab.title || "",
      mime_type: "image/jpeg",
      data_base64: data,
    };
  }

  async click(tabId, agentMeta, { ref, x, y, button = "left", double_click = false, allowSensitive = false } = {}) {
    await this.ensureAttached(tabId);
    let cx = Number(x);
    let cy = Number(y);
    let rect = null;
    let label = ref ? `ref ${ref}` : `(${Math.round(cx)}, ${Math.round(cy)})`;

    if (ref) {
      let info = await this.resolveRef(tabId, ref);
      if (info.sensitive && !allowSensitive) {
        throw new Error("Blocked: target element is a sensitive password/payment field.");
      }
      if (!info.inViewport) {
        const safeRef = String(ref).replace(/[^a-zA-Z0-9_-]/g, "");
        await this._eval(
          tabId,
          `document.querySelector('[data-cthru-ref="${safeRef}"]')?.scrollIntoView({ behavior: 'instant', block: 'center', inline: 'center' })`
        );
        info = await this.resolveRef(tabId, ref);
      }
      cx = info.rect.cx;
      cy = info.rect.cy;
      rect = info.rect;
      label = info.label || ref;
    }

    if (!Number.isFinite(cx) || !Number.isFinite(cy)) {
      throw new Error("Provide either 'ref' or valid numeric 'x' and 'y' coordinates.");
    }

    // Live fail-closed sensitive check at click coordinates
    if (!allowSensitive) {
      const probe = await this.probeSensitiveTarget(tabId, { x: cx, y: cy });
      if (probe.sensitive) {
        throw new Error("Blocked: click coordinates target a sensitive password/payment field.");
      }
    }

    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Clicking ${label}`,
      x: cx,
      y: cy,
      rect,
      ripple: true,
    });

    await new Promise((r) => setTimeout(r, 120));

    await this.send(tabId, "Input.dispatchMouseEvent", {
      type: "mouseMoved",
      x: cx,
      y: cy,
    });

    const mask = BUTTON_MASKS[button] || 1;
    const clicks = double_click ? 2 : 1;
    for (let i = 1; i <= clicks; i++) {
      await this.send(tabId, "Input.dispatchMouseEvent", {
        type: "mousePressed",
        x: cx,
        y: cy,
        button,
        buttons: mask,
        clickCount: i,
      });
      await this.send(tabId, "Input.dispatchMouseEvent", {
        type: "mouseReleased",
        x: cx,
        y: cy,
        button,
        buttons: 0,
        clickCount: i,
      });
    }

    return { ok: true, clicked: label, x: Math.round(cx), y: Math.round(cy) };
  }

  async typeText(tabId, agentMeta, { text, ref, clear_first = false, press_enter = false, allowSensitive = false } = {}) {
    await this.ensureAttached(tabId);
    if (ref) {
      await this.click(tabId, agentMeta, { ref, allowSensitive });
    } else if (!allowSensitive) {
      const probe = await this.probeSensitiveTarget(tabId, { checkActive: true });
      if (probe.sensitive) {
        throw new Error("Blocked: focused element is a sensitive password/payment field.");
      }
    }
    if (clear_first) {
      await this._eval(
        tabId,
        `(() => {
          const el = document.activeElement;
          if (!el) return;
          if (el.isContentEditable) {
            el.textContent = '';
            el.dispatchEvent(new Event('input', { bubbles: true }));
          } else if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
            const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
            const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
            if (setter) setter.call(el, '');
            else el.value = '';
            el.dispatchEvent(new Event('input', { bubbles: true }));
          }
        })()`
      );
    }
    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Typing (${String(text).length} chars)`,
    });
    await this.send(tabId, "Input.insertText", { text: String(text || "") });
    if (press_enter) {
      await this.pressKey(tabId, agentMeta, { key: "Enter" });
    }
    return { ok: true, typed_length: String(text || "").length };
  }

  async pressKey(tabId, agentMeta, { key, modifiers = [] } = {}) {
    await this.ensureAttached(tabId);
    const keyStr = String(key || "");
    if (!keyStr) throw new Error("Missing 'key' parameter.");
    let modMask = 0;
    for (const m of modifiers) {
      modMask |= MODIFIER_BITS[m] || 0;
    }

    let spec = KEY_CODES[keyStr];
    if (!spec) {
      if (keyStr.length === 1) {
        const ch = keyStr;
        const isLetter = /^[a-zA-Z]$/.test(ch);
        const isDigit = /^[0-9]$/.test(ch);
        const code = isLetter ? `Key${ch.toUpperCase()}` : isDigit ? `Digit${ch}` : "";
        const hasCtrlAltMeta = Boolean(modMask & (1 | 2 | 4));
        spec = {
          keyCode: ch.toUpperCase().charCodeAt(0),
          code,
          text: hasCtrlAltMeta ? undefined : ch,
        };
      } else {
        spec = { keyCode: 0, code: keyStr };
      }
    }

    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Pressing ${modifiers.length ? modifiers.join("+") + "+" : ""}${keyStr}`,
    });

    // Use keyDown (plus char when printable/Enter) so form submits & newlines work cleanly
    await this.send(tabId, "Input.dispatchKeyEvent", {
      type: spec.text ? "keyDown" : "rawKeyDown",
      key: keyStr,
      code: spec.code,
      windowsVirtualKeyCode: spec.keyCode,
      nativeVirtualKeyCode: spec.keyCode,
      modifiers: modMask,
      text: spec.text,
      unmodifiedText: spec.text,
    });
    await this.send(tabId, "Input.dispatchKeyEvent", {
      type: "keyUp",
      key: keyStr,
      code: spec.code,
      windowsVirtualKeyCode: spec.keyCode,
      nativeVirtualKeyCode: spec.keyCode,
      modifiers: modMask,
    });
    return { ok: true, key: keyStr, modifiers };
  }

  async scroll(tabId, agentMeta, { direction = "down", amount = 500, ref } = {}) {
    await this.ensureAttached(tabId);
    if (ref) {
      const safeRef = String(ref).replace(/[^a-zA-Z0-9_-]/g, "");
      if (!safeRef) throw new Error("Invalid ref ID");
      await this._eval(
        tabId,
        `document.querySelector('[data-cthru-ref="${safeRef}"]')?.scrollIntoView({ behavior: 'instant', block: 'center' })`
      );
      await this.notifyOverlay(tabId, {
        type: "overlay:action",
        agent: agentMeta,
        action: `Scrolling to ${safeRef}`,
      });
      return { ok: true, scrolled_to: safeRef };
    }
    // Strictly coerce and clamp numeric scroll amount (prevents JS injection!)
    const rawNum = Number(amount);
    if (!Number.isFinite(rawNum)) {
      throw new Error("Scroll 'amount' must be a finite number.");
    }
    const amt = Math.min(Math.max(Math.round(rawNum), 50), 5000);
    const dx = direction === "left" ? -amt : direction === "right" ? amt : 0;
    const dy = direction === "up" ? -amt : direction === "down" ? amt : 0;

    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Scrolling ${direction}`,
    });
    const pos = await this._eval(
      tabId,
      `(() => { window.scrollBy({ left: ${dx}, top: ${dy}, behavior: 'instant' }); return { x: Math.round(window.scrollX), y: Math.round(window.scrollY) }; })()`
    );
    return { ok: true, scroll: pos };
  }

  async formInput(tabId, agentMeta, { ref, value, allowSensitive = false } = {}) {
    await this.ensureAttached(tabId);
    const info = await this.resolveRef(tabId, ref);
    if (info.sensitive && !allowSensitive) {
      throw new Error("Blocked: target form field is a sensitive password/payment field.");
    }
    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Updating ${info.label || ref}`,
      x: info.rect.cx,
      y: info.rect.cy,
      rect: info.rect,
    });
    const safeRef = String(ref).replace(/[^a-zA-Z0-9_-]/g, "");
    const valJson = JSON.stringify(value);
    const result = await this._eval(
      tabId,
      `(() => {
        const el = document.querySelector('[data-cthru-ref="${safeRef}"]');
        if (!el) throw new Error('Ref not found');
        el.focus();
        const val = ${valJson};
        if (el.isContentEditable) {
          el.textContent = String(val);
        } else if (el.type === 'checkbox' || el.type === 'radio') {
          const checked = val === true || val === 'true' || val === 1;
          const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'checked')?.set;
          if (setter) setter.call(el, checked);
          else el.checked = checked;
        } else if (el.tagName === 'SELECT') {
          const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
          if (setter) setter.call(el, String(val));
          else el.value = String(val);
        } else if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
          const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
          const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
          if (setter) setter.call(el, String(val));
          else el.value = String(val);
        } else {
          throw new Error('Element is not an editable form control');
        }
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
        return { tag: el.tagName.toLowerCase(), updated: true };
      })()`
    );
    return { ok: true, ref: safeRef, ...result };
  }

  async navigate(tabId, agentMeta, { url, extraBlockedDomains = [] } = {}) {
    const low = String(url || "").toLowerCase();
    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Navigating: ${scrubUrl(String(url)).slice(0, 60)}`,
    });

    // Attach completion waiter BEFORE triggering navigation to avoid missing fast loads
    const loadPromise = this._waitForLoadComplete(tabId, 15_000);
    if (low === "back") {
      await chrome.tabs.goBack(tabId);
    } else if (low === "forward") {
      await chrome.tabs.goForward(tabId);
    } else if (low === "reload") {
      await chrome.tabs.reload(tabId);
    } else {
      // NEVER pass active: true so the user's current tab is undisturbed
      await chrome.tabs.update(tabId, { url });
    }

    await loadPromise;
    this.refCache.delete(tabId);

    const tab = await chrome.tabs.get(tabId);
    const finalUrl = tab.url || "";
    const check = checkUrlAllowed(finalUrl, extraBlockedDomains);
    if (!check.allowed) {
      await this.detachTab(tabId);
      this.clearTabBuffers(tabId);
      await this.notifyOverlay(tabId, { type: "overlay:clear" });
      throw new Error(`Navigation landed on blocked destination (${check.reason}); debugger detached.`);
    }
    return { ok: true, tab_id: tabId, url: scrubUrl(finalUrl), title: tab.title || "" };
  }

  _waitForLoadComplete(tabId, timeoutMs) {
    return new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        chrome.tabs.onUpdated.removeListener(onUpdate);
        chrome.tabs.onRemoved.removeListener(onRemove);
        resolve();
      };
      const timer = setTimeout(finish, timeoutMs);
      function onUpdate(updatedId, info) {
        if (updatedId === tabId && info.status === "complete") finish();
      }
      function onRemove(removedId) {
        if (removedId === tabId) finish();
      }
      chrome.tabs.onUpdated.addListener(onUpdate);
      chrome.tabs.onRemoved.addListener(onRemove);
    });
  }

  readConsoleMessages(tabId, { level = "all", limit = 50 } = {}) {
    const all = this.consoleLogs.get(tabId) || [];
    const filtered = level === "all" ? all : all.filter((m) => m.level === level);
    const n = Math.min(Math.max(Math.round(Number(limit)) || 50, 1), MAX_RING_ITEMS);
    return { messages: filtered.slice(-n) };
  }

  readNetworkRequests(tabId, { url_filter = "", limit = 50 } = {}) {
    const all = this.networkLogs.get(tabId) || [];
    const f = String(url_filter || "").toLowerCase();
    const filtered = f ? all.filter((r) => r.url.toLowerCase().includes(f)) : all;
    const n = Math.min(Math.max(Math.round(Number(limit)) || 50, 1), MAX_RING_ITEMS);
    return { requests: filtered.slice(-n) };
  }

  async javascriptEval(tabId, expression) {
    const value = await this._eval(tabId, String(expression || ""), true);
    const MAX_EVAL_CHARS = 180_000;
    try {
      const serialized = JSON.stringify(value);
      if (serialized && serialized.length > MAX_EVAL_CHARS) {
        return {
          truncated: true,
          preview: serialized.slice(0, MAX_EVAL_CHARS) + "...[TRUNCATED]",
        };
      }
    } catch {
      return { value: String(value).slice(0, MAX_EVAL_CHARS) };
    }
    return { value };
  }
}
