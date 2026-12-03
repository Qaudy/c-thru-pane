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

// Stable WeakRef + WeakMap per-page ref registry (keeps eN stable across calls,
// works across open Shadow DOM, and falls back to [data-cthru-ref] for overlay pick_*).
const REF_REGISTRY_FN = `
function __cthruGetReg() {
  if (!window.__cthruReg || !(window.__cthruReg.map instanceof Map) || !(window.__cthruReg.rev instanceof WeakMap)) {
    window.__cthruReg = { map: new Map(), rev: new WeakMap(), next: Number(window.__cthruRefCounter || 0) };
  }
  return window.__cthruReg;
}
function __cthruPruneReg() {
  const reg = __cthruGetReg();
  for (const [k, wr] of reg.map.entries()) {
    const el = wr.deref();
    if (!el || !el.isConnected) {
      reg.map.delete(k);
    }
  }
  return reg;
}
function __cthruAssignRef(el) {
  const reg = __cthruGetReg();
  let ref = reg.rev.get(el);
  if (ref) {
    const existing = reg.map.get(ref)?.deref();
    if (existing === el) {
      if (el.getAttribute('data-cthru-ref') !== ref) {
        try { el.setAttribute('data-cthru-ref', ref); } catch {}
      }
      return ref;
    }
  }
  const attrRef = el.getAttribute && el.getAttribute('data-cthru-ref');
  if (attrRef && !reg.map.has(attrRef)) {
    reg.map.set(attrRef, new WeakRef(el));
    reg.rev.set(el, attrRef);
    return attrRef;
  }
  reg.next += 1;
  ref = 'e' + reg.next;
  reg.map.set(ref, new WeakRef(el));
  reg.rev.set(el, ref);
  window.__cthruRefCounter = reg.next;
  try { el.setAttribute('data-cthru-ref', ref); } catch {}
  return ref;
}
function __cthruLookupRef(ref) {
  if (!ref) return null;
  const reg = __cthruGetReg();
  const wr = reg.map.get(ref);
  if (wr) {
    const el = wr.deref();
    if (el && el.isConnected) return el;
    reg.map.delete(ref);
  }
  let found = null;
  try {
    found = document.querySelector('[data-cthru-ref="' + CSS.escape(ref) + '"]');
  } catch {
    found = document.querySelector('[data-cthru-ref="' + ref + '"]');
  }
  if (found && found.isConnected) {
    reg.map.set(ref, new WeakRef(found));
    reg.rev.set(found, ref);
    return found;
  }
  return null;
}
`;

const ATTACH_TIMEOUT_MS = 8_000;
const STALE_REF_MSG = (ref) =>
  `Element ref '${ref}' is stale or removed from the DOM. Call read_page again to refresh refs.`;

export class CdpEngine {
  constructor() {
    /** @type {Set<number>} */
    this.attachedTabs = new Set();
    /** @type {Map<number, Promise<void>>} */
    this.attachingPromises = new Map();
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
      this.attachingPromises.delete(tabId);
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
    if (this.attachingPromises.has(tabId)) {
      return this.attachingPromises.get(tabId);
    }

    const p = (async () => {
      let timer;
      try {
        await Promise.race([
          chrome.debugger.attach({ tabId }, CDP_VERSION),
          new Promise((_, rej) => {
            timer = setTimeout(
              () =>
                rej(
                  new Error(
                    "Could not attach debugger to tab (DevTools may be open on this tab, or the renderer crashed)."
                  )
                ),
              ATTACH_TIMEOUT_MS
            );
          }),
        ]);
      } finally {
        clearTimeout(timer);
      }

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
        try {
          await this.send(tabId, "Emulation.setFocusEmulationEnabled", { enabled: true });
        } catch {
          // ignore if unsupported
        }
        // Only mark attached AFTER attach + domain enables all succeed
        this.attachedTabs.add(tabId);
      } catch (err) {
        this.attachedTabs.delete(tabId);
        try {
          await chrome.debugger.detach({ tabId });
        } catch {}
        throw err;
      }
    })();

    this.attachingPromises.set(tabId, p);
    try {
      await p;
    } finally {
      if (this.attachingPromises.get(tabId) === p) {
        this.attachingPromises.delete(tabId);
      }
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
      await this.send(tabId, "Emulation.setFocusEmulationEnabled", { enabled: false });
    } catch {
      // ignore if unsupported or already detached
    }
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

  async notifyOverlay(tabId, payload, { timeoutMs = 600 } = {}) {
    const sendWithTimeout = () =>
      Promise.race([
        chrome.tabs.sendMessage(tabId, payload),
        new Promise((resolve) => setTimeout(resolve, timeoutMs)),
      ]);
    try {
      await sendWithTimeout();
    } catch {
      // Tab may have been open before extension reload — inject content/overlay.js on demand
      if (chrome.scripting?.executeScript) {
        try {
          await chrome.scripting.executeScript({
            target: { tabId },
            files: ["content/overlay.js"],
          });
          await sendWithTimeout();
        } catch {
          // Non-scriptable page (e.g. chrome:// or about:blank) — non-fatal
        }
      }
    }
  }

  async _getActiveElementRect(tabId) {
    try {
      return await this._eval(
        tabId,
        `(() => {
          let el = document.activeElement;
          while (el && el.shadowRoot && el.shadowRoot.activeElement) {
            el = el.shadowRoot.activeElement;
          }
          if (!el || el === document.body || el === document.documentElement) return null;
          const r = el.getBoundingClientRect();
          if (r.width <= 0 || r.height <= 0) return null;
          return { x: r.left, y: r.top, width: r.width, height: r.height, cx: r.left + r.width / 2, cy: r.top + r.height / 2 };
        })()`
      );
    } catch {
      return null;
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
          ${REF_REGISTRY_FN}
          function deepElementFromPoint(px, py) {
            let cur = document.elementFromPoint(px, py);
            while (cur && cur.shadowRoot && typeof cur.shadowRoot.elementFromPoint === 'function') {
              const inner = cur.shadowRoot.elementFromPoint(px, py);
              if (!inner || inner === cur) break;
              cur = inner;
            }
            return cur;
          }
          function deepActiveElement() {
            let cur = document.activeElement;
            while (cur && cur.shadowRoot && cur.shadowRoot.activeElement) {
              cur = cur.shadowRoot.activeElement;
            }
            return cur;
          }
          let el = null;
          if (${JSON.stringify(safeRef)}) {
            el = __cthruLookupRef(${JSON.stringify(safeRef)});
          } else if (${nx !== null && ny !== null}) {
            el = deepElementFromPoint(${nx ?? -1}, ${ny ?? -1});
          } else if (${Boolean(checkActive)}) {
            el = deepActiveElement();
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
        ${REF_REGISTRY_FN}
        const el = __cthruLookupRef(${JSON.stringify(safeRef)});
        if (!el) return null;
        const r = el.getBoundingClientRect();
        const cx = r.left + r.width / 2;
        const cy = r.top + r.height / 2;
        const sensitive = __cthruIsSensitive(el);
        return {
          ref: ${JSON.stringify(safeRef)},
          tag: el.tagName.toLowerCase(),
          sensitive,
          inViewport: r.width > 0 && r.height > 0 && cx >= 0 && cx <= window.innerWidth && cy >= 0 && cy <= window.innerHeight,
          viewport: { width: window.innerWidth, height: window.innerHeight },
          rect: { x: r.left, y: r.top, width: r.width, height: r.height, cx, cy },
          label: sensitive ? "[SENSITIVE FIELD]" : (el.getAttribute('aria-label') || el.innerText || el.getAttribute('placeholder') || el.tagName).replace(/\\s+/g, ' ').trim().slice(0, 80)
        };
      })()`
    );
    if (!info) {
      throw new Error(STALE_REF_MSG(safeRef));
    }
    return info;
  }

  async readPage(tabId, { interactive_only = false, max_depth = 15, viewport_only = true, ref = null } = {}) {
    const safeRootRef = ref ? String(ref).replace(/[^a-zA-Z0-9_-]/g, "") : "";
    if (ref && !safeRootRef) {
      throw new Error("Invalid ref ID");
    }
    const data = await this._eval(
      tabId,
      `(() => {
        ${IS_SENSITIVE_FN}
        ${REF_REGISTRY_FN}
        __cthruPruneReg();
        const INTERACTIVE = new Set(['A','BUTTON','INPUT','SELECT','TEXTAREA','SUMMARY','OPTION']);
        const ROLES = new Set(['button','link','textbox','checkbox','radio','combobox','menuitem','tab','switch','searchbox','slider']);
        const MAX_NODES = 400;
        const MAX_CHARS = 50000;
        const TIME_BUDGET_MS = 1500;
        const START_TS = performance.now();
        const MAX_DEPTH = ${Math.min(Math.max(Math.round(Number(max_depth)) || 15, 1), 25)};
        const INTERACTIVE_ONLY = ${Boolean(interactive_only)};
        const ROOT_REF = ${JSON.stringify(safeRootRef)};
        const VIEWPORT_ONLY = !ROOT_REF && ${Boolean(viewport_only)};
        const CONTAINER_SEL = 'tr, li, article, dialog, [role="row"], [role="listitem"]';

        let startNode = document.body;
        if (ROOT_REF) {
          startNode = __cthruLookupRef(ROOT_REF);
          if (!startNode) {
            return { error: ${JSON.stringify(STALE_REF_MSG(safeRootRef))} };
          }
        }

        const lines = [];
        const refs = {};
        let totalChars = 0;
        let truncated = false;

        function getLabel(el, interactive, directText) {
          const explicit = el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.getAttribute('title');
          if (explicit) return explicit;
          if (el.id) {
            try {
              const root = el.getRootNode && el.getRootNode();
              const scope = (root && typeof root.querySelector === 'function') ? root : document;
              const lbl = scope.querySelector('label[for="' + CSS.escape(el.id) + '"]');
              if (lbl && lbl.innerText) return lbl.innerText;
            } catch {}
          }
          if (directText) return directText;
          if (interactive && el.innerText) return el.innerText;
          return '';
        }

        function getContainerContext(node, ownLabel) {
          let cur = node.parentElement;
          let container = null;
          while (cur) {
            if (cur.matches && cur.matches(CONTAINER_SEL)) {
              container = cur;
              break;
            }
            cur = cur.parentElement;
          }
          if (!container) {
            const root = node.getRootNode && node.getRootNode();
            if (root && root.host) {
              let host = root.host;
              while (host) {
                if (host.matches && host.matches(CONTAINER_SEL)) {
                  container = host;
                  break;
                }
                host = host.parentElement;
              }
            }
          }
          if (!container) return '';
          let ctx = container.getAttribute('aria-label') || '';
          if (!ctx) {
            const heading = container.querySelector('h1, h2, h3, h4, h5, h6');
            if (heading && heading.innerText) ctx = heading.innerText;
          }
          if (!ctx) {
            const firstCell = container.querySelector('td, th');
            if (firstCell && firstCell.innerText) ctx = firstCell.innerText;
          }
          if (!ctx && container.innerText) {
            ctx = container.innerText.split('\\n').map((s) => s.trim()).find(Boolean) || '';
          }
          ctx = String(ctx).replace(/\\s+/g, ' ').trim().slice(0, 50);
          if (!ctx || ctx === ownLabel) return '';
          return ctx;
        }

        function walk(node, depth) {
          if (truncated || depth > MAX_DEPTH) return;
          if (lines.length >= MAX_NODES || totalChars >= MAX_CHARS || (performance.now() - START_TS) >= TIME_BUDGET_MS) {
            truncated = true;
            return;
          }
          if (!node || node.nodeType !== Node.ELEMENT_NODE) return;
          const tag = node.tagName;
          if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'SVG') return;
          if (node.id === '__cthru_overlay_host__' || node.classList?.contains('__cthru_mask__')) return;

          const style = window.getComputedStyle(node);
          if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) === 0) return;

          const r = node.getBoundingClientRect();
          const hasBox = r.width > 0 || r.height > 0;
          const inViewport = !VIEWPORT_ONLY || (
            r.bottom >= 0 && r.top <= window.innerHeight &&
            r.right >= 0 && r.left <= window.innerWidth
          );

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

          const shouldEmit = hasBox && inViewport && (interactive || (!INTERACTIVE_ONLY && (isHeading || isLandmark || directText)));
          if (shouldEmit) {
            let refPart = '';
            const sensitive = __cthruIsSensitive(node);
            if (interactive || isHeading) {
              const refId = __cthruAssignRef(node);
              refs[refId] = {
                tag: tag.toLowerCase(),
                role: role || tag.toLowerCase(),
                sensitive,
                rect: { x: Math.round(r.left), y: Math.round(r.top), width: Math.round(r.width), height: Math.round(r.height) },
              };
              refPart = '[' + refId + '] ';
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
            if (interactive) {
              const ctx = getContainerContext(node, label);
              if (ctx) extras.push('in ' + JSON.stringify(ctx));
            }
            const testId = node.getAttribute('data-testid');
            if (testId) {
              extras.push('testid=' + JSON.stringify(testId.slice(0, 60)));
            }
            const desc = role || tag.toLowerCase();
            const line = indent + refPart + desc + (label ? ' ' + JSON.stringify(label) : '') + (extras.length ? ' (' + extras.join(', ') + ')' : '');
            if (totalChars + line.length + 1 > MAX_CHARS && lines.length > 0) {
              truncated = true;
              return;
            }
            lines.push(line);
            totalChars += line.length + 1;
          }

          // Walk open Shadow DOM first, then light DOM children (always recurse through wrappers)
          if (node.shadowRoot) {
            for (const sChild of node.shadowRoot.children) {
              walk(sChild, depth + 1);
              if (truncated) break;
            }
          }
          if (!truncated) {
            for (const child of node.children) {
              walk(child, depth + 1);
              if (truncated) break;
            }
          }
        }

        if (startNode) walk(startNode, 0);
        if (truncated) {
          lines.push("[TRUNCATED — call read_page with ref='eN', interactive_only=true, or a smaller max_depth to focus]");
        }
        return {
          url: location.href,
          title: document.title,
          viewport: { width: window.innerWidth, height: window.innerHeight, scrollY: Math.round(window.scrollY) },
          ref_count: Object.keys(refs).length,
          truncated,
          refs,
          text: lines.join('\\n'),
        };
      })()`
    );

    if (data?.error) {
      throw new Error(data.error);
    }

    let cache = this.refCache.get(tabId);
    if (!cache) {
      cache = new Map();
      this.refCache.set(tabId, cache);
    }
    for (const [k, v] of Object.entries(data.refs || {})) {
      cache.set(k, v);
    }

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
    // Walk live connected DOM + open Shadow DOM so display:none / visibility:hidden text is NOT leaked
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
          if (node.id === '__cthru_overlay_host__' || node.classList?.contains('__cthru_mask__')) return;
          const style = window.getComputedStyle(node);
          if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) === 0) return;
          if (tag === 'INPUT' || tag === 'TEXTAREA') {
            if (__cthruIsSensitive(node)) {
              out.push('[REDACTED]');
            }
            return;
          }
          if (BLOCK.has(tag)) out.push('\\n');
          if (node.shadowRoot) {
            for (const sChild of node.shadowRoot.childNodes) {
              walk(sChild);
              if (total >= 50000) break;
            }
          }
          if (total < 50000) {
            for (const child of node.childNodes) {
              walk(child);
              if (total >= 50000) break;
            }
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
        ${REF_REGISTRY_FN}
        const raw = ${qJson}.trim();
        const q = raw.toLowerCase();
        const matches = [];
        const cssSet = new Set();
        const CANDIDATE_TAGS = new Set(['A','BUTTON','INPUT','TEXTAREA','SELECT','H1','H2','H3','H4','LABEL','LI','DIV','SPAN','SUMMARY']);

        function collectCss(root) {
          if (!raw) return;
          try {
            root.querySelectorAll(raw).forEach((el) => cssSet.add(el));
          } catch {}
        }
        collectCss(document);

        function walk(node) {
          if (matches.length >= 25) return;
          if (!node || node.nodeType !== Node.ELEMENT_NODE) return;
          if (node.id === '__cthru_overlay_host__' || node.classList?.contains('__cthru_mask__')) return;
          const tag = node.tagName;
          if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') return;

          const style = window.getComputedStyle(node);
          if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) === 0) return;

          const isCandidate = cssSet.has(node)
            || CANDIDATE_TAGS.has(tag)
            || node.hasAttribute('role')
            || node.hasAttribute('aria-label');

          if (isCandidate) {
            const r = node.getBoundingClientRect();
            if (r.width > 0 || r.height > 0) {
              const label = (node.getAttribute('aria-label') || node.getAttribute('placeholder') || node.innerText || '').trim();
              const role = (node.getAttribute('role') || tag).toLowerCase();
              const hit = cssSet.has(node)
                || (q && label.toLowerCase().includes(q))
                || (q && role === q);
              if (hit) {
                const ref = __cthruAssignRef(node);
                const sensitive = __cthruIsSensitive(node);
                matches.push({
                  ref,
                  tag: tag.toLowerCase(),
                  role,
                  sensitive,
                  label: sensitive ? '[SENSITIVE FIELD]' : label.replace(/\\s+/g, ' ').slice(0, 120),
                  rect: { x: Math.round(r.left), y: Math.round(r.top), width: Math.round(r.width), height: Math.round(r.height) },
                });
                if (matches.length >= 25) return;
              }
            }
          }

          if (node.shadowRoot) {
            collectCss(node.shadowRoot);
            for (const sChild of node.shadowRoot.children) {
              walk(sChild);
              if (matches.length >= 25) return;
            }
          }
          for (const child of node.children) {
            walk(child);
            if (matches.length >= 25) return;
          }
        }

        if (document.body) walk(document.body);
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

  async _forceFrame(tabId) {
    let timer;
    try {
      await Promise.race([
        this._eval(tabId, "new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))", true),
        new Promise((r) => {
          timer = setTimeout(r, 800);
        }),
      ]);
    } catch {
      // non-fatal if page cannot run rAF
    } finally {
      clearTimeout(timer);
    }
  }

  async _maskSensitiveFields(tabId) {
    try {
      await this._eval(
        tabId,
        `(() => {
          ${IS_SENSITIVE_FN}
          document.querySelectorAll('.__cthru_mask__').forEach((n) => n.remove());
          const host = document.documentElement || document.body;
          if (!host) return 0;
          const rects = [];
          function collect(node, ox = 0, oy = 0) {
            if (!node || node.nodeType !== Node.ELEMENT_NODE) return;
            if (node.id === '__cthru_overlay_host__' || node.classList?.contains('__cthru_mask__')) return;
            const tag = node.tagName;
            if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') return;
            const style = (node.ownerDocument?.defaultView || window).getComputedStyle(node);
            if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) === 0) return;
            if (__cthruIsSensitive(node)) {
              const r = node.getBoundingClientRect();
              const left = r.left + ox;
              const top = r.top + oy;
              if (r.width > 0 && r.height > 0 && top + r.height >= 0 && top <= window.innerHeight && left + r.width >= 0 && left <= window.innerWidth) {
                rects.push({ left, top, width: r.width, height: r.height });
              }
            }
            if (tag === 'IFRAME') {
              try {
                const doc = node.contentDocument;
                if (doc && doc.body) {
                  const ir = node.getBoundingClientRect();
                  collect(doc.body, ox + ir.left, oy + ir.top);
                }
              } catch {}
            }
            if (node.shadowRoot) {
              for (const sChild of node.shadowRoot.children) collect(sChild, ox, oy);
            }
            for (const child of node.children) collect(child, ox, oy);
          }
          if (document.body) collect(document.body);
          for (const r of rects) {
            const mask = document.createElement('div');
            mask.className = '__cthru_mask__';
            mask.setAttribute('data-cthru-mask', '1');
            mask.style.position = 'fixed';
            mask.style.left = Math.floor(r.left) + 'px';
            mask.style.top = Math.floor(r.top) + 'px';
            mask.style.width = Math.ceil(r.width) + 'px';
            mask.style.height = Math.ceil(r.height) + 'px';
            mask.style.background = '#0f172a';
            mask.style.color = '#94a3b8';
            mask.style.zIndex = '2147483647';
            mask.style.pointerEvents = 'none';
            mask.style.display = 'flex';
            mask.style.alignItems = 'center';
            mask.style.justifyContent = 'center';
            mask.style.font = '600 11px system-ui, -apple-system, sans-serif';
            mask.style.letterSpacing = '0.05em';
            mask.style.borderRadius = '3px';
            mask.style.boxSizing = 'border-box';
            mask.style.overflow = 'hidden';
            mask.textContent = 'MASKED';
            host.appendChild(mask);
          }
          return rects.length;
        })()`
      );
    } catch {
      // ignore if page is not scriptable
    }
  }

  async _unmaskSensitiveFields(tabId) {
    try {
      await this._eval(
        tabId,
        `(() => { document.querySelectorAll('.__cthru_mask__').forEach((n) => n.remove()); })()`
      );
    } catch {
      // ignore
    }
  }

  async screenshot(tabId, { quality = 70 } = {}) {
    await this.ensureAttached(tabId);
    const clampedQuality = Math.min(Math.max(Math.round(Number(quality)) || 70, 20), 90);
    // Hide our own overlay momentarily so screenshots capture the clean webpage
    await this.notifyOverlay(tabId, { type: "overlay:hide_for_shot" });
    let data;
    try {
      await this._maskSensitiveFields(tabId);
      await this._forceFrame(tabId);
      const cap = (q) =>
        Promise.race([
          this.send(tabId, "Page.captureScreenshot", {
            format: "jpeg",
            quality: q,
            fromSurface: true,
          }),
          new Promise((_, rej) =>
            setTimeout(() => rej(new Error("Screenshot timed out (tab may be minimized or unrendered)")), 15_000)
          ),
        ]);
      ({ data } = await cap(clampedQuality));
      if (data.length > MAX_SCREENSHOT_B64_CHARS && clampedQuality > 35) {
        ({ data } = await cap(35));
      }
    } finally {
      await this._unmaskSensitiveFields(tabId);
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

  async zoomScreenshot(tabId, { ref, x, y, width, height, quality = 80 } = {}) {
    await this.ensureAttached(tabId);
    const clampedQuality = Math.min(Math.max(Math.round(Number(quality)) || 80, 20), 95);
    let clipX;
    let clipY;
    let clipW;
    let clipH;

    if (ref) {
      let info = await this.resolveRef(tabId, ref);
      if (!info.inViewport) {
        const safeRef = String(ref).replace(/[^a-zA-Z0-9_-]/g, "");
        await this._eval(
          tabId,
          `(() => { ${REF_REGISTRY_FN} __cthruLookupRef(${JSON.stringify(safeRef)})?.scrollIntoView({ behavior: 'instant', block: 'center', inline: 'center' }); })()`
        );
        info = await this.resolveRef(tabId, ref);
      }
      const pad = 20;
      const vw = Math.max(1, Number(info.viewport?.width) || 1280);
      const vh = Math.max(1, Number(info.viewport?.height) || 800);
      clipX = Math.max(0, Math.floor(info.rect.x - pad));
      clipY = Math.max(0, Math.floor(info.rect.y - pad));
      const right = Math.min(vw, Math.ceil(info.rect.x + info.rect.width + pad));
      const bottom = Math.min(vh, Math.ceil(info.rect.y + info.rect.height + pad));
      clipW = Math.max(1, right - clipX);
      clipH = Math.max(1, bottom - clipY);
    } else {
      const nx = Number(x);
      const ny = Number(y);
      const nw = Number(width);
      const nh = Number(height);
      if (!Number.isFinite(nx) || !Number.isFinite(ny) || !Number.isFinite(nw) || !Number.isFinite(nh) || nw <= 0 || nh <= 0) {
        throw new Error("Provide either 'ref' or valid positive numeric 'x', 'y', 'width', and 'height'.");
      }
      clipX = Math.max(0, Math.floor(nx));
      clipY = Math.max(0, Math.floor(ny));
      clipW = Math.max(1, Math.ceil(nw));
      clipH = Math.max(1, Math.ceil(nh));
    }

    // CDP Page.captureScreenshot clip coordinates are in page/layout space (viewport + scroll offset)
    const scrollPos = await this._eval(tabId, `({ x: window.scrollX || 0, y: window.scrollY || 0 })`).catch(() => ({ x: 0, y: 0 }));
    const pageClipX = Math.max(0, Math.floor(clipX + (Number(scrollPos?.x) || 0)));
    const pageClipY = Math.max(0, Math.floor(clipY + (Number(scrollPos?.y) || 0)));

    await this.notifyOverlay(tabId, { type: "overlay:hide_for_shot" });
    let data;
    try {
      await this._maskSensitiveFields(tabId);
      await this._forceFrame(tabId);
      const cap = (q) =>
        Promise.race([
          this.send(tabId, "Page.captureScreenshot", {
            format: "jpeg",
            quality: q,
            clip: { x: pageClipX, y: pageClipY, width: clipW, height: clipH, scale: 1 },
            fromSurface: true,
          }),
          new Promise((_, rej) =>
            setTimeout(() => rej(new Error("Zoom screenshot timed out (tab may be minimized or unrendered)")), 15_000)
          ),
        ]);
      ({ data } = await cap(clampedQuality));
      if (data.length > MAX_SCREENSHOT_B64_CHARS && clampedQuality > 35) {
        ({ data } = await cap(35));
      }
    } finally {
      await this._unmaskSensitiveFields(tabId);
      await this.notifyOverlay(tabId, { type: "overlay:restore_after_shot" });
    }
    const tab = await chrome.tabs.get(tabId);
    return {
      url: scrubUrl(tab.url || ""),
      title: tab.title || "",
      mime_type: "image/jpeg",
      clip: { x: clipX, y: clipY, width: clipW, height: clipH },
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
          `(() => { ${REF_REGISTRY_FN} __cthruLookupRef(${JSON.stringify(safeRef)})?.scrollIntoView({ behavior: 'instant', block: 'center', inline: 'center' }); })()`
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
      waitForArrive: true,
    });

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

  async hover(tabId, agentMeta, { ref, x, y } = {}) {
    await this.ensureAttached(tabId);
    let cx = Number(x);
    let cy = Number(y);
    let rect = null;
    let label = ref ? `ref ${ref}` : `(${Math.round(cx)}, ${Math.round(cy)})`;

    if (ref) {
      let info = await this.resolveRef(tabId, ref);
      if (!info.inViewport) {
        const safeRef = String(ref).replace(/[^a-zA-Z0-9_-]/g, "");
        await this._eval(
          tabId,
          `(() => { ${REF_REGISTRY_FN} __cthruLookupRef(${JSON.stringify(safeRef)})?.scrollIntoView({ behavior: 'instant', block: 'center', inline: 'center' }); })()`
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

    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Hovering ${label}`,
      x: cx,
      y: cy,
      rect,
      ripple: false,
      waitForArrive: true,
    });

    await this.send(tabId, "Input.dispatchMouseEvent", {
      type: "mouseMoved",
      x: cx,
      y: cy,
    });

    return { ok: true, hovered: label, x: Math.round(cx), y: Math.round(cy) };
  }

  async drag(tabId, agentMeta, { from_ref, from_x, from_y, to_ref, to_x, to_y, allowSensitive = false } = {}) {
    await this.ensureAttached(tabId);

    const resolveEndpoint = async (epRef, epX, epY, roleLabel) => {
      if (epRef) {
        let info = await this.resolveRef(tabId, epRef);
        if (info.sensitive && !allowSensitive) {
          throw new Error(`Blocked: drag ${roleLabel} element is a sensitive password/payment field.`);
        }
        if (!info.inViewport) {
          const safeRef = String(epRef).replace(/[^a-zA-Z0-9_-]/g, "");
          await this._eval(
            tabId,
            `(() => { ${REF_REGISTRY_FN} __cthruLookupRef(${JSON.stringify(safeRef)})?.scrollIntoView({ behavior: 'instant', block: 'center', inline: 'center' }); })()`
          );
          info = await this.resolveRef(tabId, epRef);
        }
        return { x: info.rect.cx, y: info.rect.cy, rect: info.rect, label: info.label || epRef };
      }
      const nx = Number(epX);
      const ny = Number(epY);
      if (!Number.isFinite(nx) || !Number.isFinite(ny)) {
        throw new Error(`Provide either '${roleLabel}_ref' or valid numeric '${roleLabel}_x' and '${roleLabel}_y'.`);
      }
      return { x: nx, y: ny, rect: null, label: `(${Math.round(nx)}, ${Math.round(ny)})` };
    };

    // Resolve destination first so any scrollIntoView happens BEFORE measuring start coordinates
    const end = await resolveEndpoint(to_ref, to_x, to_y, "to");
    const start = await resolveEndpoint(from_ref, from_x, from_y, "from");

    if (!allowSensitive) {
      const probeStart = await this.probeSensitiveTarget(tabId, { x: start.x, y: start.y });
      if (probeStart.sensitive) {
        throw new Error("Blocked: drag start coordinates target a sensitive password/payment field.");
      }
      const probeEnd = await this.probeSensitiveTarget(tabId, { x: end.x, y: end.y });
      if (probeEnd.sensitive) {
        throw new Error("Blocked: drag end coordinates target a sensitive password/payment field.");
      }
    }

    const actionText = `Dragging ${start.label} → ${end.label}`;
    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: actionText,
      x: start.x,
      y: start.y,
      rect: start.rect,
      ripple: true,
      waitForArrive: true,
    });

    await this.send(tabId, "Input.dispatchMouseEvent", {
      type: "mouseMoved",
      x: start.x,
      y: start.y,
    });
    await this.send(tabId, "Input.dispatchMouseEvent", {
      type: "mousePressed",
      x: start.x,
      y: start.y,
      button: "left",
      buttons: 1,
      clickCount: 1,
    });

    const STEPS = 8;
    for (let i = 1; i <= STEPS; i++) {
      const t = i / STEPS;
      const ix = start.x + (end.x - start.x) * t;
      const iy = start.y + (end.y - start.y) * t;
      await this.send(tabId, "Input.dispatchMouseEvent", {
        type: "mouseMoved",
        x: ix,
        y: iy,
        button: "left",
        buttons: 1,
      });
      await this.notifyOverlay(tabId, {
        type: "overlay:action",
        agent: agentMeta,
        action: actionText,
        x: ix,
        y: iy,
        ripple: false,
      });
      await new Promise((r) => setTimeout(r, 25));
    }

    await this.send(tabId, "Input.dispatchMouseEvent", {
      type: "mouseReleased",
      x: end.x,
      y: end.y,
      button: "left",
      buttons: 0,
      clickCount: 1,
    });

    return {
      ok: true,
      from: { x: Math.round(start.x), y: Math.round(start.y) },
      to: { x: Math.round(end.x), y: Math.round(end.y) },
    };
  }

  async wait(tabId, { seconds = 1.0 } = {}) {
    const raw = Number(seconds);
    const clamped = Math.min(Math.max(Number.isFinite(raw) ? raw : 1.0, 0.1), 10.0);
    await new Promise((r) => setTimeout(r, Math.round(clamped * 1000)));
    return { ok: true, waited_seconds: clamped };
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
    const activeRect = await this._getActiveElementRect(tabId);
    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Typing (${String(text).length} chars)`,
      ...(activeRect ? { x: activeRect.cx, y: activeRect.cy, rect: activeRect, waitForArrive: true } : {}),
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

    const activeRect = await this._getActiveElementRect(tabId);
    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Pressing ${modifiers.length ? modifiers.join("+") + "+" : ""}${keyStr}`,
      ...(activeRect ? { x: activeRect.cx, y: activeRect.cy, rect: activeRect } : {}),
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
      const found = await this._eval(
        tabId,
        `(() => { ${REF_REGISTRY_FN} const el = __cthruLookupRef(${JSON.stringify(safeRef)}); if (!el) return false; el.scrollIntoView({ behavior: 'instant', block: 'center' }); return true; })()`
      );
      if (!found) {
        throw new Error(STALE_REF_MSG(safeRef));
      }
      const info = await this.resolveRef(tabId, safeRef).catch(() => null);
      await this.notifyOverlay(tabId, {
        type: "overlay:action",
        agent: agentMeta,
        action: `Scrolling to ${info?.label || safeRef}`,
        ...(info?.rect ? { x: info.rect.cx, y: info.rect.cy, rect: info.rect, waitForArrive: true } : {}),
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

    const vp = await this._eval(tabId, `({ w: window.innerWidth || 1280, h: window.innerHeight || 800 })`).catch(() => ({ w: 1280, h: 800 }));
    const sx = Math.round(vp.w * (direction === "left" ? 0.35 : direction === "right" ? 0.65 : 0.5));
    const sy = Math.round(vp.h * (direction === "up" ? 0.35 : direction === "down" ? 0.65 : 0.5));
    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Scrolling ${direction}`,
      x: sx,
      y: sy,
      waitForArrive: true,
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
      ripple: true,
      waitForArrive: true,
    });
    const safeRef = String(ref).replace(/[^a-zA-Z0-9_-]/g, "");
    const valJson = JSON.stringify(value);
    const result = await this._eval(
      tabId,
      `(() => {
        ${REF_REGISTRY_FN}
        const el = __cthruLookupRef(${JSON.stringify(safeRef)});
        if (!el) throw new Error(${JSON.stringify(STALE_REF_MSG(safeRef))});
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
          const strVal = String(val);
          const normVal = strVal.trim().toLowerCase();
          const opts = Array.from(el.options || []);
          const exactVal = opts.find((o) => o.value === strVal);
          const matchText = exactVal || opts.find((o) => (o.text || '').trim().toLowerCase() === normVal);
          if (!matchText) {
            const preview = opts.slice(0, 20).map((o) => {
              const t = (o.text || '').trim();
              return t && t !== o.value ? JSON.stringify(o.value) + ' (' + JSON.stringify(t) + ')' : JSON.stringify(o.value);
            });
            const suffix = opts.length > 20 ? ', ... (' + (opts.length - 20) + ' more)' : '';
            throw new Error(
              'Value ' + JSON.stringify(strVal) + ' does not match any option in <select>. Available options: ' +
              (preview.length ? preview.join(', ') + suffix : '(none)')
            );
          }
          const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;
          if (setter) setter.call(el, matchText.value);
          else el.value = matchText.value;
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
