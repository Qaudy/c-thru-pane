// Non-blocking background-tab Chrome DevTools Protocol (CDP) engine.
// NEVER steals window focus or switches the user's active tab.

import { checkUrlAllowed, normalizeDialogAccept, redactTokenLike, scrubHeaders, scrubUrl } from "../shared/policy.js";
import { extractPdfTextFromUrl } from "./pdf_extract.js";

const CDP_VERSION = "1.3";
const MAX_RING_ITEMS = 150;
const MAX_SCREENSHOT_B64_CHARS = 2_600_000; // stay safely below 4 MiB WS payload cap
const MAX_SCREENSHOT_SIDE = 1568;
const INFLIGHT_STALE_MS = 15_000;
const MAX_IFRAMES = 8;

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

// Stable WeakRef + WeakMap per-page ref registry stored strictly in the
// CDP isolated world (globalThis.__cthruReg). Never reads or writes
// page-controllable DOM attributes like data-cthru-ref.
export const REF_REGISTRY_FN = `
function __cthruGetReg() {
  if (!globalThis.__cthruReg || !(globalThis.__cthruReg.map instanceof Map) || !(globalThis.__cthruReg.rev instanceof WeakMap)) {
    globalThis.__cthruReg = { map: new Map(), rev: new WeakMap(), next: 0 };
  }
  return globalThis.__cthruReg;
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
      return ref;
    }
  }
  reg.next += 1;
  ref = 'e' + reg.next;
  reg.map.set(ref, new WeakRef(el));
  reg.rev.set(el, ref);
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
  return null;
}
`;

function isStaleContextError(err) {
  const msg = String(err?.message || err || "");
  return /cannot find context with specified id|execution context was destroyed/i.test(msg);
}

// Chrome API calls already issued cannot be withdrawn. Keep their cleanup in
// the tab queue, while letting the RPC report cancellation immediately.
export function withAbort(promise, signal) {
  if (!signal) return promise;
  let abort;
  return new Promise((resolve, reject) => {
    abort = () => reject(signal.reason);
    Promise.resolve(promise).then(resolve, reject);
    if (signal.aborted) abort();
    else signal.addEventListener("abort", abort, { once: true });
  }).finally(() => signal.removeEventListener("abort", abort));
}

const ownerStorageKey = (tabId) => `cthru_ref_owner_${tabId}`;
const ATTACH_TIMEOUT_MS = 8_000;
const STALE_REF_MSG = (ref) =>
  `Element ref '${ref}' is stale or removed from the DOM. Call read_page again to refresh refs.`;

function cleanEvalError(raw) {
  const s = String(raw || "Evaluation error");
  const first = s.split(/\r?\n\s+at\s+/)[0].trim();
  return first.replace(/^Error:\s*/i, "") || s;
}

class DialogOpenedError extends Error {
  constructor(dialog) {
    super(`Browser ${dialog?.type || "alert"} dialog opened during action.`);
    this.name = "DialogOpenedError";
    this.dialog = dialog;
  }
}

export class CdpEngine {
  constructor() {
    /** @type {Set<number>} */
    this.attachedTabs = new Set();
    this.attachingPromises = new Map(); // tabId -> { controller, settled }
    this.detachingPromises = new Map();
    this.operations = new Map(); // operation context, installed only inside a tab queue
    this.tabOwners = new Map();
    this.originalAutoDiscardable = new Map();
    this.collectEventsAfter = new Map();
    /** @type {Map<number, Array<object>>} */
    this.consoleLogs = new Map();
    /** @type {Map<number, Map<string, object>>} */
    this.networkMap = new Map();
    /** @type {Map<number, Array<object>>} */
    this.networkLogs = new Map();
    /** @type {Map<number, number>} tabId -> current top-frame navigation generation */
    this.navGeneration = new Map();
    /** @type {Map<number, string>} tabId -> top-level CDP frameId */
    this.topFrameIds = new Map();
    /** @type {Map<number, Map<string, object>>} tabId -> (ref -> metadata) */
    this.refCache = new Map();
    /** @type {Map<number, { frameId: string, contextId: number }>} */
    this.isolatedWorlds = new Map();
    /** @type {Map<number, Map<string, { frameId: string, contextId: number, url: string, origin: string, topOrigin: string, offsetX: number, offsetY: number }>>} */
    this.frameWorlds = new Map();
    /** @type {Map<number, number>} tabId -> next monotonic frame index */
    this.frameKeyCounter = new Map();
    /** @type {Map<number, Map<string, string>>} tabId -> (frameId -> frameKey) */
    this.frameIdToKey = new Map();
    this._policy = { strict: true, extraBlockedDomains: [] };
    /** @type {Map<number, { type: string, message: string, url: string, hasBrowserHandler: boolean, ts: number }>} */
    this.openDialogs = new Map();
    /** @type {Map<number, Set<(err: Error) => void>>} */
    this.dialogWaiters = new Map();
    /** @type {Map<number, number>} tabId -> last action timestamp (ms) */
    this.lastActionAt = new Map();
    /** @type {Map<number, Map<string, number>>} tabId -> (requestId -> startedMs) */
    this.inflightRequests = new Map();
    /** @type {Map<number, number>} tabId -> last network activity timestamp (ms) */
    this.lastNetworkActivityAt = new Map();
    /** @type {Map<number, Promise<any>>} per-tab async queue */
    this.tabQueues = new Map();

    chrome.debugger.onEvent.addListener((source, method, params) => {
      if (this.attachedTabs.has(source.tabId)) {
        this._handleCdpEvent(source.tabId, method, params || {});
      }
    });

    chrome.debugger.onDetach.addListener((source, reason) => {
      if (source.tabId !== undefined) {
        const tabId = source.tabId;
        console.debug("[C-Thru] debugger onDetach", { tabId, reason });
        this.isolatedWorlds.delete(tabId);
        this.frameWorlds.delete(tabId);
        this.openDialogs.delete(tabId);
        this.inflightRequests.delete(tabId);
        this.lastNetworkActivityAt.delete(tabId);
        // Chrome has already detached the old session — NEVER call detachTab() here,
        // or a delayed onDetach from a prior session will detach a newly re-attached session.
        if (this.attachedTabs.delete(tabId) && !this.attachingPromises.has(tabId)) {
          this._restoreAutoDiscardable(tabId).catch(() => {});
        }
      }
    });

    chrome.tabs.onRemoved.addListener((tabId) => {
      this.attachedTabs.delete(tabId);
      this.isolatedWorlds.delete(tabId);
      this.attachingPromises.get(tabId)?.controller.abort(new Error("Tab closed."));
      this.originalAutoDiscardable.delete(tabId);
      this.collectEventsAfter.delete(tabId);
      this.tabOwners.delete(tabId);
      chrome.storage?.session?.remove(ownerStorageKey(tabId)).catch(() => {});
      this.clearTabBuffers(tabId);
      this.tabQueues.delete(tabId);
    });
  }

  clearTabBuffers(tabId) {
    this.consoleLogs.delete(tabId);
    this.networkMap.delete(tabId);
    this.networkLogs.delete(tabId);
    this.navGeneration.delete(tabId);
    this.topFrameIds.delete(tabId);
    this.refCache.delete(tabId);
    this.frameWorlds.delete(tabId);
    this.frameKeyCounter.delete(tabId);
    this.frameIdToKey.delete(tabId);
    this.openDialogs.delete(tabId);
    this.inflightRequests.delete(tabId);
    this.lastNetworkActivityAt.delete(tabId);
    this.lastActionAt.delete(tabId);
  }

  setPolicy({ strict = true, extraBlockedDomains = [] } = {}) {
    this._policy = {
      strict: Boolean(strict),
      extraBlockedDomains: Array.isArray(extraBlockedDomains) ? [...extraBlockedDomains] : [],
    };
  }

  clearAllFrameWorlds() {
    this.frameWorlds.clear();
  }

  _getOrAssignFrameKey(tabId, frameId) {
    let idMap = this.frameIdToKey.get(tabId);
    if (!idMap) {
      idMap = new Map();
      this.frameIdToKey.set(tabId, idMap);
    }
    const existing = idMap.get(frameId);
    if (existing) return existing;
    const next = (this.frameKeyCounter.get(tabId) || 0) + 1;
    this.frameKeyCounter.set(tabId, next);
    const key = `f${next}`;
    idMap.set(frameId, key);
    return key;
  }

  _markTabAction(tabId) {
    this.lastActionAt.set(tabId, Date.now());
  }

  _countInflightRequests(tabId) {
    const map = this.inflightRequests.get(tabId);
    if (!map || map.size === 0) return 0;
    const now = Date.now();
    for (const [reqId, started] of map.entries()) {
      if (now - started > INFLIGHT_STALE_MS) map.delete(reqId);
    }
    return map.size;
  }

  getOpenDialog(tabId) {
    return this.openDialogs.get(tabId) || null;
  }

  formatDialogNotice(dialog) {
    if (!dialog) return null;
    return {
      type: dialog.type || "alert",
      message: redactTokenLike(String(dialog.message || "")).slice(0, 1000),
      action_required:
        dialog.type === "prompt"
          ? "Call handle_dialog with accept=true/false and optional prompt_text before interacting with the page."
          : "Call handle_dialog with accept=true/false before interacting with the page.",
    };
  }

  assertNoOpenDialog(tabId) {
    const dlg = this.openDialogs.get(tabId);
    if (!dlg) return;
    const preview = redactTokenLike(String(dlg.message || "")).slice(0, 200);
    throw new Error(
      `Browser ${dlg.type || "alert"} dialog is open (${JSON.stringify(preview)}) and blocks page execution. ` +
      `Call handle_dialog(tab_id=${tabId}, accept=true/false) first.`
    );
  }

  /**
   * Serialize commands on the same tab while allowing different tabs to run in parallel.
   */
  enqueueTab(tabId, fn, operation = null) {
    const prev = this.tabQueues.get(tabId) || Promise.resolve();
    const next = prev.then(async () => {
      operation?.check();
      const abort = () => this.detachTab(tabId);
      if (operation) {
        this.operations.set(tabId, operation);
        operation.signal.addEventListener("abort", abort, { once: true });
      }
      try {
        return await fn();
      } finally {
        operation?.signal.removeEventListener("abort", abort);
        this.operations.delete(tabId);
      }
    });
    const tail = next.catch(() => {});
    this.tabQueues.set(tabId, tail);
    tail.then(() => {
      if (this.tabQueues.get(tabId) === tail) this.tabQueues.delete(tabId);
    });
    return withAbort(next, operation?.signal);
  }

  async checkOperation(tabId) {
    const operation = this.operations.get(tabId);
    operation?.check();
    if (operation?.verifyTab) await operation.verifyTab();
    operation?.check();
  }

  async _loadTabOwner(tabId) {
    if (this.tabOwners.has(tabId)) return;
    const key = ownerStorageKey(tabId);
    const saved = await chrome.storage?.session?.get(key).catch(() => null);
    if (!this.tabOwners.has(tabId)) {
      this.tabOwners.set(tabId, saved?.[key]?.agentId ?? null);
      if (saved?.[key]?.since) this.collectEventsAfter.set(tabId, saved[key].since);
    }
  }

  async _saveTabOwner(tabId, agentId) {
    this.tabOwners.set(tabId, agentId);
    const since = Date.now();
    this.collectEventsAfter.set(tabId, since);
    await chrome.storage?.session?.set({ [ownerStorageKey(tabId)]: { agentId, since } }).catch(() => {});
  }

  async invalidateTabOwner(tabId, liveOwner) {
    await this._loadTabOwner(tabId);
    if (this.tabOwners.get(tabId) === liveOwner) return false;
    const saved = this._saveTabOwner(tabId, null);
    this.clearTabBuffers(tabId);
    await Promise.all([this.detachTab(tabId), saved]);
    return true;
  }

  async setTabOwner(tabId, agentId, url = "") {
    await this._loadTabOwner(tabId);
    const prevOwner = this.tabOwners.get(tabId) ?? null;
    if (prevOwner === agentId) return;
    await this.detachTab(tabId);
    this.clearTabBuffers(tabId);
    if (agentId !== null && /^https?:/i.test(url)) {
      await this.checkOperation(tabId);
      this.operations.get(tabId)?.check();
      let purged = false;
      try {
        const [frame] = await chrome.scripting.executeScript({
          target: { tabId },
          world: "MAIN",
          func: () => {
            delete window.__cthruReg;
            function clear(root) {
              for (const el of root.querySelectorAll("*")) {
                if (el.hasAttribute("data-cthru-ref")) el.removeAttribute("data-cthru-ref");
                if (el.shadowRoot) clear(el.shadowRoot);
              }
            }
            clear(document);
            return true;
          },
        });
        purged = frame?.result === true;
      } catch (err) {
        if (prevOwner !== null) throw err;
      }
      if (!purged && prevOwner !== null) {
        throw new Error("Could not purge the previous agent's element refs.");
      }
      // Ownership may have changed again while the purge was running.
      await this.checkOperation(tabId);
    }
    await this._saveTabOwner(tabId, agentId);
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
    if (method === "Page.javascriptDialogOpening") {
      const dlg = {
        type: String(params.type || "alert"),
        message: redactTokenLike(String(params.message || "")).slice(0, 1000),
        url: scrubUrl(String(params.url || "")),
        hasBrowserHandler: Boolean(params.hasBrowserHandler),
        ts: Date.now(),
      };
      this.openDialogs.set(tabId, dlg);
      const waiters = this.dialogWaiters.get(tabId);
      if (waiters && waiters.size > 0) {
        const err = new DialogOpenedError(dlg);
        this.dialogWaiters.delete(tabId);
        for (const rejectWaiter of waiters) {
          try { rejectWaiter(err); } catch {}
        }
      }
      return;
    }
    if (method === "Page.javascriptDialogClosed") {
      this.openDialogs.delete(tabId);
      return;
    }
    if (method === "Page.frameNavigated") {
      const cached = this.isolatedWorlds.get(tabId);
      if (!params.frame?.parentId || (cached && params.frame?.id === cached.frameId)) {
        this.isolatedWorlds.delete(tabId);
      }
      if (!params.frame?.parentId) {
        if (params.frame?.id) this.topFrameIds.set(tabId, params.frame.id);
        this.frameWorlds.delete(tabId);
        this.frameKeyCounter.delete(tabId);
        this.frameIdToKey.delete(tabId);
        this.inflightRequests.delete(tabId);
      } else if (params.frame?.id) {
        this.frameIdToKey.get(tabId)?.delete(params.frame.id);
        const frames = this.frameWorlds.get(tabId);
        if (frames) {
          for (const [fk, entry] of frames.entries()) {
            if (entry.frameId === params.frame.id) frames.delete(fk);
          }
        }
      }
      return;
    }
    if (method === "Page.frameDetached" && params.frameId) {
      this.frameIdToKey.get(tabId)?.delete(params.frameId);
      const frames = this.frameWorlds.get(tabId);
      if (frames) {
        for (const [fk, entry] of frames.entries()) {
          if (entry.frameId === params.frameId) frames.delete(fk);
        }
      }
      return;
    }
    if (method === "Runtime.executionContextsCleared") {
      this.isolatedWorlds.delete(tabId);
      this.frameWorlds.delete(tabId);
      return;
    }
    if (method === "Runtime.executionContextDestroyed") {
      if (this.isolatedWorlds.get(tabId)?.contextId === params.executionContextId) {
        this.isolatedWorlds.delete(tabId);
      }
      const frames = this.frameWorlds.get(tabId);
      if (frames) {
        for (const [fk, entry] of frames.entries()) {
          if (entry.contextId === params.executionContextId) frames.delete(fk);
        }
      }
      return;
    }

    // Runtime.enable can replay earlier console entries. Filter those by the
    // event timestamp so prior ownership cannot leak across debugger sessions.
    const since = this.collectEventsAfter.get(tabId);
    const timestamp = method === "Network.requestWillBeSent" ? params.wallTime * 1000 : params.timestamp;
    if (since && (!Number.isFinite(timestamp) || timestamp <= since) &&
        ["Runtime.consoleAPICalled", "Runtime.exceptionThrown", "Network.requestWillBeSent"].includes(method)) return;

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
      const nextUrl = scrubUrl(String(params.request?.url || ""));
      // Advance navigation generation on new top-frame Document navigations (excluding redirects)
      const topFrameId = this.topFrameIds.get(tabId);
      const isTopDocNav =
        params.type === "Document" &&
        !params.redirectResponse &&
        /^https?:\/\//i.test(nextUrl) &&
        (!topFrameId || !params.frameId || params.frameId === topFrameId);
      if (isTopDocNav) {
        this.navGeneration.set(tabId, (this.navGeneration.get(tabId) || 0) + 1);
      }
      const curNavGen = this.navGeneration.get(tabId) || 0;
      // CDP reuses the same requestId for redirects and attaches redirectResponse to the new event.
      // Stamp the redirect status + target URL onto the prior entry so it doesn't look like status: null.
      if (params.redirectResponse && byId.has(params.requestId)) {
        const prev = byId.get(params.requestId);
        if (prev) {
          prev.status = params.redirectResponse.status;
          prev.statusText = params.redirectResponse.statusText || "";
          prev.responseHeaders = scrubHeaders(params.redirectResponse.headers);
          prev.redirected_to = nextUrl;
        }
      }
      const startTs = Number.isFinite(params.wallTime) ? Math.round(params.wallTime * 1000) : Date.now();
      const entry = {
        ts: startTs,
        navGen: curNavGen,
        requestId: params.requestId,
        method: params.request?.method || "GET",
        url: nextUrl,
        type: params.type || "Other",
        requestHeaders: scrubHeaders(params.request?.headers),
        status: null,
        statusText: "",
        responseHeaders: {},
        failed: false,
      };
      byId.set(params.requestId, entry);
      if (params.requestId && !["WebSocket", "EventSource"].includes(params.type || "")) {
        let inflight = this.inflightRequests.get(tabId);
        if (!inflight) {
          inflight = new Map();
          this.inflightRequests.set(tabId, inflight);
        }
        inflight.set(params.requestId, Date.now());
        this.lastNetworkActivityAt.set(tabId, Date.now());
      }
      this._pushRing(this.networkLogs, tabId, entry);
      if (byId.size > MAX_RING_ITEMS * 2) {
        const firstKey = byId.keys().next().value;
        byId.delete(firstKey);
      }
    } else if (method === "Network.loadingFinished") {
      this.inflightRequests.get(tabId)?.delete(params.requestId);
      this.lastNetworkActivityAt.set(tabId, Date.now());
    } else if (method === "Network.responseReceived") {
      const entry = this.networkMap.get(tabId)?.get(params.requestId);
      if (entry && params.response) {
        entry.status = params.response.status;
        entry.statusText = params.response.statusText || "";
        entry.mimeType = params.response.mimeType || "";
        entry.responseHeaders = scrubHeaders(params.response.headers);
      }
    } else if (method === "Network.loadingFailed") {
      this.inflightRequests.get(tabId)?.delete(params.requestId);
      this.lastNetworkActivityAt.set(tabId, Date.now());
      const entry = this.networkMap.get(tabId)?.get(params.requestId);
      if (entry) {
        entry.failed = true;
        entry.errorText = params.errorText || "Failed";
      }
    }
  }

  async ensureAttached(tabId) {
    await this.checkOperation(tabId);
    const operation = this.operations.get(tabId);
    const detaching = this.detachingPromises.get(tabId);
    if (detaching) {
      await withAbort(detaching, operation?.signal);
      await this.checkOperation(tabId);
    }
    if (this.attachedTabs.has(tabId)) return;
    let job = this.attachingPromises.get(tabId);
    if (!job) {
      const controller = new AbortController();
      const abort = () => controller.abort(operation.signal.reason);
      operation?.signal.addEventListener("abort", abort, { once: true });
      const timer = setTimeout(
        () =>
          controller.abort(
            new Error(
              "Debugger attach timed out — Chrome DevTools or another extension may already be debugging this tab. Close DevTools on the tab and retry."
            )
          ),
        ATTACH_TIMEOUT_MS
      );
      job = { controller, settled: null };
      this.attachingPromises.set(tabId, job);
      job.settled = (async () => {
        let attached = false;
        const check = async () => {
          controller.signal.throwIfAborted();
          await this.checkOperation(tabId);
          controller.signal.throwIfAborted();
        };
        try {
          const tab = await chrome.tabs.get(tabId);
          await check();
          controller.signal.throwIfAborted();
          try {
            await chrome.debugger.attach({ tabId }, CDP_VERSION);
          } catch (attachErr) {
            const attachMsg = String(attachErr?.message || attachErr || "");
            if (/Another debugger is already attached/i.test(attachMsg)) {
              throw new Error(
                `Cannot attach to tab ${tabId}: Chrome DevTools or another extension is already debugging it. Close DevTools on that tab and retry.`
              );
            }
            if (!/chrome-extension:\/\/ URL of different extension/i.test(attachMsg)) {
              throw attachErr;
            }
            await withAbort(new Promise((r) => setTimeout(r, 250)), controller.signal);
            await check();
            controller.signal.throwIfAborted();
            await chrome.debugger.attach({ tabId }, CDP_VERSION);
          }
          attached = true;
          await check();
          controller.signal.throwIfAborted();
          if (typeof tab.autoDiscardable === "boolean") {
            this.originalAutoDiscardable.set(tabId, tab.autoDiscardable);
            await chrome.tabs.update(tabId, { autoDiscardable: false }).catch(() => {});
          }
          for (const [method, params] of [
            ["Runtime.enable", {}],
            ["Network.enable", { maxPostDataSize: 0 }],
            ["Page.enable", {}],
            ["Emulation.setFocusEmulationEnabled", { enabled: true }],
          ]) {
            await check();
            controller.signal.throwIfAborted();
            try {
              await chrome.debugger.sendCommand({ tabId }, method, params);
            } catch (error) {
              if (method !== "Emulation.setFocusEmulationEnabled") throw error;
            }
          }
          await check();
          controller.signal.throwIfAborted();
          this.attachedTabs.add(tabId);
        } catch (error) {
          if (attached) await chrome.debugger.detach({ tabId }).catch(() => {});
          await this._restoreAutoDiscardable(tabId);
          throw error;
        } finally {
          clearTimeout(timer);
          operation?.signal.removeEventListener("abort", abort);
          this.attachingPromises.delete(tabId);
        }
      })();
    }
    await withAbort(job.settled, job.controller.signal);
    await this.checkOperation(tabId);
  }

  async send(tabId, method, params = {}, { signal = null, ownerOp = null } = {}) {
    signal?.throwIfAborted();
    if (ownerOp && this.operations.get(tabId) !== ownerOp) {
      throw new Error("Operation ended.");
    }
    await this.checkOperation(tabId);
    signal?.throwIfAborted();
    if (ownerOp && this.operations.get(tabId) !== ownerOp) {
      throw new Error("Operation ended.");
    }
    this.operations.get(tabId)?.check();
    if (method !== "Page.handleJavaScriptDialog" && this.openDialogs.has(tabId)) {
      throw new DialogOpenedError(this.openDialogs.get(tabId));
    }
    let rejectWaiter = null;
    let waiters = null;
    try {
      const cmdPromise = chrome.debugger.sendCommand({ tabId }, method, params);
      let res;
      if (method !== "Page.handleJavaScriptDialog") {
        // Prevent synchronous JS dialogs from deadlocking the per-tab queue
        cmdPromise.catch(() => {});
        const dialogInterrupt = new Promise((_, reject) => {
          rejectWaiter = reject;
          waiters = this.dialogWaiters.get(tabId);
          if (!waiters) {
            waiters = new Set();
            this.dialogWaiters.set(tabId, waiters);
          }
          waiters.add(reject);
        });
        res = await Promise.race([cmdPromise, dialogInterrupt]);
      } else {
        res = await cmdPromise;
      }
      this.operations.get(tabId)?.check();
      return res;
    } catch (err) {
      if (err instanceof DialogOpenedError) {
        throw err;
      }
      if (/Debugger is not attached|Detached while handling command/i.test(String(err?.message || err || ""))) {
        this.attachedTabs.delete(tabId);
        this.isolatedWorlds.delete(tabId);
      }
      throw err;
    } finally {
      if (waiters && rejectWaiter) {
        waiters.delete(rejectWaiter);
        if (waiters.size === 0 && this.dialogWaiters.get(tabId) === waiters) {
          this.dialogWaiters.delete(tabId);
        }
      }
    }
  }

  async _restoreAutoDiscardable(tabId) {
    if (!this.originalAutoDiscardable.has(tabId)) return;
    const autoDiscardable = this.originalAutoDiscardable.get(tabId);
    this.originalAutoDiscardable.delete(tabId);
    await chrome.tabs.update(tabId, { autoDiscardable }).catch(() => {});
  }

  detachTab(tabId) {
    this.isolatedWorlds.delete(tabId);
    this.frameWorlds.delete(tabId);
    this.frameKeyCounter.delete(tabId);
    this.frameIdToKey.delete(tabId);
    this.openDialogs.delete(tabId);
    this.dialogWaiters.delete(tabId);
    this.inflightRequests.delete(tabId);
    this.lastNetworkActivityAt.delete(tabId);
    this.lastActionAt.delete(tabId);
    const existing = this.detachingPromises.get(tabId);
    if (existing) return existing;
    const attaching = this.attachingPromises.get(tabId);
    attaching?.controller.abort(new Error("Debugger detached."));
    const attached = this.attachedTabs.delete(tabId);
    const pending = (async () => {
      if (attaching) await attaching.settled.catch(() => {});
      if (attached) await chrome.debugger.detach({ tabId }).catch(() => {});
      await this._restoreAutoDiscardable(tabId);
    })();
    const done = pending.finally(() => this.detachingPromises.delete(tabId));
    this.detachingPromises.set(tabId, done);
    return done;
  }

  async detachAll() {
    const ids = new Set([
      ...this.attachedTabs,
      ...this.attachingPromises.keys(),
      ...this.detachingPromises.keys(),
      ...this.isolatedWorlds.keys(),
      ...this.openDialogs.keys(),
    ]);
    this.isolatedWorlds.clear();
    this.frameWorlds.clear();
    this.frameKeyCounter.clear();
    this.frameIdToKey.clear();
    this.openDialogs.clear();
    this.dialogWaiters.clear();
    await Promise.all(Array.from(ids, (id) => this.detachTab(id)));
  }

  async notifyOverlay(tabId, payload, { timeoutMs = 180, cleanup = false } = {}) {
    const check = () => cleanup ? undefined : this.checkOperation(tabId);
    const sendWithTimeout = async () => {
      await check();
      if (!cleanup) this.operations.get(tabId)?.check();
      let timer;
      try {
        await Promise.race([
          chrome.tabs.sendMessage(tabId, payload),
          new Promise((resolve) => { timer = setTimeout(resolve, timeoutMs); }),
        ]);
      } finally {
        clearTimeout(timer);
      }
    };
    try {
      await sendWithTimeout();
    } catch {
      if (cleanup) return;
      await check();
      // Tab may have been open before extension reload — inject content/overlay.js on demand
      if (chrome.scripting?.executeScript) {
        try {
          await check();
          this.operations.get(tabId)?.check();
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
      return await this._evalIsolated(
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

  async ensureIsolatedWorld(tabId, { signal = null, ownerOp = null, requireAttached = false } = {}) {
    const checkActive = () => {
      signal?.throwIfAborted();
      if (ownerOp && this.operations.get(tabId) !== ownerOp) {
        throw new Error("Operation ended.");
      }
    };
    checkActive();
    if (requireAttached) {
      if (!this.attachedTabs.has(tabId)) throw new Error("Debugger detached.");
    } else {
      await this.ensureAttached(tabId);
    }
    checkActive();
    const cached = this.isolatedWorlds.get(tabId);
    if (cached && Number.isInteger(cached.contextId)) {
      return cached.contextId;
    }
    const tree = await this.send(tabId, "Page.getFrameTree", {}, { signal, ownerOp });
    checkActive();
    const frameId = tree?.frameTree?.frame?.id;
    if (!frameId) {
      throw new Error("Could not determine main frame ID for isolated world.");
    }
    const res = await this.send(tabId, "Page.createIsolatedWorld", {
      frameId,
      worldName: "cthru_isolated",
    }, { signal, ownerOp });
    checkActive();
    const contextId = res?.executionContextId;
    if (!Number.isInteger(contextId)) {
      throw new Error("Could not create isolated execution context.");
    }
    if (!this.attachedTabs.has(tabId)) {
      throw new Error("Debugger detached.");
    }
    this.isolatedWorlds.set(tabId, { frameId, contextId });
    return contextId;
  }

  async _eval(tabId, expression, opts = {}) {
    this.assertNoOpenDialog(tabId);
    const options = typeof opts === "boolean" ? { awaitPromise: opts } : (opts || {});
    const awaitPromise = Boolean(options.awaitPromise);
    const world = options.world === "main" ? "main" : "isolated";
    const noRetry = Boolean(options.noRetry);
    const probeSignal = options.signal || null;
    const ownerOp = this.operations.get(tabId) || null;
    const assertStillActive = () => {
      probeSignal?.throwIfAborted();
      if (ownerOp && this.operations.get(tabId) !== ownerOp) {
        throw new Error("Operation ended.");
      }
    };

    if (world === "main") {
      assertStillActive();
      await this.ensureAttached(tabId);
      assertStillActive();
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
        throw new Error(cleanEvalError(msg));
      }
      return res.result?.value;
    }

    const maxAttempts = noRetry ? 1 : 3;
    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      try {
        assertStillActive();
        if (noRetry) {
          if (!this.attachedTabs.has(tabId)) throw new Error("Debugger detached.");
        } else {
          await this.ensureAttached(tabId);
        }
        assertStillActive();
        const contextId = await this.ensureIsolatedWorld(tabId, {
          signal: probeSignal,
          ownerOp,
          requireAttached: noRetry,
        });
        assertStillActive();
        const res = await this.send(tabId, "Runtime.evaluate", {
          expression,
          contextId,
          returnByValue: true,
          awaitPromise,
        }, { signal: probeSignal, ownerOp });
        if (res.exceptionDetails) {
          const msg =
            res.exceptionDetails.exception?.description ||
            res.exceptionDetails.text ||
            "Evaluation error";
          throw new Error(cleanEvalError(msg));
        }
        return res.result?.value;
      } catch (err) {
        if (noRetry || probeSignal?.aborted || (ownerOp && this.operations.get(tabId) !== ownerOp)) {
          throw err;
        }
        const msg = String(err?.message || err || "");
        const isDetach = /Detached while handling command|Debugger is not attached/i.test(msg);
        if (attempt < maxAttempts - 1 && (isStaleContextError(err) || isDetach)) {
          this.isolatedWorlds.delete(tabId);
          if (isDetach) {
            this.attachedTabs.delete(tabId);
            await withAbort(new Promise((r) => setTimeout(r, 150 * (attempt + 1))), this.operations.get(tabId)?.signal);
          }
          continue;
        }
        throw err;
      }
    }
  }

  async _evalIsolated(tabId, expression, opts = {}) {
    const options = typeof opts === "boolean" ? { awaitPromise: opts } : (opts || {});
    return this._eval(tabId, expression, { ...options, world: "isolated" });
  }

  async _evalMain(tabId, expression, opts = {}) {
    const options = typeof opts === "boolean" ? { awaitPromise: opts } : (opts || {});
    return this._eval(tabId, expression, { ...options, world: "main" });
  }

  _parseRef(ref) {
    const clean = String(ref || "").replace(/[^a-zA-Z0-9_-]/g, "");
    const m = clean.match(/^(f\d+)_(e\d+)$/);
    if (m) {
      return { rawRef: clean, frameKey: m[1], localRef: m[2] };
    }
    return { rawRef: clean, frameKey: null, localRef: clean };
  }

  /**
   * Origin of the cross-origin iframe the refs point into: "" for the top page or same-origin
   * frames, "null" when opaque or when the refs span different origins.
   */
  frameOriginFor(tabId, refs) {
    const origins = new Set(refs.map((ref) => {
      const { frameKey } = this._parseRef(ref);
      const entry = frameKey ? this.frameWorlds.get(tabId)?.get(frameKey) : null;
      return !entry || entry.origin === entry.topOrigin ? "" : entry.origin || "null";
    }));
    return origins.size > 1 ? "null" : [...origins][0] || "";
  }

  _assertFramePolicyAllowed(entry, { strict = this._policy.strict, extraBlockedDomains = this._policy.extraBlockedDomains } = {}) {
    if (!entry) throw new Error("Frame reference is stale. Call read_page again.");
    const isScriptFrame = entry.url === "about:blank" || entry.url === "about:srcdoc";
    if (!isScriptFrame) {
      const urlCheck = checkUrlAllowed(entry.url || "", extraBlockedDomains, { allowFileScheme: true });
      if (!urlCheck.allowed) {
        throw new Error(`Blocked iframe destination (${urlCheck.reason}).`);
      }
    }
    if (strict) {
      if (!entry.origin || entry.origin === "null") {
        throw new Error("Blocked in Work Strict: iframe has an opaque or unverifiable origin.");
      }
      if (entry.topOrigin && entry.origin !== entry.topOrigin) {
        throw new Error("Blocked in Work Strict: cross-origin iframe access is disabled.");
      }
    }
  }

  async _evalInFrame(tabId, frameKey, expression, opts = {}) {
    if (!frameKey) {
      return this._evalIsolated(tabId, expression, opts);
    }
    this.assertNoOpenDialog(tabId);
    const entry = this.frameWorlds.get(tabId)?.get(frameKey);
    if (!entry || !Number.isInteger(entry.contextId)) {
      throw new Error(STALE_REF_MSG(frameKey));
    }
    this._assertFramePolicyAllowed(entry);
    const strict = Boolean(this._policy.strict);
    // Validate live frame origin BEFORE executing expression so mutating scripts never run on a navigated/opaque frame
    const wrappedExpr = `(() => {
      const __liveUrl = String(location.href || '');
      const __liveOrigin = String(window.origin || '');
      const __strict = ${strict};
      const __expectedOrigin = ${JSON.stringify(entry.origin || "")};
      const __expectedTopOrigin = ${JSON.stringify(entry.topOrigin || "")};
      if (__strict) {
        if (!__liveOrigin || __liveOrigin === 'null') {
          throw new Error('Blocked in Work Strict: iframe has an opaque or unverifiable origin.');
        }
        if (__expectedTopOrigin && __liveOrigin !== __expectedTopOrigin) {
          throw new Error('Blocked in Work Strict: cross-origin iframe access is disabled.');
        }
      }
      if (__expectedOrigin && __liveOrigin && __liveOrigin !== __expectedOrigin) {
        throw new Error('Aborted: iframe origin changed before execution. Call read_page again.');
      }
      const __res = (${expression});
      return { __cthruFrameEnvelope: true, liveUrl: __liveUrl, liveOrigin: __liveOrigin, value: __res };
    })()`;
    const res = await this.send(tabId, "Runtime.evaluate", {
      expression: wrappedExpr,
      contextId: entry.contextId,
      returnByValue: true,
      awaitPromise: Boolean(opts?.awaitPromise),
    });
    if (res.exceptionDetails) {
      const msg =
        res.exceptionDetails.exception?.description ||
        res.exceptionDetails.text ||
        "Evaluation error";
      throw new Error(cleanEvalError(msg));
    }
    const val = res.result?.value;
    if (!val || typeof val !== "object" || val.__cthruFrameEnvelope !== true) {
      throw new Error("Blocked: could not verify iframe execution context.");
    }
    const liveEntry = {
      ...entry,
      url: val.liveUrl || entry.url,
      origin: val.liveOrigin || entry.origin,
    };
    try {
      this._assertFramePolicyAllowed(liveEntry);
    } catch (err) {
      this.frameWorlds.get(tabId)?.delete(frameKey);
      throw err;
    }
    entry.url = scrubUrl(liveEntry.url);
    entry.origin = liveEntry.origin;
    return val.value;
  }

  async _assertFrameHitTestSafe(tabId, frameKey, cx, cy, allowSensitive, strict) {
    const entry = this.frameWorlds.get(tabId)?.get(frameKey);
    if (!entry) throw new Error(STALE_REF_MSG(frameKey));
    // 1. Verify CDP hit-test frameId strictly matches the intended frame (fail closed if missing or mismatched)
    const loc = await this.send(tabId, "DOM.getNodeForLocation", {
      x: Math.round(cx),
      y: Math.round(cy),
      includeUserAgentShadowDOM: true,
    }).catch(() => null);
    if (!loc?.frameId) {
      throw new Error(
        `Blocked: could not verify target frame identity at (${Math.round(cx)}, ${Math.round(cy)}).`
      );
    }
    if (loc.frameId !== entry.frameId) {
      throw new Error(
        `Blocked: a different frame (${loc.frameId}) overlays the target iframe at (${Math.round(cx)}, ${Math.round(cy)}).`
      );
    }
    // 2. Verify top document's topmost element at (cx, cy) is actually an iframe (no overlapping password field/modal!)
    const topHit = await this._evalIsolated(
      tabId,
      `(() => {
        let cur = document.elementFromPoint(${Number(cx)}, ${Number(cy)});
        while (cur && cur.shadowRoot && typeof cur.shadowRoot.elementFromPoint === 'function') {
          const inner = cur.shadowRoot.elementFromPoint(${Number(cx)}, ${Number(cy)});
          if (!inner || inner === cur) break;
          cur = inner;
        }
        return cur ? cur.tagName : null;
      })()`
    ).catch(() => null);
    if (!topHit || !["IFRAME", "FRAME"].includes(topHit)) {
      throw new Error(
        `Blocked: another element (${topHit || "unknown"}) overlays the target iframe at (${Math.round(cx)}, ${Math.round(cy)}).`
      );
    }
    // 3. Verify the actual element receiving the event inside the target iframe is not sensitive
    const localX = cx - entry.offsetX;
    const localY = cy - entry.offsetY;
    const innerProbe = await this._evalInFrame(
      tabId,
      frameKey,
      `(() => {
        ${IS_SENSITIVE_FN}
        let cur = document.elementFromPoint(${Number(localX)}, ${Number(localY)});
        while (cur && cur.shadowRoot && typeof cur.shadowRoot.elementFromPoint === 'function') {
          const inner = cur.shadowRoot.elementFromPoint(${Number(localX)}, ${Number(localY)});
          if (!inner || inner === cur) break;
          cur = inner;
        }
        if (!cur || ['IFRAME', 'FRAME', 'FENCEDFRAME', 'OBJECT', 'EMBED'].includes(cur.tagName)) {
          return { status: 'unknown', sensitive: true };
        }
        const sensitive = __cthruIsSensitive(cur) || Boolean(cur.closest && cur.closest('input[type="password"]'));
        return { status: 'known', sensitive };
      })()`
    ).catch(() => ({ status: "unknown", sensitive: true }));
    if (innerProbe.status === "unknown") {
      throw new Error("Blocked: could not verify the target element inside the iframe.");
    }
    if (innerProbe.sensitive && !allowSensitive) {
      throw new Error("Blocked: target inside iframe is a sensitive password/payment field.");
    }
    void strict;
  }

  async _assertFrameActiveElementSafe(tabId, frameKey, allowSensitive) {
    // 1. Ensure top-level focus is still inside an iframe (not redirected to a top-level password input)
    const topActive = await this._evalIsolated(
      tabId,
      `(() => {
        let cur = document.activeElement;
        while (cur && cur.shadowRoot && cur.shadowRoot.activeElement) cur = cur.shadowRoot.activeElement;
        return cur ? cur.tagName : null;
      })()`
    ).catch(() => null);
    if (!topActive || !["IFRAME", "FRAME"].includes(topActive)) {
      throw new Error("Blocked: focus left the target iframe before typing.");
    }
    // 2. Verify the target iframe itself has focus and inspect its actual document.activeElement
    const innerActive = await this._evalInFrame(
      tabId,
      frameKey,
      `(() => {
        ${IS_SENSITIVE_FN}
        if (typeof document.hasFocus !== 'function' || document.hasFocus() !== true) {
          return { status: 'not_focused', sensitive: true };
        }
        let cur = document.activeElement;
        while (cur && cur.shadowRoot && cur.shadowRoot.activeElement) cur = cur.shadowRoot.activeElement;
        if (!cur || cur === document.body || cur === document.documentElement || ['IFRAME', 'FRAME', 'FENCEDFRAME'].includes(cur.tagName)) {
          return { status: 'unknown', sensitive: true };
        }
        const sensitive = __cthruIsSensitive(cur) || Boolean(cur.closest && cur.closest('input[type="password"]'));
        return { status: 'known', sensitive };
      })()`
    ).catch(() => ({ status: "unknown", sensitive: true }));
    if (innerActive.status === "not_focused") {
      throw new Error("Blocked: target iframe does not have focus before typing.");
    }
    if (innerActive.status === "unknown") {
      throw new Error("Blocked: could not verify the focused element inside the iframe.");
    }
    if (innerActive.sensitive && !allowSensitive) {
      throw new Error("Blocked: focused element inside iframe is a sensitive password/payment field.");
    }
  }

  async _getFrameViewportOffset(tabId, frameId) {
    try {
      const owner = await this.send(tabId, "DOM.getFrameOwner", { frameId });
      if (!owner?.backendNodeId) return null;
      const box = await this.send(tabId, "DOM.getBoxModel", { backendNodeId: owner.backendNodeId });
      const content = box?.model?.content;
      if (!Array.isArray(content) || content.length < 6) return null;
      const x = Number(content[0]);
      const y = Number(content[1]);
      const w = Number(content[2]) - x;
      const h = Number(content[5]) - y;
      if (!Number.isFinite(x) || !Number.isFinite(y) || w < 4 || h < 4) return null;
      return { offsetX: x, offsetY: y, width: w, height: h };
    } catch {
      return null;
    }
  }

  /**
   * Live DOM sensitivity probe BEFORE policy evaluation (prevents cold-cache,
   * find_elements overwrite, coordinate-click, and activeElement bypasses).
   */
  async probeSensitiveTarget(tabId, { ref, x, y, checkActive = false } = {}) {
    try {
      const { rawRef, frameKey, localRef } = this._parseRef(ref);
      const nx = Number.isFinite(Number(x)) ? Number(x) : null;
      const ny = Number.isFinite(Number(y)) ? Number(y) : null;
      if (frameKey && !this.frameWorlds.get(tabId)?.has(frameKey)) {
        return { status: "unknown", sensitive: true };
      }
      const res = await this._evalInFrame(
        tabId,
        frameKey,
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
          if (${JSON.stringify(localRef)}) {
            el = __cthruLookupRef(${JSON.stringify(localRef)});
          } else if (${nx !== null && ny !== null}) {
            el = deepElementFromPoint(${nx ?? -1}, ${ny ?? -1});
          } else if (${Boolean(checkActive)}) {
            el = deepActiveElement();
          }
          if (!el || ['IFRAME', 'FRAME', 'FENCEDFRAME', 'OBJECT', 'EMBED'].includes(el.tagName)) {
            return { status: 'unknown' };
          }
          const sensitive = __cthruIsSensitive(el) || Boolean(el.closest && el.closest('input[type="password"]'));
          const label = sensitive
            ? "[SENSITIVE FIELD]"
            : (el.getAttribute?.('aria-label') || el.innerText || el.getAttribute?.('placeholder') || el.tagName || '').replace(/\\s+/g, ' ').trim().slice(0, 80);
          return { status: 'known', sensitive, label, href: el.tagName === 'A' ? String(el.href || '').slice(0, 160) : '' };
        })()`
      );
      if (res?.status === "known" && typeof res.sensitive === "boolean") return res;
      void rawRef;
    } catch {
      // The caller must treat unavailable inspection as a separate policy outcome.
    }
    return { status: "unknown" };
  }

  async assertSafeTarget(tabId, target, strict) {
    const probe = await this.probeSensitiveTarget(tabId, target);
    if (probe.status === "unknown" && strict) {
      throw new Error("Blocked: could not inspect the input target.");
    }
    if (probe.sensitive) {
      throw new Error("Blocked: input target is a sensitive password/payment field.");
    }
  }

  /**
   * Look up an element ref and refresh its current viewport bounding rect + live sensitivity.
   */
  async resolveRef(tabId, ref) {
    const { rawRef, frameKey, localRef } = this._parseRef(ref);
    if (!rawRef || !localRef) throw new Error("Invalid ref ID");
    const info = await this._evalInFrame(
      tabId,
      frameKey,
      `(() => {
        ${IS_SENSITIVE_FN}
        ${REF_REGISTRY_FN}
        const el = __cthruLookupRef(${JSON.stringify(localRef)});
        if (!el) return null;
        const r = el.getBoundingClientRect();
        const cx = r.left + r.width / 2;
        const cy = r.top + r.height / 2;
        const sensitive = __cthruIsSensitive(el);
        return {
          ref: ${JSON.stringify(rawRef)},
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
      throw new Error(STALE_REF_MSG(rawRef));
    }
    if (frameKey) {
      const entry = this.frameWorlds.get(tabId)?.get(frameKey);
      if (!entry) throw new Error(STALE_REF_MSG(rawRef));
      const freshOffset = await this._getFrameViewportOffset(tabId, entry.frameId);
      const ox = freshOffset ? freshOffset.offsetX : entry.offsetX;
      const oy = freshOffset ? freshOffset.offsetY : entry.offsetY;
      entry.offsetX = ox;
      entry.offsetY = oy;
      info.frameKey = frameKey;
      const topCx = info.rect.cx + ox;
      const topCy = info.rect.cy + oy;
      const topVp = await this._evalIsolated(
        tabId,
        `({ w: window.innerWidth || 0, h: window.innerHeight || 0 })`
      ).catch(() => null);
      const inTopVp = topVp && topVp.w > 0 && topVp.h > 0
        ? topCx >= 0 && topCx < topVp.w && topCy >= 0 && topCy < topVp.h
        : true;
      info.inViewport = Boolean(info.inViewport && inTopVp);
      info.rect = {
        x: info.rect.x + ox,
        y: info.rect.y + oy,
        width: info.rect.width,
        height: info.rect.height,
        cx: topCx,
        cy: topCy,
      };
    }
    return info;
  }

  async readPage(
    tabId,
    {
      interactive_only = false,
      max_depth = 15,
      viewport_only = true,
      ref = null,
      include_iframes = true,
      strict = false,
      extraBlockedDomains = [],
    } = {}
  ) {
    const openDlg = this.getOpenDialog(tabId);
    if (openDlg) {
      const tab = await chrome.tabs.get(tabId).catch(() => ({}));
      const notice = this.formatDialogNotice(openDlg);
      return {
        url: scrubUrl(tab.url || ""),
        title: redactTokenLike(String(tab.title || "")).slice(0, 512),
        ref_count: 0,
        truncated: false,
        open_dialog: notice,
        text: `[BROWSER ${notice.type.toUpperCase()} DIALOG OPEN: ${JSON.stringify(notice.message)} — ${notice.action_required}]`,
      };
    }
    const { rawRef: safeRootRef, frameKey: rootFrameKey, localRef: rootLocalRef } = ref
      ? this._parseRef(ref)
      : { rawRef: "", frameKey: null, localRef: "" };
    if (ref && (!safeRootRef || !rootLocalRef)) {
      throw new Error("Invalid ref ID");
    }
    const data = await this._evalInFrame(
      tabId,
      rootFrameKey,
      `(() => {
        ${IS_SENSITIVE_FN}
        ${REF_REGISTRY_FN}
        __cthruPruneReg();
        const INTERACTIVE = new Set(['A','BUTTON','INPUT','SELECT','TEXTAREA','SUMMARY','OPTION']);
        const ROLES = new Set(['button','link','textbox','checkbox','radio','combobox','menuitem','menuitemcheckbox','menuitemradio','tab','switch','searchbox','slider','treeitem','option']);
        const MAX_NODES = 400;
        const MAX_CHARS = 50000;
        const TIME_BUDGET_MS = 1500;
        const START_TS = performance.now();
        const MAX_DEPTH = ${Math.min(Math.max(Math.round(Number(max_depth)) || 15, 1), 25)};
        const INTERACTIVE_ONLY = ${Boolean(interactive_only)};
        const ROOT_REF = ${JSON.stringify(rootLocalRef)};
        const REF_PREFIX = ${JSON.stringify(rootFrameKey ? `${rootFrameKey}_` : "")};
        const VIEWPORT_ONLY = !ROOT_REF && ${Boolean(viewport_only)};
        const CONTAINER_SEL = 'tr, li, article, dialog, [role="row"], [role="listitem"]';

        if (!ROOT_REF && document.contentType === 'application/pdf') {
          return {
            url: location.href,
            title: document.title,
            viewport: { width: window.innerWidth, height: window.innerHeight, scrollY: 0 },
            text: '',
            refs: {},
            ref_count: 0,
            truncated: false,
            is_pdf: true,
          };
        }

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
          if (el.tagName === 'IMG') {
            return el.getAttribute('alt') || el.getAttribute('aria-label') || el.getAttribute('title') || '';
          }
          const explicit = el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.getAttribute('title');
          if (explicit) return explicit;
          for (const lbl of el.labels || []) {
            // A wrapping label's innerText would include the options or text of a select/textarea inside it
            const text = ['SELECT', 'TEXTAREA'].includes(el.tagName) && lbl.contains(el)
              ? [...lbl.childNodes].filter((n) => !n.contains(el)).map((n) => n.textContent).join(' ')
              : lbl.innerText;
            if (text && text.trim()) return text;
          }
          if (el.tagName === 'SELECT') {
            return el.getAttribute('name') || '';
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
          if (node.id === '__cthru_overlay_host__') return;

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
          const isNamedImg = tag === 'IMG' && Boolean(node.getAttribute('alt') || node.getAttribute('aria-label') || node.closest('figure'));
          const directText = Array.from(node.childNodes)
            .filter((n) => n.nodeType === Node.TEXT_NODE)
            .map((n) => n.textContent.trim())
            .filter(Boolean)
            .join(' ')
            .slice(0, 140);

          const shouldEmit = hasBox && inViewport && (interactive || isNamedImg || (!INTERACTIVE_ONLY && (isHeading || isLandmark || directText)));
          if (shouldEmit) {
            let refPart = '';
            const sensitive = __cthruIsSensitive(node);
            if (interactive || isHeading || isNamedImg) {
              const refId = REF_PREFIX + __cthruAssignRef(node);
              refs[refId] = {
                tag: tag.toLowerCase(),
                role: role || tag.toLowerCase(),
                sensitive,
                rect: { x: Math.round(r.left), y: Math.round(r.top), width: Math.round(r.width), height: Math.round(r.height) },
              };
              refPart = '[' + refId + '] ';
            }
            const indent = '  '.repeat(Math.min(depth, 8));
            const rawLabel = getLabel(node, interactive, directText).replace(/\\s+/g, ' ').trim();
            const label = rawLabel.length > 120 ? rawLabel.slice(0, 119) + '…' : rawLabel;
            const extras = [];
            if (tag === 'A' && node.href) {
              // Mirrors SENSITIVE_QUERY_KEYS / SENSITIVE_QUERY_SUBSTRINGS in shared/policy.js
              // (this runs in-page, so it can't import scrubUrl). Keep the two in sync.
              const sensExact = /^(?:token|access_token|refresh_token|id_token|auth|authorization|api_key|api-key|apikey|key|secret|password|passwd|code|session|session_id|sid|jwt|sig|signature)$/i;
              const sensSub = /token|secret|password|apikey|api_key|api-key|oauth|auth_key|auth-key|auth_code|auth-code|authorization|session|(?:^|[_-])sid$/i;
              const safeHref = String(node.href).replace(/([?&#])([^=&#]*)=([^&#]*)/g, (m, sep, k) => (sensExact.test(k) || sensSub.test(k)) ? sep + k + '=[REDACTED]' : m);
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
              } else if (tag === 'SELECT') {
                const opts = Array.from(node.options || []);
                const selOpt = node.selectedIndex >= 0 ? opts[node.selectedIndex] : null;
                if (node.value) extras.push('value=' + JSON.stringify(String(node.value).slice(0, 80)));
                if (selOpt && selOpt.text && selOpt.text.trim() && selOpt.text.trim() !== node.value) {
                  extras.push('selected=' + JSON.stringify(selOpt.text.trim().slice(0, 80)));
                }
                if (opts.length > 0) {
                  const preview = opts.slice(0, 10).map((o) => {
                    const t = (o.text || '').trim();
                    return JSON.stringify((t || o.value || '').slice(0, 50));
                  });
                  const more = opts.length > 10 ? ', +' + (opts.length - 10) + ' more' : '';
                  extras.push('options=[' + preview.join(', ') + more + ']');
                }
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

    if (data?.is_pdf && data.url) {
      try {
        const pdf = await extractPdfTextFromUrl(data.url);
        return {
          url: scrubUrl(data.url),
          title: data.title,
          viewport: data.viewport,
          ref_count: 0,
          truncated: pdf.truncated,
          is_pdf: true,
          page_count: pdf.page_count,
          text: pdf.text,
        };
      } catch (err) {
        return {
          url: scrubUrl(data.url),
          title: data.title,
          viewport: data.viewport,
          ref_count: 0,
          truncated: false,
          is_pdf: true,
          text: `[PDF text extraction failed: ${err?.message || String(err)}]`,
        };
      }
    }

    let cache = this.refCache.get(tabId);
    if (!cache) {
      cache = new Map();
      this.refCache.set(tabId, cache);
    }
    for (const [k, v] of Object.entries(data.refs || {})) {
      cache.set(k, v);
    }

    let combinedText = data.text || "";
    let totalRefs = data.ref_count || 0;
    let truncated = Boolean(data.truncated);
    let iframeCount = 0;
    let iframeSummary = null;

    if (include_iframes !== false && !safeRootRef && !truncated && !data.is_pdf) {
      const topOrigin = (() => {
        try { return new URL(data.url || "").origin; } catch { return ""; }
      })();
      const frameTreeRes = await this.send(tabId, "Page.getFrameTree", {}).catch(() => null);
      const childFrames = [];
      const collectFrames = (node) => {
        if (!node) return;
        for (const child of node.childFrames || []) {
          if (child?.frame?.id) childFrames.push(child.frame);
          collectFrames(child);
        }
      };
      collectFrames(frameTreeRes?.frameTree);

      const frameMap = new Map();
      this.frameWorlds.set(tabId, frameMap);
      let remainingChars = Math.max(0, 50_000 - combinedText.length);
      let frameAttempts = 0;
      const topW = Number(data.viewport?.width) || 0;
      const topH = Number(data.viewport?.height) || 0;

      for (const cf of childFrames) {
        if (frameAttempts >= MAX_IFRAMES || remainingChars < 400) break;
        const frameUrl = String(cf.url || "").trim();
        const isScriptFrame = frameUrl === "about:blank" || frameUrl === "about:srcdoc";
        if (!frameUrl || (!isScriptFrame && !/^https?:\/\//i.test(frameUrl))) continue;
        let frameOrigin = topOrigin;
        if (!isScriptFrame) {
          const urlCheck = checkUrlAllowed(frameUrl, extraBlockedDomains, { allowFileScheme: true });
          if (!urlCheck.allowed) continue;
          try { frameOrigin = new URL(frameUrl).origin; } catch { continue; }
          if (strict && (!frameOrigin || frameOrigin === "null" || (topOrigin && frameOrigin !== topOrigin))) continue;
        }

        frameAttempts += 1;
        const box = await this._getFrameViewportOffset(tabId, cf.id);
        if (!box) continue;

        let ctxId;
        try {
          const wRes = await this.send(tabId, "Page.createIsolatedWorld", {
            frameId: cf.id,
            worldName: "cthru_isolated",
          });
          ctxId = wRes?.executionContextId;
        } catch {
          continue;
        }
        if (!Number.isInteger(ctxId)) continue;

        const frameKey = this._getOrAssignFrameKey(tabId, cf.id);
        const frameBudget = Math.min(remainingChars - 120, 12_000);
        if (frameBudget < 200) break;

        let frameRes;
        try {
          const evalRes = await this.send(tabId, "Runtime.evaluate", {
            contextId: ctxId,
            returnByValue: true,
            expression: `(() => {
              ${IS_SENSITIVE_FN}
              ${REF_REGISTRY_FN}
              __cthruPruneReg();
              const INTERACTIVE = new Set(['A','BUTTON','INPUT','SELECT','TEXTAREA','SUMMARY','OPTION']);
              const MAX_CHARS = ${frameBudget};
              const MAX_DEPTH = ${Math.min(Math.max(Number(max_depth) || 12, 1), 15)};
              const INTERACTIVE_ONLY = ${Boolean(interactive_only)};
              const VIEWPORT_ONLY = ${Boolean(viewport_only)};
              const OFFSET_X = ${Number(box.offsetX) || 0};
              const OFFSET_Y = ${Number(box.offsetY) || 0};
              const TOP_W = ${topW};
              const TOP_H = ${topH};
              const lines = [];
              const refs = {};
              let totalChars = 0;
              let trunc = false;
              function inVisibleViewport(rect) {
                if (!VIEWPORT_ONLY) return true;
                if (rect.bottom <= 0 || rect.right <= 0 || rect.top >= window.innerHeight || rect.left >= window.innerWidth) {
                  return false;
                }
                if (TOP_W > 0 && TOP_H > 0) {
                  const topL = rect.left + OFFSET_X;
                  const topR = rect.right + OFFSET_X;
                  const topT = rect.top + OFFSET_Y;
                  const topB = rect.bottom + OFFSET_Y;
                  if (topB <= 0 || topR <= 0 || topT >= TOP_H || topL >= TOP_W) return false;
                }
                return true;
              }
              function walk(node, depth) {
                if (trunc || !node || depth > MAX_DEPTH) return;
                if (node.nodeType !== 1) return;
                const tag = node.tagName;
                if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'SVG') return;
                const style = window.getComputedStyle(node);
                if (style && (style.display === 'none' || style.visibility === 'hidden')) return;
                const rect = node.getBoundingClientRect();
                const isInt = INTERACTIVE.has(tag) || Boolean(node.isContentEditable) || Boolean(node.getAttribute('role') && ['button','link','textbox','checkbox','radio','combobox','menuitem','tab'].includes(node.getAttribute('role')));
                const sensitive = __cthruIsSensitive(node);
                let directText = '';
                for (const ch of node.childNodes) {
                  if (ch.nodeType === 3) directText += ch.textContent || '';
                }
                directText = directText.replace(/\\s+/g, ' ').trim();
                const rawLabel = sensitive
                  ? '[SENSITIVE]'
                  : (node.getAttribute('aria-label') || node.getAttribute('placeholder') || directText || '').replace(/\\s+/g, ' ').trim();
                const label = rawLabel.length > 120 ? rawLabel.slice(0, 119) + '…' : rawLabel;
                if ((isInt || (!INTERACTIVE_ONLY && label)) && rect.width > 0 && rect.height > 0 && inVisibleViewport(rect)) {
                  let refPart = '';
                  if (isInt) {
                    const localRef = __cthruAssignRef(node);
                    const fullRef = ${JSON.stringify(frameKey + "_")} + localRef;
                    refs[fullRef] = {
                      tag: tag.toLowerCase(),
                      role: node.getAttribute('role') || (node.isContentEditable ? 'textbox' : tag.toLowerCase()),
                      sensitive,
                      rect: { x: rect.left, y: rect.top, width: rect.width, height: rect.height },
                    };
                    refPart = '[' + fullRef + '] ';
                  }
                  const desc = node.getAttribute('role') || (node.isContentEditable ? 'textbox' : tag.toLowerCase());
                  const line = '  '.repeat(Math.min(depth, 6)) + refPart + desc + (label ? ' ' + JSON.stringify(label) : '');
                  if (totalChars + line.length + 1 > MAX_CHARS && lines.length > 0) {
                    trunc = true;
                    return;
                  }
                  lines.push(line);
                  totalChars += line.length + 1;
                }
                if (node.shadowRoot) {
                  for (const sChild of node.shadowRoot.children) {
                    walk(sChild, depth + 1);
                    if (trunc) break;
                  }
                }
                if (!trunc) {
                  for (const child of node.children) {
                    walk(child, depth + 1);
                    if (trunc) break;
                  }
                }
              }
              if (document.body) walk(document.body, 0);
              return {
                liveUrl: String(location.href || ''),
                liveOrigin: String(window.origin || ''),
                lines,
                refs,
                truncated: trunc,
              };
            })()`,
          });
          if (evalRes.exceptionDetails) continue;
          frameRes = evalRes.result?.value;
        } catch {
          continue;
        }

        if (!frameRes || !Array.isArray(frameRes.lines) || frameRes.lines.length === 0) continue;

        // Validate live execution-context URL & security origin AFTER reading (prevents nav race & opaque origins)
        const liveUrl = String(frameRes.liveUrl || frameUrl);
        const liveOrigin = String(frameRes.liveOrigin || frameOrigin);
        const liveIsScriptFrame = liveUrl === "about:blank" || liveUrl === "about:srcdoc";
        if (!liveIsScriptFrame) {
          const liveCheck = checkUrlAllowed(liveUrl, extraBlockedDomains, { allowFileScheme: true });
          if (!liveCheck.allowed) continue;
        }
        if (strict && (!liveOrigin || liveOrigin === "null" || (topOrigin && liveOrigin !== topOrigin))) continue;

        frameMap.set(frameKey, {
          frameId: cf.id,
          contextId: ctxId,
          url: liveIsScriptFrame ? liveUrl : scrubUrl(liveUrl),
          origin: liveOrigin,
          topOrigin,
          offsetX: box.offsetX,
          offsetY: box.offsetY,
        });
        for (const [fk, fv] of Object.entries(frameRes.refs || {})) {
          cache.set(fk, {
            ...fv,
            rect: fv?.rect
              ? {
                  x: fv.rect.x + box.offsetX,
                  y: fv.rect.y + box.offsetY,
                  width: fv.rect.width,
                  height: fv.rect.height,
                }
              : undefined,
          });
          totalRefs += 1;
        }
        const labelOrigin = liveIsScriptFrame ? `${liveUrl} (${scrubUrl(liveOrigin)})` : scrubUrl(liveOrigin);
        const section = `\n\n--- [IFRAME ${frameKey}: ${labelOrigin}] ---\n${frameRes.lines.join("\n")}`;
        combinedText += section;
        remainingChars = Math.max(0, remainingChars - section.length);
        if (frameRes.truncated) truncated = true;
        iframeCount += 1;
      }
      if (childFrames.length > 0) {
        iframeSummary = {
          total: childFrames.length,
          read: iframeCount,
          skipped: Math.max(0, childFrames.length - iframeCount),
        };
      }
    }

    return {
      url: scrubUrl(data.url),
      title: redactTokenLike(String(data.title || "")).slice(0, 512),
      viewport: data.viewport,
      ref_count: totalRefs,
      ...(iframeCount > 0 ? { iframe_count: iframeCount } : {}),
      ...(iframeSummary ? { iframe_summary: iframeSummary } : {}),
      truncated,
      text: combinedText,
    };
  }

  async getPageText(tabId) {
    // Walk live connected DOM + open Shadow DOM so display:none / visibility:hidden text is NOT leaked
    // and sensitive input values are never included.
    const res = await this._evalIsolated(
      tabId,
      `(() => {
        ${IS_SENSITIVE_FN}
        if (document.contentType === 'application/pdf') {
          return {
            url: location.href,
            title: document.title,
            text: '[Chrome PDF Viewer: text is rendered inside the built-in PDF plugin and cannot be extracted from the DOM. Use screenshot / zoom_screenshot and scroll to read pages visually.]',
            is_pdf: true,
          };
        }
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
    if (res?.is_pdf && res.url) {
      try {
        const pdf = await extractPdfTextFromUrl(res.url);
        return {
          url: scrubUrl(res.url),
          title: res.title,
          is_pdf: true,
          page_count: pdf.page_count,
          truncated: pdf.truncated,
          text: pdf.text,
        };
      } catch (err) {
        return {
          url: scrubUrl(res.url),
          title: res.title,
          is_pdf: true,
          text: `[PDF text extraction failed: ${err?.message || String(err)}]`,
        };
      }
    }
    return { ...res, url: scrubUrl(res.url) };
  }

  async findElements(tabId, query) {
    const qJson = JSON.stringify(String(query || ""));
    const res = await this._evalIsolated(
      tabId,
      `(() => {
        ${IS_SENSITIVE_FN}
        ${REF_REGISTRY_FN}
        const raw = ${qJson}.trim();
        const q = raw.toLowerCase();
        const cssSet = new Set();
        const INTERACTIVE_TAGS = new Set(['A','BUTTON','INPUT','TEXTAREA','SELECT','SUMMARY','OPTION']);
        const INTERACTIVE_ROLES = new Set([
          'button','link','textbox','checkbox','radio','combobox','menuitem',
          'menuitemcheckbox','menuitemradio','tab','switch','searchbox','slider','treeitem','option'
        ]);
        const CANDIDATE_TAGS = new Set(['A','BUTTON','INPUT','TEXTAREA','SELECT','H1','H2','H3','H4','LABEL','LI','DIV','SPAN','SUMMARY']);

        // Inside a template literal: "\\[" reaches the page as "\[" (a single "\[" would arrive as a bare "[").
        const looksLikeCss = /[.#\\[\\]:>+~=*]/.test(raw);
        function collectCss(root) {
          if (!raw || !looksLikeCss) return;
          try {
            root.querySelectorAll(raw).forEach((el) => cssSet.add(el));
          } catch {}
        }
        collectCss(document);

        const rawHits = [];
        const hitNodes = new Set();
        let domOrder = 0;
        const vw = window.innerWidth || 1280;
        const vh = window.innerHeight || 800;

        function walk(node) {
          if (rawHits.length >= 250) return;
          if (!node || node.nodeType !== Node.ELEMENT_NODE) return;
          if (node.id === '__cthru_overlay_host__') return;
          const tag = node.tagName;
          if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') return;

          const style = window.getComputedStyle(node);
          if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity) === 0) return;

          const roleAttr = (node.getAttribute('role') || '').toLowerCase();
          const implicitRole = (() => {
            if (tag === 'BUTTON' || tag === 'SUMMARY') return 'button';
            if (tag === 'A' && node.hasAttribute('href')) return 'link';
            if (tag === 'TEXTAREA') return 'textbox';
            if (tag === 'SELECT') return 'combobox';
            if (tag === 'OPTION') return 'option';
            if (tag === 'INPUT') {
              const it = (node.getAttribute('type') || 'text').toLowerCase();
              if (it === 'checkbox') return 'checkbox';
              if (it === 'radio') return 'radio';
              if (it === 'submit' || it === 'button' || it === 'reset') return 'button';
              if (it === 'search') return 'searchbox';
              if (it === 'range') return 'slider';
              return 'textbox';
            }
            return '';
          })();
          const effectiveRole = roleAttr || implicitRole;
          const isInteractive = INTERACTIVE_TAGS.has(tag) || INTERACTIVE_ROLES.has(effectiveRole) || node.hasAttribute('onclick');
          const isCssHit = cssSet.has(node);
          const isCandidate = isCssHit
            || CANDIDATE_TAGS.has(tag)
            || Boolean(roleAttr)
            || node.hasAttribute('aria-label');

          if (isCandidate) {
            const r = node.getBoundingClientRect();
            if (r.width > 0 || r.height > 0) {
              const label = (node.getAttribute('aria-label') || node.getAttribute('placeholder') || node.innerText || node.labels?.[0]?.innerText || '').trim();
              const labelLow = label.toLowerCase();
              const role = effectiveRole || tag.toLowerCase();
              const hit = isCssHit
                || (q && labelLow.includes(q))
                || (q && Boolean(effectiveRole) && effectiveRole === q);
              if (hit) {
                hitNodes.add(node);
                const inViewport = r.right > 0 && r.bottom > 0 && r.left < vw && r.top < vh;
                rawHits.push({
                  node,
                  order: domOrder++,
                  isCssHit,
                  isInteractive,
                  hasLabel: Boolean(label),
                  inViewport,
                  exact: Boolean(q && (labelLow === q || role === q)),
                  tag: tag.toLowerCase(),
                  role,
                  label,
                  area: Math.max(1, r.width * r.height),
                  rect: { x: Math.round(r.left), y: Math.round(r.top), width: Math.round(r.width), height: Math.round(r.height) },
                });
              }
            }
          }

          if (node.shadowRoot) {
            collectCss(node.shadowRoot);
            for (const sChild of node.shadowRoot.children) {
              walk(sChild);
              if (rawHits.length >= 250) return;
            }
          }
          for (const child of node.children) {
            walk(child);
            if (rawHits.length >= 250) return;
          }
        }

        if (document.body) walk(document.body);

        // Drop non-interactive wrapper ancestors whose match comes from a matching descendant,
        // and drop non-interactive child spans nested inside an already-matched interactive control.
        const filtered = rawHits.filter((item) => {
          if (item.isCssHit) return true;
          if (!item.isInteractive) {
            for (const other of rawHits) {
              if (other === item) continue;
              if (item.node.contains(other.node)) return false;
              if (other.isInteractive && other.node.contains(item.node)) return false;
            }
          }
          return true;
        });

        // Rank: interactive + exact + labelled + in-viewport first, then smallest area, then DOM page order.
        filtered.sort((a, b) => {
          const score = (x) =>
            (x.isInteractive ? 8 : 0) +
            (x.exact ? 4 : 0) +
            (x.hasLabel ? 2 : 0) +
            (x.inViewport ? 1 : 0) +
            (x.isCssHit ? 1 : 0);
          const ds = score(b) - score(a);
          if (ds !== 0) return ds;
          // For role/CSS queries where items are peers (e.g. treeitems, buttons), preserve DOM order
          // when sizes are comparable; otherwise prefer smaller, more specific targets.
          if (Math.abs(a.area - b.area) > Math.min(a.area, b.area) * 0.5) {
            return a.area - b.area;
          }
          return a.order - b.order;
        });

        const matches = filtered.slice(0, 25).map((item) => {
          const ref = __cthruAssignRef(item.node);
          const sensitive = __cthruIsSensitive(item.node);
          return {
            ref,
            tag: item.tag,
            role: item.role,
            sensitive,
            label: sensitive ? '[SENSITIVE FIELD]' : item.label.replace(/\\s+/g, ' ').slice(0, 120),
            rect: item.rect,
          };
        });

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

  async _screenshotGeometry(tabId) {
    await this.checkOperation(tabId);
    this.operations.get(tabId)?.check();
    // Inspect from the extension's isolated world, where page scripts cannot
    // replace the DOM APIs used for redaction.
    const [frame] = await chrome.scripting.executeScript({
      target: { tabId },
      func: () => {
        const viewport = window.visualViewport;
        if (!document.documentElement || !viewport || viewport.scale !== 1 ||
            viewport.offsetLeft !== 0 || viewport.offsetTop !== 0 ||
            typeof chrome.dom?.openOrClosedShadowRoot !== "function") return null;
        const rects = [];
        const isTopLevelPdf = document.contentType === "application/pdf";
        function collect(root) {
          for (const element of root.querySelectorAll("*")) {
            const type = element.getAttribute("type") || "";
            // Top-level Chrome PDF Viewer wraps the PDF in a single <embed type="application/pdf">
            // whose closed shadow root contains Chrome's internal PDFium <iframe>. Skip BOTH the
            // <embed> and its closed shadow root so we do not black out the entire PDF document,
            // while still checking any other elements/embeds/frames/inputs.
            const isPdfViewerEmbed =
              isTopLevelPdf &&
              element.tagName === "EMBED" &&
              type.toLowerCase() === "application/pdf";
            if (isPdfViewerEmbed) continue;
            const shadow = element.namespaceURI === "http://www.w3.org/1999/xhtml"
              ? chrome.dom.openOrClosedShadowRoot(element)
              : element.shadowRoot;
            if (shadow && !collect(shadow)) return false;
            const autocomplete = element.getAttribute("autocomplete") || "";
            const metadata = ["name", "id", "aria-label", "placeholder"]
              .map((name) => element.getAttribute(name) || "").join(" ");
            // Mask the entire rendered frame, including inaccessible cross-origin
            // frames. A descendant's rect does not account for iframe transforms.
            if (["IFRAME", "FRAME", "FENCEDFRAME", "OBJECT", "EMBED"].includes(element.tagName) ||
                /^password$/i.test(type) ||
                /(password|cc-number|cc-csc|cc-exp|one-time-code|otp)/i.test(autocomplete) ||
                /(password|passcode|credit.?card|card.?number|cvv|cvc|ssn|one.?time|otp|secret.?key|api.?key)/i.test(metadata)) {
              const { left, top, right, bottom } = element.getBoundingClientRect();
              if (![left, top, right, bottom].every(Number.isFinite)) return false;
              if (right > left && bottom > top && right > 0 && bottom > 0 &&
                  left < viewport.width && top < viewport.height) {
                rects.push({ left, top, right, bottom });
              }
            }
          }
          return true;
        }
        if (!collect(document)) return null;
        return {
          pageX: viewport.pageLeft,
          pageY: viewport.pageTop,
          width: viewport.width,
          height: viewport.height,
          innerWidth,
          innerHeight,
          dpr: devicePixelRatio,
          rects,
        };
      },
    });
    const geometry = frame?.result;
    if (!frame?.documentId || !geometry || !Array.isArray(geometry.rects) ||
        ![geometry.pageX, geometry.pageY, geometry.width, geometry.height, geometry.innerWidth, geometry.innerHeight, geometry.dpr].every(Number.isFinite) ||
        geometry.width <= 0 || geometry.height <= 0 || geometry.dpr <= 0 ||
        geometry.innerWidth < geometry.width || geometry.innerHeight < geometry.height ||
        geometry.rects.some(({ left, top, right, bottom }) => ![left, top, right, bottom].every(Number.isFinite))) {
      throw new Error("Could not verify screenshot redaction.");
    }
    return { documentId: frame.documentId, ...geometry };
  }

  async _captureRedacted(tabId, quality, region = null) {
    await this.ensureAttached(tabId);
    this.assertNoOpenDialog(tabId);
    try {
      await this.notifyOverlay(tabId, { type: "overlay:hide_for_shot" });
      // Best-effort layout nudge for background/hidden tabs, strictly bounded by an extension-side timer
      const preTab = await chrome.tabs.get(tabId).catch(() => null);
      if (preTab && !preTab.active) {
        const nudgeController = new AbortController();
        let nudgeTimer;
        try {
          await Promise.race([
            this._evalIsolated(
              tabId,
              `(() => { document.documentElement?.getBoundingClientRect(); return true; })()`,
              { noRetry: true, signal: nudgeController.signal }
            ).catch(() => null),
            new Promise((resolve) => { nudgeTimer = setTimeout(resolve, 120); }),
          ]);
        } finally {
          clearTimeout(nudgeTimer);
          nudgeController.abort();
        }
      }
      let before;
      try {
        before = await this._screenshotGeometry(tabId);
      } catch {
        throw new Error("Could not verify screenshot redaction.");
      }
      const x = region?.x ?? 0;
      const y = region?.y ?? 0;
      const width = Math.min(region?.width ?? before.innerWidth, before.innerWidth - x);
      const height = Math.min(region?.height ?? before.innerHeight, before.innerHeight - y);
      if (width <= 0 || height <= 0 || before.innerWidth * before.innerHeight * before.dpr ** 2 > 16_000_000) {
        throw new Error("Screenshot region is outside the viewport or too large.");
      }

      // Keep the unredacted PNG local. Draw opaque masks into its pixels before
      // any scaling or encoding, so page CSS and top-layer content cannot hide the masks.
      const { data } = await this.send(tabId, "Page.captureScreenshot", {
        format: "png",
        fromSurface: true,
        captureBeyondViewport: false,
      });
      let bitmap;
      let blob;
      let outWidth = 0;
      let outHeight = 0;
      try {
        const after = await this._screenshotGeometry(tabId);
        if (JSON.stringify(before) !== JSON.stringify(after) || typeof data !== "string" || !data) {
          throw new Error("Screenshot geometry changed.");
        }
        const bytes = Uint8Array.from(atob(data), (char) => char.charCodeAt(0));
        bitmap = await createImageBitmap(new Blob([bytes], { type: "image/png" }));
        const scale = before.dpr;
        if (Math.abs(bitmap.width - before.innerWidth * scale) > Math.max(1, scale) ||
            Math.abs(bitmap.height - before.innerHeight * scale) > Math.max(1, scale)) {
          throw new Error("Screenshot dimensions do not match the verified viewport.");
        }
        // Crop locally so Chromium does not rescale or reposition the viewport
        // during capture. The crop and the masks share the same pixel origin.
        const cropX = Math.floor(x * scale);
        const cropY = Math.floor(y * scale);
        const cropWidth = Math.min(bitmap.width - cropX, Math.ceil((x + width) * scale) - cropX);
        const cropHeight = Math.min(bitmap.height - cropY, Math.ceil((y + height) * scale) - cropY);
        const canvas = new OffscreenCanvas(cropWidth, cropHeight);
        const ctx = canvas.getContext("2d", { alpha: false });
        ctx.drawImage(bitmap, cropX, cropY, cropWidth, cropHeight, 0, 0, cropWidth, cropHeight);
        ctx.fillStyle = "#0f172a";
        for (const { left, top, right, bottom } of before.rects) {
          const px = Math.floor(left * scale) - cropX - 2;
          const py = Math.floor(top * scale) - cropY - 2;
          ctx.fillRect(px, py, Math.ceil(right * scale) - cropX + 2 - px, Math.ceil(bottom * scale) - cropY + 2 - py);
        }

        // Downscale AFTER pixel-exact redaction when output exceeds MAX_SCREENSHOT_SIDE
        const downscale = Math.min(1, MAX_SCREENSHOT_SIDE / Math.max(cropWidth, cropHeight));
        let encodeCanvas = canvas;
        outWidth = cropWidth;
        outHeight = cropHeight;
        if (downscale < 1) {
          outWidth = Math.max(1, Math.round(cropWidth * downscale));
          outHeight = Math.max(1, Math.round(cropHeight * downscale));
          const scaledCanvas = new OffscreenCanvas(outWidth, outHeight);
          const sctx = scaledCanvas.getContext("2d", { alpha: false });
          sctx.drawImage(canvas, 0, 0, cropWidth, cropHeight, 0, 0, outWidth, outHeight);
          encodeCanvas = scaledCanvas;
        }

        blob = await encodeCanvas.convertToBlob({ type: "image/jpeg", quality: quality / 100 });
        if (Math.ceil(blob.size / 3) * 4 > MAX_SCREENSHOT_B64_CHARS && quality > 20) {
          blob = await encodeCanvas.convertToBlob({ type: "image/jpeg", quality: Math.min(35, quality - 1) / 100 });
        }
        if (blob.type !== "image/jpeg" || !blob.size) throw new Error("Screenshot encoding failed.");
      } catch {
        throw new Error("Could not verify screenshot redaction or encoding.");
      } finally {
        bitmap?.close();
      }
      if (Math.ceil(blob.size / 3) * 4 > MAX_SCREENSHOT_B64_CHARS) {
        throw new Error("Screenshot exceeds the encoded size limit. Capture a smaller region with zoom_screenshot.");
      }
      const bytes = new Uint8Array(await blob.arrayBuffer());
      let binary = "";
      for (let offset = 0; offset < bytes.length; offset += 8192) {
        binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
      }
      await this.checkOperation(tabId);
      const tab = await chrome.tabs.get(tabId);
      return {
        url: scrubUrl(tab.url || "").slice(0, 2048),
        title: redactTokenLike(String(tab.title || "")).slice(0, 512),
        mime_type: "image/jpeg",
        viewport: { width: before.innerWidth, height: before.innerHeight },
        image_size: { width: outWidth, height: outHeight },
        ...(region ? { clip: { x, y, width, height } } : {}),
        data_base64: btoa(binary),
      };
    } finally {
      await this.notifyOverlay(tabId, { type: "overlay:restore_after_shot" }, { cleanup: true });
    }
  }

  async screenshot(tabId, { quality = 70 } = {}) {
    const clampedQuality = Math.min(Math.max(Math.round(Number(quality)) || 70, 20), 90);
    return this._captureRedacted(tabId, clampedQuality);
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
        const { frameKey, localRef } = this._parseRef(ref);
        await this._evalInFrame(
          tabId,
          frameKey,
          `(() => { ${REF_REGISTRY_FN} __cthruLookupRef(${JSON.stringify(localRef)})?.scrollIntoView({ behavior: 'instant', block: 'center', inline: 'center' }); })()`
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

    return this._captureRedacted(tabId, clampedQuality, { x: clipX, y: clipY, width: clipW, height: clipH });
  }

  async _capturePageSnapshot(tabId) {
    if (this.openDialogs.has(tabId)) return null;
    try {
      const snap = await this._evalIsolated(
        tabId,
        `(() => {
          ${IS_SENSITIVE_FN}
          let active = document.activeElement;
          while (active && active.shadowRoot && active.shadowRoot.activeElement) {
            active = active.shadowRoot.activeElement;
          }
          let focused = null;
          if (active && active !== document.body && active !== document.documentElement) {
            const sensitive = __cthruIsSensitive(active);
            const tag = (active.tagName || '').toLowerCase();
            const role = active.getAttribute?.('role') || '';
            const isEditable = Boolean(
              active.isContentEditable ||
              tag === 'input' ||
              tag === 'textarea' ||
              tag === 'select'
            );
            let label = '';
            if (!sensitive) {
              label = (
                active.getAttribute?.('aria-label') ||
                active.getAttribute?.('placeholder') ||
                active.getAttribute?.('name') ||
                (isEditable ? '' : (active.innerText || '').trim())
              ).replace(/\\s+/g, ' ').slice(0, 80);
            }
            focused = {
              tag,
              ...(role ? { role } : {}),
              ...(label ? { label } : {}),
              ...(sensitive ? { sensitive: true } : {}),
            };
          }
          const dialogs = document.querySelectorAll('dialog[open], [role="dialog"], [role="alertdialog"]').length;
          const alerts = [];
          for (const el of document.querySelectorAll('[role="alert"], [aria-live="assertive"], [aria-live="polite"]')) {
            if (alerts.length >= 3) break;
            if (__cthruIsSensitive(el)) continue;
            let hasSensitiveChild = false;
            for (const desc of el.querySelectorAll('*')) {
              if (__cthruIsSensitive(desc)) {
                hasSensitiveChild = true;
                break;
              }
            }
            if (hasSensitiveChild) continue;
            const r = el.getBoundingClientRect?.();
            if (!r || r.width === 0 || r.height === 0) continue;
            const t = (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 140);
            if (t && !alerts.includes(t)) alerts.push(t);
          }
          return {
            url: location.href,
            title: document.title || '',
            focused,
            dialogs,
            alerts,
            elements: document.body ? document.body.getElementsByTagName('*').length : 0,
            textLen: document.body ? (document.body.innerText || '').length : 0,
          };
        })()`
      );
      if (snap && typeof snap === "object") {
        snap.url = scrubUrl(snap.url || "");
        if (typeof snap.title === "string") {
          snap.title = redactTokenLike(snap.title);
        }
        if (Array.isArray(snap.alerts)) {
          snap.alerts = snap.alerts.map((a) => redactTokenLike(String(a)));
        }
        if (snap.focused?.label) {
          snap.focused.label = redactTokenLike(String(snap.focused.label));
        }
      }
      return snap || null;
    } catch {
      return null;
    }
  }

  async _captureActionOutcome(tabId, beforeSnap, { waitMs = 80 } = {}) {
    if (waitMs > 0 && !this.openDialogs.has(tabId)) {
      await withAbort(
        new Promise((r) => setTimeout(r, waitMs)),
        this.operations.get(tabId)?.signal
      ).catch(() => {});
    }
    const openDlg = this.getOpenDialog(tabId);
    if (openDlg) {
      return { open_dialog: this.formatDialogNotice(openDlg) };
    }
    let tab = await chrome.tabs.get(tabId).catch(() => null);
    // If the action triggered a navigation, wait briefly (up to 1.5s) for the new page to settle so title/DOM outcomes are populated
    if (tab?.status === "loading") {
      const navDeadline = Date.now() + 1500;
      while (tab?.status === "loading" && Date.now() < navDeadline && !this.openDialogs.has(tabId)) {
        await withAbort(
          new Promise((r) => setTimeout(r, 100)),
          this.operations.get(tabId)?.signal
        ).catch(() => {});
        if (this.operations.get(tabId)?.signal?.aborted) break;
        tab = await chrome.tabs.get(tabId).catch(() => null);
      }
      const postNavDlg = this.getOpenDialog(tabId);
      if (postNavDlg) {
        return { open_dialog: this.formatDialogNotice(postNavDlg) };
      }
    }
    const rawLiveUrl = tab?.url || "";
    const liveUrl = scrubUrl(rawLiveUrl);
    const liveTitle = redactTokenLike(String(tab?.title || "")).slice(0, 200);
    const destAllowed = !rawLiveUrl || checkUrlAllowed(rawLiveUrl, this._policy.extraBlockedDomains, { allowFileScheme: true }).allowed;
    const afterSnap = destAllowed ? await this._capturePageSnapshot(tabId) : null;

    const outcome = {};
    const beforeUrl = beforeSnap?.url || "";
    const afterUrl = afterSnap?.url || liveUrl;
    if (afterUrl && beforeUrl && afterUrl !== beforeUrl) {
      outcome.navigated = true;
      outcome.url = afterUrl;
    }
    const beforeTitle = beforeSnap?.title || "";
    const afterTitle = afterSnap?.title || liveTitle;
    if (afterTitle && beforeTitle && afterTitle !== beforeTitle) {
      outcome.title = afterTitle;
    }
    if (afterSnap?.focused) {
      const bf = beforeSnap?.focused;
      const af = afterSnap.focused;
      if (!bf || bf.tag !== af.tag || bf.role !== af.role || bf.label !== af.label) {
        outcome.focused = af;
      }
    }
    if (beforeSnap && afterSnap) {
      const domChanges = {};
      if (afterSnap.dialogs > beforeSnap.dialogs) {
        domChanges.dialog_opened = true;
      }
      const prevAlerts = new Set(beforeSnap.alerts || []);
      const newAlerts = (afterSnap.alerts || []).filter((a) => !prevAlerts.has(a));
      if (newAlerts.length > 0) {
        domChanges.alerts = newAlerts;
      }
      const elemDelta = afterSnap.elements - beforeSnap.elements;
      if (Math.abs(elemDelta) >= 5) {
        domChanges.elements_delta = elemDelta;
      }
      const textDelta = afterSnap.textLen - beforeSnap.textLen;
      if (Math.abs(textDelta) >= 40) {
        domChanges.text_delta = textDelta;
      }
      if (Object.keys(domChanges).length > 0) {
        outcome.dom_changes = domChanges;
      }
    } else if (!afterSnap && tab && tab.status === "loading") {
      outcome.navigated = true;
      if (liveUrl) outcome.url = liveUrl;
      outcome.loading = true;
    }
    return outcome;
  }

  async _assertCoordsInViewport(tabId, x, y) {
    const vp = await this._evalIsolated(
      tabId,
      `({ w: window.innerWidth || 0, h: window.innerHeight || 0 })`
    ).catch(() => null);
    if (!vp || !Number.isFinite(vp.w) || !Number.isFinite(vp.h) || vp.w <= 0 || vp.h <= 0) {
      throw new Error(
        "Could not verify viewport bounds for coordinate action. Call read_page first or retry once the page finishes loading."
      );
    }
    if (x < 0 || y < 0 || x >= vp.w || y >= vp.h) {
      throw new Error(
        `Coordinates (${Math.round(x)}, ${Math.round(y)}) are outside the viewport (${vp.w}x${vp.h}). ` +
        `Scroll first, use coordinates within 0..${vp.w - 1} x 0..${vp.h - 1}, or target an element by ref from read_page.`
      );
    }
  }

  async click(tabId, agentMeta, { ref, x, y, button = "left", double_click = false, allowSensitive = false, strict = false, _skipOutcome = false } = {}) {
    await this.ensureAttached(tabId);
    const existingDialog = this.getOpenDialog(tabId);
    if (existingDialog) {
      return { ok: false, blocked_by_dialog: true, open_dialog: this.formatDialogNotice(existingDialog) };
    }
    const beforeSnap = _skipOutcome ? null : await this._capturePageSnapshot(tabId);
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
        const { frameKey, localRef } = this._parseRef(ref);
        await this._evalInFrame(
          tabId,
          frameKey,
          `(() => { ${REF_REGISTRY_FN} __cthruLookupRef(${JSON.stringify(localRef)})?.scrollIntoView({ behavior: 'instant', block: 'center', inline: 'center' }); })()`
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
    if (!ref) {
      await this._assertCoordsInViewport(tabId, cx, cy);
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

    const targetFrameKey = ref ? this._parseRef(ref).frameKey : null;
    const mask = BUTTON_MASKS[button] || 1;
    const clicks = double_click ? 2 : 1;
    const interceptBlank = button === "left";
    let interceptedNewTabUrls = [];
    if (interceptBlank) {
      await this._evalInFrame(
        tabId,
        targetFrameKey,
        `(() => {
          if (window.__cthruBlankGuard) {
            window.removeEventListener('click', window.__cthruBlankGuard, true);
          }
          window.__cthruBlankUrls = [];
          const guard = (ev) => {
            if (!ev.isTrusted || ev.defaultPrevented) return;
            const path = typeof ev.composedPath === 'function' ? ev.composedPath() : [ev.target];
            let anchor = null;
            for (const node of path) {
              if (!node || node.nodeType !== 1) continue;
              const tag = node.tagName;
              if (tag === 'A' && node.getAttribute('href')) { anchor = node; break; }
              if (tag === 'BUTTON' || tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || tag === 'VIDEO' || tag === 'AUDIO' || node.isContentEditable) {
                return;
              }
            }
            if (!anchor || anchor.hasAttribute('download')) return;
            const rawTarget = (anchor.getAttribute('target') || '').trim().toLowerCase();
            if (!rawTarget || rawTarget === '_self' || rawTarget === '_parent' || rawTarget === '_top') return;
            if (rawTarget !== '_blank') {
              try {
                if (document.querySelector('iframe[name=' + JSON.stringify(rawTarget) + ']')) return;
              } catch {}
            }
            const href = String(anchor.href || '');
            if (!/^https?:\\/\\//i.test(href)) return;
            ev.preventDefault();
            if (window.__cthruBlankUrls.length < 3 && !window.__cthruBlankUrls.includes(href)) {
              window.__cthruBlankUrls.push(href);
            }
          };
          window.__cthruBlankGuard = guard;
          window.addEventListener('click', guard, true);
          return true;
        })()`,
        { noRetry: true }
      ).catch(() => {});
    }
    try {
      for (let i = 1; i <= clicks; i++) {
        if (targetFrameKey) {
          await this._assertFrameHitTestSafe(tabId, targetFrameKey, cx, cy, allowSensitive, strict);
        } else if (!allowSensitive) {
          await this.assertSafeTarget(tabId, { x: cx, y: cy }, strict);
        }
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
    } catch (err) {
      if (err instanceof DialogOpenedError) {
        return { ok: true, clicked: label, x: Math.round(cx), y: Math.round(cy), open_dialog: this.formatDialogNotice(err.dialog) };
      }
      throw err;
    } finally {
      if (interceptBlank) {
        const urls = await this._evalInFrame(
          tabId,
          targetFrameKey,
          `(() => {
            if (window.__cthruBlankGuard) {
              window.removeEventListener('click', window.__cthruBlankGuard, true);
              delete window.__cthruBlankGuard;
            }
            const out = Array.isArray(window.__cthruBlankUrls) ? window.__cthruBlankUrls.slice(0, 3) : [];
            delete window.__cthruBlankUrls;
            return out;
          })()`,
          { noRetry: true }
        ).catch(() => []);
        if (Array.isArray(urls) && urls.length > 0) {
          interceptedNewTabUrls = urls.filter((u) => typeof u === "string" && /^https?:\/\//i.test(u));
        }
      }
    }

    const outcome = _skipOutcome ? {} : await this._captureActionOutcome(tabId, beforeSnap, { waitMs: 80 });
    this._markTabAction(tabId);
    return {
      ok: true,
      clicked: label,
      x: Math.round(cx),
      y: Math.round(cy),
      ...outcome,
      ...(interceptedNewTabUrls.length > 0 ? { _interceptedNewTabUrls: interceptedNewTabUrls } : {}),
    };
  }

  async hover(tabId, agentMeta, { ref, x, y, allowSensitive = false, strict = false } = {}) {
    await this.ensureAttached(tabId);
    let cx = Number(x);
    let cy = Number(y);
    let rect = null;
    let label = ref ? `ref ${ref}` : `(${Math.round(cx)}, ${Math.round(cy)})`;

    if (ref) {
      let info = await this.resolveRef(tabId, ref);
      if (!info.inViewport) {
        const { frameKey, localRef } = this._parseRef(ref);
        await this._evalInFrame(
          tabId,
          frameKey,
          `(() => { ${REF_REGISTRY_FN} __cthruLookupRef(${JSON.stringify(localRef)})?.scrollIntoView({ behavior: 'instant', block: 'center', inline: 'center' }); })()`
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
    if (!ref) {
      await this._assertCoordsInViewport(tabId, cx, cy);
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

    const hoverFrameKey = ref ? this._parseRef(ref).frameKey : null;
    if (hoverFrameKey) {
      await this._assertFrameHitTestSafe(tabId, hoverFrameKey, cx, cy, allowSensitive, strict);
    } else if (!allowSensitive) {
      await this.assertSafeTarget(tabId, { x: cx, y: cy }, strict);
    }
    await this.send(tabId, "Input.dispatchMouseEvent", {
      type: "mouseMoved",
      x: cx,
      y: cy,
    });

    this._markTabAction(tabId);
    return { ok: true, hovered: label, x: Math.round(cx), y: Math.round(cy) };
  }

  async drag(tabId, agentMeta, { from_ref, from_x, from_y, to_ref, to_x, to_y, allowSensitive = false, strict = false } = {}) {
    await this.ensureAttached(tabId);

    const resolveEndpoint = async (epRef, epX, epY, roleLabel) => {
      if (epRef) {
        let info = await this.resolveRef(tabId, epRef);
        if (info.sensitive && !allowSensitive) {
          throw new Error(`Blocked: drag ${roleLabel} element is a sensitive password/payment field.`);
        }
        if (!info.inViewport) {
          const { frameKey, localRef } = this._parseRef(epRef);
          await this._evalInFrame(
            tabId,
            frameKey,
            `(() => { ${REF_REGISTRY_FN} __cthruLookupRef(${JSON.stringify(localRef)})?.scrollIntoView({ behavior: 'instant', block: 'center', inline: 'center' }); })()`
          );
          info = await this.resolveRef(tabId, epRef);
        }
        return { x: info.rect.cx, y: info.rect.cy, rect: info.rect, label: info.label || epRef, frameKey: info.frameKey || null };
      }
      const nx = Number(epX);
      const ny = Number(epY);
      if (!Number.isFinite(nx) || !Number.isFinite(ny)) {
        throw new Error(`Provide either '${roleLabel}_ref' or valid numeric '${roleLabel}_x' and '${roleLabel}_y'.`);
      }
      await this._assertCoordsInViewport(tabId, nx, ny);
      return { x: nx, y: ny, rect: null, label: `(${Math.round(nx)}, ${Math.round(ny)})` };
    };

    // Resolve destination first so any scrollIntoView happens BEFORE measuring start coordinates
    const end = await resolveEndpoint(to_ref, to_x, to_y, "to");
    const start = await resolveEndpoint(from_ref, from_x, from_y, "from");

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
    if (start.frameKey) {
      await this._assertFrameHitTestSafe(tabId, start.frameKey, start.x, start.y, allowSensitive, strict);
    } else if (!allowSensitive) {
      await this.assertSafeTarget(tabId, { x: start.x, y: start.y }, strict);
    }
    if (end.frameKey) {
      await this._assertFrameHitTestSafe(tabId, end.frameKey, end.x, end.y, allowSensitive, strict);
    } else if (!allowSensitive) {
      await this.assertSafeTarget(tabId, { x: end.x, y: end.y }, strict);
    }
    await this.send(tabId, "Input.dispatchMouseEvent", {
      type: "mousePressed",
      x: start.x,
      y: start.y,
      button: "left",
      buttons: 1,
      clickCount: 1,
    });

    const STEPS = 5;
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
      this.notifyOverlay(tabId, {
        type: "overlay:action",
        agent: agentMeta,
        action: actionText,
        x: ix,
        y: iy,
        ripple: false,
      }).catch(() => {});
      await new Promise((r) => setTimeout(r, 10));
    }

    await this.send(tabId, "Input.dispatchMouseEvent", {
      type: "mouseReleased",
      x: end.x,
      y: end.y,
      button: "left",
      buttons: 0,
      clickCount: 1,
    });

    this._markTabAction(tabId);
    return {
      ok: true,
      from: { x: Math.round(start.x), y: Math.round(start.y) },
      to: { x: Math.round(end.x), y: Math.round(end.y) },
    };
  }

  async wait(tabId, { seconds = 1.0, credit_elapsed = true, wait_for_quiet = true } = {}) {
    const raw = Number(seconds);
    const clamped = Math.min(Math.max(Number.isFinite(raw) ? raw : 1.0, 0.1), 10.0);
    const hardCapMs = Math.round(clamped * 1000);
    const signal = this.operations.get(tabId)?.signal;

    const openDlg = this.getOpenDialog(tabId);
    if (openDlg) {
      return {
        ok: true,
        waited_seconds: 0,
        settled_early: true,
        reason: "dialog_open",
        open_dialog: this.formatDialogNotice(openDlg),
      };
    }

    const lastAt = this.lastActionAt.get(tabId);
    const elapsedMs = credit_elapsed && Number.isFinite(lastAt) ? Math.max(0, Date.now() - lastAt) : 0;
    const remainingMs = Math.max(0, hardCapMs - elapsedMs);
    if (remainingMs === 0) {
      return { ok: true, waited_seconds: 0, settled_early: true, reason: "elapsed_credited" };
    }

    const startedAt = Date.now();
    const deadline = startedAt + remainingMs;
    const sleepChunk = async (ms) => {
      let timer;
      try {
        await withAbort(new Promise((r) => { timer = setTimeout(r, ms); }), signal);
      } finally {
        clearTimeout(timer);
      }
    };

    const isNetworkQuiet = () => {
      if (this._countInflightRequests(tabId) > 0) return false;
      const lastNet = this.lastNetworkActivityAt.get(tabId) || 0;
      return lastNet === 0 || Date.now() - lastNet >= 250;
    };

    if (wait_for_quiet && this.attachedTabs.has(tabId)) {
      while (Date.now() < deadline) {
        const dlg = this.getOpenDialog(tabId);
        if (dlg) {
          return {
            ok: true,
            waited_seconds: Number(((Date.now() - startedAt) / 1000).toFixed(2)),
            settled_early: true,
            reason: "dialog_open",
            open_dialog: this.formatDialogNotice(dlg),
          };
        }
        const waitedSoFar = Date.now() - startedAt;
        if ((waitedSoFar >= 120 || elapsedMs >= 250) && isNetworkQuiet()) {
          const budgetLeft = deadline - Date.now();
          if (budgetLeft <= 0) break;
          const probeController = new AbortController();
          let probeTimer;
          const domState = await Promise.race([
            this._evalIsolated(
              tabId,
              `(() => {
                const armCleanup = () => {
                  if (window.__cthruQuietCleanup) clearTimeout(window.__cthruQuietCleanup);
                  window.__cthruQuietCleanup = setTimeout(() => {
                    try { window.__cthruQuietObs?.disconnect(); } catch {}
                    window.__cthruQuietObs = null;
                  }, 5000);
                };
                if (!window.__cthruQuietObs && document.documentElement) {
                  window.__cthruLastMut = Date.now();
                  try {
                    window.__cthruQuietObs = new MutationObserver(() => {
                      window.__cthruLastMut = Date.now();
                      armCleanup();
                    });
                    window.__cthruQuietObs.observe(document.documentElement, {
                      childList: true,
                      subtree: true,
                      attributes: true,
                      characterData: true,
                    });
                    armCleanup();
                  } catch {}
                } else if (window.__cthruQuietObs) {
                  armCleanup();
                }
                const last = window.__cthruLastMut || 0;
                return {
                  readyState: document.readyState || 'complete',
                  quietMs: last ? Math.max(0, Date.now() - last) : 999,
                };
              })()`,
              { noRetry: true, signal: probeController.signal }
            ).catch(() => null),
            new Promise((resolve) => { probeTimer = setTimeout(() => resolve(null), budgetLeft); }),
          ]).finally(() => {
            clearTimeout(probeTimer);
            probeController.abort();
          });

          // Recheck deadline & network quiet after async DOM probe before returning early
          if (Date.now() >= deadline) break;
          if (domState && domState.readyState !== "loading" && domState.quietMs >= 250 && isNetworkQuiet()) {
            return {
              ok: true,
              waited_seconds: Number(((Date.now() - startedAt) / 1000).toFixed(2)),
              settled_early: true,
              reason: "dom_and_network_quiet",
            };
          }
        }
        const left = deadline - Date.now();
        if (left <= 0) break;
        const chunk = Math.min(100, Math.max(10, left));
        await sleepChunk(chunk);
      }
    } else {
      await sleepChunk(remainingMs);
    }

    return {
      ok: true,
      waited_seconds: Number(((Date.now() - startedAt) / 1000).toFixed(2)),
      settled_early: remainingMs < hardCapMs,
      reason: remainingMs < hardCapMs ? "elapsed_credited" : "timeout",
    };
  }

  async typeText(tabId, agentMeta, { text, ref, clear_first = false, press_enter = false, allowSensitive = false, strict = false } = {}) {
    await this.ensureAttached(tabId);
    const existingDialog = this.getOpenDialog(tabId);
    if (existingDialog) {
      return {
        ok: false,
        blocked_by_dialog: true,
        typed_length: 0,
        open_dialog: this.formatDialogNotice(existingDialog),
      };
    }
    const beforeSnap = await this._capturePageSnapshot(tabId);
    const typeFrameKey = ref ? this._parseRef(ref).frameKey : null;
    if (ref) {
      const clickRes = await this.click(tabId, agentMeta, { ref, allowSensitive, strict, _skipOutcome: true });
      if (clickRes?.open_dialog) {
        return { ok: true, typed_length: 0, open_dialog: clickRes.open_dialog };
      }
    }
    if (clear_first) {
      if (typeFrameKey) {
        await this._assertFrameActiveElementSafe(tabId, typeFrameKey, allowSensitive);
      } else if (!allowSensitive) {
        await this.assertSafeTarget(tabId, { checkActive: true }, strict);
      }
      try {
        await this._evalInFrame(
          tabId,
          typeFrameKey,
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
      } catch (err) {
        if (err instanceof DialogOpenedError) {
          return { ok: true, typed_length: 0, open_dialog: this.formatDialogNotice(err.dialog) };
        }
        throw err;
      }
    }
    const activeRect = await this._getActiveElementRect(tabId);
    this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Typing (${String(text).length} chars)`,
      ...(activeRect ? { x: activeRect.cx, y: activeRect.cy, rect: activeRect } : {}),
    }).catch(() => {});
    if (typeFrameKey) {
      await this._assertFrameActiveElementSafe(tabId, typeFrameKey, allowSensitive);
    } else if (!allowSensitive) {
      await this.assertSafeTarget(tabId, { checkActive: true }, strict);
    }
    const dialogAlreadyOpen = this.openDialogs.has(tabId);
    try {
      await this.send(tabId, "Input.insertText", { text: String(text || "") });
    } catch (err) {
      if (err instanceof DialogOpenedError) {
        if (dialogAlreadyOpen) {
          return {
            ok: false,
            blocked_by_dialog: true,
            typed_length: 0,
            open_dialog: this.formatDialogNotice(err.dialog),
          };
        }
        return {
          ok: true,
          interrupted_by_dialog: true,
          open_dialog: this.formatDialogNotice(err.dialog),
        };
      }
      throw err;
    }
    if (press_enter) {
      const enterRes = await this.pressKey(tabId, agentMeta, { key: "Enter", allowSensitive, strict, _skipOutcome: true });
      if (enterRes?.open_dialog) {
        return { ok: true, typed_length: String(text || "").length, open_dialog: enterRes.open_dialog };
      }
    }
    const outcome = await this._captureActionOutcome(tabId, beforeSnap, { waitMs: press_enter ? 80 : 40 });
    this._markTabAction(tabId);
    return { ok: true, typed_length: String(text || "").length, ...outcome };
  }

  async pressKey(tabId, agentMeta, { key, modifiers = [], allowSensitive = false, strict = false, _skipOutcome = false } = {}) {
    await this.ensureAttached(tabId);
    const existingDialog = this.getOpenDialog(tabId);
    if (existingDialog) {
      return { ok: false, blocked_by_dialog: true, open_dialog: this.formatDialogNotice(existingDialog) };
    }
    const beforeSnap = _skipOutcome ? null : await this._capturePageSnapshot(tabId);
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

    if (!allowSensitive) await this.assertSafeTarget(tabId, { checkActive: true }, strict);
    try {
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
    } catch (err) {
      if (err instanceof DialogOpenedError) {
        return { ok: true, key: keyStr, modifiers, open_dialog: this.formatDialogNotice(err.dialog) };
      }
      throw err;
    }
    const outcome = _skipOutcome ? {} : await this._captureActionOutcome(tabId, beforeSnap, { waitMs: 80 });
    this._markTabAction(tabId);
    return { ok: true, key: keyStr, modifiers, ...outcome };
  }

  async scroll(tabId, agentMeta, { direction = "down", amount = 500, ref } = {}) {
    await this.ensureAttached(tabId);
    if (ref) {
      const { rawRef, frameKey, localRef } = this._parseRef(ref);
      if (!rawRef || !localRef) throw new Error("Invalid ref ID");
      const found = await this._evalInFrame(
        tabId,
        frameKey,
        `(() => { ${REF_REGISTRY_FN} const el = __cthruLookupRef(${JSON.stringify(localRef)}); if (!el) return false; el.scrollIntoView({ behavior: 'instant', block: 'center' }); return true; })()`
      );
      if (!found) {
        throw new Error(STALE_REF_MSG(rawRef));
      }
      const info = await this.resolveRef(tabId, rawRef).catch(() => null);
      this.notifyOverlay(tabId, {
        type: "overlay:action",
        agent: agentMeta,
        action: `Scrolling to ${info?.label || rawRef}`,
        ...(info?.rect ? { x: info.rect.cx, y: info.rect.cy, rect: info.rect } : {}),
      }).catch(() => {});
      this._markTabAction(tabId);
      return { ok: true, scrolled_to: rawRef };
    }
    // Strictly coerce and clamp numeric scroll amount (prevents JS injection!)
    const rawNum = Number(amount);
    if (!Number.isFinite(rawNum)) {
      throw new Error("Scroll 'amount' must be a finite number.");
    }
    const amt = Math.min(Math.max(Math.round(rawNum), 50), 5000);
    const dx = direction === "left" ? -amt : direction === "right" ? amt : 0;
    const dy = direction === "up" ? -amt : direction === "down" ? amt : 0;

    const vp = await this._evalIsolated(
      tabId,
      `({ w: window.innerWidth || 1280, h: window.innerHeight || 800, isPdf: document.contentType === 'application/pdf' })`
    ).catch(() => ({ w: 1280, h: 800, isPdf: false }));
    const sx = Math.round(vp.w * (direction === "left" ? 0.35 : direction === "right" ? 0.65 : 0.5));
    const sy = Math.round(vp.h * (direction === "up" ? 0.35 : direction === "down" ? 0.65 : 0.5));
    this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Scrolling ${direction}`,
      x: sx,
      y: sy,
    }).catch(() => {});
    if (vp.isPdf) {
      await this.send(tabId, "Input.dispatchMouseEvent", {
        type: "mouseWheel",
        x: sx,
        y: sy,
        deltaX: dx,
        deltaY: dy,
      });
      this._markTabAction(tabId);
      return { ok: true, scrolled_pdf: true, delta: { x: dx, y: dy } };
    }
    const pos = await this._evalIsolated(
      tabId,
      `(() => {
        const bx = Math.round(window.scrollX);
        const by = Math.round(window.scrollY);
        window.scrollBy({ left: ${dx}, top: ${dy}, behavior: 'instant' });
        const ax = Math.round(window.scrollX);
        const ay = Math.round(window.scrollY);
        const docEl = document.documentElement || document.body;
        const maxY = Math.max(0, (docEl ? docEl.scrollHeight : 0) - (window.innerHeight || 0));
        return {
          x: ax,
          y: ay,
          moved: ax !== bx || ay !== by,
          at_top: ay <= 0,
          at_bottom: ay >= maxY - 2,
        };
      })()`
    );
    this._markTabAction(tabId);
    return { ok: true, scroll: pos };
  }

  async formInput(tabId, agentMeta, { ref, value, allowSensitive = false, strict = false } = {}) {
    await this.ensureAttached(tabId);
    const existingDialog = this.getOpenDialog(tabId);
    if (existingDialog) {
      return {
        ok: false,
        ref: String(ref || ""),
        updated: false,
        blocked_by_dialog: true,
        open_dialog: this.formatDialogNotice(existingDialog),
      };
    }
    const beforeSnap = await this._capturePageSnapshot(tabId);
    const info = await this.resolveRef(tabId, ref);
    if (info.sensitive && !allowSensitive) {
      throw new Error("Blocked: target form field is a sensitive password/payment field.");
    }
    this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Updating ${info.label || ref}`,
      x: info.rect.cx,
      y: info.rect.cy,
      rect: info.rect,
      ripple: true,
    }).catch(() => {});
    const { rawRef: safeRef, frameKey, localRef } = this._parseRef(ref);
    const valJson = JSON.stringify(value);
    let result;
    const formDialogAlreadyOpen = this.openDialogs.has(tabId);
    try {
      result = await this._evalInFrame(
        tabId,
        frameKey,
        `(() => {
          ${REF_REGISTRY_FN}
          ${IS_SENSITIVE_FN}
          const el = __cthruLookupRef(${JSON.stringify(localRef)});
          if (!el) throw new Error(${JSON.stringify(STALE_REF_MSG(safeRef))});
          if (!${allowSensitive} && __cthruIsSensitive(el)) throw new Error('Blocked: target is sensitive.');
          if (${strict} && ['IFRAME', 'FRAME', 'FENCEDFRAME', 'OBJECT', 'EMBED'].includes(el.tagName)) {
            throw new Error('Blocked: could not inspect the input target.');
          }
          el.focus();
          if (!${allowSensitive} && __cthruIsSensitive(el)) throw new Error('Blocked: target is sensitive.');
          const val = ${valJson};
          if (el.isContentEditable) {
            throw new Error(
              ${JSON.stringify(
                `Element is a rich-text (contenteditable) editor; form_input would overwrite its formatting. Use click(ref=${JSON.stringify(safeRef)}) followed by type_text(...) instead.`
              )}
            );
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
          const isSens = __cthruIsSensitive(el);
          const echo = { tag: el.tagName.toLowerCase(), updated: true };
          if (el.type === 'checkbox' || el.type === 'radio') {
            echo.checked = Boolean(el.checked);
          } else if (el.tagName === 'SELECT') {
            echo.value = String(el.value || '').slice(0, 120);
            const opt = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
            if (opt && opt.text) echo.selected_text = opt.text.trim().slice(0, 120);
          } else if (!isSens) {
            echo.value = String(el.value || '').slice(0, 120);
          }
          return echo;
        })()`
      );
    } catch (err) {
      if (err instanceof DialogOpenedError) {
        return {
          ok: !formDialogAlreadyOpen,
          ref: safeRef,
          updated: false,
          ...(formDialogAlreadyOpen ? { blocked_by_dialog: true } : { interrupted_by_dialog: true }),
          open_dialog: this.formatDialogNotice(err.dialog),
        };
      }
      throw err;
    }
    const outcome = await this._captureActionOutcome(tabId, beforeSnap, { waitMs: 40 });
    this._markTabAction(tabId);
    return { ok: true, ref: safeRef, ...result, ...outcome };
  }

  async fileUpload(tabId, agentMeta, { ref, x, y, files, allowSensitive = false, strict = false } = {}) {
    await this.ensureAttached(tabId);
    const existingDialog = this.getOpenDialog(tabId);
    if (existingDialog) {
      return { ok: false, blocked_by_dialog: true, open_dialog: this.formatDialogNotice(existingDialog) };
    }
    const hasRef = typeof ref === "string" && ref.trim().length > 0;
    const hasCoords = x !== undefined || y !== undefined;
    if (hasRef && hasCoords) {
      throw new Error("Provide either 'ref' OR 'x'/'y' coordinates for file_upload, not both.");
    }
    if (!hasRef && !hasCoords) {
      throw new Error("Provide either 'ref' (file input or dropzone) or viewport 'x'/'y' coordinates for file_upload.");
    }
    if (hasCoords) {
      const cx = Number(x);
      const cy = Number(y);
      if (!Number.isFinite(cx) || !Number.isFinite(cy)) {
        throw new Error("Provide valid numeric 'x' and 'y' viewport coordinates for file_upload.");
      }
      await this._assertCoordsInViewport(tabId, cx, cy);
      if (!allowSensitive) {
        await this.assertSafeTarget(tabId, { x: cx, y: cy }, strict);
      }
    }
    if (!Array.isArray(files) || files.length === 0 || files.length > 10) {
      throw new Error("file_upload requires 1 to 10 file objects in 'files'.");
    }

    const MAX_TOTAL_BYTES = 2_621_440; // 2.5 MiB decoded cap (safely under 4 MiB WS payload cap)
    let totalBytes = 0;
    const normalizedFiles = [];
    for (const item of files) {
      if (!item || typeof item !== "object") {
        throw new Error("Each entry in 'files' must be an object with 'name' and 'content_base64'.");
      }
      const name = String(item.name || "").trim();
      if (
        !name ||
        name.length > 255 ||
        name === "." ||
        name === ".." ||
        name.includes("..") ||
        /[\\/\0\r\n]/.test(name)
      ) {
        throw new Error(
          `Invalid filename ${JSON.stringify(name)}. Use a plain filename without path separators or '..' (host paths are not allowed).`
        );
      }
      if (typeof item.content_base64 !== "string") {
        throw new Error(`Missing 'content_base64' string for file ${JSON.stringify(name)}.`);
      }
      const cleanedB64 = item.content_base64.replace(/\s+/g, "");
      if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(cleanedB64)) {
        throw new Error(`Invalid base64 payload for file ${JSON.stringify(name)}.`);
      }
      const pad = cleanedB64.endsWith("==") ? 2 : cleanedB64.endsWith("=") ? 1 : 0;
      const decodedBytes = Math.max(0, Math.floor((cleanedB64.length * 3) / 4) - pad);
      totalBytes += decodedBytes;
      if (totalBytes > MAX_TOTAL_BYTES) {
        throw new Error(
          `Total upload size exceeds the 2.5 MiB limit (${Math.round(totalBytes / 1024)} KB > ${Math.round(MAX_TOTAL_BYTES / 1024)} KB).`
        );
      }
      const mimeType = typeof item.mime_type === "string" && item.mime_type.trim()
        ? item.mime_type.trim().slice(0, 120)
        : "application/octet-stream";
      normalizedFiles.push({
        name,
        mime_type: mimeType,
        content_base64: cleanedB64,
        bytes: decodedBytes,
      });
    }

    const beforeSnap = await this._capturePageSnapshot(tabId);
    const { rawRef: safeRef, frameKey, localRef } = hasRef ? this._parseRef(ref) : { rawRef: "", frameKey: null, localRef: "" };
    const namesLabel = normalizedFiles.map((f) => f.name).slice(0, 2).join(", ") + (normalizedFiles.length > 2 ? ` +${normalizedFiles.length - 2}` : "");
    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Uploading ${namesLabel}`,
      ...(hasCoords ? { x: Math.round(Number(x)), y: Math.round(Number(y)) } : {}),
    });

    const uploadResult = await this._evalInFrame(
      tabId,
      frameKey,
      `(() => {
        ${REF_REGISTRY_FN}
        const filesSpec = ${JSON.stringify(normalizedFiles)};
        const hasRef = ${JSON.stringify(hasRef)};
        const localRef = ${JSON.stringify(localRef)};
        const cx = ${hasCoords ? Number(x) : 0};
        const cy = ${hasCoords ? Number(y) : 0};

        function listFileInputs() {
          const out = [];
          const walk = (root) => {
            for (const el of root.querySelectorAll('*')) {
              if (el.tagName === 'INPUT' && (el.type || '').toLowerCase() === 'file') {
                const r = __cthruAssignRef(el);
                out.push({
                  ref: ${JSON.stringify(frameKey ? frameKey + "_" : "")} + r,
                  accept: el.getAttribute('accept') || '',
                  multiple: Boolean(el.multiple),
                });
                if (out.length >= 5) return;
              }
              if (el.shadowRoot) walk(el.shadowRoot);
            }
          };
          walk(document);
          return out;
        }

        function matchesAccept(acceptAttr, fileName, mime) {
          if (!acceptAttr || !acceptAttr.trim()) return true;
          const tokens = acceptAttr.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
          if (tokens.length === 0) return true;
          const lowName = fileName.toLowerCase();
          const lowMime = (mime || '').toLowerCase();
          return tokens.some((tok) => {
            if (tok === '*' || tok === '*/*') return true;
            if (tok.startsWith('.')) return lowName.endsWith(tok);
            if (tok.endsWith('/*')) return lowMime.startsWith(tok.slice(0, -1));
            return lowMime === tok;
          });
        }

        const dt = new DataTransfer();
        const uploadedMeta = [];
        for (const f of filesSpec) {
          const bin = atob(f.content_base64);
          const arr = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
          const fileObj = new File([arr], f.name, { type: f.mime_type, lastModified: Date.now() });
          dt.items.add(fileObj);
          uploadedMeta.push({ name: f.name, mime_type: f.mime_type, bytes: arr.length });
        }

        let target = null;
        if (hasRef) {
          target = __cthruLookupRef(localRef);
          if (!target) throw new Error('Stale element ref. Call read_page again.');
        } else {
          target = document.elementFromPoint(cx, cy);
          if (!target) throw new Error('No element found at dropzone coordinates (' + Math.round(cx) + ', ' + Math.round(cy) + ').');
        }

        const isFileInput = target.tagName === 'INPUT' && (target.type || '').toLowerCase() === 'file';
        if (isFileInput) {
          if (!target.multiple && filesSpec.length > 1) {
            throw new Error('Target <input type="file"> only accepts a single file (received ' + filesSpec.length + ').');
          }
          const acceptAttr = target.getAttribute('accept') || '';
          if (acceptAttr.trim()) {
            for (const f of filesSpec) {
              if (!matchesAccept(acceptAttr, f.name, f.mime_type)) {
                throw new Error('File ' + JSON.stringify(f.name) + ' (' + f.mime_type + ') does not match <input accept=' + JSON.stringify(acceptAttr) + '>.');
              }
            }
          }
          target.files = dt.files;
          try { target.focus(); } catch {}
          target.dispatchEvent(new Event('input', { bubbles: true }));
          target.dispatchEvent(new Event('change', { bubbles: true }));
          return {
            mode: 'file_input',
            target_tag: 'input',
            uploaded: uploadedMeta,
            input_file_count: target.files ? target.files.length : uploadedMeta.length,
          };
        }

        // If target is an unsupported non-file <input> or <select>/<textarea> (by ref or coords), fail clearly with available file inputs
        if (target.tagName === 'INPUT' || target.tagName === 'SELECT' || target.tagName === 'TEXTAREA') {
          const available = listFileInputs();
          const hint = available.length > 0
            ? ' Available <input type="file"> elements: ' + available.map((a) => a.ref + (a.accept ? ' (accept=' + a.accept + ')' : '')).join(', ')
            : ' No <input type="file"> elements found in this frame; try targeting a dropzone by ref or x/y coordinates.';
          throw new Error('Element <' + target.tagName.toLowerCase() + '> is not a file input or dropzone.' + hint);
        }

        // Dropzone path (coordinate or container ref)
        for (const evName of ['dragenter', 'dragover', 'drop']) {
          const ev = new DragEvent(evName, {
            bubbles: true,
            cancelable: true,
            dataTransfer: dt,
            clientX: hasCoords ? cx : 0,
            clientY: hasCoords ? cy : 0,
          });
          target.dispatchEvent(ev);
        }
        return {
          mode: 'dropzone',
          target_tag: target.tagName.toLowerCase(),
          uploaded: uploadedMeta,
        };
      })()`
    );

    const outcome = await this._captureActionOutcome(tabId, beforeSnap, { waitMs: 80 });
    this._markTabAction(tabId);
    return {
      ok: true,
      ...(hasRef ? { ref: safeRef } : { x: Math.round(Number(x)), y: Math.round(Number(y)) }),
      ...uploadResult,
      ...outcome,
    };
  }

  async navigate(tabId, agentMeta, { url, extraBlockedDomains = [] } = {}) {
    const low = String(url || "").toLowerCase();
    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: `Navigating: ${scrubUrl(String(url)).slice(0, 60)}`,
    });

    await this.checkOperation(tabId);
    this.operations.get(tabId)?.check();
    // Attach completion waiter BEFORE triggering navigation to avoid missing fast loads
    const load = this._waitForLoadComplete(tabId, 15_000, this.operations.get(tabId)?.signal);
    try {
      if (low === "back") {
        await chrome.tabs.goBack(tabId);
      } else if (low === "forward") {
        await chrome.tabs.goForward(tabId);
      } else if (low === "reload") {
        await chrome.tabs.reload(tabId);
      } else {
        await chrome.tabs.update(tabId, { url });
      }
      await load.promise;
    } finally {
      load.finish();
      this.isolatedWorlds.delete(tabId);
    }
    this.operations.get(tabId)?.check();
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
    this._markTabAction(tabId);
    return { ok: true, tab_id: tabId, url: scrubUrl(finalUrl), title: redactTokenLike(String(tab.title || "")).slice(0, 512) };
  }

  _waitForLoadComplete(tabId, timeoutMs, signal) {
    let finish;
    const promise = new Promise((resolve) => {
      let done = false;
      finish = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", finish);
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
      signal?.addEventListener("abort", finish, { once: true });
    });
    return { promise, finish };
  }

  readConsoleMessages(tabId, { level = "all", limit = 50 } = {}) {
    const all = this.consoleLogs.get(tabId) || [];
    const filtered = level === "all" ? all : all.filter((m) => m.level === level);
    const n = Math.min(Math.max(Math.round(Number(limit)) || 50, 1), MAX_RING_ITEMS);
    return { messages: filtered.slice(-n) };
  }

  readNetworkRequests(
    tabId,
    { url_filter = "", resource_types = null, failed_only = false, current_page_only = true, include_headers = false, include_internal = false, limit = 50 } = {}
  ) {
    const all = this.networkLogs.get(tabId) || [];
    const curNavGen = this.navGeneration.get(tabId) || 0;
    const f = String(url_filter || "").toLowerCase();
    const typeSet = Array.isArray(resource_types) && resource_types.length > 0
      ? new Set(resource_types.map((t) => String(t).toLowerCase()))
      : null;
    const isFailed = (r) => Boolean(r.failed) || (typeof r.status === "number" && r.status >= 400);
    const baseFiltered = all.filter((r) => {
      if (current_page_only && typeof r.navGen === "number" && r.navGen !== curNavGen) {
        return false;
      }
      const lowUrl = String(r.url || "").toLowerCase();
      if (!include_internal && (lowUrl.startsWith("chrome-extension://") || lowUrl.startsWith("data:") || lowUrl.startsWith("blob:"))) {
        return false;
      }
      if (f && !lowUrl.includes(f)) return false;
      if (typeSet && !typeSet.has(String(r.type || "").toLowerCase())) return false;
      return true;
    });
    const failedCount = baseFiltered.filter(isFailed).length;
    const filtered = failed_only ? baseFiltered.filter(isFailed) : baseFiltered;
    const n = Math.min(Math.max(Math.round(Number(limit)) || 50, 1), MAX_RING_ITEMS);
    const slice = filtered.slice(-n).map((r) => {
      if (include_headers) return r;
      return {
        ts: r.ts,
        method: r.method,
        url: r.url,
        type: r.type,
        status: r.status,
        ...(r.statusText ? { statusText: r.statusText } : {}),
        ...(r.redirected_to ? { redirected_to: r.redirected_to } : {}),
        ...(r.mimeType ? { mimeType: r.mimeType } : {}),
        ...(r.failed ? { failed: true, errorText: r.errorText || "Failed" } : {}),
      };
    });
    return {
      summary: {
        total: baseFiltered.length,
        returned: slice.length,
        failed: failedCount,
      },
      requests: slice,
    };
  }

  async handleDialog(tabId, agentMeta, { accept = true, prompt_text } = {}) {
    const normalizedAccept = normalizeDialogAccept(accept);
    if (normalizedAccept === null) {
      throw new Error("handle_dialog 'accept' must be a boolean (true or false).");
    }
    await this.ensureAttached(tabId);
    const dlg = this.getOpenDialog(tabId);
    if (!dlg) {
      throw new Error("No JavaScript dialog is currently open on this tab. Call read_page to inspect the page.");
    }
    await this.notifyOverlay(tabId, {
      type: "overlay:action",
      agent: agentMeta,
      action: normalizedAccept ? `Accepting ${dlg.type} dialog` : `Dismissing ${dlg.type} dialog`,
    }).catch(() => {});
    const cdpParams = { accept: normalizedAccept };
    if (prompt_text !== undefined && prompt_text !== null) {
      cdpParams.promptText = String(prompt_text);
    }
    await this.send(tabId, "Page.handleJavaScriptDialog", cdpParams);
    // Only clear if a new dialog didn't immediately replace the one we just handled
    if (this.openDialogs.get(tabId) === dlg) {
      this.openDialogs.delete(tabId);
    }
    const nextDlg = this.getOpenDialog(tabId);
    this._markTabAction(tabId);
    return {
      ok: true,
      handled: true,
      dialog_type: dlg.type,
      accepted: normalizedAccept,
      message: redactTokenLike(dlg.message),
      ...(nextDlg ? { open_dialog: this.formatDialogNotice(nextDlg) } : {}),
    };
  }

  async javascriptEval(tabId, expression) {
    const value = await this._evalMain(tabId, String(expression || ""), { awaitPromise: true });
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
