// Per-agent color-coded Tab Group manager & explicit opt-in boundary.
// Security & Vivaldi hardening:
// - Namespaces extension-owned native groups ("C-Thru · <Agent>") and tracks owned group IDs
//   per (agentId, windowId) in chrome.storage.session ONLY (never hijacks personal tab groups,
//   never rips tabs across windows, never persists raw integer tabIds across browser restarts).
// - Supports arbitrary dynamic/auto-discovered agent IDs lazily with zero hardcoded agent lists.
// - Falls back seamlessly to per-agent session opt-in sets on Vivaldi / Tab Stack builds.

import { DEFAULT_AGENTS, buildDynamicAgentMeta } from "../shared/constants.js";
import { checkUrlAllowed, isBlankOrNewTabUrl, scrubUrl } from "../shared/policy.js";

const SESSION_TABS_KEY = "cthru_opted_in_tabs_v2";
const SESSION_GROUPS_KEY = "cthru_owned_groups_v2";
const SESSION_ADMITTED_KEY = "cthru_admitted_tabs_v1";

export class TabGroupManager {
  constructor({ useNativeTabGroups = true } = {}) {
    /** @type {boolean} Whether to group attached tabs in Chrome's native Tab Groups bar */
    this.useNativeTabGroups = Boolean(useNativeTabGroups);
    /** @type {Map<string, Set<number>>} agentId -> owned native groupIds (across windows) */
    this.ownedGroups = new Map();
    /** @type {Map<string, Set<number>>} agentId -> fallback opted-in tabIds */
    this.fallbackTabs = new Map();
    /** @type {Map<string, Set<number>>} agentId -> explicitly admitted tabIds (required for BOTH native & fallback) */
    this.admittedTabs = new Map();
    /** @type {Map<string, ReturnType<typeof buildDynamicAgentMeta>>} */
    this.agentMetaMap = new Map();

    this.registerAgents(DEFAULT_AGENTS);
    this._loaded = this._restoreSession();

    chrome.tabs.onRemoved.addListener((tabId) => {
      let changed = false;
      for (const set of this.fallbackTabs.values()) {
        if (set.delete(tabId)) changed = true;
      }
      for (const set of this.admittedTabs.values()) {
        if (set.delete(tabId)) changed = true;
      }
      if (changed) this._persistSession();
    });

    if (chrome.tabGroups?.onRemoved) {
      chrome.tabGroups.onRemoved.addListener((group) => {
        let changed = false;
        for (const set of this.ownedGroups.values()) {
          if (set.delete(group.id)) changed = true;
        }
        if (changed) this._persistSession();
      });
    }
  }

  _ensureAgent(agentId, agentMeta = null) {
    const id = String(agentId || "antigravity").trim().toLowerCase();
    if (!this.ownedGroups.has(id)) this.ownedGroups.set(id, new Set());
    if (!this.fallbackTabs.has(id)) this.fallbackTabs.set(id, new Set());
    if (!this.admittedTabs.has(id)) this.admittedTabs.set(id, new Set());
    if (agentMeta) {
      this.agentMetaMap.set(id, buildDynamicAgentMeta(id, agentMeta));
    } else if (!this.agentMetaMap.has(id)) {
      this.agentMetaMap.set(id, buildDynamicAgentMeta(id));
    }
    return id;
  }

  registerAgents(agents = []) {
    if (!Array.isArray(agents)) return;
    for (const item of agents) {
      if (!item || typeof item.id !== "string" || !item.id.trim()) continue;
      this._ensureAgent(item.id, item);
    }
  }

  resolveAgentMeta(agentId, agentMeta = null) {
    const id = this._ensureAgent(agentId, agentMeta);
    return this.agentMetaMap.get(id) || buildDynamicAgentMeta(id, agentMeta || {});
  }

  groupTitleFor(agentId, agentMeta = null) {
    const meta = this.resolveAgentMeta(agentId, agentMeta);
    return `C-Thru · ${meta.name}`;
  }

  setUseNativeTabGroups(enabled) {
    this.useNativeTabGroups = Boolean(enabled);
  }

  _hasNativeTabGroups() {
    return (
      typeof chrome.tabGroups !== "undefined" &&
      typeof chrome.tabGroups.get === "function" &&
      typeof chrome.tabs.group === "function"
    );
  }

  async _restoreSession() {
    // Only use chrome.storage.session (never local) so raw integer tabIds never collide across restarts
    if (!chrome.storage?.session) return;
    try {
      const data = await chrome.storage.session.get([SESSION_TABS_KEY, SESSION_GROUPS_KEY, SESSION_ADMITTED_KEY]);
      const savedTabs = data?.[SESSION_TABS_KEY];
      if (savedTabs && typeof savedTabs === "object") {
        for (const [agentId, ids] of Object.entries(savedTabs)) {
          if (Array.isArray(ids)) {
            const id = this._ensureAgent(agentId);
            const cleanIds = ids.map(Number).filter(Number.isInteger);
            this.fallbackTabs.set(id, new Set(cleanIds));
            // Backward compatibility: fallback tabs persisted before SESSION_ADMITTED_KEY are explicitly opted-in.
            for (const tid of cleanIds) this.admittedTabs.get(id).add(tid);
          }
        }
      }
      const savedGroups = data?.[SESSION_GROUPS_KEY];
      if (savedGroups && typeof savedGroups === "object") {
        for (const [agentId, ids] of Object.entries(savedGroups)) {
          if (Array.isArray(ids)) {
            const id = this._ensureAgent(agentId);
            this.ownedGroups.set(id, new Set(ids.map(Number).filter(Number.isInteger)));
          }
        }
      }
      const savedAdmitted = data?.[SESSION_ADMITTED_KEY];
      if (savedAdmitted && typeof savedAdmitted === "object") {
        for (const [agentId, ids] of Object.entries(savedAdmitted)) {
          if (Array.isArray(ids)) {
            const id = this._ensureAgent(agentId);
            this.admittedTabs.set(id, new Set(ids.map(Number).filter(Number.isInteger)));
          }
        }
      }
    } catch {
      // ignore
    }
  }

  async _persistSession() {
    if (!chrome.storage?.session) return;
    try {
      const tabsOut = {};
      for (const [agentId, set] of this.fallbackTabs.entries()) {
        if (set.size > 0) tabsOut[agentId] = Array.from(set);
      }
      const groupsOut = {};
      for (const [agentId, set] of this.ownedGroups.entries()) {
        if (set.size > 0) groupsOut[agentId] = Array.from(set);
      }
      const admittedOut = {};
      for (const [agentId, set] of this.admittedTabs.entries()) {
        if (set.size > 0) admittedOut[agentId] = Array.from(set);
      }
      await chrome.storage.session.set({
        [SESSION_TABS_KEY]: tabsOut,
        [SESSION_GROUPS_KEY]: groupsOut,
        [SESSION_ADMITTED_KEY]: admittedOut,
      });
    } catch {
      // ignore
    }
  }

  async _getLiveOwnedGroups(agentId, windowId = null, agentMeta = null) {
    if (!this._hasNativeTabGroups()) return [];
    const id = this._ensureAgent(agentId, agentMeta);
    const set = this.ownedGroups.get(id);
    const live = [];
    let pruned = false;

    for (const gid of Array.from(set)) {
      try {
        const g = await chrome.tabGroups.get(gid);
        if (g) {
          if (windowId === null || g.windowId === windowId) live.push(g);
        } else {
          set.delete(gid);
          pruned = true;
        }
      } catch {
        set.delete(gid);
        pruned = true;
      }
    }

    if (pruned) await this._persistSession();
    return live;
  }

  async getAgentTabs(agentId, extraBlockedDomains = [], agentMeta = null) {
    await this._loaded;
    const id = this._ensureAgent(agentId, agentMeta);
    const byId = new Map();

    // 1. Owned native Tab Group tabs (across windows)
    const groups = await this._getLiveOwnedGroups(id, null, agentMeta);
    for (const g of groups) {
      try {
        const grouped = await chrome.tabs.query({ groupId: g.id });
        for (const t of grouped) byId.set(t.id, t);
      } catch {
        // ignore
      }
    }

    // 2. Fallback session opt-in tabs (Vivaldi / Tab Stacks)
    const fallbackSet = this.fallbackTabs.get(id);
    let pruned = false;
    for (const tabId of Array.from(fallbackSet)) {
      if (byId.has(tabId)) continue;
      try {
        const t = await chrome.tabs.get(tabId);
        byId.set(t.id, t);
      } catch {
        fallbackSet.delete(tabId);
        pruned = true;
      }
    }
    if (pruned) await this._persistSession();

    return Array.from(byId.values()).filter((t) => this._ownerOf(t) === id).map((t) => {
      const blank = isBlankOrNewTabUrl(t.url);
      const check = blank
        ? { allowed: true }
        : (t.url ? checkUrlAllowed(t.url, extraBlockedDomains, { allowFileScheme: true }) : { allowed: false });
      const rawTitle = t.title || "";
      const title = blank && (!rawTitle || rawTitle === "about:blank") ? "New Tab" : (rawTitle || "(untitled)");
      return {
        tab_id: t.id,
        window_id: t.windowId,
        title,
        url: scrubUrl(t.url || ""),
        active: Boolean(t.active),
        blocked: !check.allowed,
      };
    });
  }

  async getAllAttachedSummary(agentIds = [], extraBlockedDomains = []) {
    await this._loaded;
    const idSet = new Set();
    const list = Array.isArray(agentIds) && agentIds.length > 0
      ? agentIds
      : DEFAULT_AGENTS.map((a) => a.id);
    for (const rawId of list) {
      if (typeof rawId === "string" && rawId.trim()) {
        idSet.add(rawId.trim().toLowerCase());
      }
    }
    // Include any additional agents that currently hold tracked groups or fallback tabs
    for (const [id, set] of this.ownedGroups.entries()) {
      if (set.size > 0) idSet.add(id);
    }
    for (const [id, set] of this.fallbackTabs.entries()) {
      if (set.size > 0) idSet.add(id);
    }

    const out = {};
    for (const agentId of idSet) {
      out[agentId] = await this.getAgentTabs(agentId, extraBlockedDomains);
    }
    return out;
  }

  _ownerOf(tab) {
    if (!tab) return null;
    const native = [];
    for (const [agentId, groups] of this.ownedGroups) {
      if (groups.has(tab.groupId) && this.admittedTabs.get(agentId)?.has(tab.id)) {
        native.push(agentId);
      }
    }
    if (native.length) return native.length === 1 ? native[0] : null;

    const fallback = [];
    for (const [agentId, tabs] of this.fallbackTabs) {
      if (tabs.has(tab.id) && this.admittedTabs.get(agentId)?.has(tab.id)) {
        fallback.push(agentId);
      }
    }
    return fallback.length === 1 ? fallback[0] : null;
  }

  async getTabOwner(tab) {
    await this._loaded;
    return this._ownerOf(tab);
  }

  async onTabGroupChanged(tab) {
    await this._loaded;
    let changed = false;
    const nativeOwners = [];
    for (const [agentId, groups] of this.ownedGroups.entries()) {
      if (groups.has(tab.groupId)) nativeOwners.push(agentId);
    }
    const wasAdmitted = Array.from(this.admittedTabs.values()).some((set) => set.has(tab.id));
    if (nativeOwners.length === 1 && wasAdmitted) {
      // Transfer admission only when an ALREADY-admitted tab is moved into another agent's group
      // (e.g. user drags an attached tab between agent groups). Never auto-admit an unadmitted tab
      // (such as a window.open / target=_blank popup placed into its opener's group by Chrome).
      const targetOwner = nativeOwners[0];
      for (const tabs of this.fallbackTabs.values()) {
        if (tabs.delete(tab.id)) changed = true;
      }
      for (const [agentId, admitted] of this.admittedTabs.entries()) {
        if (agentId !== targetOwner && admitted.delete(tab.id)) changed = true;
      }
      if (!this.admittedTabs.get(targetOwner)?.has(tab.id)) {
        this._ensureAgent(targetOwner);
        this.admittedTabs.get(targetOwner).add(tab.id);
        changed = true;
      }
    } else if (nativeOwners.length !== 1) {
      // Tab moved out of all owned groups (or into an ambiguous group): revoke admission unless in fallback.
      for (const [agentId, admitted] of this.admittedTabs.entries()) {
        if (!admitted.has(tab.id)) continue;
        const inFallback = this.fallbackTabs.get(agentId)?.has(tab.id) || false;
        if (!inFallback) {
          admitted.delete(tab.id);
          changed = true;
        }
      }
    }
    if (changed) await this._persistSession();
    return this._ownerOf(tab);
  }

  /**
   * Only a recorded native group or an explicit fallback opt-in grants access.
   */
  async assertTabOptedIn(agentId, tabId, agentMeta = null) {
    await this._loaded;
    const id = this._ensureAgent(agentId, agentMeta);
    const meta = this.resolveAgentMeta(id, agentMeta);
    let tab;
    try {
      tab = await chrome.tabs.get(tabId);
    } catch {
      throw new Error(`Tab ${tabId} no longer exists.`);
    }

    if (this._ownerOf(tab) !== id) {
      throw new Error(
        `Access denied: tab ${tabId} is not opted into ${meta.name}. Ask the user to click '+ Tab' or call tabs_create.`
      );
    }
    return tab;
  }

  async attachTab(agentId, tabId, agentMeta = null, check = () => {}) {
    await this._loaded;
    const id = this._ensureAgent(agentId, agentMeta);
    const meta = this.resolveAgentMeta(id, agentMeta);
    const tab = await chrome.tabs.get(tabId);

    let groupedNatively = false;
    if (this.useNativeTabGroups && this._hasNativeTabGroups()) {
      let createdGroupId = null;
      try {
        // Scope to the tab's OWN window so attaching never rips tabs across windows
        const winGroups = await this._getLiveOwnedGroups(id, tab.windowId, meta);
        check();
        let groupId;
        if (winGroups.length > 0) {
          groupId = await chrome.tabs.group({ groupId: winGroups[0].id, tabIds: [tabId] });
        } else {
          groupId = await chrome.tabs.group({
            createProperties: { windowId: tab.windowId },
            tabIds: [tabId],
          });
          createdGroupId = groupId;
          check();
          await chrome.tabGroups.update(groupId, {
            title: this.groupTitleFor(id, meta),
            color: meta.chromeColor,
            collapsed: false,
          });
        }
        if (!Number.isInteger(groupId) || groupId < 0) {
          throw new Error("Native tab group returned invalid groupId");
        }
        // Verify native Tab Groups actually took effect (Vivaldi Tab Stacks can stub tabs.group)
        const [verifiedTab, verifiedGroup] = await Promise.all([
          chrome.tabs.get(tabId).catch(() => null),
          chrome.tabGroups.get(groupId).catch(() => null),
        ]);
        if (!verifiedTab || verifiedTab.groupId !== groupId || !verifiedGroup) {
          throw new Error("Native tab group not reflected on tab (falling back to session set)");
        }
        this.ownedGroups.get(id)?.add(groupId);
        groupedNatively = true;
      } catch {
        // Clean up orphaned native group if tabs.group succeeded but tabGroups.update threw (Vivaldi)
        if (createdGroupId !== null && typeof chrome.tabs.ungroup === "function") {
          try {
            await chrome.tabs.ungroup(tabId);
          } catch {}
        }
      }
    }

    check();
    if (!groupedNatively && this._ownerOf(tab) && this._ownerOf(tab) !== id && tab.groupId >= 0) {
      // A fallback record cannot override another agent's native group.
      if (typeof chrome.tabs.ungroup !== "function") throw new Error("Could not transfer tab to the requested agent.");
      await chrome.tabs.ungroup(tabId);
      check();
    }
    for (const set of this.fallbackTabs.values()) set.delete(tabId);
    for (const set of this.admittedTabs.values()) set.delete(tabId);
    this.admittedTabs.get(id).add(tabId);
    if (!groupedNatively) this.fallbackTabs.get(id).add(tabId);
    await this._persistSession();

    return true;
  }

  // The caller detaches the debugger first so its scoped discard override is restored.
  async detachTab(tabId) {
    await this._loaded;
    // Revoke authorization BEFORE attempting chrome.tabs.ungroup() so access is guaranteed
    // revoked even if Chrome rejects the ungroup call (e.g. while dragging a tab).
    for (const set of this.admittedTabs.values()) set.delete(tabId);
    for (const set of this.fallbackTabs.values()) set.delete(tabId);
    await this._persistSession();

    const tab = await chrome.tabs.get(tabId).catch(() => null);
    const inOwnedGroup = tab && Array.from(this.ownedGroups.values()).some((groups) => groups.has(tab.groupId));
    let ungrouped = true;
    let warning = "";
    if (inOwnedGroup && typeof chrome.tabs.ungroup === "function") {
      try {
        await chrome.tabs.ungroup(tabId);
      } catch (err) {
        ungrouped = false;
        warning = err?.message || "Could not remove tab from browser group; agent access was revoked.";
      }
    }
    return { ok: true, ungrouped, ...(warning ? { warning } : {}) };
  }

  async updateAgentColor(agentId, chromeColor) {
    await this._loaded;
    const id = this._ensureAgent(agentId);
    const currentMeta = this.agentMetaMap.get(id) || buildDynamicAgentMeta(id);
    const updatedMeta = buildDynamicAgentMeta(id, { ...currentMeta, chromeColor });
    this.agentMetaMap.set(id, updatedMeta);

    if (!this._hasNativeTabGroups() || typeof chrome.tabGroups?.update !== "function") {
      return false;
    }

    const groups = await this._getLiveOwnedGroups(id, null, updatedMeta);
    let updatedAny = false;
    for (const g of groups) {
      try {
        await chrome.tabGroups.update(g.id, { color: updatedMeta.chromeColor });
        updatedAny = true;
      } catch {
        // Ignore on Vivaldi or if group was closed concurrently
      }
    }
    return updatedAny;
  }

  /**
   * Create a new background tab inside the agent's group WITHOUT stealing user focus.
   */
  async createBackgroundTab(agentId, url = "about:blank", windowId = null, agentMeta = null, check = () => {}) {
    const createOpts = {
      url: url || "about:blank",
      active: false, // NEVER steal user focus!
    };
    if (windowId !== null) createOpts.windowId = windowId;
    check();
    const tab = await chrome.tabs.create(createOpts);
    try {
      check();
      await this.attachTab(agentId, tab.id, agentMeta, check);
      check();
      return tab;
    } catch (error) {
      await chrome.tabs.remove(tab.id).catch(() => {});
      throw error;
    }
  }
}
