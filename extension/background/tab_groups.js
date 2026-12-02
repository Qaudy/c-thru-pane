// Per-agent color-coded Tab Group manager & explicit opt-in boundary.
// Security & Vivaldi hardening:
// - Namespaces extension-owned native groups ("C-Thru · <Agent>") and tracks owned group IDs
//   per (agentId, windowId) in chrome.storage.session ONLY (never hijacks personal tab groups,
//   never rips tabs across windows, never persists raw integer tabIds across browser restarts).
// - Falls back seamlessly to per-agent session opt-in sets on Vivaldi / Tab Stack builds.

import { AGENTS } from "../shared/constants.js";
import { checkUrlAllowed, scrubUrl } from "../shared/policy.js";

const SESSION_TABS_KEY = "cthru_opted_in_tabs_v2";
const SESSION_GROUPS_KEY = "cthru_owned_groups_v2";

function groupTitleFor(agentId) {
  const meta = AGENTS[agentId] || AGENTS.antigravity;
  return `C-Thru · ${meta.name}`;
}

export class TabGroupManager {
  constructor() {
    /** @type {Map<string, Set<number>>} agentId -> owned native groupIds (across windows) */
    this.ownedGroups = new Map();
    /** @type {Map<string, Set<number>>} agentId -> fallback opted-in tabIds */
    this.fallbackTabs = new Map();
    for (const id of Object.keys(AGENTS)) {
      this.ownedGroups.set(id, new Set());
      this.fallbackTabs.set(id, new Set());
    }
    this._loaded = this._restoreSession();

    chrome.tabs.onRemoved.addListener((tabId) => {
      let changed = false;
      for (const set of this.fallbackTabs.values()) {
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

  _hasNativeTabGroups() {
    return (
      typeof chrome.tabGroups !== "undefined" &&
      typeof chrome.tabGroups.query === "function" &&
      typeof chrome.tabs.group === "function"
    );
  }

  async _restoreSession() {
    // Only use chrome.storage.session (never local) so raw integer tabIds never collide across restarts
    if (!chrome.storage?.session) return;
    try {
      const data = await chrome.storage.session.get([SESSION_TABS_KEY, SESSION_GROUPS_KEY]);
      const savedTabs = data?.[SESSION_TABS_KEY];
      if (savedTabs && typeof savedTabs === "object") {
        for (const [agentId, ids] of Object.entries(savedTabs)) {
          if (this.fallbackTabs.has(agentId) && Array.isArray(ids)) {
            this.fallbackTabs.set(agentId, new Set(ids.map(Number).filter(Number.isInteger)));
          }
        }
      }
      const savedGroups = data?.[SESSION_GROUPS_KEY];
      if (savedGroups && typeof savedGroups === "object") {
        for (const [agentId, ids] of Object.entries(savedGroups)) {
          if (this.ownedGroups.has(agentId) && Array.isArray(ids)) {
            this.ownedGroups.set(agentId, new Set(ids.map(Number).filter(Number.isInteger)));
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
        tabsOut[agentId] = Array.from(set);
      }
      const groupsOut = {};
      for (const [agentId, set] of this.ownedGroups.entries()) {
        groupsOut[agentId] = Array.from(set);
      }
      await chrome.storage.session.set({
        [SESSION_TABS_KEY]: tabsOut,
        [SESSION_GROUPS_KEY]: groupsOut,
      });
    } catch {
      // ignore
    }
  }

  async _getLiveOwnedGroups(agentId, windowId = null) {
    if (!this._hasNativeTabGroups()) return [];
    const set = this.ownedGroups.get(agentId) || new Set();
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

    // Also rediscover namespaced "C-Thru · <Agent>" groups after SW restart if session cleared
    try {
      const query = { title: groupTitleFor(agentId) };
      if (windowId !== null) query.windowId = windowId;
      const found = await chrome.tabGroups.query(query);
      for (const g of found) {
        if (!set.has(g.id)) {
          set.add(g.id);
          pruned = true;
          live.push(g);
        }
      }
    } catch {
      // ignore
    }

    if (pruned) await this._persistSession();
    return live;
  }

  async getAgentTabs(agentId, extraBlockedDomains = []) {
    await this._loaded;
    const byId = new Map();

    // 1. Owned native Tab Group tabs (across windows)
    const groups = await this._getLiveOwnedGroups(agentId);
    for (const g of groups) {
      try {
        const grouped = await chrome.tabs.query({ groupId: g.id });
        for (const t of grouped) byId.set(t.id, t);
      } catch {
        // ignore
      }
    }

    // 2. Fallback session opt-in tabs (Vivaldi / Tab Stacks)
    const fallbackSet = this.fallbackTabs.get(agentId) || new Set();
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

    return Array.from(byId.values()).map((t) => {
      const check = t.url ? checkUrlAllowed(t.url, extraBlockedDomains) : { allowed: false };
      return {
        tab_id: t.id,
        window_id: t.windowId,
        title: t.title || "(untitled)",
        url: scrubUrl(t.url || ""),
        active: Boolean(t.active),
        blocked: !check.allowed,
      };
    });
  }

  async getAllAttachedSummary(extraBlockedDomains = []) {
    const out = {};
    for (const agentId of Object.keys(AGENTS)) {
      out[agentId] = await this.getAgentTabs(agentId, extraBlockedDomains);
    }
    return out;
  }

  async isTabOptedInAnyAgent(tabId) {
    await this._loaded;
    for (const agentId of Object.keys(AGENTS)) {
      if (this.fallbackTabs.get(agentId)?.has(tabId)) return true;
      const groups = await this._getLiveOwnedGroups(agentId);
      try {
        const t = await chrome.tabs.get(tabId);
        if (groups.some((g) => g.id === t.groupId)) return true;
      } catch {
        return false;
      }
    }
    return false;
  }

  /**
   * Explicit opt-in check: a tab is accessible to an agent ONLY if it is currently
   * in that agent's owned Tab Group OR explicitly attached in fallback mode (Vivaldi).
   */
  async assertTabOptedIn(agentId, tabId) {
    await this._loaded;
    let tab;
    try {
      tab = await chrome.tabs.get(tabId);
    } catch {
      throw new Error(`Tab ${tabId} no longer exists.`);
    }

    const groups = await this._getLiveOwnedGroups(agentId);
    const inNativeGroup = groups.some((g) => g.id === tab.groupId);
    const inFallback = this.fallbackTabs.get(agentId)?.has(tabId) || false;

    if (!inNativeGroup && !inFallback) {
      throw new Error(
        `Access denied: tab ${tabId} is not opted into ${AGENTS[agentId]?.name || agentId}. Ask the user to click '+ Attach Tab' or call tabs_create.`
      );
    }
    return tab;
  }

  async attachTab(agentId, tabId) {
    await this._loaded;
    const meta = AGENTS[agentId] || AGENTS.antigravity;
    const tab = await chrome.tabs.get(tabId);

    // Ensure exclusive ownership across agents in fallback sets
    for (const [other, set] of this.fallbackTabs.entries()) {
      if (other !== agentId) set.delete(tabId);
    }

    let groupedNatively = false;
    if (this._hasNativeTabGroups()) {
      let createdGroupId = null;
      try {
        // Scope to the tab's OWN window so attaching never rips tabs across windows
        const winGroups = await this._getLiveOwnedGroups(agentId, tab.windowId);
        let groupId;
        if (winGroups.length > 0) {
          groupId = await chrome.tabs.group({ groupId: winGroups[0].id, tabIds: [tabId] });
        } else {
          groupId = await chrome.tabs.group({
            createProperties: { windowId: tab.windowId },
            tabIds: [tabId],
          });
          createdGroupId = groupId;
          await chrome.tabGroups.update(groupId, {
            title: groupTitleFor(agentId),
            color: meta.chromeColor,
            collapsed: false,
          });
        }
        this.ownedGroups.get(agentId)?.add(groupId);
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

    if (!groupedNatively) {
      this.fallbackTabs.get(agentId)?.add(tabId);
    }
    await this._persistSession();

    // Keep attached tabs alive in background without stealing focus
    try {
      await chrome.tabs.update(tabId, { autoDiscardable: false });
    } catch {
      // ignore on unsupported tabs
    }
    return true;
  }

  async detachTab(tabId) {
    await this._loaded;
    for (const set of this.fallbackTabs.values()) {
      set.delete(tabId);
    }
    await this._persistSession();
    if (typeof chrome.tabs.ungroup === "function") {
      try {
        await chrome.tabs.ungroup(tabId);
      } catch {
        // already ungrouped or unsupported
      }
    }
  }

  /**
   * Create a new background tab inside the agent's group WITHOUT stealing user focus.
   */
  async createBackgroundTab(agentId, url = "about:blank", windowId = null) {
    const createOpts = {
      url: url || "about:blank",
      active: false, // NEVER steal user focus!
    };
    if (windowId !== null) createOpts.windowId = windowId;
    const tab = await chrome.tabs.create(createOpts);
    await this.attachTab(agentId, tab.id);
    return tab;
  }
}
