// C-Thru Pane Live Visual Overlay ("Seeing Them Walk") + Point & Ask Element Picker
// Mounted in a CLOSED Shadow DOM with pointer-events: none so:
//   1. Webpage scripts cannot read, spoof, or click our Pause button.
//   2. You can keep clicking, scrolling, and typing freely even on the same tab.
//   3. Inactive HUD is visibility:hidden so it NEVER hijacks bottom-right webpage clicks.

(() => {
  if (window.__cthruOverlayInstalled) return;
  window.__cthruOverlayInstalled = true;

  let host = null;
  let shadow = null;
  let rootEl = null;
  let borderEl = null;
  let cursorEl = null;
  let cursorTagEl = null;
  let highlightEl = null;
  let hudEl = null;
  let hudDotEl = null;
  let hudTextEl = null;
  let idleTimer = null;

  let pickerActive = false;
  let pickerAgent = null;
  let pickerBoxEl = null;
  let pickerLabelEl = null;

  function isSensitiveEl(el) {
    if (!el || el.nodeType !== Node.ELEMENT_NODE) return false;
    const type = (el.getAttribute("type") || "").toLowerCase();
    const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    const meta = (
      (el.getAttribute("name") || "") +
      " " +
      (el.getAttribute("id") || "") +
      " " +
      (el.getAttribute("aria-label") || "") +
      " " +
      (el.getAttribute("placeholder") || "")
    ).toLowerCase();
    return (
      type === "password" ||
      /(password|cc-number|cc-csc|cc-exp|one-time-code|otp)/.test(ac) ||
      /(password|passcode|credit.?card|card.?number|cvv|cvc|ssn|one.?time|otp|secret.?key|api.?key)/.test(meta)
    );
  }

  function ensureOverlay() {
    if (host && document.documentElement.contains(host)) return;
    host = document.createElement("div");
    host.id = "__cthru_overlay_host__";
    host.style.cssText =
      "position:fixed;inset:0;z-index:2147483647;pointer-events:none !important;contain:layout style;";
    // Closed Shadow DOM isolates our UI & Pause button from untrusted webpage scripts
    shadow = host.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
      :host { all: initial; }
      * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
      .cb-root {
        position: fixed;
        inset: 0;
        pointer-events: none;
      }
      .cb-root.shot-hidden { display: none !important; }
      .cb-border {
        position: fixed;
        inset: 0;
        pointer-events: none;
        border: 3px solid var(--ct-color, #3B82F6);
        box-shadow: inset 0 0 20px var(--ct-glow, rgba(59, 130, 246, 0.35));
        opacity: 0;
        transition: opacity 220ms ease;
      }
      .cb-border.active { opacity: 1; }
      .cb-highlight {
        position: fixed;
        pointer-events: none;
        border: 2px solid var(--ct-color, #3B82F6);
        background: var(--ct-tint, rgba(59, 130, 246, 0.12));
        border-radius: 6px;
        opacity: 0;
        transition: all 140ms cubic-bezier(0.22, 1, 0.36, 1);
      }
      .cb-highlight.active { opacity: 1; }
      .cb-cursor {
        position: fixed;
        top: 0;
        left: 0;
        pointer-events: none;
        opacity: 0;
        transform: translate3d(-100px, -100px, 0);
        transition: transform 180ms cubic-bezier(0.22, 1, 0.36, 1), opacity 180ms ease;
        filter: drop-shadow(0 2px 6px rgba(0, 0, 0, 0.35));
      }
      .cb-cursor.active { opacity: 1; }
      .cb-cursor-tag {
        display: inline-block;
        margin-left: 14px;
        margin-top: -4px;
        padding: 2px 8px;
        border-radius: 999px;
        background: var(--ct-color, #3B82F6);
        color: #fff;
        font-size: 11px;
        font-weight: 600;
        letter-spacing: 0.01em;
        white-space: nowrap;
      }
      .cb-ripple {
        position: fixed;
        pointer-events: none;
        width: 28px;
        height: 28px;
        margin-left: -14px;
        margin-top: -14px;
        border-radius: 999px;
        border: 2.5px solid var(--ct-color, #3B82F6);
        animation: cbRipple 450ms ease-out forwards;
      }
      @keyframes cbRipple {
        0% { transform: scale(0.4); opacity: 0.95; }
        100% { transform: scale(2.1); opacity: 0; }
      }
      .cb-hud {
        position: fixed;
        right: 16px;
        bottom: 16px;
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 8px 12px;
        border-radius: 999px;
        background: rgba(15, 23, 42, 0.94);
        color: #F8FAFC;
        border: 1px solid rgba(148, 163, 184, 0.3);
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
        font-size: 12px;
        opacity: 0;
        visibility: hidden;
        transform: translateY(8px);
        transition: opacity 180ms ease, transform 180ms ease, visibility 180ms ease;
        pointer-events: none;
      }
      .cb-hud.active {
        opacity: 1;
        visibility: visible;
        transform: translateY(0);
      }
      .cb-hud-dot {
        width: 9px;
        height: 9px;
        border-radius: 999px;
        background: var(--ct-color, #3B82F6);
        flex-shrink: 0;
      }
      .cb-hud-text {
        max-width: 260px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .cb-pause-btn {
        pointer-events: none;
        cursor: pointer;
        border: none;
        border-radius: 999px;
        padding: 4px 10px;
        font-size: 11px;
        font-weight: 600;
        background: #B91C1C;
        color: #fff;
        transition: background 120ms ease;
      }
      .cb-hud.active .cb-pause-btn {
        pointer-events: auto;
      }
      .cb-pause-btn:hover { background: #991B1B; }
      .cb-picker-box {
        position: fixed;
        pointer-events: none;
        border: 2px dashed var(--ct-color, #3B82F6);
        background: rgba(59, 130, 246, 0.14);
        border-radius: 4px;
        display: none;
      }
      .cb-picker-label {
        position: fixed;
        pointer-events: none;
        padding: 4px 9px;
        border-radius: 6px;
        background: #0F172A;
        color: #F8FAFC;
        font-size: 11px;
        font-weight: 500;
        display: none;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.35);
      }
    `;
    shadow.appendChild(style);

    rootEl = document.createElement("div");
    rootEl.className = "cb-root";
    shadow.appendChild(rootEl);

    borderEl = document.createElement("div");
    borderEl.className = "cb-border";
    rootEl.appendChild(borderEl);

    highlightEl = document.createElement("div");
    highlightEl.className = "cb-highlight";
    rootEl.appendChild(highlightEl);

    cursorEl = document.createElement("div");
    cursorEl.className = "cb-cursor";
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("width", "20");
    svg.setAttribute("height", "20");
    svg.setAttribute("viewBox", "0 0 24 24");
    const path = document.createElementNS(svgNS, "path");
    path.setAttribute("d", "M4 2 L4 20 L9.5 15 L14 22 L17 20.5 L12.5 13.5 L19.5 13.5 Z");
    path.setAttribute("fill", "var(--ct-color, #3B82F6)");
    path.setAttribute("stroke", "#FFFFFF");
    path.setAttribute("stroke-width", "1.8");
    path.setAttribute("stroke-linejoin", "round");
    svg.appendChild(path);
    cursorEl.appendChild(svg);

    cursorTagEl = document.createElement("div");
    cursorTagEl.className = "cb-cursor-tag";
    cursorTagEl.textContent = "Agent";
    cursorEl.appendChild(cursorTagEl);
    rootEl.appendChild(cursorEl);

    hudEl = document.createElement("div");
    hudEl.className = "cb-hud";
    hudDotEl = document.createElement("span");
    hudDotEl.className = "cb-hud-dot";
    hudTextEl = document.createElement("span");
    hudTextEl.className = "cb-hud-text";
    const pauseBtn = document.createElement("button");
    pauseBtn.className = "cb-pause-btn";
    pauseBtn.type = "button";
    pauseBtn.textContent = "Pause";
    pauseBtn.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      e.stopPropagation();
      chrome.runtime.sendMessage({ type: "overlay:pause_clicked" }).catch(() => {});
      clearOverlay();
    });
    hudEl.append(hudDotEl, hudTextEl, pauseBtn);
    rootEl.appendChild(hudEl);

    pickerBoxEl = document.createElement("div");
    pickerBoxEl.className = "cb-picker-box";
    pickerLabelEl = document.createElement("div");
    pickerLabelEl.className = "cb-picker-label";
    rootEl.append(pickerBoxEl, pickerLabelEl);

    document.documentElement.appendChild(host);
  }

  function applyAgentTheme(agent) {
    // Store CSS custom properties inside closed Shadow DOM (cannot be overridden by webpage CSS)
    const color = agent?.color || "#3B82F6";
    rootEl.style.setProperty("--ct-color", color);
    rootEl.style.setProperty("--ct-glow", `${color}55`);
    rootEl.style.setProperty("--ct-tint", `${color}22`);
    cursorTagEl.textContent = agent?.name || "Agent";
  }

  function spawnRipple(x, y) {
    const r = document.createElement("div");
    r.className = "cb-ripple";
    r.style.left = `${x}px`;
    r.style.top = `${y}px`;
    rootEl.appendChild(r);
    setTimeout(() => r.remove(), 480);
  }

  function clearOverlay() {
    if (!host) return;
    if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
    borderEl.classList.remove("active");
    cursorEl.classList.remove("active");
    highlightEl.classList.remove("active");
    hudEl.classList.remove("active");
  }

  // --- Point & Ask Element Picker (window capture-phase swallows pointerdown/mousedown/click) ---

  function swallowPickerEvent(e) {
    if (!pickerActive) return;
    e.preventDefault();
    e.stopImmediatePropagation();
  }

  function stopPicker() {
    pickerActive = false;
    window.removeEventListener("mousemove", onPickerMove, true);
    window.removeEventListener("pointerdown", swallowPickerEvent, true);
    window.removeEventListener("mousedown", swallowPickerEvent, true);
    window.removeEventListener("mouseup", swallowPickerEvent, true);
    window.removeEventListener("click", onPickerClick, true);
    window.removeEventListener("keydown", onPickerKey, true);
    document.documentElement.style.cursor = "";
    if (pickerBoxEl) pickerBoxEl.style.display = "none";
    if (pickerLabelEl) pickerLabelEl.style.display = "none";
  }

  function onPickerMove(e) {
    if (!pickerActive) return;
    const el = document.elementFromPoint(e.clientX, e.clientY);
    if (!el || el === host) return;
    const r = el.getBoundingClientRect();
    pickerBoxEl.style.display = "block";
    pickerBoxEl.style.left = `${r.left}px`;
    pickerBoxEl.style.top = `${r.top}px`;
    pickerBoxEl.style.width = `${r.width}px`;
    pickerBoxEl.style.height = `${r.height}px`;

    pickerLabelEl.style.display = "block";
    pickerLabelEl.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - 220))}px`;
    pickerLabelEl.style.top = `${Math.max(8, r.top - 28)}px`;
    const tag = el.tagName.toLowerCase();
    const idPart = el.id ? `#${el.id}` : "";
    pickerLabelEl.textContent = `Click to ask ${pickerAgent?.name || "agent"} · <${tag}${idPart}> (Esc cancels)`;
  }

  function onPickerClick(e) {
    if (!pickerActive) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    const el = document.elementFromPoint(e.clientX, e.clientY);
    stopPicker();
    if (!el || el === host) return;

    let ref = el.getAttribute("data-cthru-ref");
    if (!ref) {
      ref = `pick_${Date.now().toString(36).slice(-4)}`;
      el.setAttribute("data-cthru-ref", ref);
    }
    const sensitive = isSensitiveEl(el);
    const text = sensitive
      ? "[REDACTED]"
      : (el.getAttribute("aria-label") || el.innerText || el.getAttribute("placeholder") || "")
          .replace(/\s+/g, " ")
          .trim()
          .slice(0, 140);
    const r = el.getBoundingClientRect();

    chrome.runtime
      .sendMessage({
        type: "overlay:element_picked",
        element: {
          ref,
          tag: el.tagName.toLowerCase(),
          id: el.id || "",
          role: el.getAttribute("role") || "",
          sensitive,
          text,
          rect: {
            x: Math.round(r.left),
            y: Math.round(r.top),
            width: Math.round(r.width),
            height: Math.round(r.height),
          },
        },
      })
      .catch(() => {});
  }

  function onPickerKey(e) {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopImmediatePropagation();
      stopPicker();
    }
  }

  function startPicker(agent) {
    ensureOverlay();
    pickerAgent = agent;
    applyAgentTheme(agent);
    pickerActive = true;
    document.documentElement.style.cursor = "crosshair";
    window.addEventListener("mousemove", onPickerMove, true);
    window.addEventListener("pointerdown", swallowPickerEvent, true);
    window.addEventListener("mousedown", swallowPickerEvent, true);
    window.addEventListener("mouseup", swallowPickerEvent, true);
    window.addEventListener("click", onPickerClick, true);
    window.addEventListener("keydown", onPickerKey, true);
  }

  // --- Message Listener from Service Worker ---

  chrome.runtime.onMessage.addListener((msg) => {
    if (!msg || typeof msg.type !== "string" || !msg.type.startsWith("overlay:")) return;

    if (msg.type === "overlay:clear") {
      stopPicker();
      clearOverlay();
      return;
    }

    if (msg.type === "overlay:hide_for_shot") {
      if (rootEl) rootEl.classList.add("shot-hidden");
      return;
    }

    if (msg.type === "overlay:restore_after_shot") {
      if (rootEl) rootEl.classList.remove("shot-hidden");
      return;
    }

    if (msg.type === "overlay:start_picker") {
      startPicker(msg.agent);
      return;
    }

    ensureOverlay();
    if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
    applyAgentTheme(msg.agent);

    if (msg.type === "overlay:busy" || msg.type === "overlay:action") {
      borderEl.classList.add("active");
      hudEl.classList.add("active");
      if (msg.action) {
        hudTextEl.textContent = String(msg.action).slice(0, 90);
      }
      if (typeof msg.x === "number" && typeof msg.y === "number") {
        cursorEl.classList.add("active");
        cursorEl.style.transform = `translate3d(${Math.round(msg.x)}px, ${Math.round(msg.y)}px, 0)`;
        if (msg.ripple) {
          spawnRipple(msg.x, msg.y);
        }
      }
      if (msg.rect) {
        highlightEl.style.left = `${msg.rect.x}px`;
        highlightEl.style.top = `${msg.rect.y}px`;
        highlightEl.style.width = `${msg.rect.width}px`;
        highlightEl.style.height = `${msg.rect.height}px`;
        highlightEl.classList.add("active");
      } else {
        highlightEl.classList.remove("active");
      }
    } else if (msg.type === "overlay:idle") {
      idleTimer = setTimeout(() => {
        clearOverlay();
      }, 1600);
    }
  });
})();
