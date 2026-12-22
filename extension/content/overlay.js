// C-Thru Pane Live Visual Overlay (Claude-in-Chrome-style top notch, soft edge frame,
// Fitts's-law gliding agent-colored cursor with an anti-snooping action speech tag)
// + Point & Ask Element Picker.
// Mounted in a CLOSED Shadow DOM with pointer-events: none so:
//   1. Webpage scripts cannot read, spoof, or click our Stop button.
//   2. You can keep clicking, scrolling, and typing freely even on the same tab.
//   3. Inactive controls stay visibility: hidden so they never hijack webpage clicks.
// The cursor's action label is painted with CSS `content: attr(data-label)` — it is never a
// DOM text node, so the page's find-in-page (Ctrl+F) and text scrapers cannot see it.
// Build every node with createElement or createElementNS.

(() => {
  if (window.__cthruOverlayInstalled) return;
  window.__cthruOverlayInstalled = true;

  const IDLE_HOLD_MS = 2200;
  const SHOT_RESTORE_FAILSAFE_MS = 5000;

  // --- Cursor motion tuning (snappy Fitts's law + crisp wrist sweep) ---
  const MOVE_MIN_MS = 55;
  const MOVE_MAX_MS = 145;
  const FITTS_A_MS = 30; // intercept
  const FITTS_B_MS = 28; // slope per bit of difficulty
  const FITTS_TARGET_W = 24; // effective target width in px
  const SNAP_DIST_PX = 0.5;
  const BOW_RATIO = 0.08; // subtle lateral bow up to 8% of distance...
  const BOW_MAX_PX = 24; // ...capped at 24px
  const OVERSHOOT_RATIO = 0.02; // ~2% overshoot...
  const OVERSHOOT_MAX_PX = 3; // ...max 3px
  const MAIN_END = 0.8; // main move finishes at 80% of the timeline
  const CORR_START = 0.66; // correction runs 66% -> 100% (overlapping the main move)
  const KEYFRAMES = 14;
  const TILT_MAX_DEG = 8;
  const TILT_VEL_SCALE = 1.3; // px/ms of sideways velocity that reaches ~76% of max tilt
  const EDGE_MARGIN_PX = 4;
  const REST_X = 20;
  const REST_FROM_BOTTOM = 40;
  const RING_MS = 360;
  const LABEL_HOLD_MS = 850;
  // Label offsets relative to the arrow tip (the cursor's 0,0)
  const LABEL_DX = 23;
  const LABEL_DY = 33;
  const LABEL_MAX_W = 240;

  let host = null;
  let shadow = null;
  let rootEl = null;
  let borderEl = null;
  let highlightEl = null;
  let cursorEl = null;
  let cursorArrowEl = null;
  let cursorRingEl = null;
  let cursorLabelEl = null;
  let notchEl = null;
  let notchTextEl = null;
  let srLiveEl = null;
  let idleTimer = null;
  let clickAnimTimer = null;
  let shotRestoreTimer = null;
  let labelFadeTimer = null;
  let cursorMoveAnim = null;
  let arrowTiltAnim = null;
  let ringAnim = null;

  let isOverlayActive = false;
  let activeAgentName = "Agent";
  let shotHidden = false;

  // Cursor state
  let at = null; // logical {x, y} where the cursor is (or is heading); null = never shown
  let travelling = false; // a glide animation is in flight
  let placedAtRest = false; // parked in the bottom-left resting spot
  let ringDue = false; // play the click ring when the cursor arrives

  let pickerActive = false;
  let pickerAgent = null;
  let pickerBoxEl = null;
  let pickerLabelEl = null;

  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));

  function prefersReducedMotion() {
    return Boolean(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  }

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

  function formatActionPill(rawAction) {
    if (!rawAction) return "Working...";
    const s = String(rawAction).trim();
    // Strip leading "<Agent>: " prefix if present so the label stays crisp like "Checking tabs"
    const colon = s.indexOf(": ");
    const clean = colon > 0 && colon < 24 ? s.slice(colon + 2) : s;
    const map = {
      tabs_context: "Checking tabs",
      tabs_create: "Opening tab",
      tabs_close: "Closing tab",
      read_page: "Reading page",
      get_page_text: "Reading text",
      find_elements: "Finding elements",
      screenshot: "Taking screenshot",
      zoom_screenshot: "Zooming in",
      hover: "Hovering",
      drag: "Dragging",
      wait: "Waiting",
      read_console_messages: "Reading console",
      read_network_requests: "Inspecting network",
      javascript_eval: "Running script",
    };
    return (map[clean] || clean).slice(0, 42);
  }

  function ensureOverlay() {
    if (host && document.documentElement.contains(host)) return;
    // Remove any orphaned overlay host left over from a previous extension reload
    const stale = document.getElementById("__cthru_overlay_host__");
    if (stale && stale !== host) {
      stale.remove();
    }
    host = document.createElement("div");
    host.id = "__cthru_overlay_host__";
    host.style.cssText =
      "position:fixed;inset:0;z-index:2147483647;pointer-events:none !important;contain:layout style;";
    shadow = host.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
      :host { all: initial; }
      * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
      .ct-root {
        position: fixed;
        inset: 0;
        pointer-events: none;
        --ct-color: #D97757;
        --ct-pill-bg: #B85D3B;
        --ct-glow: rgba(217, 119, 87, 0.36);
        --ct-tint: rgba(217, 119, 87, 0.14);
      }
      .ct-root.shot-hidden {
        opacity: 0 !important;
        transition: none !important;
      }
      .ct-root.shot-hidden .ct-stop-btn {
        pointer-events: none !important;
      }
      .ct-root.shot-hidden .ct-border,
      .ct-root.shot-hidden .ct-mark {
        animation-play-state: paused !important;
      }
      .ct-sr-only {
        position: fixed;
        width: 1px;
        height: 1px;
        padding: 0;
        margin: -1px;
        overflow: hidden;
        clip: rect(0, 0, 0, 0);
        white-space: nowrap;
        border: 0;
        pointer-events: none;
      }

      /* Soft 4-edge viewport frame */
      .ct-border {
        position: fixed;
        inset: 0;
        pointer-events: none;
        border: 2.5px solid var(--ct-color);
        box-shadow: inset 0 0 36px 4px var(--ct-glow);
        opacity: 0;
        transition: opacity 90ms ease-out;
      }
      .ct-border.active {
        opacity: 1;
        animation: ctBreathe 3.2s ease-in-out infinite;
      }
      @keyframes ctBreathe {
        0%, 100% { box-shadow: inset 0 0 30px 3px var(--ct-glow); }
        50% { box-shadow: inset 0 0 42px 6px var(--ct-glow); }
      }

      /* Top-center docked working notch ("Agent is working here") */
      .ct-notch {
        position: fixed;
        top: 0;
        left: 50%;
        transform: translateX(-50%) translateY(-100%);
        display: inline-flex;
        align-items: center;
        gap: 8px;
        padding: 7px 14px 8px;
        border-radius: 0 0 11px 11px;
        background: var(--ct-pill-bg);
        color: #FFFFFF;
        font-size: 12.5px;
        font-weight: 600;
        letter-spacing: -0.01em;
        box-shadow: 0 6px 20px rgba(0, 0, 0, 0.34);
        opacity: 0;
        visibility: hidden;
        pointer-events: none;
        transition: transform 120ms cubic-bezier(0.22, 1, 0.36, 1), opacity 100ms ease, visibility 100ms ease;
      }
      .ct-notch.active {
        transform: translateX(-50%) translateY(0);
        opacity: 1;
        visibility: visible;
      }
      .ct-mark {
        width: 15px;
        height: 15px;
        flex-shrink: 0;
        overflow: visible;
      }
      .ct-mark-pane {
        animation: ctPanePulse 1.8s ease-in-out infinite;
      }
      @keyframes ctPanePulse {
        0%, 100% { fill-opacity: 0.14; stroke-opacity: 0.6; }
        50% { fill-opacity: 0.34; stroke-opacity: 1; }
      }
      .ct-stop-btn {
        pointer-events: none;
        cursor: pointer;
        margin-left: 4px;
        border: 1px solid rgba(255, 255, 255, 0.32);
        border-radius: 999px;
        padding: 2px 9px;
        font-size: 11px;
        font-weight: 600;
        background: rgba(0, 0, 0, 0.24);
        color: #FFFFFF;
        transition: background 120ms ease;
      }
      .ct-notch.active .ct-stop-btn {
        pointer-events: auto;
      }
      .ct-stop-btn:hover {
        background: rgba(0, 0, 0, 0.44);
      }

      /* Target element highlight box */
      .ct-highlight {
        position: fixed;
        pointer-events: none;
        border: 2px solid var(--ct-color);
        background: var(--ct-tint);
        border-radius: 6px;
        opacity: 0;
        transition: left 90ms cubic-bezier(0.22, 1, 0.36, 1), top 90ms cubic-bezier(0.22, 1, 0.36, 1), width 90ms cubic-bezier(0.22, 1, 0.36, 1), height 90ms cubic-bezier(0.22, 1, 0.36, 1), opacity 90ms ease;
      }
      .ct-highlight.active { opacity: 1; }

      /* Cursor: a zero-size anchor whose (0,0) IS the arrow tip. Position via transform only. */
      .ct-cursor {
        position: fixed;
        top: 0;
        left: 0;
        width: 0;
        height: 0;
        pointer-events: none;
        opacity: 0;
        transform: translate3d(${REST_X}px, calc(100vh - ${REST_FROM_BOTTOM}px), 0);
        transition: opacity 110ms ease;
        will-change: transform, opacity;
      }
      .ct-cursor.active { opacity: 1; }
      .ct-cursor-arrow {
        position: absolute;
        /* The path tip (4, 2.5) in a 24-unit viewBox at 34px lands exactly on (0,0) */
        left: -5.67px;
        top: -3.54px;
        width: 34px;
        height: 34px;
        overflow: visible;
        transform-origin: 5.67px 3.54px;
        scale: 1;
        transition: scale 130ms cubic-bezier(0.22, 1, 0.36, 1), filter 130ms ease;
        filter: drop-shadow(0 2px 7px rgba(0, 0, 0, 0.56));
      }
      .ct-cursor-arrow path {
        fill: var(--ct-color);
        fill-opacity: 1;
        stroke: #FFFFFF;
        stroke-opacity: 1;
        transition: fill-opacity 200ms ease;
      }
      .ct-cursor.clicking .ct-cursor-arrow {
        scale: 0.84;
        transition-duration: 110ms;
      }
      /* Resting in the bottom-left: shrink to 80% around the tip, 55% fill, crisp outline */
      .ct-cursor.resting .ct-cursor-arrow {
        scale: 0.8;
        filter: drop-shadow(0 1px 1.5px rgba(0, 0, 0, 0.32));
      }
      .ct-cursor.resting .ct-cursor-arrow path {
        fill-opacity: 0.55;
      }

      /* Click ring: 52px circle centred on the tip, grown 22% -> 100% by WAAPI */
      .ct-ring {
        position: absolute;
        left: -26px;
        top: -26px;
        width: 52px;
        height: 52px;
        border-radius: 50%;
        border: 2.5px solid var(--ct-color);
        box-shadow: 0 0 0 1px rgba(255, 255, 255, 0.6);
        opacity: 0;
        transform: scale(0.22);
        pointer-events: none;
      }

      /* Action speech tag — text painted from data-label, never a DOM text node */
      .ct-label {
        position: absolute;
        left: ${LABEL_DX}px;
        top: ${LABEL_DY}px;
        right: auto;
        bottom: auto;
        max-width: ${LABEL_MAX_W}px;
        padding: 4px 9px;
        border-radius: 3px 10px 10px 10px;
        background: var(--ct-pill-bg);
        color: #FFFFFF;
        font: 500 12px/1.35 system-ui, sans-serif;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
        box-shadow: 0 3px 10px rgba(0, 0, 0, 0.36);
        opacity: 0;
        transition: opacity 200ms ease;
        user-select: none;
        -webkit-user-select: none;
      }
      .ct-label::after { content: attr(data-label); }
      .ct-label.show { opacity: 1; }
      /* Near the right edge: flip left, squared corner top-right */
      .ct-label.flip-x {
        left: auto;
        right: 6px;
        top: 8px;
        border-radius: 10px 3px 10px 10px;
      }
      /* Near the bottom edge: flip up, squared corner bottom-left */
      .ct-label.flip-y {
        top: auto;
        bottom: 6px;
        left: 8px;
        border-radius: 10px 10px 10px 3px;
      }
      .ct-label.flip-x.flip-y {
        left: auto;
        right: 6px;
        top: auto;
        bottom: 6px;
        border-radius: 10px 10px 3px 10px;
      }

      /* Point & Ask Element Picker */
      .ct-picker-box {
        position: fixed;
        pointer-events: none;
        border: 2px dashed var(--ct-color);
        background: var(--ct-tint);
        border-radius: 5px;
        display: none;
      }
      .ct-picker-label {
        position: fixed;
        pointer-events: none;
        padding: 4px 10px;
        border-radius: 6px;
        background: #14161B;
        color: #F3F4F6;
        border: 1px solid rgba(255, 255, 255, 0.14);
        font-size: 11.5px;
        font-weight: 500;
        display: none;
        box-shadow: 0 6px 18px rgba(0, 0, 0, 0.42);
      }

      @media (prefers-reduced-motion: reduce) {
        .ct-border.active, .ct-mark-pane { animation: none !important; }
        .ct-cursor, .ct-highlight, .ct-notch { transition-duration: 60ms !important; }
        .ct-cursor-arrow, .ct-cursor-arrow path { transition: none !important; }
      }
    `;
    shadow.appendChild(style);

    rootEl = document.createElement("div");
    rootEl.className = "ct-root";
    shadow.appendChild(rootEl);

    borderEl = document.createElement("div");
    borderEl.className = "ct-border";
    rootEl.appendChild(borderEl);

    highlightEl = document.createElement("div");
    highlightEl.className = "ct-highlight";
    rootEl.appendChild(highlightEl);

    // Top-center notch ("Agent is working here" + Stop button)
    const svgNS = "http://www.w3.org/2000/svg";
    notchEl = document.createElement("div");
    notchEl.className = "ct-notch";

    // C-Thru Pane mark (C frame + see-through pane + cursor), white on the agent-colored pill.
    const markSvg = document.createElementNS(svgNS, "svg");
    markSvg.setAttribute("class", "ct-mark");
    markSvg.setAttribute("viewBox", "2.5 2.5 11 11");
    markSvg.setAttribute("fill", "none");
    markSvg.setAttribute("aria-hidden", "true");
    const mkEl = (tag, attrs) => {
      const el = document.createElementNS(svgNS, tag);
      for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
      return el;
    };
    markSvg.append(
      mkEl("path", {
        d: "M 9.2 4.4 H 5.4 C 4.3 4.4 3.5 5.2 3.5 6.3 V 9.7 C 3.5 10.8 4.3 11.6 5.4 11.6 H 9.2",
        stroke: "#FFFFFF", "stroke-width": "1.6", "stroke-linecap": "round", "stroke-linejoin": "round",
      }),
      mkEl("rect", {
        class: "ct-mark-pane", x: "6.5", y: "3.3", width: "6.3", height: "9.4", rx: "1.8",
        fill: "#FFFFFF", "fill-opacity": "0.2", stroke: "#FFFFFF", "stroke-opacity": "0.8", "stroke-width": "0.9",
      }),
      mkEl("path", { d: "M 8.6 6.7 L 8.6 11.6 L 10.1 10.2 L 12.1 10.2 Z", fill: "#FFFFFF" })
    );

    notchTextEl = document.createElement("span");
    notchTextEl.textContent = "Agent is working here";

    const stopBtn = document.createElement("button");
    stopBtn.className = "ct-stop-btn";
    stopBtn.type = "button";
    stopBtn.textContent = "Stop";
    stopBtn.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      e.stopPropagation();
      chrome.runtime.sendMessage({ type: "overlay:pause_clicked" }).catch(() => {});
      clearOverlay();
    });

    notchEl.append(markSvg, notchTextEl, stopBtn);
    rootEl.appendChild(notchEl);

    // Cursor: click ring + agent-colored arrow + action speech tag
    cursorEl = document.createElement("div");
    cursorEl.className = "ct-cursor";

    cursorRingEl = document.createElement("div");
    cursorRingEl.className = "ct-ring";

    cursorArrowEl = document.createElementNS(svgNS, "svg");
    cursorArrowEl.setAttribute("class", "ct-cursor-arrow");
    cursorArrowEl.setAttribute("viewBox", "0 0 24 24");
    const arrowPath = document.createElementNS(svgNS, "path");
    arrowPath.setAttribute("d", "M4 2.5 L4 19.5 L9.2 14.4 L14.5 14.4 Z");
    arrowPath.setAttribute("fill", "var(--ct-color)");
    arrowPath.setAttribute("stroke", "#FFFFFF");
    arrowPath.setAttribute("stroke-width", "2");
    arrowPath.setAttribute("stroke-linejoin", "round");
    cursorArrowEl.appendChild(arrowPath);

    // Deliberately EMPTY element: text lives only in data-label and is painted by CSS.
    cursorLabelEl = document.createElement("div");
    cursorLabelEl.className = "ct-label";
    cursorLabelEl.setAttribute("aria-hidden", "true");
    cursorLabelEl.setAttribute("data-label", "Working...");

    cursorEl.append(cursorRingEl, cursorArrowEl, cursorLabelEl);
    rootEl.appendChild(cursorEl);

    // Element picker
    pickerBoxEl = document.createElement("div");
    pickerBoxEl.className = "ct-picker-box";
    pickerLabelEl = document.createElement("div");
    pickerLabelEl.className = "ct-picker-label";
    rootEl.append(pickerBoxEl, pickerLabelEl);

    // Visually hidden screen-reader live region
    srLiveEl = document.createElement("div");
    srLiveEl.className = "ct-sr-only";
    srLiveEl.setAttribute("role", "status");
    srLiveEl.setAttribute("aria-live", "polite");
    srLiveEl.setAttribute("aria-atomic", "true");
    rootEl.appendChild(srLiveEl);

    document.documentElement.appendChild(host);
  }

  function announceStatus(message) {
    if (!srLiveEl) return;
    // Clear then set so repeated announcements still trigger screen readers
    srLiveEl.textContent = "";
    if (message) {
      srLiveEl.textContent = message;
    }
  }

  function applyAgentTheme(agent) {
    const color = agent?.color || "#F97316";
    const pillBg = agent?.btn_bg || agent?.btnBg || color;
    rootEl.style.setProperty("--ct-color", color);
    rootEl.style.setProperty("--ct-pill-bg", pillBg);
    rootEl.style.setProperty("--ct-glow", `${color}58`);
    rootEl.style.setProperty("--ct-tint", `${color}22`);
    notchTextEl.textContent = `${agent?.name || "Agent"} is working here`;
  }

  // --- Action speech tag ---

  function placeLabelFor(pos) {
    if (!cursorLabelEl || !pos) return;
    const w = Math.min(LABEL_MAX_W, cursorLabelEl.offsetWidth || LABEL_MAX_W);
    const h = cursorLabelEl.offsetHeight || 24;
    cursorLabelEl.classList.toggle("flip-x", pos.x + LABEL_DX + w + 8 > window.innerWidth);
    cursorLabelEl.classList.toggle("flip-y", pos.y + LABEL_DY + h + 8 > window.innerHeight);
  }

  function showActionLabel(text) {
    if (!cursorLabelEl) return;
    cursorLabelEl.setAttribute("data-label", text);
    cursorLabelEl.classList.add("show");
    if (labelFadeTimer) clearTimeout(labelFadeTimer);
    labelFadeTimer = setTimeout(() => {
      labelFadeTimer = null;
      if (cursorLabelEl) cursorLabelEl.classList.remove("show");
    }, LABEL_HOLD_MS);
  }

  function hideActionLabel() {
    if (labelFadeTimer) {
      clearTimeout(labelFadeTimer);
      labelFadeTimer = null;
    }
    if (cursorLabelEl) cursorLabelEl.classList.remove("show");
  }

  // --- Cursor motion ---

  function readAnimatedCursorPos() {
    if (cursorEl && cursorMoveAnim && typeof DOMMatrixReadOnly === "function") {
      try {
        const tf = window.getComputedStyle(cursorEl).transform;
        if (tf && tf !== "none") {
          const m = new DOMMatrixReadOnly(tf);
          if (Number.isFinite(m.m41) && Number.isFinite(m.m42)) {
            return { x: m.m41, y: m.m42 };
          }
        }
      } catch {
        // fall through to stored coordinates
      }
    }
    return at ? { x: at.x, y: at.y } : null;
  }

  function readAnimatedTiltDeg() {
    if (cursorArrowEl && arrowTiltAnim && typeof DOMMatrixReadOnly === "function") {
      try {
        const tf = window.getComputedStyle(cursorArrowEl).transform;
        if (tf && tf !== "none") {
          const m = new DOMMatrixReadOnly(tf);
          const deg = (Math.atan2(m.b, m.a) * 180) / Math.PI;
          if (Number.isFinite(deg)) return clamp(deg, -TILT_MAX_DEG, TILT_MAX_DEG);
        }
      } catch {
        // assume upright
      }
    }
    return 0;
  }

  function cancelCursorAnims() {
    if (cursorMoveAnim) {
      try {
        cursorMoveAnim.cancel();
      } catch {}
      cursorMoveAnim = null;
    }
    if (arrowTiltAnim) {
      try {
        arrowTiltAnim.cancel();
      } catch {}
      arrowTiltAnim = null;
    }
    travelling = false;
  }

  function cancelRing() {
    ringDue = false;
    if (ringAnim) {
      try {
        ringAnim.cancel();
      } catch {}
      ringAnim = null;
    }
    if (clickAnimTimer) {
      clearTimeout(clickAnimTimer);
      clickAnimTimer = null;
    }
    if (cursorEl) cursorEl.classList.remove("clicking");
  }

  function playRingIfDue() {
    if (!ringDue) return;
    ringDue = false;
    if (shotHidden || !cursorEl || !cursorEl.classList.contains("active")) return;
    if (ringAnim) {
      try {
        ringAnim.cancel();
      } catch {}
      ringAnim = null;
    }
    if (typeof cursorRingEl.animate === "function") {
      const frames = prefersReducedMotion()
        ? [
            { transform: "scale(1)", opacity: 0.85 },
            { transform: "scale(1)", opacity: 0 },
          ]
        : [
            { transform: "scale(0.22)", opacity: 0.95 },
            { transform: "scale(1)", opacity: 0 },
          ];
      ringAnim = cursorRingEl.animate(frames, {
        duration: RING_MS,
        easing: "cubic-bezier(0.16, 1, 0.3, 1)",
        fill: "none",
      });
      const ref = ringAnim;
      ref.onfinish = () => {
        if (ringAnim === ref) ringAnim = null;
      };
      ref.oncancel = () => {
        if (ringAnim === ref) ringAnim = null;
      };
    }
    if (!prefersReducedMotion()) {
      if (clickAnimTimer) clearTimeout(clickAnimTimer);
      cursorEl.classList.add("clicking");
      clickAnimTimer = setTimeout(() => {
        clickAnimTimer = null;
        if (cursorEl) cursorEl.classList.remove("clicking");
      }, 170);
    }
  }

  function arrived() {
    travelling = false;
    playRingIfDue();
  }

  function clampToViewport(x, y) {
    const m = EDGE_MARGIN_PX;
    return {
      x: clamp(Number(x) || 0, m, Math.max(m, window.innerWidth - m)),
      y: clamp(Number(y) || 0, m, Math.max(m, window.innerHeight - m)),
    };
  }

  function setCursorTransform(pos) {
    cursorEl.style.transform = `translate3d(${pos.x}px, ${pos.y}px, 0)`;
  }

  function restPos() {
    return { x: REST_X, y: Math.max(EDGE_MARGIN_PX, window.innerHeight - REST_FROM_BOTTOM) };
  }

  // Park in the bottom-left resting spot without animating.
  function parkAtRest() {
    cancelCursorAnims();
    at = restPos();
    placedAtRest = true;
    cursorEl.classList.add("resting");
    setCursorTransform(at);
    placeLabelFor(at);
    cursorEl.classList.add("active");
  }

  // Place directly on a target without animating (first appearance / reduced motion / snap).
  function placeCursor(target) {
    cancelCursorAnims();
    at = target;
    placedAtRest = false;
    cursorEl.classList.remove("resting");
    setCursorTransform(at);
    placeLabelFor(at);
    cursorEl.classList.add("active");
    arrived();
  }

  // Minimum-jerk profile: the classic bell-shaped velocity of a human reach.
  const minJerk = (t) => t * t * t * (10 + t * (-15 + 6 * t));

  function glideCursor(x, y) {
    const target = clampToViewport(x, y);
    const visible = cursorEl.classList.contains("active");
    const start = visible ? readAnimatedCursorPos() : null;

    // First appearance: place without animating.
    if (!start) {
      placeCursor(target);
      return 0;
    }

    const startTilt = readAnimatedTiltDeg();
    cancelCursorAnims();

    const dx = target.x - start.x;
    const dy = target.y - start.y;
    const d = Math.hypot(dx, dy);

    at = target;
    placedAtRest = false;
    cursorEl.classList.remove("resting");
    setCursorTransform(target); // final resting value underneath the animation
    placeLabelFor(target);
    cursorEl.classList.add("active");

    if (d < SNAP_DIST_PX || prefersReducedMotion() || document.hidden || typeof cursorEl.animate !== "function") {
      arrived();
      return 0;
    }

    // Fitts's law: MT = a + b * log2(D / W + 1)
    const duration = Math.round(
      clamp(FITTS_A_MS + FITTS_B_MS * Math.log2(d / FITTS_TARGET_W + 1), MOVE_MIN_MS, MOVE_MAX_MS)
    );

    const ux = dx / d;
    const uy = dy / d;

    // Wrist-sweep bow: the hand pivots below the pointer, so horizontal sweeps arc upward and
    // vertical sweeps bulge outward to the right. Pick the perpendicular that matches that.
    let px = -uy;
    let py = ux;
    if (-py + 0.35 * px < 0) {
      px = -px;
      py = -py;
    }
    const bow = Math.min(BOW_MAX_PX, d * BOW_RATIO) * (0.55 + 0.45 * Math.abs(ux));

    // Overshoot past the target along the travel direction, then correct back.
    const os = Math.min(OVERSHOOT_MAX_PX, d * OVERSHOOT_RATIO);
    const ox = ux * os;
    const oy = uy * os;

    const pts = [];
    for (let i = 0; i < KEYFRAMES; i += 1) {
      const t = i / (KEYFRAMES - 1);
      const s = minJerk(Math.min(1, t / MAIN_END)); // main move: 0 -> 80%
      const c = minJerk(clamp((t - CORR_START) / (1 - CORR_START), 0, 1)); // correction: 66% -> 100%
      const lateral = Math.sin(Math.PI * s) * bow;
      pts.push({
        x: start.x + (dx + ox) * s + px * lateral - ox * c,
        y: start.y + (dy + oy) * s + py * lateral - oy * c,
        t,
      });
    }
    pts[pts.length - 1].x = target.x;
    pts[pts.length - 1].y = target.y;

    const posKeyframes = pts.map((p) => ({
      transform: `translate3d(${p.x.toFixed(2)}px, ${p.y.toFixed(2)}px, 0)`,
      offset: p.t,
    }));

    // Tilt from sideways (horizontal) velocity, softened with tanh, capped at 9deg.
    const tiltKeyframes = pts.map((p, i) => {
      let deg = 0;
      if (i === 0) {
        deg = startTilt;
      } else if (i < pts.length - 1) {
        const prev = pts[i - 1];
        const next = pts[i + 1];
        const vx = (next.x - prev.x) / Math.max(1e-3, (next.t - prev.t) * duration); // px/ms
        deg = TILT_MAX_DEG * Math.tanh(vx / TILT_VEL_SCALE);
      }
      return { transform: `rotate(${deg.toFixed(2)}deg)`, offset: p.t };
    });

    travelling = true;
    cursorMoveAnim = cursorEl.animate(posKeyframes, { duration, easing: "linear", fill: "none" });
    const moveRef = cursorMoveAnim;
    moveRef.onfinish = () => {
      if (cursorMoveAnim !== moveRef) return;
      cursorMoveAnim = null;
      arrived();
    };
    moveRef.oncancel = () => {
      if (cursorMoveAnim === moveRef) cursorMoveAnim = null;
    };

    if (typeof cursorArrowEl.animate === "function") {
      arrowTiltAnim = cursorArrowEl.animate(tiltKeyframes, { duration, easing: "linear", fill: "none" });
      const tiltRef = arrowTiltAnim;
      tiltRef.onfinish = () => {
        if (arrowTiltAnim === tiltRef) arrowTiltAnim = null;
      };
      tiltRef.oncancel = () => {
        if (arrowTiltAnim === tiltRef) arrowTiltAnim = null;
      };
    }
    return duration;
  }

  window.addEventListener(
    "resize",
    () => {
      if (!cursorEl || !at) return;
      if (placedAtRest) {
        at = restPos();
        setCursorTransform(at);
      } else if (!travelling) {
        at = clampToViewport(at.x, at.y);
        setCursorTransform(at);
      }
      placeLabelFor(at);
    },
    { passive: true }
  );

  function clearOverlay() {
    if (!host) return;
    if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
    if (shotRestoreTimer) {
      clearTimeout(shotRestoreTimer);
      shotRestoreTimer = null;
    }
    cancelCursorAnims();
    cancelRing();
    hideActionLabel();
    shotHidden = false;
    rootEl.classList.remove("shot-hidden");
    borderEl.classList.remove("active");
    notchEl.classList.remove("active");
    cursorEl.classList.remove("active", "resting");
    highlightEl.classList.remove("active");
    at = null;
    placedAtRest = false;
    if (isOverlayActive) {
      isOverlayActive = false;
      announceStatus(`${activeAgentName} finished`);
    }
  }

  // --- Point & Ask Element Picker ---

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

  // A selector that should still find the element after a reload; "" when there is none (shadow DOM).
  function cssPath(el) {
    const unique = (css) => {
      try {
        return document.querySelectorAll(css).length === 1;
      } catch {
        return false;
      }
    };
    const parts = [];
    for (let node = el; node && node.nodeType === 1; node = node.parentElement) {
      const attr = ["id", "data-testid"].find((name) => node.getAttribute(name));
      if (attr) {
        const css = `[${attr}="${CSS.escape(node.getAttribute(attr))}"]`;
        if (unique(css)) return [css, ...parts].join(" > ");
      }
      const twins = [...(node.parentElement?.children || [])].filter((c) => c.tagName === node.tagName);
      const tag = CSS.escape(node.tagName.toLowerCase());
      parts.unshift(twins.length > 1 ? `${tag}:nth-of-type(${twins.indexOf(node) + 1})` : tag);
    }
    const css = parts.join(" > ");
    return unique(css) ? css : "";
  }

  function onPickerClick(e) {
    if (!pickerActive || !e.isTrusted) return;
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
          selector: sensitive ? "" : cssPath(el),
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
    if (!pickerActive || !e.isTrusted) return;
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

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || typeof msg.type !== "string" || !msg.type.startsWith("overlay:")) return;

    if (msg.type === "overlay:clear") {
      stopPicker();
      clearOverlay();
      sendResponse({ ok: true });
      return;
    }

    if (msg.type === "overlay:hide_for_shot") {
      shotHidden = true;
      cancelRing();
      if (rootEl) rootEl.classList.add("shot-hidden");
      if (host) {
        host.style.display = "none";
        void host.offsetHeight;
      }
      if (shotRestoreTimer) clearTimeout(shotRestoreTimer);
      shotRestoreTimer = setTimeout(() => {
        shotRestoreTimer = null;
        shotHidden = false;
        if (rootEl) rootEl.classList.remove("shot-hidden");
        if (host) host.style.display = "";
      }, SHOT_RESTORE_FAILSAFE_MS);
      if (!document.hidden) {
        let responded = false;
        const done = () => {
          if (responded) return;
          responded = true;
          try { sendResponse({ ok: true }); } catch {}
        };
        const fallback = setTimeout(done, 60);
        requestAnimationFrame(() => requestAnimationFrame(() => {
          clearTimeout(fallback);
          done();
        }));
        return true;
      }
      sendResponse({ ok: true });
      return;
    }

    if (msg.type === "overlay:restore_after_shot") {
      if (shotRestoreTimer) {
        clearTimeout(shotRestoreTimer);
        shotRestoreTimer = null;
      }
      shotHidden = false;
      if (rootEl) rootEl.classList.remove("shot-hidden");
      if (host) host.style.display = "";
      sendResponse({ ok: true });
      return;
    }

    if (msg.type === "overlay:start_picker") {
      startPicker(msg.agent);
      sendResponse({ ok: true });
      return;
    }

    ensureOverlay();
    if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
    applyAgentTheme(msg.agent);

    if (msg.type === "overlay:busy" || msg.type === "overlay:action") {
      if (!isOverlayActive) {
        isOverlayActive = true;
        activeAgentName = msg.agent?.name || "Agent";
        announceStatus(`${activeAgentName} started working here`);
      } else if (msg.agent?.name) {
        activeAgentName = msg.agent.name;
      }
      borderEl.classList.add("active");
      notchEl.classList.add("active");

      // Set the label first so placement measures the new text width.
      showActionLabel(formatActionPill(msg.action));

      let moveDuration = 0;
      if (typeof msg.x === "number" && typeof msg.y === "number") {
        ringDue = Boolean(msg.ripple);
        moveDuration = glideCursor(msg.x, msg.y) || 0;
      } else if (!at || !cursorEl.classList.contains("active")) {
        // First appearance with no target (e.g. "Checking tabs"): park bottom-left, no animation.
        parkAtRest();
      } else {
        cursorEl.classList.add("active");
        placeLabelFor(at);
      }

      if (msg.rect) {
        highlightEl.style.left = `${msg.rect.x - 2}px`;
        highlightEl.style.top = `${msg.rect.y - 2}px`;
        highlightEl.style.width = `${msg.rect.width + 4}px`;
        highlightEl.style.height = `${msg.rect.height + 4}px`;
        highlightEl.classList.add("active");
      } else {
        highlightEl.classList.remove("active");
      }

      if (msg.waitForArrive && !document.hidden && !shotHidden) {
        const waitMs = Math.min(moveDuration, MOVE_MAX_MS) + (msg.ripple ? 50 : 0);
        if (waitMs > 0) {
          setTimeout(() => {
            try {
              sendResponse({ ok: true, duration: moveDuration });
            } catch {}
          }, waitMs);
          return true;
        }
      }
      sendResponse({ ok: true, duration: moveDuration });
      return;
    } else if (msg.type === "overlay:idle") {
      idleTimer = setTimeout(() => {
        clearOverlay();
      }, IDLE_HOLD_MS);
      sendResponse({ ok: true });
    }
  });
})();
