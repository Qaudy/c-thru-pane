// "Show an agent once": notes what the user does on this page, as steps to read, not a replayable script.
// Injected only into the tab being recorded, and only while recording. The service worker checks every step.
(() => {
  if (globalThis.__cthruStopRecording) return;
  const stop = new AbortController();
  const FIELD = "input, textarea, select, [contenteditable]:not([contenteditable='false'])";
  const NOT_TYPED = new Set(["button", "submit", "reset", "image", "checkbox", "radio", "file", "hidden", "color"]);
  const CLICKABLE = "a[href], button, summary, input, [role=button], [role=link], [role=tab], [role=menuitem], "
    + "[role=menuitemcheckbox], [role=menuitemradio], [role=option], [role=checkbox], [role=radio], [role=switch], "
    + "[role=treeitem], [onclick]";
  const typed = new Set(); // fields changed since their last step
  const secretFields = new WeakSet(); // a password stays secret after "show password" turns it into plain text
  let enterAt = 0;

  // The real target, also inside open shadow roots.
  const target = (event) => event.composedPath().find((node) => node instanceof Element);
  const clean = (text) => String(text || "").replace(/\s+/g, " ").trim().slice(0, 120);

  function labelOf(el) {
    const root = el.getRootNode();
    const byId = (el.getAttribute("aria-labelledby") || "").split(/\s+/).filter(Boolean)
      .map((id) => root.getElementById?.(id)?.textContent).join(" ");
    const labels = [...(el.labels || [])].map((label) => {
      const copy = label.cloneNode(true);
      copy.querySelectorAll("input, select, textarea").forEach((field) => field.remove());
      return copy.textContent;
    }).join(" ");
    const isField = el.matches(FIELD);
    const isButton = el.matches("input[type=submit], input[type=button], input[type=reset]");
    const own = isButton ? el.value : isField ? "" : el.innerText;
    return clean(el.getAttribute("aria-label")) || clean(byId) || clean(labels) || clean(own)
      || clean(el.getAttribute("placeholder")) || clean(el.getAttribute("title"))
      || clean(el.getAttribute("alt") || el.querySelector?.("img[alt]")?.alt || el.querySelector?.("svg title")?.textContent)
      || (isField ? clean(el.getAttribute("name")) : "");
  }

  // Wider than IS_SENSITIVE_FN in page_scripts.js: nothing doubtful is recorded.
  function secretKind(el) {
    const type = (el.getAttribute("type") || "").toLowerCase();
    const auto = (el.getAttribute("autocomplete") || "").toLowerCase();
    const words = `${labelOf(el)} ${["name", "id", "placeholder", "aria-label"].map((a) => el.getAttribute(a) || "").join(" ")}`.toLowerCase();
    if (type === "password" || /password/.test(auto) || /pass(word|code|phrase)|\bpwd\b|wachtwoord|wagwoord/.test(words)) secretFields.add(el);
    if (/^cc-|\scc-/.test(auto) || /card.?(number|no\b|holder|expiry)|credit.?card|debit.?card|\bcvv|\bcvc|\bcsc\b|security.?code|expiry|expiration/.test(words)) return "card details";
    if (/one-time-code/.test(auto) || /one.?time|\botp|\b2fa|\bmfa|\btotp|verif\w*.?code|auth\w*.?code|sms.?code|\bpin\b|passcode/.test(words)
      || (el.maxLength === 1 && el.tagName === "INPUT")) return "one-time code";
    if (secretFields.has(el)) return "password";
    if (/\bssn\b|social.?security|secret|api.?key|\btoken\b|private.?key|recovery|seed.?phrase/.test(words)) return "secret";
    return "";
  }

  // A card number typed into a field that doesn't say so.
  function looksLikeCard(text) {
    return (text.match(/(?:\d[ -]?){13,19}/g) || []).some((run) => {
      const digits = run.replace(/\D/g, "");
      const sum = [...digits].reverse().reduce((total, d, i) => {
        const n = i % 2 ? d * 2 : Number(d);
        return total + (n > 9 ? n - 9 : n);
      }, 0);
      return sum % 10 === 0;
    });
  }

  function send(step) {
    try {
      chrome.runtime.sendMessage({ type: "overlay:recorded_step", step }).catch(() => {});
    } catch {
      stop.abort(); // the extension was reloaded
    }
  }

  function flush() {
    for (const el of typed) {
      const secret = secretKind(el);
      const value = secret ? "" : el.isContentEditable ? el.innerText : String(el.value ?? "");
      if (secret) send({ do: "secret", value: secret });
      else if (looksLikeCard(value)) send({ do: "secret", value: "card details" });
      else if (value.trim()) send({ do: "type", label: labelOf(el), value });
    }
    typed.clear();
  }

  // Only what the user really did: scripts on the page can't add steps.
  const on = (name, handler) => window.addEventListener(name, (event) => {
    if (event.isTrusted) handler(event, target(event));
  }, { capture: true, passive: true, signal: stop.signal });

  on("focusin", (event, el) => { if (el?.matches(FIELD)) secretKind(el); });
  on("focusout", flush);
  on("pagehide", flush);

  on("input", (event, el) => {
    const field = el?.closest("[contenteditable]:not([contenteditable='false'])") || el;
    if (!field || field.matches("select") || (field.matches("input") && NOT_TYPED.has(field.type))) return;
    secretKind(field);
    typed.add(field);
  });

  on("change", (event, el) => {
    if (!el) return;
    if (el.matches("select")) {
      const secret = secretKind(el);
      const chosen = [...el.selectedOptions].map((option) => clean(option.textContent)).join(", ");
      send(secret ? { do: "secret", value: secret } : { do: "choose", label: labelOf(el), value: chosen });
    } else if (el.matches("input[type=checkbox], input[type=radio]")) {
      send({ do: el.checked ? "check" : "uncheck", label: labelOf(el) });
    } else if (el.matches("input[type=file]")) {
      send({ do: "upload", label: labelOf(el) });
    } else {
      flush();
    }
  });

  on("keydown", (event, el) => {
    if (event.key !== "Enter" || event.isComposing || event.shiftKey || !el) return;
    if (!el.matches("input, [contenteditable]:not([contenteditable='false'])") || (el.matches("input") && NOT_TYPED.has(el.type))) return;
    const label = labelOf(el);
    const secret = secretKind(el);
    flush();
    send({ do: "press", label: secret ? `the ${secret} field` : label });
    enterAt = event.timeStamp;
  });

  on("click", (event, el) => {
    flush();
    if (!el || event.button !== 0) return;
    if (event.detail === 0 && event.timeStamp - enterAt < 100) return; // Enter pressed the form's button for them
    let hit = el.closest(CLICKABLE);
    if (hit?.matches("input") && !["button", "submit", "reset", "image"].includes(hit.type)) return; // its own step follows
    if (!hit) {
      const field = el.closest(`${FIELD}, label`);
      if (field || getComputedStyle(el).cursor !== "pointer") return;
      hit = el;
    }
    const label = labelOf(hit);
    if (label) send({ do: "click", label });
    else send({ do: "click", label: "a button without a name" });
  });

  globalThis.__cthruStopRecording = () => {
    flush();
    stop.abort();
    delete globalThis.__cthruStopRecording;
  };
  stop.signal.addEventListener("abort", () => { delete globalThis.__cthruStopRecording; });
})();
