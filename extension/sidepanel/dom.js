// Icons, copy buttons and Markdown for the side panel, built with createElement only (no HTML strings).

import { parseMarkdownBlocks } from "../shared/markdown.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const copyBtnTimers = new WeakMap();

// --- Safe SVG Icon Factory (strict DOM creation, zero Unicode/emoji icons) ---

export function createSvgIcon(name, size = 14) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.75");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");

  const add = (tag, attrs) => {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      el.setAttribute(k, String(v));
    }
    svg.appendChild(el);
  };

  switch (name) {
    case "x":
      add("line", { x1: 18, y1: 6, x2: 6, y2: 18 });
      add("line", { x1: 6, y1: 6, x2: 18, y2: 18 });
      break;
    case "check":
      add("polyline", { points: "20 6 9 17 4 12" });
      break;
    case "plus":
      add("line", { x1: 12, y1: 5, x2: 12, y2: 19 });
      add("line", { x1: 5, y1: 12, x2: 19, y2: 12 });
      break;
    case "globe":
      add("circle", { cx: 12, cy: 12, r: 9 });
      add("line", { x1: 3, y1: 12, x2: 21, y2: 12 });
      add("path", { d: "M12 3a14 14 0 0 1 3.5 9A14 14 0 0 1 12 21a14 14 0 0 1-3.5-9A14 14 0 0 1 12 3z" });
      break;
    case "chevron-left":
      add("polyline", { points: "15 18 9 12 15 6" });
      break;
    case "chevron-right":
      add("polyline", { points: "9 18 15 12 9 6" });
      break;
    case "arrow-right":
      add("line", { x1: 5, y1: 12, x2: 19, y2: 12 });
      add("polyline", { points: "13 6 19 12 13 18" });
      break;
    case "spinner":
      add("path", { d: "M21 12a9 9 0 1 1-6.219-8.56" });
      break;
    case "crosshair":
      add("circle", { cx: 12, cy: 12, r: 7 });
      add("line", { x1: 12, y1: 2, x2: 12, y2: 5 });
      add("line", { x1: 12, y1: 19, x2: 12, y2: 22 });
      add("line", { x1: 2, y1: 12, x2: 5, y2: 12 });
      add("line", { x1: 19, y1: 12, x2: 22, y2: 12 });
      break;
    case "copy":
      add("rect", { x: 9, y: 9, width: 13, height: 13, rx: 2, ry: 2 });
      add("path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" });
      break;
    case "retry":
      add("path", { d: "M3 12a9 9 0 1 0 3-6.7L3 8" });
      add("path", { d: "M3 3v5h5" });
      break;
    case "message-square":
      add("path", { d: "M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" });
      break;
    default:
      add("circle", { cx: 12, cy: 12, r: 8 });
      break;
  }
  return svg;
}

// --- Safe Clipboard & Editorial Markdown Renderer (strict DOM creation) ---

async function copyTextToClipboard(text) {
  if (!text) return false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to legacy textarea copy
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    ta.style.pointerEvents = "none";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return Boolean(ok);
  } catch {
    return false;
  }
}

export function setCopyButtonContent(btn, iconName, labelText) {
  btn.replaceChildren();
  btn.appendChild(createSvgIcon(iconName, 12));
  if (labelText) {
    const lbl = document.createElement("span");
    lbl.textContent = labelText;
    btn.appendChild(lbl);
  }
}

export async function handleCopyClick(btn, text, idleLabel) {
  const ok = await copyTextToClipboard(text);
  if (!ok) return;
  btn.classList.add("copied");
  setCopyButtonContent(btn, "check", "Copied");
  const prev = copyBtnTimers.get(btn);
  if (prev) clearTimeout(prev);
  copyBtnTimers.set(
    btn,
    setTimeout(() => {
      copyBtnTimers.delete(btn);
      btn.classList.remove("copied");
      setCopyButtonContent(btn, "copy", idleLabel);
    }, 1500)
  );
}

function renderInlineMarkdown(parent, text) {
  if (!text) return;
  const tokenRe = /(`[^`\n]+`|\*\*[^*\n]+?\*\*|\*[^*\n]+?\*)/g;
  let lastIndex = 0;
  let match;
  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      parent.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
    }
    const token = match[0];
    if (token.startsWith("`") && token.endsWith("`") && token.length >= 2) {
      const code = document.createElement("code");
      code.className = "md-inline-code";
      code.textContent = token.slice(1, -1);
      parent.appendChild(code);
    } else if (token.startsWith("**") && token.endsWith("**") && token.length > 4) {
      const strong = document.createElement("strong");
      strong.textContent = token.slice(2, -2);
      parent.appendChild(strong);
    } else if (
      token.startsWith("*") &&
      token.endsWith("*") &&
      token.length > 2 &&
      !token.startsWith("* ") &&
      !token.endsWith(" *")
    ) {
      const em = document.createElement("em");
      em.textContent = token.slice(1, -1);
      parent.appendChild(em);
    } else {
      parent.appendChild(document.createTextNode(token));
    }
    lastIndex = tokenRe.lastIndex;
  }
  if (lastIndex < text.length) {
    parent.appendChild(document.createTextNode(text.slice(lastIndex)));
  }
}

function buildCodeBlockElement(lang, codeText) {
  const wrap = document.createElement("div");
  wrap.className = "md-code-block";

  const header = document.createElement("div");
  header.className = "md-code-header";

  const langEl = document.createElement("span");
  langEl.className = "md-code-lang";
  langEl.textContent = (lang || "").trim() || "code";

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "md-code-copy";
  copyBtn.setAttribute("aria-label", "Copy code");
  setCopyButtonContent(copyBtn, "copy", "Copy");
  copyBtn.addEventListener("click", () => {
    handleCopyClick(copyBtn, codeText, "Copy");
  });

  header.append(langEl, copyBtn);

  const pre = document.createElement("pre");
  pre.className = "md-code-pre";
  const code = document.createElement("code");
  code.textContent = codeText;
  pre.appendChild(code);

  wrap.append(header, pre);
  return wrap;
}

export function renderMarkdownInto(containerEl, rawText) {
  const blocks = parseMarkdownBlocks(rawText);
  if (blocks.length === 0) {
    containerEl.replaceChildren();
    return;
  }

  const frag = document.createDocumentFragment();
  for (const block of blocks) {
    if (block.type === "code") {
      frag.appendChild(buildCodeBlockElement(block.lang, block.text));
    } else if (block.type === "heading") {
      const tag = block.level === 1 ? "h3" : block.level === 2 ? "h4" : "h5";
      const hEl = document.createElement(tag);
      hEl.className = `md-h${block.level}`;
      renderInlineMarkdown(hEl, block.text);
      frag.appendChild(hEl);
    } else if (block.type === "ul" || block.type === "ol") {
      const listEl = document.createElement(block.type);
      listEl.className = "md-list";
      for (const item of block.items) {
        const li = document.createElement("li");
        renderInlineMarkdown(li, item);
        listEl.appendChild(li);
      }
      frag.appendChild(listEl);
    } else if (block.type === "p" && block.lines.length > 0) {
      const p = document.createElement("p");
      p.className = "md-p";
      block.lines.forEach((pLine, idx) => {
        if (idx > 0) p.appendChild(document.createElement("br"));
        renderInlineMarkdown(p, pLine);
      });
      frag.appendChild(p);
    }
  }

  containerEl.replaceChildren(frag);
}
