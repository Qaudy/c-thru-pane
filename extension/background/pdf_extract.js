// In-extension PDF text extractor for user-attached local (file://) and web (https://) PDFs.
// Statically imports the PDF.js worker module and attaches it to globalThis.pdfjsWorker so
// PDF.js runs cleanly inside Chrome MV3 Service Workers (no Worker constructor, no dynamic import()).

if (typeof Promise.withResolvers !== "function") {
  Promise.withResolvers = function withResolvers() {
    let resolve;
    let reject;
    const promise = new Promise((res, rej) => {
      resolve = res;
      reject = rej;
    });
    return { promise, resolve, reject };
  };
}

import * as pdfjsWorker from "../vendor/pdfjs/pdf.worker.min.mjs";
import * as pdfjsLib from "../vendor/pdfjs/pdf.min.mjs";

if (!globalThis.pdfjsWorker) {
  globalThis.pdfjsWorker = pdfjsWorker;
}

const MAX_PDF_BYTES = 25 * 1024 * 1024; // 25 MiB hard cap
const MAX_TEXT_CHARS = 50_000;
const FETCH_TIMEOUT_MS = 15_000;

/**
 * Group PDF.js textContent items into readable lines using Y-coordinate proximity so tables
 * and pricing columns keep their row structure instead of collapsing into one run-on line.
 */
function formatPageTextItems(items) {
  if (!Array.isArray(items) || items.length === 0) return "";
  const lines = [];
  let currentLine = [];
  let lastY = null;

  const flush = () => {
    if (currentLine.length === 0) return;
    const joined = currentLine.join(" ").replace(/[ \t]{2,}/g, " ").trim();
    if (joined) lines.push(joined);
    currentLine = [];
  };

  for (const item of items) {
    if (!item || typeof item.str !== "string") continue;
    const str = item.str;
    const y = Array.isArray(item.transform) && Number.isFinite(item.transform[5])
      ? item.transform[5]
      : null;

    if (y !== null && lastY !== null && Math.abs(y - lastY) > 3) {
      flush();
    }
    if (str.trim()) {
      currentLine.push(str.trim());
    }
    if (item.hasEOL) {
      flush();
      lastY = null;
    } else if (y !== null) {
      lastY = y;
    }
  }
  flush();
  return lines.join("\n");
}

/**
 * Extract structured page-by-page text from raw PDF bytes (Uint8Array / ArrayBuffer).
 */
export async function extractPdfTextFromBytes(rawBytes, { maxChars = MAX_TEXT_CHARS } = {}) {
  const data = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  if (data.byteLength < 5) {
    throw new Error("PDF data is empty or too short.");
  }
  // Verify %PDF- magic header within the first 1024 bytes (per PDF spec)
  const headSlice = data.subarray(0, Math.min(data.byteLength, 1024));
  let hasHeader = false;
  for (let i = 0; i <= headSlice.length - 5; i++) {
    if (
      headSlice[i] === 0x25 && // %
      headSlice[i + 1] === 0x50 && // P
      headSlice[i + 2] === 0x44 && // D
      headSlice[i + 3] === 0x46 && // F
      headSlice[i + 4] === 0x2d // -
    ) {
      hasHeader = true;
      break;
    }
  }
  if (!hasHeader) {
    throw new Error("Target resource does not appear to be a valid PDF.");
  }

  const loadingTask = pdfjsLib.getDocument({
    data,
    useSystemFonts: false,
    isEvalSupported: false,
    useWorkerFetch: false,
    disableFontFace: true,
    verbosity: 0,
  });

  const doc = await loadingTask.promise;
  try {
    const numPages = doc.numPages || 0;
    const sections = [];
    let totalChars = 0;
    let truncated = false;

    for (let pageNum = 1; pageNum <= numPages; pageNum++) {
      const page = await doc.getPage(pageNum);
      try {
        const content = await page.getTextContent();
        const pageText = formatPageTextItems(content?.items || []);
        const header = `--- Page ${pageNum} of ${numPages} ---`;
        const block = pageText ? `${header}\n${pageText}` : `${header}\n[No selectable text on this page]`;

        if (totalChars + block.length + 2 > maxChars) {
          const remaining = Math.max(0, maxChars - totalChars - 2);
          if (remaining > 40) {
            sections.push(block.slice(0, remaining) + "\n...[truncated]");
          }
          truncated = true;
          break;
        }
        sections.push(block);
        totalChars += block.length + 2;
      } finally {
        page.cleanup();
      }
    }

    const combined = sections.join("\n\n").trim();
    const hasSelectableText = sections.some((s) => !s.endsWith("[No selectable text on this page]"));
    return {
      text: hasSelectableText
        ? combined
        : `[PDF has ${numPages} page(s) but contains no selectable text — it appears to be a scanned/image-only PDF.]`,
      page_count: numPages,
      truncated,
      has_selectable_text: hasSelectableText,
    };
  } finally {
    await doc.destroy().catch(() => {});
  }
}

function _stripFragment(rawUrl) {
  const s = String(rawUrl || "");
  const hashIdx = s.indexOf("#");
  return hashIdx >= 0 ? s.slice(0, hashIdx) : s;
}

async function _readResponseBytesBounded(resp, maxBytes, controller) {
  if (!resp.body || typeof resp.body.getReader !== "function") {
    controller.abort();
    throw new Error("PDF response stream is unreadable; refusing unbounded download.");
  }
  const reader = resp.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        controller.abort();
        await reader.cancel().catch(() => {});
        throw new Error(`PDF exceeds ${Math.round(maxBytes / (1024 * 1024))} MiB limit.`);
      }
      chunks.push(value instanceof Uint8Array ? value : new Uint8Array(value));
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

/**
 * Fetch an already-attached PDF tab URL from the extension context (preserving browser session
 * cookies for https:// and Chrome file access for file://) and extract its text.
 * Rejects redirects and enforces the byte cap incrementally while streaming.
 */
export async function extractPdfTextFromUrl(
  url,
  { maxChars = MAX_TEXT_CHARS, maxBytes = MAX_PDF_BYTES, signal = null } = {}
) {
  if (typeof url !== "string" || !url.trim()) {
    throw new Error("Missing PDF URL.");
  }
  const controller = new AbortController();
  const onExternalAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) {
      controller.abort();
    } else if (typeof signal.addEventListener === "function") {
      signal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const resp = await fetch(url, {
      credentials: "include",
      redirect: "error",
      signal: controller.signal,
    });
    if (resp.redirected) {
      throw new Error("PDF fetch aborted: redirects are not allowed.");
    }
    if (resp.url && _stripFragment(resp.url) !== _stripFragment(url)) {
      throw new Error("PDF fetch aborted: response URL does not match attached tab URL.");
    }
    if (!resp.ok && !url.startsWith("file:")) {
      throw new Error(`HTTP ${resp.status} while fetching PDF.`);
    }
    const contentLen = Number(resp.headers?.get?.("content-length") || 0);
    if (Number.isFinite(contentLen) && contentLen > maxBytes) {
      throw new Error(`PDF exceeds ${Math.round(maxBytes / (1024 * 1024))} MiB limit.`);
    }
    const bytes = await _readResponseBytesBounded(resp, maxBytes, controller);
    return await extractPdfTextFromBytes(bytes, { maxChars });
  } finally {
    clearTimeout(timer);
    if (signal && typeof signal.removeEventListener === "function") {
      signal.removeEventListener("abort", onExternalAbort);
    }
  }
}
