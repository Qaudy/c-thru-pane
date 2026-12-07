// Safe block-level Markdown tokenizer for C-Thru Pane side panel.
// Pure data transformation (DOM-free) with a strict progress invariant
// so malformed fences or headings can never cause an infinite loop.

const FENCE_OPEN_RE = /^\s*```([^\n`]*)$/;
const FENCE_CLOSE_RE = /^\s*```\s*$/;
const BLANK_RE = /^\s*$/;
const HEADING_RE = /^(#{1,3})\s+(.+)$/;
const UL_ITEM_RE = /^\s*[-*•]\s+(.*)$/;
const OL_ITEM_RE = /^\s*\d+\.\s+(.*)$/;

function isBlockStart(line) {
  return (
    BLANK_RE.test(line) ||
    FENCE_OPEN_RE.test(line) ||
    HEADING_RE.test(line) ||
    UL_ITEM_RE.test(line) ||
    OL_ITEM_RE.test(line)
  );
}

/**
 * Parse raw Markdown text into block tokens.
 * Guaranteed to terminate in O(lines.length) iterations.
 */
export function parseMarkdownBlocks(rawText) {
  const text = String(rawText || "").replace(/\r\n?/g, "\n");
  if (!text) return [];

  const blocks = [];
  const lines = text.split("\n");
  let i = 0;

  while (i < lines.length) {
    const startI = i;
    const line = lines[i];

    // Fenced code block (supports unclosed fences cleanly during streaming)
    const fenceMatch = line.match(FENCE_OPEN_RE);
    if (fenceMatch) {
      const lang = fenceMatch[1].trim();
      const codeLines = [];
      i++;
      while (i < lines.length && !FENCE_CLOSE_RE.test(lines[i])) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length && FENCE_CLOSE_RE.test(lines[i])) {
        i++;
      }
      blocks.push({ type: "code", lang, text: codeLines.join("\n") });
      continue;
    }

    // Blank line
    if (BLANK_RE.test(line)) {
      i++;
      continue;
    }

    // Heading (#, ##, ###)
    const headingMatch = line.match(HEADING_RE);
    if (headingMatch) {
      blocks.push({
        type: "heading",
        level: headingMatch[1].length,
        text: headingMatch[2].trim(),
      });
      i++;
      continue;
    }

    // Unordered list
    if (UL_ITEM_RE.test(line)) {
      const items = [];
      while (i < lines.length) {
        const m = lines[i].match(UL_ITEM_RE);
        if (!m) break;
        items.push(m[1]);
        i++;
      }
      blocks.push({ type: "ul", items });
      continue;
    }

    // Ordered list
    if (OL_ITEM_RE.test(line)) {
      const items = [];
      while (i < lines.length) {
        const m = lines[i].match(OL_ITEM_RE);
        if (!m) break;
        items.push(m[1]);
        i++;
      }
      blocks.push({ type: "ol", items });
      continue;
    }

    // Paragraph (consecutive plain lines until blank line or next block)
    const paraLines = [];
    while (i < lines.length && !isBlockStart(lines[i])) {
      paraLines.push(lines[i]);
      i++;
    }
    if (paraLines.length > 0) {
      blocks.push({ type: "p", lines: paraLines });
    } else if (i <= startI) {
      // Defensive progress guarantee: never stall on an unclassified line
      blocks.push({ type: "p", lines: [lines[startI]] });
      i = startI + 1;
    }
  }

  return blocks;
}
