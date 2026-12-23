# C-Thru — Design System (`DESIGN.md`)

## Aesthetic Direction: Warm Matte Editorial (Operate Mode)
C-Thru lives in a narrow 340–420px browser side panel next to complex webpages. Its job is to **recede into the background** so the conversation and the webpage lead. Every border, pill, and icon must earn its pixels.

**Core Rules:**
1. **Borderless chrome by default:** Top-bar and composer controls are quiet ghost buttons that reveal a subtle surface fill only on `:hover` or `:focus-visible`. Never stack bordered boxes inside bordered boxes.
2. **Flat sections, never nested cards:** Settings and Activity use open vertical whitespace and `1px` hairline dividers—not nested rounded cards.
3. **Editorial chat:** Assistant replies sit directly on the canvas with clean prose typography (no box/border around every reply). Only user messages get a soft matte bubble.
4. **Restrained semantic color:** The active agent's color appears on its small identity dot, the Send button, active selections, and the on-page cursor/border—never splattered across borders and backgrounds. Zero colored glow shadows.

---

## Color Tokens (Warm Charcoal Palette — WCAG AA >= 4.5:1)

| Token | Value | Role |
| :--- | :--- | :--- |
| `--bg` | `#151514` | Primary canvas (warm matte charcoal) |
| `--surface` | `#1E1E1C` | Elevated containers (composer, popover, approval sheet, inputs) |
| `--surface-hover` | `#272724` | Interactive hover fill |
| `--surface-user` | `#252522` | User message bubble |
| `--code-bg` | `#111110` | Code / URL preview surface |
| `--border` | `rgba(255, 255, 255, 0.08)` | Subtle hairline divider |
| `--border-strong` | `rgba(255, 255, 255, 0.14)` | Focused inputs, popovers, primary sheets |
| `--text` | `#F2F1EE` | Primary foreground (16.4:1 on `--bg`) |
| `--muted` | `#A5A39B` | Secondary labels & metadata (7.1:1 on `--bg`, 6.2:1 on `--surface`) |
| `--subtle` | `#8F8D85` | Placeholders & tertiary hints (5.3:1 on `--surface`) |
| `--ok` | `#34D399` | Connected status dot |
| `--warn` | `#F59E0B` | Approval accent |
| `--danger` | `#EF4444` / `#B91C1C` | Destructive / Kill Switch (`#B91C1C` fill with `#FFFFFF` = 6.5:1) |

---

## Typography
- **Single family:** `-apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", system-ui, sans-serif`
- **Monospace (data/URLs/code only):** `ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`
- **Fixed scale:**
  - `16px / 1.35` (`600`) — Empty-state heading & view titles
  - `13.5px / 1.55` (`400`) — Chat body & composer input
  - `13px / 1.4` (`500`) — Controls, agent names, form inputs
  - `12px / 1.4` (`500`) — Secondary labels, action metadata, hints
  - `11px / 1.3` (`500`, `tabular-nums`) — Timestamps, counters

---

## Spacing & Geometry
- **4px base grid:** `4px` (micro) · `8px` (related controls) · `12px` (component padding) · `16px` (section padding) · `24px` (section separation).
- **Two radii only:**
  - `10px` (`--radius-md`) — Composer, popovers, approval sheet, user bubbles, inputs
  - `6px` (`--radius-sm`) — Compact buttons, menu rows, inline previews
  - `999px` (`--radius-pill`) — Circular Send button, status dots, color swatches, context chips
- **Standard heights:**
  - Header: `46px`
  - Icon buttons: `30×30px` (borderless ghost)
  - Primary action buttons: `34px` height, generous `10px 14px` padding

---

## Layout Structure (Chat-First)
1. **One bar (`46px`):** Left = agent selector, then the connection dot and label only when *not* connected. Right = Past chats (clock), New chat (pencil), Pause (a red Resume when paused), Activity, Settings. Under 360px wide, the agent's name keeps its room and those labels go.
2. **Chat Canvas (~85% of viewport):** Uncluttered editorial stream. Empty state shows agent name + 1-line prompt + subtle `"Attach current tab"` action.
3. **Floating Approval Sheet (only when pending):** Clean elevated surface right above the composer—agent dot + plain-English title + one `site · page title` line + optional code preview (three lines, then **Show all of it**) + one row of 28px `Allow` / `Deny` buttons. Keep a one-line request under 170px tall at 360px wide.
4. **Minimal Composer:** Quiet floating tab chips *above* the box (hidden when none attached). Inside: auto-growing textarea + single quiet footer row (`+` Attach Tab, `⌖` Pick Element, quiet safety-mode label on left; circular `↑` Send / `■` Stop on right).
5. **Settings & Activity Drawer:** Clean back button + segmented `Settings | Activity` switcher + flat hairline-separated sections (no nested cards).
6. **Task screens (record, check, run):** Plain numbered steps with one line of detail at most, and one main button at the bottom right. While recording, the red dot shows here, above the message box and as `REC` on the toolbar icon.
