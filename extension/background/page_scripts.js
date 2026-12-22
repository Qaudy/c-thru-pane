// Scripts the CDP engine evaluates inside pages, in the extension's isolated world.
// They are strings, so a backslash meant for the page is written twice.

// Unified sensitive-field detector injected into page evaluations
export const IS_SENSITIVE_FN = `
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

// read_page: the outline of one document, or of the subtree under a ref.
export function readPageScript({ interactive_only, viewport_only, max_depth, rootFrameKey, rootLocalRef, staleRefMessage }) {
  return `(() => {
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
            return { error: ${JSON.stringify(staleRefMessage)} };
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
      })()`;
}

// read_page: a shorter outline of one iframe, with rects offset to the top viewport.
export function readFrameScript({ interactive_only, viewport_only, max_depth, frameKey, frameBudget, box, topW, topH }) {
  return `(() => {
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
            })()`;
}

export function findElementsScript(query) {
  return `(() => {
        ${IS_SENSITIVE_FN}
        ${REF_REGISTRY_FN}
        const raw = ${JSON.stringify(String(query || ""))}.trim();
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
      })()`;
}
