// The steps of one "Show an agent once" recording. Pure functions; the service worker owns the state.
import { scrubUrl } from "../shared/policy.js";

export const MAX_RECORDED_STEPS = 60; // the Hub has the same limit
export const MAX_RECORDING_MS = 30 * 60_000;
const KINDS = new Set(["open", "click", "press", "type", "choose", "check", "uncheck", "upload", "secret"]);
const SECRETS = new Set(["password", "card details", "one-time code", "secret"]);

/** What came from the page's recorder, checked again; null if it isn't a step. */
export function cleanRecordedStep(raw) {
  if (!raw || !KINDS.has(raw.do) || raw.do === "open") return null;
  if (raw.do === "secret") return { do: "secret", value: SECRETS.has(raw.value) ? raw.value : "secret" };
  const step = { do: raw.do, label: String(raw.label || "").replace(/\s+/g, " ").trim().slice(0, 120) };
  if (raw.do === "type" || raw.do === "choose") {
    step.value = String(raw.value ?? "").slice(0, 2000);
    step.ask = raw.do === "type"; // typed text stays hidden, and is asked for, unless the user keeps it
  }
  return step;
}

/** An address that opens the page again, without anything secret in it. */
export function recordedUrl(url, { keepQuery = false } = {}) {
  if (keepQuery && scrubUrl(url) === url) return url;
  const { origin, pathname } = new URL(url);
  const plain = origin + pathname;
  return scrubUrl(plain) === plain ? plain : `${origin}/`;
}

/** Adds a step, folding a repeat on the same field into the last one. */
export function addRecordedStep(steps, step) {
  const last = steps.at(-1);
  if (last && last.do === step.do && last.label === step.label) {
    if (["type", "choose", "press"].includes(step.do)) return [...steps.slice(0, -1), step];
    if (step.do === "secret" && last.value === step.value) return steps;
  }
  if (last && last.label === step.label && /^(un)?check$/.test(last.do) && /^(un)?check$/.test(step.do)) {
    return [...steps.slice(0, -1), step];
  }
  return [...steps, step];
}
