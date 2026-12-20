// Correctness-only lint for the MV3 extension (run in CI via `npx eslint@9`; no package.json needed).
// The no-HTML-sink rule stays as the separate grep gate in CI.
const browserGlobals = Object.fromEntries([
  "window", "document", "navigator", "location", "console", "chrome", "self", "globalThis",
  "setTimeout", "clearTimeout", "setInterval", "clearInterval", "requestAnimationFrame", "cancelAnimationFrame",
  "queueMicrotask", "structuredClone", "fetch", "Request", "Response", "Headers", "AbortController", "AbortSignal",
  "URL", "URLSearchParams", "WebSocket", "Blob", "File", "FileReader", "DataTransfer", "TextEncoder", "TextDecoder",
  "atob", "btoa", "crypto", "performance", "Event", "CustomEvent", "KeyboardEvent", "MouseEvent", "DOMException",
  "Node", "Element", "HTMLElement", "HTMLInputElement", "HTMLTextAreaElement", "HTMLSelectElement", "ShadowRoot",
  "MutationObserver", "ResizeObserver", "IntersectionObserver", "getComputedStyle", "matchMedia", "CSS",
  "importScripts", "caches", "indexedDB", "Image", "ImageData", "OffscreenCanvas", "createImageBitmap", "Intl",
  // page-context globals used by functions serialized into the inspected page
  "innerWidth", "innerHeight", "devicePixelRatio", "DOMMatrixReadOnly",
].map((name) => [name, "readonly"]));

export default [
  { ignores: ["extension/vendor/**"] },
  {
    files: ["extension/**/*.js"],
    languageOptions: { ecmaVersion: 2024, sourceType: "module", globals: browserGlobals },
    rules: {
      "no-undef": "error",
      "no-unused-vars": ["error", { args: "none", caughtErrors: "none" }],
      "no-unreachable": "error",
      "no-dupe-keys": "error",
      "no-dupe-else-if": "error",
      "no-duplicate-case": "error",
      "no-redeclare": "error",
      "no-self-assign": "error",
      "no-self-compare": "error",
      "no-unsafe-finally": "error",
      "no-constant-condition": ["error", { checkLoops: false }],
      "use-isnan": "error",
      "valid-typeof": "error",
    },
  },
];
