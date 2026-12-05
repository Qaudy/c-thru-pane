// Lightweight MV3 offscreen heartbeat so the background WebSocket stays connected while idle.
const heartbeat = setInterval(() => {
  chrome.runtime.sendMessage({ type: "offscreen:keepalive" }).catch(() => {});
}, 25_000);

window.addEventListener("pagehide", () => clearInterval(heartbeat), { once: true });
