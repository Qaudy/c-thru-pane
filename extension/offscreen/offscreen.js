// Lightweight MV3 offscreen heartbeat so the background WebSocket stays connected while idle.
setInterval(() => {
  chrome.runtime.sendMessage({ type: "offscreen_keepalive" }).catch(() => {});
}, 20_000);
