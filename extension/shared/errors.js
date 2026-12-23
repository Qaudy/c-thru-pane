// Turns raw chat errors into: what happened, what to do next, and which buttons help.

const RULES = [
  [/already handling a request/i, (name) => ({
    title: `${name} is still busy with another message.`,
    help: "It may have been started by a schedule or another browser window.",
    actions: ["stop", "retry"],
  })],
  [/^Not connected to Pi Hub|^Connect to your Hub/i, () => ({
    title: "C-Thru can't reach your Hub.",
    help: "Check that the Hub machine is on, then reconnect.",
    actions: ["reconnect", "settings"],
  })],
  [/^Disconnected from Pi Hub/i, (name) => ({
    title: "The connection to your Hub dropped.",
    help: `${name} may have done part of the job, so check the page first.`,
    actions: ["reconnect", "settings"],
  })],
  [/exceeded its time limit|timed out waiting for agent/i, (name) => ({
    title: `${name} ran out of time.`,
    help: "It may have done part of the job. Check the page before you retry.",
    actions: ["retry"],
  })],
  [/^CLI for .* was not found/i, (name) => ({
    title: `${name} isn't installed on your Hub machine.`,
    help: "Install it there, or use another agent.",
    actions: ["switch"],
  })],
  [/chat is disabled for this device/i, () => ({
    title: "Chat is turned off for this browser.",
    help: "It was paired without chat. Pair it again on your Hub machine to turn chat on.",
    actions: [],
  })],
  // From here on the agent's own words matter (when a limit resets, which login), so they are shown.
  [/not logged in|run \/login|invalid api key|unauthorized|authentication[_ ](error|failed)|\b401\b/i, (name, raw) => ({
    title: `${name} isn't signed in on your Hub machine.`,
    help: `Sign in to it there, then retry. It said: ${raw}`,
    actions: ["retry"],
  })],
  [/(usage|rate|session|weekly) limit|quota|overloaded|\b429\b/i, (name, raw) => ({
    title: `${name} can't take more work right now.`,
    help: `It said: ${raw}`,
    actions: ["retry", "switch"],
  })],
];

export function describeChatError(rawError, agentName) {
  const raw = String(rawError || "").trim() || "Unknown error";
  for (const [pattern, describe] of RULES) {
    if (pattern.test(raw)) return describe(agentName, raw);
  }
  if (/finished without a reply\.$/.test(raw)) {
    return {
      title: `${agentName} finished without saying anything.`,
      help: "It may still have done something. Check the page before you retry.",
      actions: ["retry"],
    };
  }
  return { title: `${agentName} couldn't finish.`, help: `It said: ${raw}`, actions: ["retry"] };
}
