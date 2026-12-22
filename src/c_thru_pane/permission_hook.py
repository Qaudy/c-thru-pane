"""PreToolUse hook for side-panel Claude and Antigravity chats: asks the Hub before a tool runs.

Run as a plain script (stdlib only, so it starts fast), with "antigravity" as its argument for that CLI. Anything
unexpected denies the tool: both CLIs treat a crashed or timed-out hook as "carry on", which would skip the check.
"""

import json
import os
import sys
import urllib.request


def main() -> None:
    antigravity = "antigravity" in sys.argv[1:]
    decision, reason = "deny", "C-Thru could not check this action with the Hub, so it was not run."
    try:
        call = json.load(sys.stdin)
        if antigravity:
            call = {"tool_name": call["toolCall"]["name"], "tool_input": call["toolCall"].get("args") or {}, "cwd": call["cwd"]}
        body = json.dumps({k: call.get(k) for k in ("tool_name", "tool_input", "cwd")}).encode()
        request = urllib.request.Request(
            os.environ["CTHRU_PERMISSION_URL"],
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {os.environ['CTHRU_SCOPED_TOKEN']}",
            },
        )
        # No proxy: the Hub is on localhost.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=130) as response:
            answer = json.load(response)
        decision, reason = answer["decision"], answer["reason"]
    except Exception as exc:
        reason = f"{reason} ({type(exc).__name__})"
    if decision == "pass":  # no opinion: the CLI's own permission rules decide
        return
    if antigravity:
        print(json.dumps({"decision": "allow" if decision == "allow" else "deny", "reason": reason}))
        return
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow" if decision == "allow" else "deny",
                    "permissionDecisionReason": reason,
                }
            }
        )
    )


if __name__ == "__main__":
    main()
