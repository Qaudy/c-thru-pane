"""Shared protocol definitions: agent metadata and MCP tool JSON Schemas."""

from __future__ import annotations

import math
from typing import Any

PROTOCOL_VERSION = 1

AGENT_META: dict[str, dict[str, str]] = {
    "antigravity": {"name": "Antigravity", "color": "#3B82F6", "chrome_color": "blue"},
    "codex": {"name": "Codex", "color": "#10B981", "chrome_color": "green"},
    "claude": {"name": "Claude", "color": "#F97316", "chrome_color": "orange"},
    "hermes": {"name": "Hermes", "color": "#A855F7", "chrome_color": "purple"},
}

MUTATING_TOOLS = frozenset(
    {
        "tabs_create",
        "tabs_close",
        "navigate",
        "click",
        "hover",
        "drag",
        "type_text",
        "press_key",
        "scroll",
        "form_input",
        "javascript_eval",
    }
)

UNTRUSTED_OUTPUT_TOOLS = frozenset(
    {
        "tabs_context",
        "read_page",
        "get_page_text",
        "find_elements",
        "navigate",
        "click",
        "hover",
        "drag",
        "read_console_messages",
        "read_network_requests",
        "javascript_eval",
    }
)

DEVICE_PROP = {
    "type": "string",
    "description": "Target Chrome device ID (from browsers_list). Optional if only one browser is online.",
}
TAB_PROP = {
    "type": "integer",
    "description": "Target tab ID inside this agent's Chrome tab group (from tabs_context).",
}

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "browsers_list",
        "description": "List connected Chrome browsers (home/work/etc.), their safety mode, pause state, and attached tab counts.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "tabs_context",
        "description": "Get the tabs currently opted-in to this agent's Chrome tab group. Always call this before interacting with tabs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "create_if_empty": {
                    "type": "boolean",
                    "description": "Create a new tab in this agent's group if none are attached yet.",
                    "default": False,
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "tabs_create",
        "description": "Open a new background tab inside this agent's Chrome tab group without stealing focus from the user.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "url": {"type": "string", "description": "Optional http(s) URL to open."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "tabs_close",
        "description": "Close a tab that belongs to this agent's Chrome tab group.",
        "inputSchema": {
            "type": "object",
            "properties": {"device_id": DEVICE_PROP, "tab_id": TAB_PROP},
            "required": ["tab_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_page",
        "description": "Read a compact accessibility & interactive element tree for an attached tab, returning short ref IDs (e.g. e1, e2) for reliable clicking and typing. Password fields are automatically redacted.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "interactive_only": {
                    "type": "boolean",
                    "description": "Return only interactive elements (buttons, links, inputs).",
                    "default": False,
                },
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 25, "default": 12},
                "ref": {
                    "type": "string",
                    "description": "Optional ref ID (e.g. 'e12') to drill into a specific subtree regardless of viewport.",
                },
                "viewport_only": {
                    "type": "boolean",
                    "description": "Limit output to elements currently inside the visible viewport (default true).",
                    "default": True,
                },
            },
            "required": ["tab_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_page_text",
        "description": "Extract clean visible text content from an attached tab (non-blocking, works on background tabs).",
        "inputSchema": {
            "type": "object",
            "properties": {"device_id": DEVICE_PROP, "tab_id": TAB_PROP},
            "required": ["tab_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "find_elements",
        "description": "Search for elements on an attached tab by visible text, ARIA label, role, or CSS selector, returning their ref IDs and bounding boxes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "query": {"type": "string", "description": "Text, label, role, or selector to search for."},
            },
            "required": ["tab_id", "query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "screenshot",
        "description": "Capture a JPEG screenshot of an attached tab (works on background tabs without switching focus).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "quality": {"type": "integer", "minimum": 20, "maximum": 90, "default": 70},
            },
            "required": ["tab_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "zoom_screenshot",
        "description": "Capture a crisp cropped region JPEG screenshot around a ref ID or viewport bounding box.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "ref": {"type": "string", "description": "Optional element ref ID to crop around."},
                "x": {"type": "number", "description": "Viewport X origin of crop region (if ref is omitted)."},
                "y": {"type": "number", "description": "Viewport Y origin of crop region (if ref is omitted)."},
                "width": {"type": "number", "minimum": 1, "description": "Width of crop region in CSS pixels."},
                "height": {"type": "number", "minimum": 1, "description": "Height of crop region in CSS pixels."},
                "quality": {"type": "integer", "minimum": 20, "maximum": 90, "default": 80},
            },
            "required": ["tab_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "navigate",
        "description": "Navigate an attached tab to an http(s) URL, or go back/forward/reload. Cross-origin navigation prompts the user for approval.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "url": {"type": "string", "description": "http(s) URL, or 'back', 'forward', 'reload'."},
            },
            "required": ["tab_id", "url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "click",
        "description": "Click an element by ref ID (from read_page/find_elements) or viewport x/y coordinates using background CDP while animating the agent's visual cursor.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "ref": {"type": "string", "description": "Element ref ID such as 'e12'."},
                "x": {"type": "number", "description": "Viewport X coordinate (if ref is omitted)."},
                "y": {"type": "number", "description": "Viewport Y coordinate (if ref is omitted)."},
                "button": {"type": "string", "enum": ["left", "right", "middle"], "default": "left"},
                "double_click": {"type": "boolean", "default": False},
            },
            "required": ["tab_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "hover",
        "description": "Move the agent cursor over an element by ref ID or viewport x/y coordinates to reveal hover menus or tooltips.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "ref": {"type": "string", "description": "Element ref ID such as 'e12'."},
                "x": {"type": "number", "description": "Viewport X coordinate (if ref is omitted)."},
                "y": {"type": "number", "description": "Viewport Y coordinate (if ref is omitted)."},
            },
            "required": ["tab_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "drag",
        "description": "Click-and-drag between two element refs or viewport coordinates (sliders, scrubbers, kanban cards).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "from_ref": {"type": "string", "description": "Starting element ref ID such as 'e12'."},
                "from_x": {"type": "number", "description": "Starting viewport X coordinate (if from_ref is omitted)."},
                "from_y": {"type": "number", "description": "Starting viewport Y coordinate (if from_ref is omitted)."},
                "to_ref": {"type": "string", "description": "Destination element ref ID such as 'e18'."},
                "to_x": {"type": "number", "description": "Destination viewport X coordinate (if to_ref is omitted)."},
                "to_y": {"type": "number", "description": "Destination viewport Y coordinate (if to_ref is omitted)."},
            },
            "required": ["tab_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "wait",
        "description": "Wait briefly for SPA animations or async updates on an attached tab.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "seconds": {
                    "type": "number",
                    "minimum": 0.1,
                    "maximum": 10.0,
                    "default": 1.0,
                    "description": "Duration to wait in seconds (0.1 to 10.0).",
                },
            },
            "required": ["tab_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "type_text",
        "description": "Type text into an element (optionally clicking a ref first) using trusted CDP keyboard events.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "text": {"type": "string", "description": "Text to type."},
                "ref": {"type": "string", "description": "Optional element ref ID to focus first."},
                "clear_first": {"type": "boolean", "default": False},
                "press_enter": {"type": "boolean", "default": False},
            },
            "required": ["tab_id", "text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "press_key",
        "description": "Send a keyboard key or shortcut (e.g. 'Enter', 'Escape', 'Tab', 'ArrowDown') to an attached tab.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "key": {"type": "string", "description": "DOM key name (Enter, Tab, Escape, Backspace, etc.)."},
                "modifiers": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["Alt", "Control", "Meta", "Shift"]},
                    "default": [],
                },
            },
            "required": ["tab_id", "key"],
            "additionalProperties": False,
        },
    },
    {
        "name": "scroll",
        "description": "Scroll an attached tab up/down/left/right or scroll a specific ref element into view.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "direction": {"type": "string", "enum": ["up", "down", "left", "right"], "default": "down"},
                "amount": {"type": "integer", "minimum": 50, "maximum": 5000, "default": 500},
                "ref": {"type": "string", "description": "Optional element ref ID to scroll into view."},
            },
            "required": ["tab_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "form_input",
        "description": "Set the value of an input, textarea, select, or checkbox by ref ID.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "ref": {"type": "string", "description": "Element ref ID from read_page."},
                "value": {"type": ["string", "boolean", "number"], "description": "Value to assign."},
            },
            "required": ["tab_id", "ref", "value"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_console_messages",
        "description": "Read recent browser console logs, warnings, and JS exceptions from an attached tab.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "level": {"type": "string", "enum": ["all", "error", "warning", "log"], "default": "all"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            },
            "required": ["tab_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_network_requests",
        "description": "Read recent network requests/responses from an attached tab. Sensitive auth/cookie headers are automatically scrubbed in Chrome.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "url_filter": {"type": "string", "description": "Optional substring filter on request URL."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            },
            "required": ["tab_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "javascript_eval",
        "description": "Execute a read/diagnostic JS expression in an attached tab. Always requires explicit user approval in Chrome and is disabled in Work Strict mode.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": DEVICE_PROP,
                "tab_id": TAB_PROP,
                "expression": {"type": "string", "description": "JavaScript expression to evaluate."},
            },
            "required": ["tab_id", "expression"],
            "additionalProperties": False,
        },
    },
]

MCP_TOOLS_BY_NAME: dict[str, dict[str, Any]] = {t["name"]: t for t in MCP_TOOLS}


def _check_json_type(val: Any, expected: str | list[str]) -> bool:
    types = [expected] if isinstance(expected, str) else expected
    for t in types:
        if t == "string" and isinstance(val, str):
            return True
        if t == "boolean" and isinstance(val, bool):
            return True
        if t == "integer" and isinstance(val, int) and not isinstance(val, bool):
            return True
        if t == "number" and isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
            return True
        if t == "array" and isinstance(val, list):
            return True
        if t == "object" and isinstance(val, dict):
            return True
    return False


def validate_tool_arguments(tool_name: str, arguments: Any) -> tuple[bool, str]:
    """Validate MCP tool arguments strictly against MCP_TOOLS JSON Schemas."""
    spec = MCP_TOOLS_BY_NAME.get(tool_name)
    if not spec:
        return False, f"Unknown tool '{tool_name}'"
    if not isinstance(arguments, dict):
        return False, "Tool arguments must be a JSON object"
    schema = spec["inputSchema"]
    props = schema.get("properties", {})
    required = schema.get("required", [])
    for req in required:
        if req not in arguments:
            return False, f"Missing required parameter '{req}'"
    if schema.get("additionalProperties") is False:
        unknown = [k for k in arguments if k not in props]
        if unknown:
            return False, f"Unexpected parameter(s): {', '.join(unknown)}"
    for key, val in arguments.items():
        if val is None and key not in required:
            continue
        pspec = props.get(key)
        if not pspec:
            continue
        if "type" in pspec and not _check_json_type(val, pspec["type"]):
            return False, f"Parameter '{key}' has invalid type (expected {pspec['type']})"
        if "enum" in pspec and val not in pspec["enum"]:
            return False, f"Parameter '{key}' must be one of {pspec['enum']}"
        if "minimum" in pspec and isinstance(val, (int, float)) and val < pspec["minimum"]:
            return False, f"Parameter '{key}' must be >= {pspec['minimum']}"
        if "maximum" in pspec and isinstance(val, (int, float)) and val > pspec["maximum"]:
            return False, f"Parameter '{key}' must be <= {pspec['maximum']}"
        if pspec.get("type") == "array" and "items" in pspec and isinstance(val, list):
            item_spec = pspec["items"]
            for item in val:
                if "type" in item_spec and not _check_json_type(item, item_spec["type"]):
                    return False, f"Array item in '{key}' has invalid type"
                if "enum" in item_spec and item not in item_spec["enum"]:
                    return False, f"Array item in '{key}' must be one of {item_spec['enum']}"
    return True, ""
