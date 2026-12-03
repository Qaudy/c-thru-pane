"""Dynamic auto-discovery agent registry: built-ins, Hermes profiles, custom agents.json, and dynamic MCP slugs."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Mapping, Sequence

from .config import default_config_dir
from .security import normalize_agent_id, validate_profile_name

if TYPE_CHECKING:
    from .config import ConfigStore

logger = logging.getLogger("c_thru_pane.agents")

HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")

VALID_ADAPTERS = frozenset({"claude", "codex", "antigravity", "hermes", "mcp"})
CHAT_ADAPTERS = frozenset({"claude", "codex", "antigravity", "hermes"})
VALID_CHROME_COLORS = frozenset(
    {"blue", "green", "orange", "purple", "pink", "cyan", "yellow", "red", "grey"}
)

ADAPTER_BINARIES: dict[str, str] = {
    "antigravity": "agy",
    "codex": "codex",
    "claude": "claude",
    "hermes": "hermes",
}

BUILTIN_ORDER: tuple[str, ...] = ("antigravity", "codex", "claude", "hermes")


@dataclass(frozen=True)
class AgentSpec:
    """Metadata and execution adapter specification for a registered or dynamic agent."""

    id: str
    name: str
    adapter: str
    color: str
    btn_bg: str
    chrome_color: str
    profile: str | None = None
    binary: str | None = None
    installed: bool = False
    source: str = "builtin"

    def to_wire_dict(self) -> dict[str, Any]:
        """Serialize for WebSocket `auth_ok.agents` and `/internal/status` payloads."""
        return {
            "id": self.id,
            "name": self.name,
            "color": self.color,
            "btn_bg": self.btn_bg,
            "chrome_color": self.chrome_color,
            "adapter": self.adapter,
            "profile": self.profile,
            "installed": self.installed,
        }

    def to_agent_meta(self) -> dict[str, Any]:
        """Serialize for `rpc_request.agent_meta` sent to the browser extension."""
        return {
            "id": self.id,
            "name": self.name,
            "color": self.color,
            "btn_bg": self.btn_bg,
            "chrome_color": self.chrome_color,
        }


BUILTIN_SPECS: dict[str, AgentSpec] = {
    "antigravity": AgentSpec(
        id="antigravity",
        name="Antigravity",
        adapter="antigravity",
        color="#3B82F6",
        btn_bg="#1D4ED8",
        chrome_color="blue",
        installed=False,
        source="builtin",
    ),
    "codex": AgentSpec(
        id="codex",
        name="Codex",
        adapter="codex",
        color="#10B981",
        btn_bg="#047857",
        chrome_color="green",
        installed=False,
        source="builtin",
    ),
    "claude": AgentSpec(
        id="claude",
        name="Claude",
        adapter="claude",
        color="#F97316",
        btn_bg="#C2410C",
        chrome_color="orange",
        installed=False,
        source="builtin",
    ),
    "hermes": AgentSpec(
        id="hermes",
        name="Hermes",
        adapter="hermes",
        color="#A855F7",
        btn_bg="#7E22CE",
        chrome_color="purple",
        installed=False,
        source="builtin",
    ),
}

# Curated vivid palette for Hermes profiles & dynamic MCP agents.
# Every `btn_bg` achieves WCAG AA >= 4.5:1 contrast ratio with white (#FFFFFF) text.
DYNAMIC_PALETTE: tuple[tuple[str, str, str], ...] = (
    ("#EC4899", "#BE185D", "pink"),    # Pink
    ("#06B6D4", "#0E7490", "cyan"),    # Cyan
    ("#EAB308", "#A16207", "yellow"),  # Amber / Yellow
    ("#F43F5E", "#BE123C", "red"),     # Rose / Red
    ("#6366F1", "#4338CA", "blue"),    # Indigo
    ("#14B8A6", "#0F766E", "cyan"),    # Teal
    ("#8B5CF6", "#6D28D9", "purple"),  # Violet
    ("#64748B", "#475569", "grey"),    # Slate
)


def _relative_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))

    def _lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def wcag_contrast_ratio(hex_a: str, hex_b: str = "#FFFFFF") -> float:
    """Compute WCAG 2.1 contrast ratio between two #RRGGBB colors."""
    la = _relative_luminance(hex_a)
    lb = _relative_luminance(hex_b)
    lighter, darker = max(la, lb), min(la, lb)
    return (lighter + 0.05) / (darker + 0.05)


def deterministic_palette_for(slug: str) -> tuple[str, str, str]:
    """Deterministically pick a (color, btn_bg, chrome_color) triple for any agent slug."""
    digest = hashlib.sha256(slug.encode("utf-8")).digest()
    idx = int.from_bytes(digest[:4], "big") % len(DYNAMIC_PALETTE)
    return DYNAMIC_PALETTE[idx]


def _pretty_agent_name(slug: str) -> str:
    parts = [p for p in re.split(r"[-_.]+", slug) if p]
    if not parts:
        return slug.title()
    return " ".join(p.title() for p in parts)


def _default_which(binary_name: str) -> str | None:
    local_candidate = Path.home() / ".local" / "bin" / binary_name
    if local_candidate.exists() and os.access(local_candidate, os.X_OK):
        return str(local_candidate)
    return shutil.which(binary_name)


def _normalize_hex(val: Any, fallback: str) -> str:
    if isinstance(val, str) and HEX_COLOR_RE.match(val.strip()):
        return val.strip().upper()
    return fallback


def _normalize_chrome_color(val: Any, fallback: str) -> str:
    if isinstance(val, str):
        low = val.strip().lower()
        if low in VALID_CHROME_COLORS:
            return low
    return fallback


def _scan_hermes_profiles(
    hermes_profiles_dir: Path,
    *,
    hermes_installed: bool,
    hermes_binary: str | None,
) -> list[AgentSpec]:
    """Scan ~/.hermes/profiles/ for valid profile directories."""
    if not hermes_profiles_dir.exists() or not hermes_profiles_dir.is_dir():
        return []
    try:
        entries = sorted(hermes_profiles_dir.iterdir(), key=lambda p: p.name.lower())
    except OSError as exc:
        logger.debug("Could not read Hermes profiles dir %s: %s", hermes_profiles_dir, exc)
        return []

    specs: list[AgentSpec] = []
    seen_ids: set[str] = set()
    for entry in entries:
        try:
            if not entry.is_dir():
                continue
        except OSError:
            continue

        raw_name = entry.name
        try:
            clean_profile = validate_profile_name(raw_name)
            clean_id = normalize_agent_id(clean_profile)
        except ValueError:
            continue

        # Never shadow a canonical built-in preset ID with a profile directory
        if clean_id in BUILTIN_SPECS or clean_id in seen_ids:
            continue

        # Require either config.yaml or a valid profile subdir name (already validated above)
        seen_ids.add(clean_id)
        color, btn_bg, chrome_color = deterministic_palette_for(clean_id)
        specs.append(
            AgentSpec(
                id=clean_id,
                name=clean_profile.title(),
                adapter="hermes",
                color=color,
                btn_bg=btn_bg,
                chrome_color=chrome_color,
                profile=clean_profile,
                binary=hermes_binary,
                installed=hermes_installed,
                source="hermes_profile",
            )
        )
    return specs


def _load_custom_agent_entries(agents_json_path: Path) -> list[tuple[str, dict[str, Any]]]:
    """Load optional ~/.config/c-thru-pane/agents.json in dict, list, or {agents: [...]} shape."""
    if not agents_json_path.exists():
        return []
    try:
        raw = json.loads(agents_json_path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning("Ignoring unreadable agents.json at %s: %s", agents_json_path, exc)
        return []

    entries: list[tuple[str, dict[str, Any]]] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and isinstance(item.get("id"), str):
                entries.append((item["id"], item))
    elif isinstance(raw, dict):
        if isinstance(raw.get("agents"), list):
            for item in raw["agents"]:
                if isinstance(item, dict) and isinstance(item.get("id"), str):
                    entries.append((item["id"], item))
        else:
            for key, val in raw.items():
                if isinstance(key, str) and isinstance(val, dict):
                    entries.append((key, val))
    return entries


def _merge_custom_agents(
    registry: dict[str, AgentSpec],
    agents_json_path: Path,
    *,
    resolved_bins: Mapping[str, str | None],
) -> None:
    for raw_id, cfg in _load_custom_agent_entries(agents_json_path):
        try:
            clean_id = normalize_agent_id(raw_id)
        except ValueError:
            logger.warning("Skipping invalid agent id %r in %s", raw_id, agents_json_path)
            continue

        if cfg.get("hidden") is True:
            registry.pop(clean_id, None)
            continue

        existing = registry.get(clean_id)
        if existing is None and clean_id in BUILTIN_SPECS:
            base = BUILTIN_SPECS[clean_id]
            bin_path = resolved_bins.get(base.adapter)
            existing = replace(base, binary=bin_path, installed=bool(bin_path))

        if existing is not None:
            adapter = existing.adapter
            if isinstance(cfg.get("adapter"), str) and cfg["adapter"].strip().lower() in VALID_ADAPTERS:
                adapter = cfg["adapter"].strip().lower()

            profile = existing.profile
            if "profile" in cfg:
                raw_prof = cfg.get("profile")
                if raw_prof is None or raw_prof == "":
                    profile = None
                elif isinstance(raw_prof, str):
                    try:
                        profile = validate_profile_name(raw_prof)
                    except ValueError:
                        logger.warning("Ignoring invalid profile %r for agent %r", raw_prof, clean_id)

            binary = existing.binary
            if isinstance(cfg.get("binary"), str) and cfg["binary"].strip():
                binary = cfg["binary"].strip()

            installed = existing.installed
            if isinstance(cfg.get("installed"), bool):
                installed = cfg["installed"]
            elif adapter == "mcp":
                installed = True

            registry[clean_id] = replace(
                existing,
                name=str(cfg["name"]).strip()[:48] if isinstance(cfg.get("name"), str) and cfg["name"].strip() else existing.name,
                adapter=adapter,
                color=_normalize_hex(cfg.get("color"), existing.color),
                btn_bg=_normalize_hex(cfg.get("btn_bg"), existing.btn_bg),
                chrome_color=_normalize_chrome_color(cfg.get("chrome_color"), existing.chrome_color),
                profile=profile,
                binary=binary,
                installed=installed,
            )
            continue

        # New custom agent entry
        raw_adapter = cfg.get("adapter")
        adapter = (
            raw_adapter.strip().lower()
            if isinstance(raw_adapter, str) and raw_adapter.strip().lower() in VALID_ADAPTERS
            else "mcp"
        )
        profile: str | None = None
        if isinstance(cfg.get("profile"), str) and cfg["profile"].strip():
            try:
                profile = validate_profile_name(cfg["profile"].strip())
            except ValueError:
                logger.warning("Ignoring invalid profile %r for custom agent %r", cfg["profile"], clean_id)

        default_color, default_btn_bg, default_chrome = deterministic_palette_for(clean_id)
        bin_path = resolved_bins.get(adapter)
        if isinstance(cfg.get("binary"), str) and cfg["binary"].strip():
            bin_path = cfg["binary"].strip()
        installed = bool(cfg["installed"]) if isinstance(cfg.get("installed"), bool) else (
            True if adapter == "mcp" else bool(bin_path)
        )
        name = (
            str(cfg["name"]).strip()[:48]
            if isinstance(cfg.get("name"), str) and cfg["name"].strip()
            else _pretty_agent_name(clean_id)
        )

        registry[clean_id] = AgentSpec(
            id=clean_id,
            name=name,
            adapter=adapter,
            color=_normalize_hex(cfg.get("color"), default_color),
            btn_bg=_normalize_hex(cfg.get("btn_bg"), default_btn_bg),
            chrome_color=_normalize_chrome_color(cfg.get("chrome_color"), default_chrome),
            profile=profile,
            binary=bin_path,
            installed=installed,
            source="custom",
        )


def discover_agents(
    store: ConfigStore | None = None,
    *,
    hermes_profiles_dir: Path | None = None,
    which_fn: Callable[[str], str | None] | None = None,
) -> dict[str, AgentSpec]:
    """Auto-discover installed built-in CLIs, Hermes profiles, and custom agents.json overrides."""
    resolver = which_fn if which_fn is not None else _default_which
    resolved_bins: dict[str, str | None] = {
        adapter: resolver(binary_name) for adapter, binary_name in ADAPTER_BINARIES.items()
    }

    builtin_candidates: list[AgentSpec] = []
    detected_builtins: list[AgentSpec] = []
    for aid in BUILTIN_ORDER:
        base = BUILTIN_SPECS[aid]
        bin_path = resolved_bins.get(base.adapter)
        spec = replace(base, binary=bin_path, installed=bool(bin_path))
        builtin_candidates.append(spec)
        if spec.installed:
            detected_builtins.append(spec)

    # If NO built-in CLI is detected (e.g. headless/sandbox env), keep the 4 built-ins as fallback
    # so the side panel is never empty; if >=1 CLI is detected, show detected built-ins + Hermes profiles.
    registry: dict[str, AgentSpec] = {}
    for spec in (detected_builtins if detected_builtins else builtin_candidates):
        registry[spec.id] = spec

    profiles_dir = (
        hermes_profiles_dir
        if hermes_profiles_dir is not None
        else Path.home() / ".hermes" / "profiles"
    )
    hermes_bin = resolved_bins.get("hermes")
    for pspec in _scan_hermes_profiles(
        profiles_dir,
        hermes_installed=bool(hermes_bin),
        hermes_binary=hermes_bin,
    ):
        registry[pspec.id] = pspec

    cfg_dir = store.config_dir if store is not None else default_config_dir()
    _merge_custom_agents(registry, cfg_dir / "agents.json", resolved_bins=resolved_bins)
    return registry


def resolve_agent_spec(
    agent_id: str | None,
    registry: Mapping[str, AgentSpec] | Sequence[AgentSpec] | None = None,
) -> AgentSpec:
    """Resolve an AgentSpec from registry, built-ins, or synthesize a clean dynamic MCP AgentSpec."""
    clean_id = normalize_agent_id(agent_id)
    if isinstance(registry, Mapping):
        found = registry.get(clean_id)
        if found is not None:
            return found
    elif isinstance(registry, Sequence):
        for spec in registry:
            if spec.id == clean_id:
                return spec

    if clean_id in BUILTIN_SPECS:
        return BUILTIN_SPECS[clean_id]

    color, btn_bg, chrome_color = deterministic_palette_for(clean_id)
    return AgentSpec(
        id=clean_id,
        name=_pretty_agent_name(clean_id),
        adapter="mcp",
        color=color,
        btn_bg=btn_bg,
        chrome_color=chrome_color,
        profile=None,
        binary=None,
        installed=False,
        source="dynamic",
    )
