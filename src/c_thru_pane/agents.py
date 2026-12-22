"""Dynamic auto-discovery agent registry: built-ins, Hermes profiles, custom agents.json, and dynamic MCP slugs."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Mapping, Sequence

from .config import default_config_dir
from .security import normalize_agent_id, validate_profile_name

if TYPE_CHECKING:
    from .config import ConfigStore

logger = logging.getLogger("c_thru_pane.agents")

HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

VALID_ADAPTERS = frozenset({"claude", "codex", "antigravity", "hermes", "mcp"})
CHAT_ADAPTERS = frozenset({"claude", "codex", "antigravity", "hermes"})
VALID_TRANSPORTS = frozenset({"cli", "api", "auto"})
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
    transport: str = "cli"
    api_url: str | None = None
    api_key_env: str | None = None
    api_model: str | None = None
    allow_remote_api: bool = False
    _explicit_fields: frozenset[str] = field(default_factory=frozenset, repr=False, compare=False)

    def to_wire_dict(self) -> dict[str, Any]:
        """Serialize for WebSocket `auth_ok.agents` and `/internal/status` payloads."""
        default_model, models = discover_agent_models(self)
        payload: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "color": self.color,
            "btn_bg": self.btn_bg,
            "chrome_color": self.chrome_color,
            "adapter": self.adapter,
            "profile": self.profile,
            "installed": self.installed,
        }
        if default_model:
            payload["default_model"] = default_model
        if models:
            payload["models"] = models
        return payload

    def to_agent_meta(self) -> dict[str, Any]:
        """Serialize for `rpc_request.agent_meta` sent to the browser extension."""
        return {
            "id": self.id,
            "name": self.name,
            "color": self.color,
            "btn_bg": self.btn_bg,
            "chrome_color": self.chrome_color,
        }


_MODEL_CACHE_TTL_S = 300.0
_models_refreshing: set[tuple[str, str]] = set()
_model_cache: dict[tuple[str, str], tuple[float, str | None, list[dict[str, str]]]] = {}


def _read_hermes_profile_model(profile: str | None) -> tuple[str | None, str | None]:
    """Read top-level `model.default` and `model.provider` from Hermes config.yaml without PyYAML."""
    base = Path.home() / ".hermes"
    cfg_path = (base / "profiles" / profile / "config.yaml") if profile else (base / "config.yaml")
    if not cfg_path.is_file():
        return None, None
    try:
        lines = cfg_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None, None
    in_model = False
    default_model: str | None = None
    provider: str | None = None
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            in_model = stripped == "model:"
            continue
        if in_model and indent <= 2:
            if stripped.startswith("default:"):
                val = stripped.split(":", 1)[1].strip().strip("\"'")
                if val:
                    default_model = val[:128]
            elif stripped.startswith("provider:"):
                val = stripped.split(":", 1)[1].strip().strip("\"'")
                if val:
                    provider = val[:64]
    return default_model, provider


def _refresh_agent_models(spec: AgentSpec, cache_key: tuple[str, str]) -> None:
    try:
        discover_agent_models(spec, refresh=True)
    finally:
        _models_refreshing.discard(cache_key)


def discover_agent_models(spec: AgentSpec, *, refresh: bool = False) -> tuple[str | None, list[dict[str, str]]]:
    """Discover real available models & configured default for an agent.

    Cached 5 min; after that the old list is returned at once while a thread refreshes it. The first call can
    take seconds (`agy models` is a subprocess), so run it off the event loop.
    """
    adapter = (spec.adapter or "").strip().lower()
    if adapter not in CHAT_ADAPTERS:
        return None, []
    cache_key = (adapter, spec.profile or "")
    now = time.monotonic()
    cached = _model_cache.get(cache_key)
    if cached and not refresh:
        if now - cached[0] >= _MODEL_CACHE_TTL_S and cache_key not in _models_refreshing:
            _models_refreshing.add(cache_key)
            threading.Thread(target=_refresh_agent_models, args=(spec, cache_key), daemon=True).start()
        return cached[1], cached[2]

    default_model: str | None = None
    models: list[dict[str, str]] = []

    if adapter == "claude":
        settings_path = Path.home() / ".claude" / "settings.json"
        if settings_path.is_file():
            try:
                data = json.loads(settings_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("model"), str) and data["model"].strip():
                    default_model = data["model"].strip()[:128]
            except (OSError, json.JSONDecodeError):
                pass
        models = [
            {"id": "opus", "label": "Opus", "sub": "Deep reasoning"},
            {"id": "sonnet", "label": "Sonnet", "sub": "Fast & capable"},
            {"id": "haiku", "label": "Haiku", "sub": "Fastest"},
        ]
        if default_model and not any(m["id"] == default_model for m in models):
            models.insert(0, {"id": default_model, "label": default_model, "sub": "Configured"})

    elif adapter == "codex":
        cfg_path = Path.home() / ".codex" / "config.toml"
        if cfg_path.is_file():
            try:
                cfg = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
                if isinstance(cfg.get("model"), str) and cfg["model"].strip():
                    default_model = cfg["model"].strip()[:128]
            except (OSError, tomllib.TOMLDecodeError):
                pass
        cache_path = Path.home() / ".codex" / "models_cache.json"
        if cache_path.is_file():
            try:
                raw = json.loads(cache_path.read_text(encoding="utf-8"))
                entries = raw.get("models", []) if isinstance(raw, dict) else []
                for item in entries:
                    if not isinstance(item, dict):
                        continue
                    if item.get("visibility") not in ("list", None):
                        continue
                    slug = str(item.get("slug") or "").strip()
                    if not slug:
                        continue
                    disp = str(item.get("display_name") or slug).strip()
                    sub = "Default" if slug == default_model else ""
                    models.append({"id": slug[:128], "label": disp[:64], "sub": sub})
                    if len(models) >= 25:
                        break
            except (OSError, json.JSONDecodeError):
                pass

    elif adapter == "antigravity":
        agy_bin = spec.binary or shutil.which("agy")
        if agy_bin:
            try:
                proc = subprocess.run(
                    [agy_bin, "models"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=8,
                    check=False,
                )
                if proc.returncode == 0:
                    for line in proc.stdout.splitlines():
                        if "\t" not in line:
                            continue
                        mid, mlabel = line.split("\t", 1)
                        mid = mid.strip()
                        mlabel = mlabel.strip()
                        if not mid or not mlabel:
                            continue
                        models.append({"id": mid[:128], "label": mlabel[:64], "sub": ""})
                        if len(models) >= 30:
                            break
            except (OSError, subprocess.SubprocessError):
                pass

    elif adapter == "hermes":
        prof_model, prof_provider = _read_hermes_profile_model(spec.profile)
        default_model = spec.api_model or prof_model
        if default_model:
            models.append({
                "id": default_model,
                "label": default_model.rsplit("/", 1)[-1][:48],
                "sub": prof_provider or "Profile default",
            })

    _model_cache[cache_key] = (now, default_model, models)
    return default_model, models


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
    """Load optional ~/.cthru/agents.json in dict, list, or {agents: [...]} shape."""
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


def _parse_transport_overrides(
    cfg: Mapping[str, Any],
    agent_id: str,
    *,
    base_transport: str = "cli",
    base_api_url: str | None = None,
    base_api_key_env: str | None = None,
    base_api_model: str | None = None,
    base_allow_remote_api: bool = False,
    base_explicit: frozenset[str] = frozenset(),
) -> tuple[str, str | None, str | None, str | None, bool, frozenset[str]]:
    """Parse and validate optional Hermes API transport settings from agents.json."""
    if "api_key" in cfg:
        logger.warning(
            "Ignoring plaintext 'api_key' for agent %r in agents.json; use 'api_key_env' instead",
            agent_id,
        )

    explicit = set(base_explicit)

    transport = base_transport
    if "transport" in cfg:
        raw_t = cfg.get("transport")
        if isinstance(raw_t, str) and raw_t.strip().lower() in VALID_TRANSPORTS:
            transport = raw_t.strip().lower()
            explicit.add("transport")
        else:
            logger.warning("Ignoring invalid transport %r for agent %r", raw_t, agent_id)

    api_url = base_api_url
    if "api_url" in cfg:
        raw_url = cfg.get("api_url")
        if raw_url is None or raw_url == "":
            api_url = None
            explicit.add("api_url")
        elif isinstance(raw_url, str) and raw_url.strip():
            api_url = raw_url.strip()
            explicit.add("api_url")
        else:
            logger.warning("Ignoring invalid api_url %r for agent %r", raw_url, agent_id)

    api_key_env = base_api_key_env
    if "api_key_env" in cfg:
        raw_env = cfg.get("api_key_env")
        if raw_env is None or raw_env == "":
            api_key_env = None
            explicit.add("api_key_env")
        elif isinstance(raw_env, str) and ENV_VAR_NAME_RE.fullmatch(raw_env.strip()):
            api_key_env = raw_env.strip()
            explicit.add("api_key_env")
        else:
            logger.warning(
                "Ignoring invalid api_key_env %r for agent %r (must match ^[A-Za-z_][A-Za-z0-9_]*$)",
                raw_env,
                agent_id,
            )

    api_model = base_api_model
    if "api_model" in cfg:
        raw_model = cfg.get("api_model")
        if raw_model is None or raw_model == "":
            api_model = None
            explicit.add("api_model")
        elif isinstance(raw_model, str) and raw_model.strip():
            api_model = raw_model.strip()
            explicit.add("api_model")
        else:
            logger.warning("Ignoring invalid api_model %r for agent %r", raw_model, agent_id)

    allow_remote_api = base_allow_remote_api
    if "allow_remote_api" in cfg:
        raw_remote = cfg.get("allow_remote_api")
        if isinstance(raw_remote, bool):
            allow_remote_api = raw_remote
            explicit.add("allow_remote_api")
        else:
            logger.warning("Ignoring non-boolean allow_remote_api %r for agent %r", raw_remote, agent_id)

    return transport, api_url, api_key_env, api_model, allow_remote_api, frozenset(explicit)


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

            (
                transport,
                api_url,
                api_key_env,
                api_model,
                allow_remote_api,
                explicit_fields,
            ) = _parse_transport_overrides(
                cfg,
                clean_id,
                base_transport=existing.transport,
                base_api_url=existing.api_url,
                base_api_key_env=existing.api_key_env,
                base_api_model=existing.api_model,
                base_allow_remote_api=existing.allow_remote_api,
                base_explicit=existing._explicit_fields,
            )

            installed = existing.installed
            if isinstance(cfg.get("installed"), bool):
                installed = cfg["installed"]
            elif adapter == "mcp" or (adapter == "hermes" and transport == "api"):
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
                transport=transport,
                api_url=api_url,
                api_key_env=api_key_env,
                api_model=api_model,
                allow_remote_api=allow_remote_api,
                _explicit_fields=explicit_fields,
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

        (
            transport,
            api_url,
            api_key_env,
            api_model,
            allow_remote_api,
            explicit_fields,
        ) = _parse_transport_overrides(cfg, clean_id)

        default_color, default_btn_bg, default_chrome = deterministic_palette_for(clean_id)
        bin_path = resolved_bins.get(adapter)
        if isinstance(cfg.get("binary"), str) and cfg["binary"].strip():
            bin_path = cfg["binary"].strip()
        installed = bool(cfg["installed"]) if isinstance(cfg.get("installed"), bool) else (
            True if (adapter == "mcp" or (adapter == "hermes" and transport == "api")) else bool(bin_path)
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
            transport=transport,
            api_url=api_url,
            api_key_env=api_key_env,
            api_model=api_model,
            allow_remote_api=allow_remote_api,
            _explicit_fields=explicit_fields,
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
