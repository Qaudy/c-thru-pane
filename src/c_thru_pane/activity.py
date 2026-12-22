"""Durable activity log: what agents did, one JSON object per line, private to the user."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Iterator

MAX_BYTES = 5_000_000


def activity_path(config_dir: Path) -> Path:
    return config_dir / "activity.jsonl"


def append_activity(config_dir: Path, entry: dict[str, Any]) -> None:
    path = activity_path(config_dir)
    if not config_dir.is_dir():
        return
    if path.exists() and path.stat().st_size > MAX_BYTES:  # keep one older file
        os.replace(path, path.with_name("activity.old.jsonl"))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")


def read_activity(config_dir: Path) -> Iterator[dict[str, Any]]:
    """Oldest first; a line cut short by a crash is skipped."""
    for name in ("activity.old.jsonl", "activity.jsonl"):
        path = config_dir / name
        if not path.is_file():
            continue
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if isinstance(entry, dict):
                    yield entry
