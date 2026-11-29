"""State accumulation — `.engagement/state.json`.

Per-stage discovered-asset accumulation feeding engagement_plan's state_delta.
Each stage transition appends what that stage surfaced; the corpus query uses
it to filter (re-enumeration per stage: what applies NOW, from this position).
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

STATE_FILE = ".engagement/state.json"

STAGE_ORDER = ("recon", "enum", "fuzz", "analysis", "verify", "post-foothold")


def _path(vault: Path) -> Path:
    return vault / STATE_FILE


def record_stage_delta(
    vault: Path,
    stage: str,
    discovered_assets: list[str],
    notes: str = "",
) -> dict:
    """Append a stage's discovered assets to the engagement state."""
    path = _path(vault)
    path.parent.mkdir(parents=True, exist_ok=True)
    state = {"stages": []} if not path.exists() else json.loads(path.read_text())
    state["stages"].append({
        "stage": stage,
        "discovered": [a.strip() for a in discovered_assets if a.strip()],
        "notes": notes,
        "recorded": datetime.now(timezone.utc).isoformat(),
    })
    path.write_text(json.dumps(state, indent=2))
    return state


def all_state_tokens(vault: Path) -> list[str]:
    """Union of every discovered asset across all stages — the state_delta."""
    path = _path(vault)
    if not path.exists():
        return []
    state = json.loads(path.read_text())
    tokens: list[str] = []
    for s in state.get("stages", []):
        for a in s.get("discovered", []):
            if a.lower() not in [t.lower() for t in tokens]:
                tokens.append(a)
    return tokens


def current_stage(vault: Path) -> str:
    """The latest recorded stage, or 'recon' if none."""
    path = _path(vault)
    if not path.exists():
        return "recon"
    state = json.loads(path.read_text())
    stages = state.get("stages", [])
    return stages[-1]["stage"] if stages else "recon"
