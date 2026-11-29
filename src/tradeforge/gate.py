"""Authorization gate: the 4-field contract.

No engagement action proceeds until target/scope/basis/engagement_type are
all recorded. tradeforge never executes attack tools itself — the gate is the
contract executors are instructed (via methodology/) to check before dispatch.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

REQUIRED_FIELDS = ("target", "scope", "basis", "engagement_type")

ALIAS = {"type": "engagement_type"}  # accept --type as shorthand


def _state_path(vault: Path) -> Path:
    return vault / ".engagement" / "current.json"


def record(vault: Path, **fields) -> dict:
    """Fill any non-empty provided fields; persist; return status()."""
    path = _state_path(vault)
    path.parent.mkdir(parents=True, exist_ok=True)
    state = {}
    if path.exists():
        state = json.loads(path.read_text() or "{}")
    for key in REQUIRED_FIELDS:
        incoming = fields.get(key) or fields.get(ALIAS.get(key, key))
        if incoming:
            state[key] = incoming
    if "opened" not in state:
        state["opened"] = datetime.now(timezone.utc).isoformat()
    path.write_text(json.dumps(state, indent=2) + "\n")
    return status(vault)


def status(vault: Path) -> dict:
    path = _state_path(vault)
    if not path.exists():
        return {
            "complete": False,
            "missing": list(REQUIRED_FIELDS),
            "note": "no engagement opened — record the four required fields first",
        }
    state = json.loads(path.read_text())
    missing = [f for f in REQUIRED_FIELDS if not state.get(f)]
    out = {
        "complete": not missing,
        "missing": missing,
        **{f: state.get(f, "") for f in REQUIRED_FIELDS},
        "opened": state.get("opened", ""),
    }
    if not missing:
        out["note"] = (
            "engagement authorized per recorded gate. Dispatch active tools against "
            "the declared target/scope only."
        )
    return out


def clear(vault: Path) -> dict:
    """Archive current.json to .engagement/<ISO>.json (audit trail)."""
    path = _state_path(vault)
    if not path.exists():
        raise SystemExit("error: no open engagement to clear")
    state = json.loads(path.read_text())
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archive = path.parent / f"{stamp}.json"
    path.rename(archive)
    return {"archived": str(archive), "engagement": state}
