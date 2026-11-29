"""Coverage gate — the declared-asset matrix that refuses to close while
surface is untested.

v0.2 lethality core: ARTEX/Cairn stop when their planner is satisfied;
sauron refuses to close until every declared item is finding-or-evidence.

State lives in `.engagement/coverage.json`:
    {"items": [{"id": "...", "surface": "...", "stage": "...", "method_ref": "...",
                "title": "...", "tested": false, "executor": null, "evidence": null,
                "finding": null, "clean": false}]}
"""
from __future__ import annotations

import json
from pathlib import Path

COVERAGE_FILE = ".engagement/coverage.json"

STAGES = ("recon", "enum", "fuzz", "analysis", "verify", "post-foothold")


def _cov_path(vault: Path) -> Path:
    return vault / COVERAGE_FILE


def init_matrix(vault: Path, items: list[dict]) -> dict:
    """Create/reset the coverage matrix from plan items."""
    path = _cov_path(vault)
    path.parent.mkdir(parents=True, exist_ok=True)
    state = {"items": []}
    for it in items:
        state["items"].append({
            "id": it.get("id") or it.get("title", "item")[:48],
            "surface": it.get("surface", ""),
            "stage": it.get("stage", "recon"),
            "method_ref": it.get("method_ref", ""),
            "title": it.get("title", ""),
            "tested": False,
            "executor": None,
            "evidence": None,
            "finding": None,
            "clean": False,
        })
    path.write_text(json.dumps(state, indent=2))
    return state


def load(vault: Path) -> dict:
    path = _cov_path(vault)
    if not path.exists():
        return {"items": []}
    return json.loads(path.read_text())


def mark_tested(vault: Path, item_id: str, executor: str, evidence: str,
                 finding: str | None = None, clean: bool = False) -> dict:
    """Mark an item tested with evidence; persist; return status().

    Each call appends an attempt record — cross-validation dispatches the
    same item to several executors and every attempt is attributed.
    """
    state = load(vault)
    for it in state["items"]:
        if it["id"] == item_id:
            it["tested"] = True
            it["executor"] = executor
            it["evidence"] = evidence
            it["finding"] = finding
            it["clean"] = clean
            it.setdefault("attempts", []).append({
                "executor": executor, "evidence": evidence,
                "finding": finding, "clean": clean,
            })
            break
    else:
        raise KeyError(f"item not in coverage matrix: {item_id}")
    _cov_path(vault).write_text(json.dumps(state, indent=2))
    return status(vault)


def status(vault: Path) -> dict:
    """Return {complete, untested, tested, by_executor, summary}.

    by_executor counts every attempt (cross-validation shows all executors
    that touched each item, not just the primary attribution).
    """
    state = load(vault)
    items = state.get("items", [])
    untested = [it for it in items if not it.get("tested")]
    tested = [it for it in items if it.get("tested")]
    by_executor: dict[str, int] = {}
    for it in tested:
        attempts = it.get("attempts")
        if attempts:
            for a in attempts:
                ex = a.get("executor") or "unknown"
                by_executor[ex] = by_executor.get(ex, 0) + 1
        else:
            ex = it.get("executor") or "unknown"
            by_executor[ex] = by_executor.get(ex, 0) + 1
    return {
        "complete": not untested and len(items) > 0,
        "total": len(items),
        "tested": len(tested),
        "untested": [it["id"] for it in untested],
        "by_executor": by_executor,
        "summary": (
            f"all {len(items)} items tested"
            if not untested and items
            else f"{len(untested)} of {len(items)} items untested"
        ),
    }


def untested_items(vault: Path) -> list[dict]:
    """The return-to-untested list: what the executor gets sent back to."""
    return [it for it in load(vault).get("items", []) if not it.get("tested")]
