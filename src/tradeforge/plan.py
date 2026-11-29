"""Engagement plan — the corpus-driven attack checklist.

`engagement_plan(surface, stage, state_delta)` queries the vault's Methods,
Research triaged notes, and Advisories, filtered by surface AND stage AND
live-state tokens, returning ordered attack items. This is Gate 0 turned
active: the corpus stops being a reference and becomes the weapon load.

The lethality delta: ARTEX/Cairn replan from state × model-baseline
knowledge; tradeforge replans from state × the compounded corpus.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import coverage

# Stage → which corpus sources and which method-note sections apply
_STAGE_HINTS = {
    "recon":       ("prerequisites", "indicators"),
    "enum":        ("execution", "indicators"),
    "fuzz":        ("execution",),
    "analysis":    ("execution", "indicators"),
    "verify":      ("execution",),
    "post-foothold": ("execution",),
}

_SURFACE_KEYWORDS = {
    "web": ("http", "web", "api", "rest", "graphql", "cookie", "oauth"),
    "cloud": ("aws", "azure", "gcp", "iam", "s3", "bucket", "kubernetes", "eks", "mcp-server"),
    "mlops": ("ml", "sagemaker", "azureml", "training", "model", "dataset", "pickle", "oidc", "pipeline"),
    "llm-agent": ("llm", "agent", "prompt", "skill", "tool", "rag", "embedding", "mcp"),
    "mobile": ("apk", "android", "firebase", "ios"),
    "binary": ("ghidra", "radare", "jadx", "elf", "native", "decompile"),
}


def engagement_plan(
    vault: Path,
    surface: str = "",
    stage: str = "recon",
    state_delta: list[str] | None = None,
) -> dict:
    """Return ordered plan items from the corpus, filtered by surface/stage/state.

    Items come from:
      1. Methods/<name>.md — each becomes an item keyed on its surface tags
      2. Research/triaged/<class>/P-*.md — notes with 'Actionable: yes' become items
      3. Advisories/inbox/A-*.md — advisories whose surface/class matches
    """
    if stage not in coverage.STAGES:
        raise SystemExit(f"error: stage must be one of {coverage.STAGES}, got {stage}")

    state_tokens = {t.lower().strip() for t in (state_delta or []) if t.strip()}
    items: list[dict] = []

    # 1. Methods
    for p in sorted((vault / "Methods").glob("*.md")):
        text = p.read_text(errors="replace").lower()
        tags = _match_tags(text, surface, state_tokens)
        if not tags:
            continue
        items.append({
            "id": _slug_item(p.stem),
            "title": p.stem,
            "surface": tags[0],
            "stage": stage,
            "method_ref": f"Methods/{p.name}",
            "kind": "method",
            "hint_sections": _STAGE_HINTS[stage],
        })

    # 2. Triaged research (Actionable: yes)
    for pd in sorted((vault / "Research/triaged").glob("*/P-*.md")):
        raw = pd.read_text(errors="replace")
        if "actionable: yes" not in raw.lower().replace("*", "").replace(" ", " ").lower():
            # allow both '- **Actionable:** yes' and 'Actionable: yes'
            m = re.search(r"actionable:\*{0,2}\s*(yes|no[^|]*)", raw, re.IGNORECASE)
            if not m or not m.group(1).strip().lower().startswith("yes"):
                continue
        text = raw.lower()
        tags = _match_tags(text, surface, state_tokens)
        if not tags:
            continue
        first = ""
        for line in raw.splitlines():
            if line.startswith("# "):
                first = line[2:].strip()
                break
        items.append({
            "id": _slug_item(pd.stem),
            "title": first or pd.stem,
            "surface": tags[0],
            "stage": stage,
            "method_ref": f"Research/triaged/{pd.parent.name}/{pd.name}",
            "kind": "research",
            "hint_sections": _STAGE_HINTS[stage],
        })

    # 3. Advisories (skip {FILL}-only ones — unreviewed)
    for p in sorted((vault / "Advisories/inbox").glob("A-*.md")):
        raw = p.read_text(errors="replace")
        if "{FILL}" in raw:
            continue
        text = raw.lower()
        tags = _match_tags(text, surface, state_tokens)
        if not tags:
            continue
        first = ""
        for line in raw.splitlines():
            if line.startswith("# "):
                first = line[2:].strip()
                break
        items.append({
            "id": _slug_item(p.stem),
            "title": first or p.stem,
            "surface": tags[0],
            "stage": stage,
            "method_ref": f"Advisories/inbox/{p.name}",
            "kind": "advisory",
            "hint_sections": _STAGE_HINTS[stage],
        })

    return {
        "surface": surface,
        "stage": stage,
        "state_delta": sorted(state_tokens),
        "items": items,
        "count": len(items),
        "note": (
            "plan generated from the corpus. Dispatch items via `tradeforge run`. "
            "Close refuses until every item is finding-or-evidence (coverage gate)."
        ),
    }


def _match_tags(text: str, surface: str, state_tokens: set[str]) -> list[str]:
    """Return matching tags: explicit surface match OR any state-token hit."""
    tags: list[str] = []
    if surface:
        s = surface.lower()
        keys = _SURFACE_KEYWORDS.get(s, (s,))
        if any(k in text for k in keys):
            tags.append(s)
    if not tags and state_tokens:
        # state tokens are live-discovered assets — any hit makes the item applicable
        for tok in state_tokens:
            if tok and tok in text:
                tags.append(tok)
                break
    return tags


def _slug_item(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:48]


def render_item_instructions(vault: Path, method_ref: str) -> str:
    """Render a plan item's instructions from its method note."""
    p = vault / method_ref
    if not p.exists():
        return f"(method note missing: {method_ref})"
    return p.read_text(errors="replace")
