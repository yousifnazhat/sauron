"""Vault primitives: resolution, IDs, indexes, slugify, triage.

Every other module (gate, ingest, lint, deception, cli, mcp_server) calls
these functions — never re-implement them.
"""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

VAULT_MARKER = ".tradeforge"

TRIAGED_CLASSES = [
    "skill-poisoning",
    "prompt-injection",
    "emerging-surfaces",
    "reference-only",
]

RESEARCH_INDEX = "Research/inbox/Research-Index.md"
ADVISORY_INDEX = "Advisories/inbox/Advisories-Index.md"


def resolve_vault(explicit: str | None = None) -> Path:
    """Resolve the vault directory: --vault flag -> env -> nearest ancestor marker."""
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if not (p / VAULT_MARKER).is_dir():
            raise SystemExit(f"error: {p} is not a tradeforge vault (no {VAULT_MARKER}/ marker). Run: tradeforge init {p}")
        return p
    env = os.environ.get("TRADEFORGE_VAULT")
    if env:
        p = Path(env).expanduser().resolve()
        if not (p / VAULT_MARKER).is_dir():
            raise SystemExit(f"error: TRADEFORGE_VAULT={env} is not a tradeforge vault (no {VAULT_MARKER}/ marker).")
        return p
    cur = Path.cwd().resolve()
    for candidate in [cur, *cur.parents]:
        if (candidate / VAULT_MARKER).is_dir():
            return candidate
    raise SystemExit(
        "error: no tradeforge vault found. Pass --vault, set TRADEFORGE_VAULT, "
        "or run from inside a vault. Create one with: tradeforge init <dir>"
    )


_ID_PATTERNS = {
    "P": re.compile(r"^P-(\d{3,})"),
    "A": re.compile(r"^A-(\d{3,})"),
    "F": re.compile(r"^F-(\d{3,})"),
}


def next_id(vault: Path, kind: str) -> str:
    """Scan the vault for the highest NNN of this kind; return kind-(max+1)."""
    if kind not in _ID_PATTERNS:
        raise ValueError(f"unknown id kind: {kind}")
    pat = _ID_PATTERNS[kind]
    highest = 0
    if kind == "P":
        paths = list((vault / "Research/inbox").glob("P-*.md")) + [
            p for c in TRIAGED_CLASSES for p in (vault / "Research/triaged" / c).glob("P-*.md")
        ]
    elif kind == "A":
        paths = list((vault / "Advisories/inbox").glob("A-*.md"))
    else:  # F: per-target findings, take the global max across targets
        paths = (vault / "Engagements").glob("*/findings/F-*.md")
    for p in paths:
        m = pat.match(p.name)
        if m:
            highest = max(highest, int(m.group(1)))
    return f"{kind}-{highest + 1:03d}"


def slugify(title: str) -> str:
    """lowercase, alnum+hyphen, <=48 chars."""
    s = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return s[:48].rstrip("-") or "untitled"


_INDEX_PATHS = {"research": RESEARCH_INDEX, "advisory": ADVISORY_INDEX}


def read_index(vault: Path, kind: str) -> list[list[str]]:
    """Read table rows (pipe-split cells) from an index file."""
    path = vault / _INDEX_PATHS[kind]
    if not path.exists():
        return []
    rows = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line.startswith("|") and not re.match(r"^\|[\s\-|:]+\|$", line) and "---" not in line:
            cells = [c.strip() for c in line.strip("|").split("|")]
            # skip header rows (first cell is the id header like P-NNN)
            if cells and re.match(r"^[PAF]-", cells[0]):
                rows.append(cells)
    return rows


def update_index(vault: Path, kind: str, row: list[str]) -> None:
    """Append one table row to the index file. Row cells are used verbatim."""
    path = vault / _INDEX_PATHS[kind]
    path.parent.mkdir(parents=True, exist_ok=True)
    line = "| " + " | ".join(row) + " |"
    text = path.read_text() if path.exists() else ""
    text = text.rstrip("\n")
    if text:
        text += "\n"
    path.write_text(text + line + "\n")


def _flip_status(path: Path, new_status: str) -> None:
    """Flip '- **Status:** X' to the new status in a note file."""
    text = path.read_text()
    text, n = re.subn(
        r"(- \*\*Status:\*\*) .+", rf"\1 {new_status}", text, count=1
    )
    if n == 0:  # non-bold form
        text, n = re.subn(r"(\*\*Status\*\*:?) .+", rf"\1 {new_status}", text, count=1)
    if n == 0:
        text += f"\n- **Status:** {new_status}\n"
    path.write_text(text)


def triage_note(
    vault: Path,
    note_id: str,
    decision: str,
    method_name: str | None = None,
    note_class: str = "emerging-surfaces",
) -> dict:
    """Triage a research note: promote -> method note; append -> reference on
    an existing method; reference -> reference-only. Moves the note into
    Research/triaged/<class>/ and flips its Status line."""
    kind = note_id.split("-")[0]
    if kind != "P":
        raise SystemExit(f"error: triage applies to research notes (P-NNN), got {note_id}")

    src = None
    for candidate in [vault / "Research/inbox"] + [
        vault / "Research/triaged" / c for c in TRIAGED_CLASSES
    ]:
        for p in candidate.glob(f"{note_id}*.md"):
            src = p
            break
        if src:
            break
    if src is None:
        raise SystemExit(f"error: note {note_id} not found anywhere in the vault")

    if note_class not in TRIAGED_CLASSES:
        raise SystemExit(f"error: --class must be one of {TRIAGED_CLASSES}")

    dst_dir = vault / "Research/triaged" / ("reference-only" if decision == "reference" else note_class)
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst = dst_dir / src.name

    result: dict = {"note": str(src), "moved_to": str(dst), "decision": decision}

    if decision == "promote":
        if not method_name:
            raise SystemExit("error: --method-name is required for promote")
        from . import templates

        methods_dir = vault / "Methods"
        methods_dir.mkdir(parents=True, exist_ok=True)
        method_path = methods_dir / f"{method_name}.md"
        if method_path.exists():
            raise SystemExit(f"error: method already exists: {method_path}")
        # pull the note's title from its first heading
        title = src.stem
        first = src.read_text().splitlines()
        for line in first:
            if line.startswith("# "):
                title = line[2:].strip()
                break
        method_path.write_text(templates.render_method_note(method_name, title, note_id))
        result["method_created"] = str(method_path)
        new_status = "Promoted-to-method"
    elif decision == "append":
        if not method_name:
            raise SystemExit("error: --method-name is required for append")
        method_path = vault / "Methods" / f"{method_name}.md"
        if not method_path.exists():
            raise SystemExit(f"error: method does not exist: {method_path}")
        text = method_path.read_text().rstrip("\n")
        ref_line = f"- [[{note_id}]] — ingested research backing this method"
        if "## References" not in text:
            text += f"\n\n## References\n{ref_line}\n"
        else:
            text += f"\n{ref_line}\n"
        method_path.write_text(text + "\n")
        result["method_updated"] = str(method_path)
        new_status = "Appended-to-method"
    elif decision == "reference":
        new_status = "Reference-only"
    else:
        raise SystemExit(f"error: decision must be promote|append|reference, got {decision}")

    shutil.move(str(src), str(dst))
    _flip_status(dst, new_status)
    result["status"] = new_status
    return result
