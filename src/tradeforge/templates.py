"""Markdown templates and the `init` vault scaffolder."""
from __future__ import annotations

import subprocess
from pathlib import Path

# ---------------------------------------------------------------- templates

VAULT_README = """# Tradecraft Vault

Compounding security tradecraft: every engagement makes the next one sharper.

- `Engagements/<target>/findings/F-NNN.md` — findings by target (evidence-enforced)
- `Methods/<name>.md` — technique notes with execution steps and Used In backlinks
- `Research/inbox/P-NNN.md` — ingested papers awaiting triage
- `Advisories/inbox/A-NNN.md` — ingested CVEs/vendor disclosures
- `methodology/` — the engagement discipline (gate, evidence, status verbs)

Status verbs are fixed: **Reported | Vendor-confirmed | Public**.
Never write "patched/fixed" without written vendor sign-off.
Never commit live secrets — `tradeforge close` lint-enforces this.
"""

RESEARCH_INDEX_HEADER = """# Research Index

| P-NNN | Date | Title | Technique class | Actionable | Status | Method link |
|---|---|---|---|---|---|---|
"""

ADVISORY_INDEX_HEADER = """# Advisories Index

| A-NNN | Date | Title | CVE | Technique class | Surface | Status |
|---|---|---|---|---|---|---|
"""

METHODS_INVENTORY = """# Methods Inventory

A living inventory of offensive-security methods. Each method links to a note
with execution steps, prerequisites, and indicators.

## Add new methods

When you discover a new method during an engagement:
1. `tradeforge triage P-NNN --decision promote --method-name "..."` creates it from a paper
2. Or write `Methods/<name>.md` by hand following the template
3. Update Used In when an engagement applies it
"""

PAPER_TEMPLATE = """# P-{NNN}: {TITLE}

- **arXiv:** {ARXIV} (https://arxiv.org/abs/{ARXIV})
- **Published:** {PUBLISHED}
- **Authors:** {AUTHORS}
- **TL;DR:** {{{{FILL}}}}
- **Technique class:** {{{{FILL}}}}
- **Attack surface:** {{{{FILL}}}}
- **What's new:** {{{{FILL}}}}
- **Existing method links:** {{{{FILL}}}}
- **Actionable:** {{{{FILL}}}}
- **Reproducibility:** {{{{FILL}}}}
- **Engagement relevance:** {{{{FILL}}}}
- **Status:** Inbox
- **Date ingested:** {DATE}
"""

ADVISORY_TEMPLATE = """# A-{NNN}: {TITLE}

- **Type:** {TYPE}
- **CVE:** {CVE}
- **Published:** {PUBLISHED}
- **Primary source:** {SOURCE}
- **Threat model:** {{{{FILL}}}}
- **Key findings:** {{{{FILL}}}}
- **Authorized evaluation:** {{{{FILL}}}}
- **Limitations:** {{{{FILL}}}}
- **Technique class:** {{{{FILL}}}}
- **Attack surface:** {{{{FILL}}}}
- **Engagement relevance:** {{{{FILL}}}}
- **Status:** Inbox
- **Date ingested:** {DATE}
"""

FINDING_TEMPLATE = """# F-{NNN}: {TITLE}

- **Target:** {TARGET}
- **Authorization:** {AUTHORIZATION}
- **Vector class:** {VECTOR}
- **CWE:** {CWE}
- **Severity:** {SEVERITY}
- **Chain:** {CHAIN}
- **Evidence:** {EVIDENCE}  (redacted — never commit live secrets)
- **Status:** Reported
- **Cleanup required:** {CLEANUP}
- **Tradecraft note:** {TRADECRAFT_NOTE}
- **Method:** {METHOD}
"""


def render_method_note(method_name: str, source_title: str, note_id: str) -> str:
    return f"""# {method_name}

> [!abstract] Method
> {source_title}

## Prerequisites

{chr(123)}FILL{chr(125)}

## Execution

### Step 1

{chr(123)}FILL{chr(125)}

## Indicators of Vulnerability

{chr(123)}FILL{chr(125)}

## Used In

_(none yet)_

## Findings Generated

_(none yet)_

## References

- [[{note_id}]] — ingested research backing this method
"""


# ---------------------------------------------------------------- scaffolder

VAULT_DIRS = [
    ".tradeforge",
    "Methods",
    "Engagements",
    "Research/inbox",
    "Advisories/inbox",
    "Templates",
    "methodology",
    "recon",
] + [f"Research/triaged/{c}" for c in [
    "skill-poisoning", "prompt-injection", "emerging-surfaces", "reference-only"
]]

GITIGNORE = """.DS_Store
*.pyc
__pycache__/
.venv/
"""


def init_vault(directory: str, demo: bool = False) -> dict:
    """Scaffold a vault at `directory`. With demo=True, ingest two live seeds."""
    root = Path(directory).expanduser().resolve()
    marker = root / ".tradeforge"
    if marker.is_dir():
        raise SystemExit(f"error: {root} is already a tradeforge vault")
    root.mkdir(parents=True, exist_ok=True)
    for d in VAULT_DIRS:
        (root / d).mkdir(parents=True, exist_ok=True)

    (root / "README.md").write_text(VAULT_README)
    (root / "Methods/Methods-Inventory.md").write_text(METHODS_INVENTORY)
    (root / "Research/inbox/Research-Index.md").write_text(RESEARCH_INDEX_HEADER)
    (root / "Advisories/inbox/Advisories-Index.md").write_text(ADVISORY_INDEX_HEADER)
    (root / "Templates/F-NNN-finding.md").write_text(
        FINDING_TEMPLATE.format(
            NNN="NNN", TITLE="{{{{FILL}}}}", TARGET="{{{{FILL}}}}", AUTHORIZATION="{{{{FILL}}}}",
            VECTOR="{{{{FILL}}}}", CWE="{{{{FILL}}}}", SEVERITY="{{{{FILL}}}}", CHAIN="{{{{FILL}}}}",
            EVIDENCE="{{{{FILL}}}}", CLEANUP="{{{{FILL}}}}", TRADECRAFT_NOTE="{{{{FILL}}}}", METHOD="{{{{FILL}}}}",
        )
    )
    (root / ".gitignore").write_text(GITIGNORE)
    # copy methodology pack from package data
    import importlib.resources as _res
    mdir = root / "methodology"
    for name in ("engagement-handoff.md", "executor-contract.md"):
        src = _res.files("tradeforge") / "methodology" / name
        (mdir / name).write_bytes(src.read_bytes())
    # canary registry + drill registry (empty, documented)
    (root / ".tradeforge/canaries.txt").write_text(
        "# One known canary value per line (from your blue team).\n"
        "# deception_check greps discoveries against these — match = likely-deception.\n"
    )

    # git: reuse an existing repo if the parent is one; otherwise init
    if not (root / ".git").exists():
        try:
            subprocess.run(["git", "init"], cwd=root, capture_output=True, check=True)
        except (subprocess.CalledProcessError, FileNotFoundError):
            pass  # git optional; the vault still works

    result = {"vault": str(root), "dirs_created": len(VAULT_DIRS)}

    if demo:
        from . import ingest

        paper = ingest.fetch_paper(root, "2611.11506")  # PlanTERS
        advisory = ingest.fetch_advisory(root, "CVE-2026-128100")  # Vault ACL bypass
        result["seed_paper"] = paper["note"]
        result["seed_advisory"] = advisory["note"]

    result["next"] = "review & commit: cd " + str(root) + " && git add -A && git commit -m 'init vault'"
    return result
