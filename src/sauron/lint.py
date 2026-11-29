"""Redaction lint + engagement close (dedup, backlinks, lint, archive).

The redaction abort is a security property, not a nicety: close refuses to
complete while any file under Engagements/ contains live-secret patterns.
"""
from __future__ import annotations

import hashlib
import re
import shutil
from pathlib import Path

from . import gate, vault as V

SECRET_PATTERNS = [
    ("stripe_live_key", re.compile(r"pk_live_[A-Za-z0-9]+")),
    ("firebase_api_key", re.compile(r"AIzaSy[A-Za-z0-9_-]{20,}")),
    ("openrouter_key", re.compile(r"sk-or-v1-[A-Za-z0-9-]+")),
    ("openai_style_key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("aws_access_key", re.compile(r"AKIA[A-Z0-9]{16}")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.")),
]

FORBIDDEN_STATUS = re.compile(r"Status:.*(patched|fixed|remediated)")


def lint_files(paths: list[Path]) -> list[dict]:
    """Return a list of {file, line, pattern, snippet} violations."""
    findings: list[dict] = []
    for p in paths:
        if not p.is_file():
            continue
        for lineno, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
            for name, pat in SECRET_PATTERNS:
                if pat.search(line):
                    findings.append({
                        "file": str(p), "line": lineno, "pattern": name,
                        "snippet": line.strip()[:80],
                    })
    return findings


def close_engagement(vault: Path) -> dict:
    """Dedup findings, backlink methods, redaction-lint, archive the gate."""
    target = _current_target(vault)
    fdir = vault / "Engagements" / target / "findings"
    if not fdir.is_dir():
        raise SystemExit(f"error: no findings directory for target '{target}'")

    # 1. dedup on target::vector::sha256(evidence)[:16]
    findings = sorted(fdir.glob("F-*.md"))
    merged = _dedup(vault, target, fdir, findings)

    # 2. method backlinks: for each finding, append to its method's Used In
    backlinks = _backlink_methods(vault, target, fdir)

    # 3. redaction lint across every file in the target's engagement tree
    viol = lint_files([p for p in (vault / "Engagements" / target).rglob("*.md")])
    if viol:
        raise SystemExit(
            "error: redaction lint failed — refusing to close with live secrets:\n"
            + "\n".join(f"  {v['file']}:{v['line']} [{v['pattern']}] {v['snippet']}" for v in viol)
        )
    # forbidden status verbs
    for p in findings:
        for line_no, line in enumerate(p.read_text().splitlines(), 1):
            if FORBIDDEN_STATUS.search(line):
                raise SystemExit(
                    f"error: {p.name}:{line_no} claims '{line.strip()[:60]}' — "
                    "'patched/fixed/remediated' requires written vendor sign-off"
                )

    # 4. archive the gate
    archived = gate.clear(vault)

    return {
        "target": target,
        "findings_total": len(findings),
        "findings_merged": merged,
        "backlinks": backlinks,
        "lint": "clean",
        "gate_archived": archived["archived"],
        "next": "review & commit: git add -A && git commit -m 'close engagement: " + target + "'",
    }


def _current_target(vault: Path) -> str:
    path = vault / ".engagement" / "current.json"
    if not path.exists():
        raise SystemExit("error: no open engagement — record the gate first")
    import json
    return json.loads(path.read_text())["target"]


def _dedup(vault: Path, target: str, fdir: Path, findings: list[Path]) -> int:
    """Merge exact duplicates (same target+vector+evidence hash)."""
    by_key: dict[str, Path] = {}
    evidence_of: dict[str, str] = {}
    merged = 0
    for p in findings:
        text = p.read_text()
        vector = _field(text, "Vector class")
        ev = _field(text, "Evidence")
        try:
            digest = hashlib.sha256((vault / ev).read_bytes()).hexdigest()[:16] if ev else ""
        except OSError:
            digest = ""
        key = f"{target}::{vector}::{digest}"
        if key in by_key:
            # merge: append the duplicate's evidence path to the kept finding
            keeper, loser = by_key[key], p
            kt = keeper.read_text().rstrip("\n")
            loser_note = f"  (merged duplicate: {loser.name}, evidence appended below)"
            # append loser's evidence line into keeper's Evidence field
            kt = re.sub(
                r"(- \*\*Evidence:\*\* .+)()",
                lambda m: m.group(1),
                kt,
            )
            keeper.write_text(kt + f"\n- **Evidence (merged from {loser.name}):** {ev}\n")
            loser.unlink()
            merged += 1
        else:
            by_key[key] = p
            evidence_of[p.name] = ev
    return merged


def _field(text: str, field: str) -> str:
    m = re.search(rf"- \*\*{re.escape(field)}:\*\* (.+)", text)
    return m.group(1).strip() if m else ""


def _backlink_methods(vault: Path, target: str, fdir: Path) -> list[str]:
    """For each finding with a Method field, append the engagement to that
    method's Used In section."""
    linked = []
    for p in sorted(fdir.glob("F-*.md")):
        text = p.read_text()
        method = _field(text, "Method")
        if not method or method.startswith("{"):
            continue
        mpath = vault / "Methods" / f"{method}.md"
        if not mpath.exists():
            continue
        mtext = mpath.read_text().rstrip("\n")
        entry = f"- [[{target} engagement]]"
        if "_(none yet)_" in mtext:
            mtext = mtext.replace("## Findings Generated\n\n_(none yet)_",
                                  f"## Findings Generated\n\n{entry}")
        else:
            mtext += f"\n{entry}\n"
        # append into the Findings Generated section (or at end if heading missing)
        if "## Findings Generated" not in mtext:
            mtext += f"\n## Findings Generated\n\n{entry}\n"
        mpath.write_text(mtext + ("\n" if not mtext.endswith("\n") else ""))
        linked.append(method)
    return linked
