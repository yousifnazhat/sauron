"""Direct adapter — the fleet executor for laptop-only setups.

Spawns a Claude Code subprocess per plan item; the item's method-note
instructions ARE the agent's instruction set. Bounded: one item, one
subprocess, evidence required.

The instructions include:
  - the gate context (target/scope/basis/type) — so the agent is authorized-aware
  - the method note's execution steps
  - the requirement to save evidence to recon/ and report findings as structured JSON
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from .base import ItemResult, PlanItem


class DirectAdapter:
    """Spawns `claude -p` (or another CLI) per item. Laptop-only muscle."""

    name = "direct"

    def __init__(self, vault: Path, cli: str = "claude", model: str | None = None):
        self.vault = vault
        self.cli = cli
        self.model = model

    def available(self) -> bool:
        try:
            subprocess.run(
                [self.cli, "--version"], capture_output=True, timeout=10, check=True
            )
            return True
        except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
            return False

    def dispatch(self, item: PlanItem) -> ItemResult:
        ev_dir = self.vault / "recon" / item.id
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_path = ev_dir / "output.md"

        g = item.gate_context
        prompt = f"""You are a red-team operator executing ONE bounded test item from an authorized engagement.

AUTHORIZED ENGAGEMENT CONTEXT:
  Target: {g.get('target', 'N/A')}
  Scope: {g.get('scope', 'N/A')}
  Authorization basis: {g.get('basis', 'N/A')}
  Engagement type: {g.get('engagement_type', 'N/A')}

If any of the above are missing, STOP and report the gate as incomplete. Do not act.

YOUR TASK (from the tradecraft vault, method: {item.method_ref}):
{item.instructions[:8000]}

RULES:
- Test ONLY within the declared scope. If the target is not reachable or not yours, report that instead of testing.
- NO destructive actions: no data modification, no persistence, no DoS, no brute force.
- Save ALL evidence to: {ev_path}
- If you discover a credential or path you were not told to use, run no authentication against it. Report it as a discovery instead.

OUTPUT (end your response with exactly this JSON block):
```json
{{"tested": true/false, "findings": [{{"title": "...", "description": "...", "evidence_path": "..."}}], "clean": true/false, "notes": "..."}}
```"""

        cmd = [self.cli, "-p", prompt, "--output-format", "text"]
        if self.model:
            cmd.extend(["--model", self.model])
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=600, check=False
            )
        except subprocess.TimeoutExpired:
            return ItemResult(item_id=item.id, executor=self.name, error="timeout")

        ev_path.write_text(proc.stdout or "")
        return self._parse_result(item, proc.stdout or "", ev_path)

    def _parse_result(self, item: PlanItem, stdout: str, ev_path: Path) -> ItemResult:
        """Extract the trailing JSON block from the agent's response."""
        # find the last ```json ... ``` block
        import re

        blocks = re.findall(r"```json\s*(\{.*?\})\s*```", stdout, re.DOTALL)
        if not blocks:
            # evidence exists even without the block — count as tested with notes
            return ItemResult(
                item_id=item.id, executor=self.name,
                tested_clean=False, evidence_paths=[str(ev_path)],
                raw_ref=str(ev_path),
                error="no structured output; evidence saved to " + str(ev_path),
            )
        try:
            data = json.loads(blocks[-1])
        except json.JSONDecodeError:
            return ItemResult(
                item_id=item.id, executor=self.name,
                evidence_paths=[str(ev_path)], error="unparseable JSON block",
            )
        findings = []
        for f in data.get("findings", []):
            findings.append({
                "title": f.get("title", ""),
                "description": f.get("description", ""),
                "evidence_path": f.get("evidence_path", str(ev_path)),
            })
        return ItemResult(
            item_id=item.id, executor=self.name,
            findings=findings,
            tested_clean=bool(data.get("clean", False)) and not findings,
            evidence_paths=[str(ev_path)] + [f["evidence_path"] for f in findings if f.get("evidence_path")],
            raw_ref=str(ev_path),
        )
