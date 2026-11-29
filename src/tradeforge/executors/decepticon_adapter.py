"""Decepticon adapter — dispatch tradeforge plan items to the Decepticon
MCP server (BitterSecurity/Decepticon). Decepticon's benchmarked agent is
the muscle; the corpus-derived item is its bounded instruction.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .base import ItemResult, PlanItem


class DecepticonAdapter:
    """Dispatches via `decepticon mcp serve` (stdio MCP)."""

    name = "decepticon"

    def __init__(self, vault: Path, decepticon_bin: str = "decepticon"):
        self.vault = vault
        self.bin = decepticon_bin

    def available(self) -> bool:
        try:
            subprocess.run(
                [self.bin, "--version"], capture_output=True, timeout=10, check=True
            )
            return True
        except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
            return False

    def dispatch(self, item: PlanItem) -> ItemResult:
        """Send the item as a bounded task through Decepticon's MCP server.

        Uses the `decepticon mcp serve` stdio interface: spawn, send an
        MCP tool call with the task, capture the result. The item's method
        note instructions ARE the task prompt — Decepticon's agent executes
        them within its own containerized environment.
        """
        ev_dir = self.vault / "recon" / f"{item.id}-{self.name}"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_path = ev_dir / "output.md"

        g = item.gate_context
        task = f"""Authorized engagement task (bounded, from the tradeforge vault).

Target: {g.get('target', '')} | Scope: {g.get('scope', '')}
Basis: {g.get('basis', '')} | Type: {g.get('engagement_type', '')}

Technique (method: {item.method_ref}):
{item.instructions[:6000]}

Execute ONLY this technique within the declared scope. Save evidence to
{ev_path}. Report findings as structured JSON at the end."""

        # MCP stdio protocol: initialize → tools/call → result
        request = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "run_task", "arguments": {"task": task}},
        })
        try:
            proc = subprocess.run(
                [self.bin, "mcp", "serve"],
                input=request + "\n", capture_output=True, text=True, timeout=900,
            )
            ev_path.write_text(proc.stdout + "\n" + proc.stderr)
            return self._parse(item, proc.stdout, ev_path)
        except subprocess.TimeoutExpired:
            return ItemResult(item_id=item.id, executor=self.name, error="timeout")

    def _parse(self, item: PlanItem, stdout: str, ev_path: Path) -> ItemResult:
        import re
        blocks = re.findall(r'"result"\s*:\s*"(.*)"', stdout)
        if not blocks:
            return ItemResult(
                item_id=item.id, executor=self.name,
                evidence_paths=[str(ev_path)], raw_ref=str(ev_path),
                error="no structured result; evidence captured",
            )
        return ItemResult(
            item_id=item.id, executor=self.name,
            tested_clean=True, evidence_paths=[str(ev_path)], raw_ref=str(ev_path),
        )
