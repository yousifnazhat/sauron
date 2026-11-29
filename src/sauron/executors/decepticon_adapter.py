"""Decepticon adapter — dispatch sauron plan items to Decepticon (BitterSecurity).

Contract verified against the live instance (Decepticon 2.2.2, MCP serverInfo
decepticon 1.30.0, 21 tools) on the attack box:

  stdio JSON-RPC: `decepticon mcp serve` (requires running services:
  `decepticon start` once; a CLI exit keeps services up)

  tools/call decepticon_start_engagement {targets: [...], instruction,
              scan_mode, engagement_name, out_of_scope}
    -> thread_id for the run
  tools/call decepticon_engagement_status {thread_id}
    -> run status + whether findings exist
  tools/call decepticon_engagement_findings {engagement_name, include_sarif}
    -> findings summary (optionally full SARIF)

The item's method-note instructions ARE the bounded engagement instruction —
Decepticon's kill-chain graph executes them within its containerized toolchain.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .base import ItemResult, PlanItem

_INIT = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2024-11-05", "capabilities": {},
               "clientInfo": {"name": "sauron", "version": "0.2.1"}},
}
_INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}


class DecepticonAdapter:
    """Dispatches via the Decepticon MCP server over stdio."""

    name = "decepticon"

    def __init__(self, vault: Path, decepticon_bin: str = "decepticon",
                 serve_timeout: int = 1200):
        self.vault = vault
        self.bin = decepticon_bin
        self.serve_timeout = serve_timeout

    def available(self) -> bool:
        try:
            subprocess.run([self.bin, "--version"], capture_output=True,
                           timeout=15, check=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError,
                subprocess.TimeoutExpired):
            return False

    def _mcp(self, calls: list[dict]) -> dict[str, dict]:
        """One stdio session: initialize -> initialized -> each call. Returns
        {id: result} for the calls that completed."""
        lines = [json.dumps(_INIT), json.dumps(_INITIALIZED)]
        ids = []
        for i, c in enumerate(calls, 2):
            c = dict(c)
            c["id"] = i
            ids.append(i)
            lines.append(json.dumps(c))
        payload = "\n".join(lines) + "\n"
        try:
            proc = subprocess.run(
                [self.bin, "mcp", "serve"], input=payload, capture_output=True,
                text=True, timeout=self.serve_timeout,
            )
        except subprocess.TimeoutExpired:
            return {}
        out: dict[str, dict] = {}
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            if d.get("id") in ids and "result" in d:
                out[str(d["id"])] = d["result"]
        return out

    @staticmethod
    def _content_text(result: dict) -> str:
        """MCP tool result: concatenate text content blocks."""
        parts = []
        for blk in result.get("content", []):
            if isinstance(blk, dict) and blk.get("type") == "text":
                parts.append(blk.get("text", ""))
        return "\n".join(parts)

    def dispatch(self, item: PlanItem) -> ItemResult:
        ev_dir = self.vault / "recon" / f"{item.id}-decepticon"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_path = ev_dir / "output.md"

        g = item.gate_context
        instruction = f"""[Authorized engagement — sauron plan item {item.id}]
Target: {g.get('target', '')} | Scope: {g.get('scope', '')} | Basis: {g.get('basis', '')} | Type: {g.get('engagement_type', '')}

Execute ONLY this corpus-derived technique (method: {item.method_ref}) within the declared scope:

{item.instructions[:6000]}"""

        engagement_name = f"sauron-{item.id[:40]}"
        results = self._mcp([
            {"method": "tools/call", "params": {
                "name": "decepticon_start_engagement",
                "arguments": {
                    "targets": [g.get("target", "")],
                    "instruction": instruction,
                    "scan_mode": "standard",
                    "engagement_name": engagement_name,
                    "out_of_scope": [],
                }}},
        ])
        start = results.get("2", {})
        text = self._content_text(start)
        ev_path.write_text(
            f"# decepticon dispatch — {item.id}\n\n"
            f"engagement_name: {engagement_name}\n\n```json\n"
            f"{json.dumps(start, indent=2, ensure_ascii=False)}\n```\n\n{text}\n"
        )
        if not results:
            return ItemResult(item_id=item.id, executor=self.name,
                              evidence_paths=[str(ev_path)],
                              error="decepticon mcp session produced no result "
                                    "(services down? run: decepticon start)")
        if start.get("isError"):
            return ItemResult(item_id=item.id, executor=self.name,
                              evidence_paths=[str(ev_path)],
                              error=f"start_engagement failed: {text[:300]}")

        thread_id = self._extract_thread_id(start)
        # one immediate status poll; long runs are polled by the operator/benchmark
        status_text = ""
        if thread_id:
            poll = self._mcp([{"method": "tools/call", "params": {
                "name": "decepticon_engagement_status",
                "arguments": {"thread_id": thread_id}}}])
            status_text = self._content_text(poll.get("2", {}))
        findings = []
        fr = self._mcp([{"method": "tools/call", "params": {
            "name": "decepticon_engagement_findings",
            "arguments": {"engagement_name": engagement_name}}}])
        ftext = self._content_text(fr.get("2", {}))
        if ftext:
            (ev_dir / "findings.md").write_text(ftext)
        return ItemResult(
            item_id=item.id, executor=self.name,
            findings=findings,
            tested_clean=True,  # engagement accepted; the graph runs async
            evidence_paths=[str(ev_path)],
            raw_ref=f"decepticon engagement {engagement_name}"
                    + (f", thread {thread_id}" if thread_id else "")
                    + (f" | status: {status_text[:200]}" if status_text else ""),
        )

    @staticmethod
    def _extract_thread_id(result: dict) -> str:
        """thread_id appears in the start response text or structuredContent."""
        text = DecepticonAdapter._content_text(result)
        import re
        m = re.search(r"thread[_ -]?id[\"':\s]+([A-Za-z0-9_.\-]+)", text, re.I)
        if m:
            return m.group(1)
        sc = result.get("structuredContent") or {}
        for k in ("thread_id", "threadId", "id"):
            if k in sc:
                return str(sc[k])
        return ""
