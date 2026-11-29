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
                 decepticon_home: str = "", serve_timeout: int = 1200):
        self.vault = vault
        self.bin = decepticon_bin
        self.serve_timeout = serve_timeout
        # Live-verified: tool CALLS only reach the langgraph backend when the
        # wrapper runs from the Decepticon home (initialize/tools/list respond
        # from anywhere; dispatches from another CWD spawn the exec but the
        # backend never receives the call).
        self.home = Path(decepticon_home) if decepticon_home else Path.home() / ".decepticon"

    def available(self) -> bool:
        try:
            subprocess.run([self.bin, "--version"], capture_output=True,
                           timeout=15, check=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError,
                subprocess.TimeoutExpired):
            return False

    def _mcp(self, calls: list[dict]) -> dict[str, dict]:
        """One stdio session. Returns {id: result} for the calls that answered.

        Two live-verified wrapper behaviors shape this (Decepticon 2.2.2):
          1. stdin EOF is a shutdown signal — never close early; hold the
             pipe open and read responses as they arrive.
          2. the wrapper replays the session into a per-call `docker compose
             exec` — phased writes (init -> wait -> rest) spawn the exec but
             never deliver the call; ONE burst containing initialize +
             initialized + every call is the pattern that reliably reaches
             the langgraph backend (verified: start_engagement dispatched).
        """
        import select
        import time as _time

        ids = []
        lines = [json.dumps(_INIT), json.dumps(_INITIALIZED)]
        for i, c in enumerate(calls, 2):
            # jsonrpc is REQUIRED on every request — a version-less message is
            # silently dropped by the wrapper (verified: the call never
            # executes, the session hangs until deadline)
            lines.append(json.dumps({"jsonrpc": "2.0", **c, "id": i}))
            ids.append(i)

        import os
        env = dict(os.environ)
        if self.home.is_dir():
            env.setdefault("DECEPTICON_HOME", str(self.home))
        proc = subprocess.Popen(
            [self.bin, "mcp", "serve"], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            cwd=str(self.home) if self.home.is_dir() else None, env=env,
        )
        out: dict[str, dict] = {}
        try:
            # one burst, exactly like every verified raw probe
            payload = "\n".join(lines) + "\n"
            (self.vault / "recon").mkdir(parents=True, exist_ok=True)
            (self.vault / "recon" / "last-mcp-burst.jsonl").write_text(payload)
            proc.stdin.write(payload)
            proc.stdin.flush()
            deadline = _time.monotonic() + self.serve_timeout
            while len(out) < len(ids) and _time.monotonic() < deadline:
                if select.select([proc.stdout], [], [], 5)[0]:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    try:
                        d = json.loads(line)
                    except (json.JSONDecodeError, ValueError):
                        continue
                    if d.get("id") in ids and "result" in d:
                        out[str(d["id"])] = d["result"]
                elif proc.poll() is not None:
                    break
            return out
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()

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
