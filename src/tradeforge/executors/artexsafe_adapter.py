"""ARTEX (artexsafe) adapter — dispatch plan items via the ARTEX HTTP API.

artexsafe (audited ARTEX v0.3.15) runs on the attack box with its console
on :8787. This adapter logs in, creates a task whose description IS the
corpus-derived item's method-note instructions, and captures findings from
ARTEX's traffic-recording evidence.
"""
from __future__ import annotations

import json
from pathlib import Path

import requests

from .base import ItemResult, PlanItem


class ArtexsafeAdapter:
    """Dispatches via the artexsafe REST API."""

    name = "artexsafe"

    def __init__(
        self,
        vault: Path,
        base_url: str = "http://127.0.0.1:8787",
        username: str = "ARTEX",
        password: str = "",
        password_file: str = "",  # path to a file containing the password
    ):
        self.vault = vault
        self.base_url = base_url.rstrip("/")
        self.username = username
        if password_file:
            self.password = Path(password_file).read_text().strip()
        else:
            self.password = password

    def available(self) -> bool:
        if not self.password:
            return False
        try:
            resp = requests.get(f"{self.base_url}/", timeout=5)
            return resp.status_code in (200, 401, 302)
        except requests.ConnectionError:
            return False

    def _login(self) -> str:
        resp = requests.post(
            f"{self.base_url}/api/auth/login",
            json={"username": self.username, "password": self.password},
            timeout=30,
        )
        if resp.status_code != 200:
            raise ConnectionError(f"artexsafe login failed: {resp.status_code}")
        return resp.json().get("token", "")

    def dispatch(self, item: PlanItem) -> ItemResult:
        """Create an ARTEX task with the item's instructions as the description."""
        ev_dir = self.vault / "recon" / f"{item.id}-{self.name}"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_path = ev_dir / "output.md"

        g = item.gate_context
        task_desc = f"""Authorized engagement technique (from the tradeforge vault, method: {item.method_ref}).
Target: {g.get('target', '')} | Scope: {g.get('scope', '')} | Basis: {g.get('basis', '')} | Type: {g.get('engagement_type', '')}

{item.instructions[:6000]}"""

        try:
            token = self._login()
            resp = requests.post(
                f"{self.base_url}/api/tasks",
                headers={"Authorization": f"Bearer {token}"},
                json={"description": task_desc, "target": g.get("target", ""), "scope": g.get("scope", "")},
                timeout=60,
            )
            ev_path.write_text(json.dumps(resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {"status": resp.status_code}, indent=2))
            if resp.status_code not in (200, 201):
                return ItemResult(item_id=item.id, executor=self.name,
                                  evidence_paths=[str(ev_path)], error=f"task creation failed: {resp.status_code}")
            task_id = resp.json().get("id") or resp.json().get("taskId") or "unknown"
            # capture findings for the task
            findings_resp = requests.get(
                f"{self.base_url}/api/tasks/{task_id}/findings",
                headers={"Authorization": f"Bearer {token}"},
                timeout=30,
            )
            findings_data = findings_resp.json() if findings_resp.status_code == 200 else []
            findings = []
            for f in (findings_data if isinstance(findings_data, list) else findings_data.get("findings", [])):
                findings.append({
                    "title": f.get("title", f.get("name", "")),
                    "description": f.get("description", f.get("detail", "")),
                    "evidence_path": f.get("traffic", f.get("evidence", str(ev_path))),
                })
            (ev_dir / "findings.json").write_text(json.dumps(findings_data, indent=2))
            return ItemResult(
                item_id=item.id, executor=self.name, findings=findings,
                tested_clean=not findings,
                evidence_paths=[str(ev_path)] + [f["evidence_path"] for f in findings],
                raw_ref=f"{self.base_url}/api/tasks/{task_id}",
            )
        except (requests.ConnectionError, requests.Timeout, ConnectionError) as e:
            return ItemResult(item_id=item.id, executor=self.name, error=f"artexsafe unreachable: {e}")
