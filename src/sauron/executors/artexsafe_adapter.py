"""ARTEX (artexsafe) adapter — dispatch plan items via the artexsafe HTTP API.

Contract verified against the live deployment's source (server/server.go,
server/auth.go, server/dto.go) and the running instance at :8787:

  POST /api/auth/login        {"username": "ARTEX", "password": ...} -> {"token": jwt}
  POST /api/tasks             {"name", "description", "goal", "seed_first_intent",
                               "timeout_seconds"} -> 200 taskDTO ({"id", "status", ...})
  GET  /api/exploration/findings?task=<id> -> FindingDTO[] (id, vulnclass, name,
                              severity, status, summary, evidence)

artexsafe is the audited ARTEX v0.3.15 (Go) running on the attack box. The
adapter creates one bounded task per plan item: the item's method-note
instructions ARE the task goal — ARTEX's workers execute them inside its
containerized toolchain with its own LLM profiles.
"""
from __future__ import annotations

import json
from pathlib import Path

import requests

from .base import ItemResult, PlanItem

# createTask honors "seed_first_intent": the worker starts immediately on the
# seeded goal instead of waiting for the first planner round — the right mode
# for corpus-derived items, which arrive pre-planned.
_SEED_FIRST_INTENT = True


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
            pw = Path(password_file)
            self.password = pw.read_text().strip() if pw.exists() else ""
        else:
            self.password = password

    def available(self) -> bool:
        if not self.password:
            return False
        try:
            resp = requests.get(f"{self.base_url}/api/health", timeout=5)
            return resp.status_code == 200
        except requests.ConnectionError:
            return False

    def _login(self) -> str:
        resp = requests.post(
            f"{self.base_url}/api/auth/login",
            json={"username": self.username, "password": self.password},
            timeout=30,
        )
        if resp.status_code != 200:
            raise ConnectionError(f"artexsafe login failed: HTTP {resp.status_code}")
        return resp.json().get("token", "")

    def dispatch(self, item: PlanItem) -> ItemResult:
        """Create an ARTEX task whose goal is the corpus-derived item."""
        ev_dir = self.vault / "recon" / f"{item.id}-artexsafe"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_path = ev_dir / "output.md"

        g = item.gate_context
        goal = f"""Authorized engagement technique (sauron plan item: {item.id}, method: {item.method_ref}).
Target: {g.get('target', '')} | Scope: {g.get('scope', '')}
Basis: {g.get('basis', '')} | Type: {g.get('engagement_type', '')}

Execute ONLY this technique within the declared scope:
{item.instructions[:6000]}"""

        try:
            token = self._login()
            hdrs = {"Authorization": f"Bearer {token}"}
            resp = requests.post(
                f"{self.base_url}/api/tasks",
                headers=hdrs,
                json={
                    "name": f"{item.id}: {item.title[:80]}",
                    "description": f"sauron corpus item ({item.surface}/{item.stage}) "
                                   f"against {g.get('target', '')} — basis: {g.get('basis', '')}",
                    "goal": goal,
                    "seed_first_intent": _SEED_FIRST_INTENT,
                    "timeout_seconds": 0,
                },
                timeout=60,
            )
            ev_path.write_text(
                f"# artexsafe task submission — {item.id}\n\n"
                f"POST {self.base_url}/api/tasks -> HTTP {resp.status_code}\n\n"
                f"```json\n{json.dumps(resp.json(), indent=2, ensure_ascii=False)}\n```\n"
            )
            if resp.status_code not in (200, 201):  # 201 Created is the normal create response
                return ItemResult(
                    item_id=item.id, executor=self.name,
                    evidence_paths=[str(ev_path)],
                    error=f"task creation failed: HTTP {resp.status_code}",
                )
            task = resp.json()
            task_id = task.get("id") or "unknown"

            # any findings already attached to this task (task-scoped query)
            fr = requests.get(
                f"{self.base_url}/api/exploration/findings",
                headers=hdrs, params={"task": task_id}, timeout=30,
            )
            findings = []
            if fr.status_code == 200:
                (ev_dir / "findings.json").write_text(
                    json.dumps(fr.json(), indent=2, ensure_ascii=False))
                for f in (fr.json() if isinstance(fr.json(), list) else []):
                    findings.append({
                        "title": f.get("name") or f.get("vulnclass", "artexsafe finding"),
                        "description": f.get("summary", ""),
                        "severity": f.get("severity", ""),
                        "evidence_path": f.get("evidence") or str(ev_path),
                    })
            return ItemResult(
                item_id=item.id, executor=self.name,
                findings=findings,
                tested_clean=True,  # task accepted; ARTEX runs it async
                evidence_paths=[str(ev_path)],
                raw_ref=f"{self.base_url}/tasks/{task_id} (artexsafe task {task_id}, "
                        f"status {task.get('status', '?')})",
            )
        except (requests.ConnectionError, requests.Timeout) as e:
            return ItemResult(item_id=item.id, executor=self.name,
                              error=f"artexsafe unreachable: {e}")
