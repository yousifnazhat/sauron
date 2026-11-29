"""sauron MCP server — 9 tools wrapping the same primitives the CLI uses.

Single source of truth: every tool calls vault/gate/ingest/lint/deception
functions; nothing is re-implemented.
"""
from __future__ import annotations

from pathlib import Path

from fastmcp import FastMCP

from . import deception, gate, ingest, lint, vault as V
from . import coverage, plan as plan_mod, run as run_mod, state as state_mod

mcp = FastMCP("sauron")

_VAULT: Path | None = None


def _vault() -> Path:
    return _VAULT or V.resolve_vault()


@mcp.tool
def vault_query(surface: str = "", kind: str = "methods", q: str = "") -> dict:
    """Search Methods notes (or research/advisory index rows) by surface/keyword.

    Returns a list of {path, title, technique_class, used_in}.
    """
    v = _vault()
    results = []
    if kind == "methods":
        for p in sorted((v / "Methods").glob("*.md")):
            text = p.read_text(errors="replace")
            if surface and surface.lower() not in text.lower():
                continue
            if q and q.lower() not in text.lower():
                continue
            results.append({
                "path": str(p), "title": p.stem, "technique_class": "see note",
                "used_in": "see note",
            })
    elif kind == "research":
        for row in V.read_index(v, "research"):
            if (surface or q) and (surface.lower() in " ".join(row).lower() or q.lower() in " ".join(row).lower()):
                results.append({"row": row})
    return {"results": results}


@mcp.tool
def gate_record(target: str = "", scope: str = "", basis: str = "", engagement_type: str = "") -> dict:
    """Record authorization-gate fields. Complete only when all four are set."""
    return gate.record(_vault(), target=target, scope=scope, basis=basis, engagement_type=engagement_type)


@mcp.tool
def gate_status() -> dict:
    """Is the current engagement authorized? Returns {complete, missing[]}."""
    return gate.status(_vault())


@mcp.tool
def ingest_paper(arxiv_id: str) -> dict:
    """Fetch an arXiv paper from the source API and write a P-NNN note."""
    return ingest.fetch_paper(_vault(), arxiv_id)


@mcp.tool
def ingest_advisory(cve_id_or_url: str) -> dict:
    """Fetch a CVE record or URL and write an A-NNN advisory note from source."""
    return ingest.fetch_advisory(_vault(), cve_id_or_url)


@mcp.tool
def triage(note_id: str, decision: str, method_name: str = "") -> dict:
    """Triage a research note: promote|append|reference. Promote/append need method_name."""
    return V.triage_note(_vault(), note_id, decision, method_name or None)


@mcp.tool
def log_finding(
    title: str, target: str, vector_class: str, severity: str,
    evidence_path: str, description: str = "", method: str = "",
) -> dict:
    """Log a finding. REJECTS if the evidence file does not exist on disk."""
    v = _vault()
    ev = Path(evidence_path)
    if not ev.is_file():
        raise ValueError(f"evidence path does not exist: {evidence_path}")
    g = gate.status(v)
    if not g["complete"]:
        raise ValueError("authorization gate incomplete — record target/scope/basis/type first")
    from datetime import date
    from . import templates

    f_id = V.next_id(v, "F")
    fdir = v / "Engagements" / target / "findings"
    fdir.mkdir(parents=True, exist_ok=True)
    authz = f"{g.get('basis', '')} ({g.get('engagement_type', '')})"
    (fdir / f"{f_id}.md").write_text(templates.FINDING_TEMPLATE.format(
        NNN=f_id.split("-")[1], TITLE=title, TARGET=target, AUTHORIZATION=authz,
        VECTOR=vector_class, CWE="{FILL}", SEVERITY=severity, CHAIN="none",
        EVIDENCE=evidence_path, CLEANUP="none", TRADECRAFT_NOTE=description,
        METHOD=method or "none",
    ))
    return {"finding": f"{f_id}", "note": str(fdir / f"{f_id}.md")}


@mcp.tool
def close_engagement() -> dict:
    """Dedup, backlink, redaction-lint, archive — with cross-executor delta report."""
    return run_mod.close_with_delta(_vault())


@mcp.tool
def deception_check(kind: str, value: str, context_path: str = "", content: str = "",
                    related_findings: int = 0, severity: str = "") -> dict:
    """Pre-action honeypot check. Call before using any discovered credential or path."""
    return deception.check(_vault(), kind, value, context_path, content, related_findings, severity)


@mcp.tool
def engagement_plan(surface: str, stage: str = "recon", state_delta: list[str] | None = None) -> dict:
    """Corpus-driven attack plan: items filtered by surface, stage, and live state."""
    return plan_mod.engagement_plan(_vault(), surface, stage, state_delta)


@mcp.tool
def start_engagement(surface: str, stage: str = "recon") -> dict:
    """Gate-check → generate plan → init coverage matrix. Refuses without a complete gate."""
    return run_mod.start_engagement(_vault(), surface, stage)


@mcp.tool
def dispatch_round(executor_names: list[str] | None = None,
                   cross_validate: bool = False, limit: int = 0) -> dict:
    """Dispatch untested items to the fleet (round-robin; cross_validate sends every item to every executor;
    limit caps the round for cost control). Each result flows through deception_check and evidence enforcement."""
    return run_mod.dispatch_round(_vault(), executor_names, cross_validate, limit)


@mcp.tool
def coverage_status() -> dict:
    """Is the declared surface exhausted? {complete, untested, by_executor}."""
    return coverage.status(_vault())


@mcp.tool
def state_record(stage: str, discovered_assets: list[str]) -> dict:
    """Record a stage's discovered assets — the re-enumeration state delta feeding engagement_plan."""
    state_mod.record_stage_delta(_vault(), stage, discovered_assets)
    return {"recorded": stage, "assets": discovered_assets, "next": "re-run engagement_plan with the new state"}


def main(vault: Path | None = None) -> None:
    global _VAULT
    _VAULT = vault
    mcp.run()
