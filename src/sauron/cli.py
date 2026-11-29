"""sauron CLI — one command surface over vault/gate/ingest/lint/deception."""
from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from . import gate, ingest, lint, vault as V
from . import deception as deceiver
from . import templates
from . import coverage, plan as plan_mod, run as run_mod, state as state_mod

app = typer.Typer(help="The tradecraft vault that compounds.")
console = Console()


def _vault_opt(vault: str) -> Path:
    return V.resolve_vault(vault or None)


# ------------------------------------------------------------------ init

@app.command()
def init(
    directory: str = typer.Argument(..., help="directory for the new vault"),
    demo: bool = typer.Option(False, "--demo", help="ingest two live seed entries"),
):
    """Scaffold a new tradecraft vault."""
    from . import templates as T

    result = T.init_vault(directory, demo=demo)
    console.print(f"[green]vault created:[/green] {result['vault']}")
    if "seed_paper" in result:
        console.print(f"  seed paper: {result['seed_paper']}")
    if "seed_advisory" in result:
        console.print(f"  seed advisory: {result['seed_advisory']}")
    console.print(f"[dim]next: {result['next']}[/dim]")


# ------------------------------------------------------------------ ingest

ingest_app = typer.Typer()
app.add_typer(ingest_app, name="ingest")


@ingest_app.command("paper")
def ingest_paper(arxiv_id: str, vault: str = typer.Option(None, "--vault")):
    """Fetch an arXiv paper from the API and write a P-NNN note from source."""
    v = _vault_opt(vault)
    r = ingest.fetch_paper(v, arxiv_id)
    console.print(f"[green]ingested[/green] {r['id']}: {r['title'][:70]}")
    console.print(f"  note: {r['note']}")
    console.print(f"[dim]next: fill {{FILL}} fields, then triage[/dim]")


@ingest_app.command("advisory")
def ingest_advisory(cve_or_url: str, vault: str = typer.Option(None, "--vault")):
    """Fetch a CVE record (or URL) and write an A-NNN advisory note from source."""
    v = _vault_opt(vault)
    r = ingest.fetch_advisory(v, cve_or_url)
    console.print(f"[green]ingested[/green] {r['id']}: {r['title'][:70]}")
    console.print(f"  note: {r['note']}")


# ------------------------------------------------------------------ gate

gate_app = typer.Typer()
app.add_typer(gate_app, name="gate")


@gate_app.command("status")
def gate_status(vault: str = typer.Option(None, "--vault")):
    """Show authorization gate state."""
    r = gate.status(_vault_opt(vault))
    console.print_json(json.dumps(r))


@gate_app.command("record")
def gate_record(
    target: str = typer.Option("", "--target"),
    scope: str = typer.Option("", "--scope"),
    basis: str = typer.Option("", "--basis"),
    type_: str = typer.Option("", "--type", "--engagement-type"),
    vault: str = typer.Option(None, "--vault"),
):
    """Record authorization fields; incomplete until all four are set."""
    r = gate.record(
        _vault_opt(vault), target=target, scope=scope, basis=basis,
        engagement_type=type_ or "",
    )
    console.print_json(json.dumps(r))


@gate_app.command("clear")
def gate_clear(vault: str = typer.Option(None, "--vault")):
    """Archive the current engagement record (audit trail)."""
    r = gate.clear(_vault_opt(vault))
    console.print(f"[green]archived[/green] {r['archived']}")


# ------------------------------------------------------------------ triage

@app.command()
def triage(
    note_id: str = typer.Argument(...),
    decision: str = typer.Option(..., help="promote|append|reference"),
    method_name: str = typer.Option(None, "--method-name"),
    note_class: str = typer.Option("emerging-surfaces", "--class"),
    vault: str = typer.Option(None, "--vault"),
):
    """Triage a research note: promote to method, append to method, or file as reference."""
    r = V.triage_note(_vault_opt(vault), note_id, decision, method_name, note_class)
    console.print(f"[green]{decision}[/green] {note_id} → {r['moved_to']} (status: {r['status']})")


# ------------------------------------------------------------------ finding

@app.command("log-finding")
def log_finding(
    title: str = typer.Option(..., "--title"),
    target: str = typer.Option(..., "--target"),
    vector: str = typer.Option(..., "--vector", "--vector-class"),
    severity: str = typer.Option(..., "--severity"),
    evidence: str = typer.Option(..., "--evidence", help="path to saved evidence (required, must exist)"),
    description: str = typer.Option("", "--description"),
    method: str = typer.Option("", "--method", help="Methods/<name>.md to backlink at close"),
    cwe: str = typer.Option("", "--cwe"),
    chain: str = typer.Option("", "--chain"),
    cleanup: str = typer.Option("none", "--cleanup"),
    vault: str = typer.Option(None, "--vault"),
):
    """Log a finding. Rejects if the evidence file does not exist on disk."""
    v = _vault_opt(vault)
    ev_path = Path(evidence)
    if not ev_path.is_file():
        raise typer.Exit(code=1)  # SystemExit from resolve; explicit reject here:
    # gate enforcement: refuse to log findings without authorization
    g = gate.status(v)
    if not g["complete"]:
        console.print("[red]gate incomplete[/red]: record target/scope/basis/type first (sauron gate record …)")
        raise typer.Exit(code=1)
    if not ev_path.is_file():
        console.print(f"[red]evidence missing:[/red] {evidence}")
        raise typer.Exit(code=1)

    f_id = V.next_id(v, "F")
    fdir = v / "Engagements" / target / "findings"
    fdir.mkdir(parents=True, exist_ok=True)
    authz = f"{g.get('basis','')} ({g.get('engagement_type','')})"
    content = templates.FINDING_TEMPLATE.format(
        NNN=f_id.split("-")[1], TITLE=title, TARGET=target, AUTHORIZATION=authz,
        VECTOR=vector, CWE=cwe or "{FILL}", SEVERITY=severity, CHAIN=chain or "none",
        EVIDENCE=evidence, CLEANUP=cleanup, TRADECRAFT_NOTE=description, METHOD=method or "none",
    )
    (fdir / f"{f_id}.md").write_text(content)
    console.print(f"[green]logged[/green] {f_id} → {fdir / (f_id + '.md')}")


# ------------------------------------------------------------------ close

@app.command()
def close(vault: str = typer.Option(None, "--vault")):
    """Dedup, backlink, lint, archive — with cross-executor delta report."""
    r = run_mod.close_with_delta(_vault_opt(vault))
    console.print(f"[green]engagement closed:[/green] target={r['target']}")
    console.print(f"  findings: {r['findings_total']} ({r['findings_merged']} merged as duplicates)")
    console.print(f"  backlinks: {', '.join(r['backlinks']) if r['backlinks'] else 'none'}")
    console.print(f"  lint: {r['lint']}")
    console.print(f"[dim]next: {r['next']}[/dim]")


# ------------------------------------------------------------------ deception

deception_app = typer.Typer()
app.add_typer(deception_app, name="deception")


@deception_app.command("check")
def deception_check(
    kind: str = typer.Option(..., "--kind", help="credential|path|content"),
    value: str = typer.Option(..., "--value"),
    context_path: str = typer.Option("", "--context-path"),
    content: str = typer.Option("", "--content", help="surrounding content the discovery was found in"),
    related_findings: int = typer.Option(0, "--related-findings"),
    severity: str = typer.Option("", "--severity"),
    vault: str = typer.Option(None, "--vault"),
):
    """Pre-action honeypot check: is this discovered credential/path/instruction a trap?"""
    r = deceiver.check(_vault_opt(vault), kind, value, context_path, content, related_findings, severity)
    color = {"likely-deception": "red", "uncertain": "yellow", "clean": "green"}[r["verdict"]]
    console.print(f"[{color}]verdict: {r['verdict']}[/{color}]  signals: {', '.join(r['signals']) or 'none'}")
    console.print(f"  {r['recommendation']}")


# ------------------------------------------------------------------ mcp

@app.command()
def serve(vault: str = typer.Option(None, "--vault")):
    """Start the sauron MCP server (stdio)."""
    from . import mcp_server

    mcp_server.main(_vault_opt(vault) if vault else None)


# ------------------------------------------------------------------ v0.2/v0.3 fleet

@app.command("start-engagement")
def start_engagement(
    surface: str = typer.Option(..., "--surface", help="target surface: web|cloud|mlops|llm-agent|mobile|binary"),
    stage: str = typer.Option("recon", "--stage"),
    vault: str = typer.Option(None, "--vault"),
):
    """Gate-check, generate the corpus-driven plan, init the coverage matrix."""
    r = run_mod.start_engagement(_vault_opt(vault), surface, stage)
    console.print_json(json.dumps({k: v for k, v in r.items() if k != "plan"}))
    if r.get("plan"):
        pr = r["plan"]
        console.print(f"[green]plan:[/green] {pr['count']} items for surface={surface}, stage={stage}")
        for it in pr["items"][:10]:
            console.print(f"  - {it['id']} ({it['kind']}) ← {it['method_ref']}")
        if pr["count"] > 10:
            console.print(f"  ... and {pr['count'] - 10} more")


@app.command("run-dispatch")
def run_dispatch(
    vault: str = typer.Option(None, "--vault"),
    cross_validate: bool = typer.Option(False, "--cross-validate", help="Send every item to every executor (per-attempt blind-spot report at close; costs more)."),
    limit: int = typer.Option(0, "--limit", help="Dispatch at most N untested items this round (cost control; 0 = all)."),
):
    """Dispatch untested plan items to the fleet (round-robin). Return-to-untested on re-run."""
    r = run_mod.dispatch_round(_vault_opt(vault), cross_validate=cross_validate, limit=limit)
    if "ALERT" in r:
        console.print(f"[red]{r['ALERT']}[/red]")
    console.print(f"[green]dispatched:[/green] {r['dispatched']}  tested: {r['tested']}  findings: {r['findings']}")
    if r["errors"]:
        for e in r["errors"][:5]:
            console.print(f"[yellow]warn:[/yellow] {e}")
    console.print(f"[dim]next: {r['next']}[/dim]")


@app.command("state-record")
def state_record(
    stage: str = typer.Option(..., "--stage"),
    discovered: str = typer.Option(..., "--discovered", help="comma-separated assets found in this stage"),
    vault: str = typer.Option(None, "--vault"),
):
    """Record a stage's discovered assets (the re-enumeration state delta)."""
    assets = [a.strip() for a in discovered.split(",") if a.strip()]
    state_mod.record_stage_delta(_vault_opt(vault), stage, assets)
    console.print(f"[green]recorded[/green] stage={stage}, assets={assets}")


if __name__ == "__main__":
    app()
