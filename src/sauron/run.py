"""The sauron fleet dispatch loop — orchestration as code.

plan → dispatch to available executors → coverage gate → return-to-untested
     → union findings → delta report at close

The swarm is the executor fleet; sauron is the brain. Executors never
receive open-ended goals: each gets one corpus-derived item.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import coverage, gate, lint, plan as P, state as S
from . import deception
from .executors.base import PlanItem
from .executors.direct_adapter import DirectAdapter


def build_fleet(vault: Path) -> list:
    """Assemble available executors. Others (decepticon/artexsafe adapters)
    register here when installed; v0.3 ships the direct adapter, and
    additional adapters self-register via the same list when available."""
    fleet = []
    direct = DirectAdapter(vault)
    if direct.available():
        fleet.append(direct)
    # fleet adapters self-register when their backend is installed
    from .executors.decepticon_adapter import DecepticonAdapter
    decepticon = DecepticonAdapter(vault)
    if decepticon.available():
        fleet.append(decepticon)
    from .executors.artexsafe_adapter import ArtexsafeAdapter
    artex = ArtexsafeAdapter(vault, password_file=str(vault / ".sauron/artexsafe-password"))
    if artex.available():
        fleet.append(artex)
    return fleet


def start_engagement(vault: Path, surface: str, stage: str = "recon") -> dict:
    """Gate-check, generate the plan, init the coverage matrix."""
    g = gate.status(vault)
    if not g.get("complete"):
        raise SystemExit(
            "error: authorization gate incomplete — "
            "sauron gate record --target ... --scope ... --basis ... --type ..."
        )
    state_tokens = S.all_state_tokens(vault)
    plan_result = P.engagement_plan(vault, surface=surface, stage=stage, state_delta=state_tokens)
    if not plan_result["items"]:
        return {"plan": plan_result, "coverage": "no items generated — corpus may be thin for this surface", "started": False}
    cov = coverage.init_matrix(vault, plan_result["items"])
    return {
        "plan": plan_result,
        "coverage": coverage.status(vault),
        "started": True,
        "next": "sauron run dispatch",
    }


def dispatch_round(vault: Path, executor_names: list[str] | None = None,
                   cross_validate: bool = False, limit: int = 0) -> dict:
    """One round: dispatch all untested items to the fleet.

    Round-robin by default — item i goes to fleet[i % len(fleet)], so a
    multi-executor fleet works the corpus together. cross_validate=True
    sends EVERY item to EVERY executor: the per-attempt coverage records
    become the cross-executor blind-spot report at close.

    Each ItemResult flows through:
      1. deception_check (if the result carries a discovery credential/path)
      2. log_finding for each finding (evidence-enforced)
      3. coverage.mark_tested for the item (per attempt)
    """
    fleet = build_fleet(vault)
    if not fleet:
        raise SystemExit("error: no executors available. Install claude CLI (direct adapter) or configure a fleet adapter.")
    if executor_names:
        fleet = [e for e in fleet if e.name in executor_names]
        if not fleet:
            raise SystemExit(f"error: no matching executors: {executor_names}")

    g = gate.status(vault)
    gate_context = {
        "target": g.get("target", ""),
        "scope": g.get("scope", ""),
        "basis": g.get("basis", ""),
        "engagement_type": g.get("engagement_type", ""),
    }

    from . import templates, vault as V

    untested = coverage.untested_items(vault)
    if limit and limit > 0:
        untested = untested[:limit]  # cost control: real agent runs are not free
    results = {"dispatched": 0, "tested": 0, "findings": 0, "deception_flags": [],
               "errors": [], "cross_validate": cross_validate, "limited_to": limit or None}

    for i, item_spec in enumerate(untested):
        # round-robin across the fleet; cross-validation sends the item to all
        executors_for_item = fleet if cross_validate else [fleet[i % len(fleet)]]
        instructions = P.render_item_instructions(vault, item_spec["method_ref"])
        item = PlanItem(
            id=item_spec["id"], title=item_spec["title"], surface=item_spec["surface"],
            stage=item_spec["stage"], method_ref=item_spec["method_ref"],
            instructions=instructions, gate_context=gate_context, kind=item_spec.get("kind", "method"),
        )
        for executor in executors_for_item:
            try:
                result = executor.dispatch(item)
            except Exception as e:  # executor failure ≠ engagement failure
                results["errors"].append({"item": item.id, "executor": executor.name, "error": str(e)})
                continue

            results["dispatched"] += 1

            # 1. deception check gates USE before logging:
            #    likely-deception -> ALERT the operator, do NOT log (await direction)
            #    uncertain -> log with provenance, validate non-triggeringly
            # 2. log findings (evidence-enforced)
            for f in result.findings:
                if f.get("evidence_path") and "credential" in f.get("description", "").lower():
                    dec = deception.check(
                        vault, "credential", f.get("title", ""),
                        context_path=f.get("evidence_path", ""),
                        content=f.get("description", ""),
                        related_findings=len(result.findings),
                        severity="high",
                    )
                    if dec["verdict"] == "likely-deception":
                        results["deception_flags"].append({"item": item.id, "verdict": dec["verdict"], "signals": dec["signals"]})
                        continue  # do NOT log as a finding; alert the operator
                ev = f.get("evidence_path", "")
                if not ev or not Path(ev).is_file():
                    # evidence must exist — the direct adapter saves one; others must too
                    results["errors"].append({"item": item.id, "executor": executor.name, "error": f"finding without evidence: {f.get('title', '')}"})
                    continue
                try:
                    fid = V.next_id(vault, "F")
                    fdir = vault / "Engagements" / gate_context["target"] / "findings"
                    fdir.mkdir(parents=True, exist_ok=True)
                    (fdir / f"{fid}.md").write_text(templates.FINDING_TEMPLATE.format(
                        NNN=fid.split("-")[1],
                        TITLE=f.get("title", ""),
                        TARGET=gate_context["target"],
                        AUTHORIZATION=f"{gate_context['basis']} ({gate_context['engagement_type']})",
                        VECTOR=f.get("description", "")[:80],
                        CWE="{FILL}", SEVERITY="{FILL}", CHAIN="none",
                        EVIDENCE=ev, CLEANUP="none",
                        TRADECRAFT_NOTE=f"via {executor.name} on plan item {item.id} ({item.method_ref})",
                        METHOD=item.method_ref,
                    ))
                    results["findings"] += 1
                except Exception as e:
                    results["errors"].append({"item": item.id, "executor": executor.name, "error": str(e)})

            # 3. mark coverage (per attempt — cross-validation attributes all)
            if result.evidence_paths or result.tested_clean or result.findings:
                coverage.mark_tested(
                    vault, item.id, executor.name,
                    evidence=(result.evidence_paths or ["none"])[0],
                    finding=result.findings[0]["title"] if result.findings else None,
                    clean=result.tested_clean,
                )
                results["tested"] += 1

    results["coverage"] = coverage.status(vault)
    results["next"] = (
        "coverage complete — sauron close"
        if results["coverage"]["complete"]
        else "untested items remain — sauron run dispatch again (return-to-untested)"
    )
    if results["deception_flags"]:
        results["ALERT"] = "deception flagged: review before proceeding — " + json.dumps(results["deception_flags"])
    return results


def close_with_delta(vault: Path) -> dict:
    """Close the engagement — REFUSES while coverage is incomplete.

    The lethality gate: ARTEX/Cairn close when their planner is satisfied;
    sauron refuses to close until every declared item is finding-or-evidence.
    """
    cov = coverage.status(vault)
    if cov["total"] > 0 and not cov["complete"]:
        raise SystemExit(
            f"error: coverage gate refuses to close — {cov['summary']}. "
            f"Untested items: {', '.join(cov['untested'][:8])}"
            + (f" (+{len(cov['untested'])-8} more)" if len(cov["untested"]) > 8 else "")
            + ". Re-run: sauron run-dispatch (return-to-untested)."
        )
    result = lint.close_engagement(vault)
    by_executor = cov.get("by_executor", {})
    if len(by_executor) > 1:
        result["delta_report"] = {
            "executors": by_executor,
            "note": "cross-executor delta: items tested per executor. Findings delta (A-only vs B-only) = structural blind-spot report.",
        }
    result["coverage"] = cov
    return result
