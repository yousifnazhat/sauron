"""The lethality gate: close refuses while coverage incomplete."""
import pytest


def test_close_refuses_untested(method_vault):
    from sauron import coverage, plan, run as run_mod
    pr = plan.engagement_plan(method_vault, surface="llm-agent")
    coverage.init_matrix(method_vault, pr["items"])
    with pytest.raises(SystemExit, match="refuses to close"):
        run_mod.close_with_delta(method_vault)


def test_close_passes_after_coverage(method_vault):
    from sauron import coverage, plan, run as run_mod, templates
    pr = plan.engagement_plan(method_vault, surface="llm-agent")
    coverage.init_matrix(method_vault, pr["items"])
    for it in coverage.untested_items(method_vault):
        coverage.mark_tested(method_vault, it["id"], "direct", "recon/x.txt")
    # a finding so close has a target dir
    fdir = method_vault / "Engagements/lab.example/findings"
    fdir.mkdir(parents=True, exist_ok=True)
    ev = method_vault / "recon/ev.txt"
    ev.parent.mkdir(parents=True, exist_ok=True)
    ev.write_text("out")
    (fdir / "F-001.md").write_text(
        "# F-001: demo\n- **Target:** lab.example\n- **Vector:** recon\n"
        "- **Severity:** low\n- **Evidence:** recon/ev.txt\n\nfound\n")
    r = run_mod.close_with_delta(method_vault)
    # lint result: findings count + backlinks + clean lint; coverage attached
    assert "lint" in r and r["lint"] == "clean"
    assert r["coverage"]["complete"] is True


def test_dispatch_with_no_executors(method_vault, monkeypatch):
    """No fleet available → clear error, not a crash (deterministic: fleet forced empty)."""
    from sauron import coverage, plan, run as run_mod
    monkeypatch.setattr(run_mod, "build_fleet", lambda v: [])
    pr = plan.engagement_plan(method_vault, surface="llm-agent")
    coverage.init_matrix(method_vault, pr["items"])
    import pytest
    with pytest.raises(SystemExit, match="no executors available"):
        run_mod.dispatch_round(method_vault)
