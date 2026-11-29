"""Coverage gate: init, mark, refusal, return-to-untested."""
import pytest


def test_coverage_init_from_plan(method_vault):
    from sauron import coverage, plan
    pr = plan.engagement_plan(method_vault, surface="llm-agent")
    cov = coverage.init_matrix(method_vault, pr["items"])
    s = coverage.status(method_vault)
    assert s["total"] == len(pr["items"])
    assert s["complete"] is False
    assert len(s["untested"]) == s["total"]


def test_coverage_mark_tested_completes(method_vault):
    from sauron import coverage, plan
    pr = plan.engagement_plan(method_vault, surface="llm-agent")
    coverage.init_matrix(method_vault, pr["items"])
    for it in coverage.untested_items(method_vault):
        coverage.mark_tested(method_vault, it["id"], "test-executor", "recon/x.txt")
    s = coverage.status(method_vault)
    assert s["complete"] is True
    assert s["untested"] == []
