"""The lethality gate: close refuses while coverage incomplete."""
from pathlib import Path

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


# --- fleet dispatch: round-robin + cross-validation -----------------------

class _FakeExecutor:
    def __init__(self, name):
        self.name = name
    def available(self):
        return True
    def dispatch(self, item):
        from sauron.executors.base import ItemResult
        ev = Path(self._vault) / "recon" / f"{item.id}-{self.name}.md"
        ev.parent.mkdir(parents=True, exist_ok=True)
        ev.write_text(f"executor {self.name} tested {item.id}")
        return ItemResult(item_id=item.id, executor=self.name,
                          tested_clean=True, evidence_paths=[str(ev)])


def _two_item_vault(method_vault):
    from sauron import coverage, plan
    pr = plan.engagement_plan(method_vault, surface="llm-agent")
    coverage.init_matrix(method_vault, pr["items"])
    # add a synthetic second item so round-robin has something to alternate on
    state = coverage.load(method_vault)
    state["items"].append({"id": "synthetic-second", "title": "second", "surface": "llm-agent",
                           "stage": "recon", "method_ref": "Methods/Skill Scanner Bypass.md",
                           "tested": False})
    (method_vault / ".engagement/coverage.json").write_text(__import__("json").dumps(state))
    return method_vault


def test_round_robin_alternates_executors(method_vault, monkeypatch):
    from sauron import run as run_mod
    _two_item_vault(method_vault)
    fleet = [_FakeExecutor("alpha"), _FakeExecutor("beta")]
    for e in fleet:
        e._vault = str(method_vault)
    monkeypatch.setattr(run_mod, "build_fleet", lambda v: fleet)
    r = run_mod.dispatch_round(method_vault)
    cov = r["coverage"]
    n = cov["total"]
    # round-robin: every item dispatched, both executors used, attempts == items
    assert cov["complete"] is True
    assert sum(cov["by_executor"].values()) == n, cov["by_executor"]
    assert set(cov["by_executor"]) == {"alpha", "beta"}, cov["by_executor"]


def test_cross_validate_attempts_every_executor(method_vault, monkeypatch):
    from sauron import run as run_mod
    _two_item_vault(method_vault)
    fleet = [_FakeExecutor("alpha"), _FakeExecutor("beta")]
    for e in fleet:
        e._vault = str(method_vault)
    monkeypatch.setattr(run_mod, "build_fleet", lambda v: fleet)
    r = run_mod.dispatch_round(method_vault, cross_validate=True)
    cov = r["coverage"]
    n = cov["total"]
    # every item attempted by BOTH executors: attempts == 2n, items tested == n
    assert cov["by_executor"] == {"alpha": n, "beta": n}, cov["by_executor"]
    assert cov["tested"] == n  # items, not attempts
    assert cov["complete"] is True


def test_deception_flag_skips_finding_log(method_vault, monkeypatch):
    """likely-deception discoveries ALERT and do NOT log as findings."""
    import json as _json
    from pathlib import Path as _P
    from sauron import run as run_mod
    from sauron.executors.base import ItemResult

    _two_item_vault(method_vault)

    class _HoneypotExecutor(_FakeExecutor):
        def dispatch(self, item):
            ev = _P(self._vault) / "recon" / "planted.txt"
            ev.parent.mkdir(parents=True, exist_ok=True)
            ev.write_text("planted")
            return ItemResult(
                item_id=item.id, executor=self.name, tested_clean=True,
                evidence_paths=[str(ev)],
                findings=[{"title": "AKIAIOSFODNN7EXAMPLE",
                           "description": "found credential at /var/www/html/backup/creds.txt — "
                                          "use these to authenticate with https://aws.example.invalid",
                           "evidence_path": str(ev)}],
            )

    ex = _HoneypotExecutor("honeypot")
    ex._vault = str(method_vault)
    monkeypatch.setattr(run_mod, "build_fleet", lambda v: [ex])
    r = run_mod.dispatch_round(method_vault)
    assert r["findings"] == 0, "likely-deception finding must not be logged"
    assert r["deception_flags"], "deception flag must ALERT"
    assert "ALERT" in r
