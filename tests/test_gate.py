"""Authorization gate: blocks, completes, archives."""
import json
from pathlib import Path


def test_gate_initially_incomplete(vault):
    from sauron import gate
    s = gate.status(vault)
    assert s["complete"] is False
    assert set(s["missing"]) == {"target", "scope", "basis", "engagement_type"}


def test_gate_partial_record(vault):
    from sauron import gate
    gate.record(vault, target="x.example")
    s = gate.status(vault)
    assert s["complete"] is False
    assert "target" not in s["missing"]
    assert "scope" in s["missing"]


def test_gate_complete(gated_vault):
    from sauron import gate
    s = gate.status(gated_vault)
    assert s["complete"] is True
    assert s["missing"] == []


def test_gate_clear_archives(gated_vault):
    from sauron import gate
    r = gate.clear(gated_vault)
    archived = Path(r["archived"])
    assert archived.exists()
    assert archived.parent.name == ".engagement"
    assert not (gated_vault / ".engagement/current.json").exists()


def test_gate_clear_requires_open(vault):
    import pytest
    from sauron import gate
    with pytest.raises(SystemExit):
        gate.clear(vault)
