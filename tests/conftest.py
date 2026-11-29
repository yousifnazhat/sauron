"""Shared fixtures: a deterministic offline test vault."""
import json
import pytest
from pathlib import Path


@pytest.fixture
def vault(tmp_path):
    """A vault scaffolded via templates.init_vault (no network, no demo)."""
    from sauron import templates
    result = templates.init_vault(str(tmp_path / "test-vault"))
    return Path(result["vault"])


@pytest.fixture
def gated_vault(vault):
    """A vault with a completed authorization gate."""
    from sauron import gate
    gate.record(vault, target="lab.example", scope="*.example",
                basis="owned lab", engagement_type="coordinated-disclosure")
    return vault


@pytest.fixture
def paper_note(vault):
    """A synthetic research note (no network) in Research/inbox."""
    from sauron import vault as V
    nid = V.next_id(vault, "P")
    p = vault / "Research/inbox" / f"{nid}_test-paper.md"
    p.write_text(
        f"""# {nid}: Test Paper on Prompt Injection via Agent Skills

- **arXiv:** 2611.99999 (https://arxiv.org/abs/2611.99999)
- **Published:** 2026-11-01
- **Authors:** Test Author
- **TL;DR:** A test paper about llm agent prompt injection techniques.
- **Technique class:** prompt injection
- **Attack surface:** llm-agent
- **What's new:** demonstrates skill-scanner bypass via agent tool use
- **Existing method links:** none
- **Actionable:** yes
- **Reproducibility:** synthetic
- **Engagement relevance:** applies to llm-agent surfaces
- **Status:** Inbox
- **Date ingested:** 2026-11-01
"""
    )
    from sauron import vault as V2
    V2.update_index(vault, "research", [nid, "2026-11-01", "Test Paper", "prompt injection", "yes", "Inbox", "none"])
    return nid


@pytest.fixture
def method_vault(gated_vault, paper_note):
    """A vault with one triaged method (from the synthetic paper)."""
    from sauron import vault as V
    V.triage_note(gated_vault, paper_note, "promote",
                  method_name="Skill Scanner Bypass", note_class="prompt-injection")
    return gated_vault
