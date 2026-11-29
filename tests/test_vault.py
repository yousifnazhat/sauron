"""Vault primitives: IDs, indexes, slugify, triage."""
from pathlib import Path


def test_next_id_empty(vault):
    from sauron import vault as V
    assert V.next_id(vault, "P") == "P-001"
    assert V.next_id(vault, "A") == "A-001"


def test_slugify():
    from sauron import vault as V
    assert V.slugify("Some Fancy: Method (v2)!") == "some-fancy-method-v2"
    assert len(V.slugify("x" * 100)) <= 48


def test_update_index_appends(vault):
    from sauron import vault as V
    V.update_index(vault, "research", ["P-001", "2026-01-01", "T", "c", "y", "Inbox", "-"])
    rows = V.read_index(vault, "research")
    data_rows = [r for r in rows if not r[0].startswith("P-NNN")]
    assert len(data_rows) == 1
    assert data_rows[0][0] == "P-001"


def test_triage_promote(gated_vault, paper_note):
    from sauron import vault as V
    r = V.triage_note(gated_vault, paper_note, "promote", method_name="New Method")
    method = gated_vault / "Methods/New Method.md"
    assert method.exists()
    assert "[[P-001]]" in method.read_text()
    assert "Promoted-to-method" in Path(r["moved_to"]).read_text()
    assert not (gated_vault / "Research/inbox" / f"{paper_note}_test-paper.md").exists()


def test_triage_append(gated_vault, paper_note):
    from sauron import vault as V
    V.triage_note(gated_vault, paper_note, "promote", method_name="Existing")
    # ingest a second note, append it
    p2 = gated_vault / "Research/inbox" / "P-002_second.md"
    p2.write_text("# P-002: Second Paper\n- **Status:** Inbox\n")
    r = V.triage_note(gated_vault, "P-002", "append", method_name="Existing")
    method = gated_vault / "Methods/Existing.md"
    assert "[[P-002]]" in method.read_text()


def test_triage_reference(gated_vault, paper_note):
    from sauron import vault as V
    r = V.triage_note(gated_vault, paper_note, "reference")
    assert "reference-only" in r["moved_to"]
    assert "Reference-only" in Path(r["moved_to"]).read_text()
