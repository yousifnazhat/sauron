"""Redaction lint: finds secrets, aborts close, backlinks."""
import pytest


def _write_finding(vault, fid, title, body, evidence="recon/ev.txt", method=""):
    fdir = vault / "Engagements/lab.example/findings"
    fdir.mkdir(parents=True, exist_ok=True)
    ev = vault / evidence
    ev.parent.mkdir(parents=True, exist_ok=True)
    ev.write_text("nmap output")
    mfield = f"\n- **Method:** {method}" if method else ""
    (fdir / f"{fid}.md").write_text(
        f"# {fid}: {title}\n"
        f"- **Target:** lab.example\n- **Vector:** recon\n"
        f"- **Severity:** high\n- **Evidence:** {evidence}{mfield}\n\n{body}\n")


def test_close_aborts_on_live_secret(gated_vault):
    from sauron import lint
    _write_finding(gated_vault, "F-001", "leaked key",
                   "found pk_live_51H8xYzABCDEF123456 in page source")
    with pytest.raises(SystemExit, match="stripe_live_key"):
        lint.close_engagement(gated_vault)


def test_close_backlinks_methods(method_vault):
    from sauron import lint
    _write_finding(method_vault, "F-001", "ssrf chain",
                   "applied to llm.example",
                   evidence="recon/ev.txt", method="Skill Scanner Bypass")
    r = lint.close_engagement(method_vault)
    assert len(r["backlinks"]) >= 1
    method = method_vault / "Methods/Skill Scanner Bypass.md"
    mtext = method.read_text()
    assert "[[lab.example engagement]]" in mtext          # the backlink entry
    assert "_(none yet)_" not in mtext.split("## Findings Generated")[1]  # placeholder replaced


def test_close_clean(gated_vault):
    from sauron import lint
    _write_finding(gated_vault, "F-001", "auth bypass",
                   "OIDC role assignment bypass; advisory-grade, no CVE")
    r = lint.close_engagement(gated_vault)
    assert r["findings_total"] == 1
    assert r["findings_merged"] == 0
    assert r["lint"] == "clean"
