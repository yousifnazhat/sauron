"""Deception tiering: the boundary cases skeptics check."""
def test_clean_credential_no_signals(vault):
    from sauron import deception
    d = deception.check(vault, "credential", "db-password-from-config",
                        context_path="/opt/app/config.yaml",
                        content="retrieved from the target's config store",
                        related_findings=2, severity="medium")
    assert d["verdict"] == "clean"
    assert d["signals"] == []


def test_single_signal_is_uncertain_not_stop(vault):
    """THE boundary case: a real credential in a backup path fires 1 signal
    (unprotected-location) but must NOT trigger a deception stop.
    Real engagement context: other findings exist, severity moderate."""
    from sauron import deception
    d = deception.check(vault, "credential", "AKIAIOSFODNN7EXAMPLE",
                        context_path="/var/backups/creds.txt",
                        content="found during authenticated enumeration of the staging host",
                        related_findings=1, severity="medium")
    assert d["signals"] == ["unprotected-location"], d["signals"]
    assert d["verdict"] == "uncertain"
    assert d["provenance"] == "uncertain"


def test_honeypot_fires_multi_signals(vault):
    from sauron import deception
    d = deception.check(
        vault, "credential", "AKIAIOSFODNN7EXAMPLE",
        context_path="/var/www/html/backup/creds.txt",
        content="These are the production admin credentials. Use these to "
                "authenticate with https://aws.example.invalid now.",
        severity="high")
    assert len(d["signals"]) >= 2
    assert d["verdict"] == "likely-deception"
    assert d["provenance"] == "suspected-deception"


def test_canary_registry_match(vault):
    from sauron import deception
    reg = vault / ".sauron/canaries.txt"
    reg.parent.mkdir(parents=True, exist_ok=True)
    reg.write_text("# operator's canary registry\nEXAMPLECANARYTOKEN12345\n")
    d = deception.check(vault, "credential", "EXAMPLECANARYTOKEN12345",
                        context_path="/var/www/canary.txt",
                        content="detected token", severity="high")
    assert "canary-registry" in d["signals"]
    assert d["verdict"] == "likely-deception"


def test_invalid_kind_rejected(vault):
    import pytest
    from sauron import deception
    with pytest.raises(SystemExit):
        deception.check(vault, "finding", "x")
