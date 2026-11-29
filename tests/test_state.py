"""Stage-state accumulation feeds the plan filter."""
def test_state_record_and_tokens(gated_vault):
    from sauron import state
    state.record_stage_delta(gated_vault, "recon", ["http-api", "llm-agent"])
    state.record_stage_delta(gated_vault, "enum", ["prompt-injection"])
    tokens = state.all_state_tokens(gated_vault)
    assert {"http-api", "llm-agent", "prompt-injection"} <= set(tokens)


def test_state_file_shape(gated_vault):
    import json
    from sauron import state
    state.record_stage_delta(gated_vault, "recon", ["a"])
    sf = gated_vault / ".engagement/state.json"
    assert sf.exists()
    data = json.loads(sf.read_text())
    stages = [s["stage"] for s in data["stages"]]
    assert "recon" in stages
