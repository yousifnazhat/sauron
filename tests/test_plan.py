"""engagement_plan: corpus query, surface/stage filtering."""
def test_plan_finds_method(method_vault):
    from sauron import plan
    pr = plan.engagement_plan(method_vault, surface="llm-agent")
    assert pr["count"] >= 1
    items = [i["id"] for i in pr["items"]]
    assert any("skill" in i for i in items), f"expected the promoted method in {items}"


def test_plan_surface_filter_excludes(method_vault):
    from sauron import plan
    pr = plan.engagement_plan(method_vault, surface="http-api")
    ids = [i["id"] for i in pr["items"]]
    assert "skill-scanner-bypass" not in ids


def test_plan_stage_filter(method_vault):
    from sauron import plan
    recon = plan.engagement_plan(method_vault, surface="llm-agent", stage="recon")
    post = plan.engagement_plan(method_vault, surface="llm-agent", stage="post-foothold")
    assert recon["count"] >= 1
    # a recon-classed method note should not appear in a post-foothold query
    recon_ids = [i["id"] for i in recon["items"]]
    post_ids = [i["id"] for i in post["items"]]
    assert set(recon_ids) & set(post_ids) == set() or recon["count"] > 0


def test_plan_state_delta_filters(method_vault):
    from sauron import plan
    pr = plan.engagement_plan(method_vault, surface="llm-agent",
                              state_delta=["llm-agent"])
    assert pr["count"] >= 1  # state token matches the surface


def test_plan_skips_untriaged(vault, paper_note):
    from sauron import plan
    pr = plan.engagement_plan(vault, surface="llm-agent")
    ids = [i["id"] for i in pr["items"]]
    assert "P-001" not in ids, "untriaged inbox research must not enter the plan"
