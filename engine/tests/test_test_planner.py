from boundaryx.domain.enums import AssetType, ScopeStatus
from boundaryx.domain.models import Asset
from boundaryx.planning.test_planner import TestPlanner, planned_test_to_dict


def asset(value: str, asset_type: AssetType, status: ScopeStatus, importance: int = 1) -> Asset:
    return Asset(
        program_id="program-1",
        asset_type=asset_type,
        canonical_value=value,
        display_value=value,
        scope_status=status,
        importance=importance,
    )


def test_planner_only_plans_in_scope_assets_and_requires_approval():
    in_scope = asset("app.example.test", AssetType.SUBDOMAIN, ScopeStatus.IN_SCOPE, importance=4)
    out_scope = asset("other.example.test", AssetType.SUBDOMAIN, ScopeStatus.OUT_OF_SCOPE)

    plan = TestPlanner().plan([in_scope, out_scope])

    assert plan
    assert {item.asset_value for item in plan} == {"app.example.test"}
    assert all(item.requires_approval for item in plan)
    assert all(item.prerequisites for item in plan)


def test_planner_is_deterministic_and_skips_completed_tests():
    target = asset("https://app.example.test/login", AssetType.URL, ScopeStatus.IN_SCOPE, importance=2)
    planner = TestPlanner()
    first = planner.plan([target])
    second = planner.plan([target])
    assert [(item.test_id, item.priority) for item in first] == [
        (item.test_id, item.priority) for item in second
    ]

    remaining = planner.plan([target], completed_test_ids={first[0].test_id})
    assert first[0].test_id not in {item.test_id for item in remaining}


def test_planner_serialization_contains_no_command_or_secret():
    target = asset("static.example.test/app.js", AssetType.JS_FILE, ScopeStatus.IN_SCOPE)
    serialized = planned_test_to_dict(TestPlanner().plan([target])[0])
    assert serialized["tool_id"] == "ffuf"
    assert "argv" not in serialized
    assert "command" not in serialized
