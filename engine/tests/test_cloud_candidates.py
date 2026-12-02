import pytest

from nextrace.domain.enums import MatcherType, ScopeRuleType
from nextrace.domain.models import ScopeRule
from nextrace.scope.guard import ScopeGuard
from nextrace.cloud.candidates import MAX_CANDIDATES, suggest_cloud_candidates


def guard_for(pattern="example.com", wildcard=True):
    return ScopeGuard([ScopeRule(
        program_id="program-1",
        rule_type=ScopeRuleType.INCLUDE,
        matcher_type=MatcherType.DOMAIN,
        pattern=pattern,
        wildcard=wildcard,
    )])


def test_suggestions_are_candidate_only_and_cover_all_providers_and_types():
    suggestions = suggest_cloud_candidates("api.example.com", guard_for())
    assert suggestions
    assert {item["provider"] for item in suggestions} == {"AWS", "Azure", "GCP"}
    assert {item["resource_type"] for item in suggestions} == {
        "storage", "function", "container_registry"
    }
    assert all(item["status"] == "candidate" for item in suggestions)
    assert all(item["verified"] is False for item in suggestions)
    assert all(item["source_pattern"] for item in suggestions)
    assert any("api-example" in item["name"] for item in suggestions)


def test_rejects_noncanonical_domain_even_when_scope_guard_would_normalize_it():
    guard = guard_for()
    for value in ("EXAMPLE.COM", "example.com.", " example.com", "https://example.com", "192.0.2.1"):
        with pytest.raises(ValueError):
            suggest_cloud_candidates(value, guard)


def test_rejects_out_of_program_scope_and_exclusions():
    with pytest.raises(ValueError, match="scope"):
        suggest_cloud_candidates("outside.test", guard_for())
    excluded = ScopeGuard([
        ScopeRule(program_id="p", rule_type=ScopeRuleType.INCLUDE,
                  matcher_type=MatcherType.DOMAIN, pattern="example.com", wildcard=True),
        ScopeRule(program_id="p", rule_type=ScopeRuleType.EXCLUDE,
                  matcher_type=MatcherType.DOMAIN, pattern="api.example.com", wildcard=False),
    ])
    with pytest.raises(ValueError, match="scope"):
        suggest_cloud_candidates("api.example.com", excluded)


def test_candidate_output_has_hard_fixed_upper_bound():
    output = suggest_cloud_candidates("deep.api.example.com", guard_for())
    assert len(output) <= MAX_CANDIDATES
    assert MAX_CANDIDATES == 48


def test_exact_scope_rule_is_respected():
    with pytest.raises(ValueError, match="scope"):
        suggest_cloud_candidates("api.example.com", guard_for(wildcard=False))
    assert suggest_cloud_candidates("example.com", guard_for(wildcard=False))
