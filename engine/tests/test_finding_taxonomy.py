import json

from nextrace.findings.taxonomy import classify_finding, finding_taxonomy
from nextrace.domain.models import Finding, Program
from nextrace.reporting.generator import ReportGenerator


def test_bola_maps_to_cwe639_and_owasp_a01_with_rationale():
    result = classify_finding("BOLA", "Read another user's record by changing object ID")
    assert result["cwe"][0]["id"] == "CWE-639"
    assert result["owasp_top_10"][0]["id"] == "A01:2021"
    assert result["confidence"] == "high"
    assert "object-level authorization" in result["rationale"]
    assert result["mitre_attack"] == []
    assert result["cwe"][0]["url"] == "https://cwe.mitre.org/data/definitions/639.html"


def test_description_fields_are_used_but_other_finding_fields_are_not():
    finding = Finding(
        program_id="p1",
        category="issue",
        title="Unexpected response",
        impact="Confirmed SQL injection via a crafted parameter",
        remediation_md="Cross-site scripting",
    )
    result = finding_taxonomy(finding)
    assert result["cwe"][0]["id"] == "CWE-89"
    assert result["owasp_top_10"][0]["id"] == "A03:2021"


def test_unmatched_or_ambiguous_findings_are_unclassified():
    result = classify_finding("network", "Possibly risky endpoint", "Might expose data")
    assert result["cwe"] == []
    assert result["owasp_top_10"] == []
    assert result["mitre_attack"] == []
    assert result["confidence"] == "none"
    assert "No high-signal rule" in result["rationale"]


def test_attack_is_not_inferred_from_a_vulnerability_description():
    result = classify_finding("RCE", "Remote code execution", "Internet-facing application may be exploitable")
    assert result["mitre_attack"] == []


def test_report_serializes_taxonomy_without_persisting_it():
    finding = Finding(program_id="p1", category="SQLi", title="SQL injection")
    generator = ReportGenerator()
    json_payload = json.loads(generator.generate_json(Program(id="p1", name="test"), [finding], [], []))
    sarif_payload = json.loads(generator.generate_sarif([finding]))
    assert json_payload["findings"][0]["taxonomy"]["cwe"][0]["id"] == "CWE-89"
    assert sarif_payload["runs"][0]["results"][0]["properties"]["taxonomy"]["owasp_top_10"][0]["id"] == "A03:2021"
    assert "taxonomy" not in finding.model_dump()
