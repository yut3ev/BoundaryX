"""Conservative, deterministic taxonomy mappings for report-time finding enrichment.

Rules intentionally cover a small set of high-signal descriptions. This is not a
replacement for analyst review and does not persist classifications.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional


_CWE = "https://cwe.mitre.org/data/definitions/{id}.html"
_OWASP = "https://top10.owasp.org/2021/{slug}/"

# Keep rule evidence explicit and human-auditable. Match normalized text from
# category, title, and caller-provided descriptive details only.
_RULES = (
    {
        "tokens": ("bola", "idor", "broken object level authorization", "authorization bypass through user-controlled key"),
        "cwe": ("639", "Authorization Bypass Through User-Controlled Key"),
        "owasp": ("A01:2021", "Broken Access Control", "A01_2021-Broken_Access_Control"),
        "why": "The description explicitly identifies object-level authorization failure or user-controlled object-key access.",
    },
    {
        "tokens": ("sql injection", "sqli"),
        "cwe": ("89", "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"),
        "owasp": ("A03:2021", "Injection", "A03_2021-Injection"),
        "why": "The description explicitly identifies SQL injection.",
    },
    {
        "tokens": ("cross-site scripting", "xss"),
        "cwe": ("79", "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"),
        "owasp": ("A03:2021", "Injection", "A03_2021-Injection"),
        "why": "The description explicitly identifies cross-site scripting.",
    },
)


def _has_term(text: str, term: str) -> bool:
    # Prevent short acronyms matching inside unrelated words.
    if re.fullmatch(r"[a-z0-9]+", term):
        return re.search(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", text) is not None
    return term in text


def classify_finding(category: str, title: str, details: Optional[str] = None) -> Dict[str, Any]:
    """Return report-ready classifications; unmatched taxonomy lists stay empty.

    ATT&CK is a behavioral knowledge base, so vulnerability descriptions alone
    do not establish adversary behavior and never trigger a technique mapping.
    """
    text = " ".join(str(part or "") for part in (category, title, details)).casefold()
    matched = next((rule for rule in _RULES if any(_has_term(text, term) for term in rule["tokens"])), None)
    cwe: List[Dict[str, str]] = []
    owasp: List[Dict[str, str]] = []
    rationale = "No high-signal rule matched category, title, or details; no classification is asserted."
    confidence = "none"
    if matched:
        cwe_id, cwe_title = matched["cwe"]
        owasp_id, owasp_title, slug = matched["owasp"]
        cwe = [{"id": f"CWE-{cwe_id}", "title": cwe_title, "url": _CWE.format(id=cwe_id)}]
        owasp = [{"id": owasp_id, "title": owasp_title, "url": _OWASP.format(slug=slug)}]
        rationale = matched["why"]
        confidence = "high"
    return {
        "cwe": cwe,
        "owasp_top_10": owasp,
        "mitre_attack": [],
        "rationale": rationale,
        "confidence": confidence,
        "references": ["https://attack.mitre.org/techniques/enterprise/"],
    }


def finding_taxonomy(finding: Any) -> Dict[str, Any]:
    """Adapt the finding's descriptive fields without consulting stored metadata."""
    details = " ".join(str(getattr(finding, field, None) or "") for field in ("impact", "actual_behavior", "expected_behavior"))
    return classify_finding(getattr(finding, "category", ""), getattr(finding, "title", ""), details)
