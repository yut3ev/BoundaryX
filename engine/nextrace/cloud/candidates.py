"""Offline, scope-gated suggestions for possible cloud resource names.

These deterministic patterns are hypotheses only: no DNS, HTTP, cloud API, or
other network operation is performed, and a returned name is not evidence that
any resource exists.
"""
from __future__ import annotations

import re
import ipaddress
from typing import Any

from nextrace.scope.canonicalizer import ScopeCanonicalizationError, canonicalize_host
from nextrace.scope.guard import ScopeGuard

# Hard ceiling: callers cannot raise this via an argument or configuration.
MAX_CANDIDATES = 48

# Provider/service patterns are deliberately derived from the authorized domain
# only. The source_pattern value documents the rule used for each suggestion.
_PATTERN_GROUPS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("AWS", "storage", ("{stem}", "{stem}-assets", "{stem}-data")),
    ("Azure", "storage", ("{stem}", "{stem}assets", "{stem}data")),
    ("GCP", "storage", ("{stem}", "{stem}-assets", "{stem}-data")),
    ("AWS", "function", ("{stem}-api", "{stem}-worker")),
    ("Azure", "function", ("{stem}-api", "{stem}-worker")),
    ("GCP", "function", ("{stem}-api", "{stem}-worker")),
    ("AWS", "container_registry", ("{stem}", "{stem}-images")),
    ("Azure", "container_registry", ("{stem}", "{stem}-images")),
    ("GCP", "container_registry", ("{stem}", "{stem}-images")),
)


def _domain_stems(host: str) -> list[str]:
    """Return a small deterministic set of domain-derived naming stems."""
    labels = host.split(".")
    # Domain is canonical ASCII already; omit the public suffix when possible.
    registrable = labels[-2] if len(labels) >= 2 else labels[0]
    candidates = [registrable, "-".join(labels[:-1]), "".join(labels[:-1])]
    output: list[str] = []
    for stem in candidates:
        stem = re.sub(r"[^a-z0-9-]", "", stem).strip("-")
        if stem and stem not in output:
            output.append(stem)
    return output


def suggest_cloud_candidates(domain: str, scope_guard: ScopeGuard) -> list[dict[str, Any]]:
    """Suggest bounded, unverified AWS/Azure/GCP names for an in-scope domain.

    ``domain`` must already be canonical (no trimming, case folding, trailing
    dot, URL, or IP normalization is accepted). ScopeGuard is authoritative;
    invalid or out-of-program input raises ValueError rather than returning
    suggestions. Results carry ``status='candidate'`` and ``verified=False``.
    """
    if not isinstance(domain, str) or not domain:
        raise ValueError("A canonical in-scope domain is required")
    try:
        canonical = canonicalize_host(domain)
    except (ScopeCanonicalizationError, AttributeError) as exc:
        raise ValueError("Input is not a valid canonical domain") from exc
    try:
        ipaddress.ip_address(domain.strip("[]"))
        is_ip = True
    except ValueError:
        is_ip = False
    if canonical != domain or "." not in domain or is_ip:
        raise ValueError("Input must be a canonical domain, not a URL, IP, or noncanonical host")

    decision = scope_guard.evaluate(domain)
    if not decision.is_in_scope or decision.canonical_host != domain:
        raise ValueError("Domain is not included by the user's active program scope")

    results: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for provider, resource_type, templates in _PATTERN_GROUPS:
        for stem in _domain_stems(domain):
            for template in templates:
                name = template.format(stem=stem)
                # Cloud naming constraints vary; safely bound/normalize generated
                # identifier length while retaining the actual pattern metadata.
                name = name[:63].strip("-")
                key = (provider, resource_type, name)
                if not name or key in seen:
                    continue
                seen.add(key)
                results.append({
                    "provider": provider,
                    "resource_type": resource_type,
                    "name": name,
                    "status": "candidate",
                    "verified": False,
                    "source_pattern": f"{provider}:{resource_type}:{template}",
                })
                if len(results) >= MAX_CANDIDATES:
                    return results
    return results
