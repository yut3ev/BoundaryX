"""Analysis package for NEXTRACE authorization and differential security analysis."""

from nextrace.application.analysis.correlation import (
    CorrelatedTrafficRecord,
    IdentityMatch,
    PathParameter,
    PotentialIDORCandidate,
    ResourceMatch,
    TemplateMatchResult,
    TrafficCorrelationReport,
    TrafficCorrelator,
)
from nextrace.application.analysis.normalization import NormalizationConfig, NormalizationEngine
from nextrace.application.analysis.service import AnalysisService

__all__ = [
    "AnalysisService",
    "CorrelatedTrafficRecord",
    "IdentityMatch",
    "NormalizationConfig",
    "NormalizationEngine",
    "PathParameter",
    "PotentialIDORCandidate",
    "ResourceMatch",
    "TemplateMatchResult",
    "TrafficCorrelationReport",
    "TrafficCorrelator",
]
