"""NEXTRACE User Interface Pages Package.

Provides responsive PySide6 views for overview dashboard, project workspaces,
target scope management, identities, resources, authorization policy matrices,
HTTP traffic analysis, interactive relationship graph, test lab execution,
findings triage, cryptographic evidence vault, report export, audit log, and settings.
"""

from __future__ import annotations

from nextrace.ui.pages.audit_log_page import AuditLogPage
from nextrace.ui.pages.evidence_vault_page import EvidenceVaultPage
from nextrace.ui.pages.findings_page import FindingsPage
from nextrace.ui.pages.graph_page import GraphPage
from nextrace.ui.pages.identities_page import IdentitiesPage
from nextrace.ui.pages.overview_page import OverviewPage
from nextrace.ui.pages.policies_page import PoliciesPage
from nextrace.ui.pages.projects_page import ProjectsPage
from nextrace.ui.pages.reports_page import ReportsPage
from nextrace.ui.pages.resources_page import ResourcesPage
from nextrace.ui.pages.scope_page import ScopePage
from nextrace.ui.pages.settings_page import SettingsPage
from nextrace.ui.pages.test_lab_page import TestLabPage
from nextrace.ui.pages.traffic_page import TrafficPage

__all__ = [
    "AuditLogPage",
    "EvidenceVaultPage",
    "FindingsPage",
    "GraphPage",
    "IdentitiesPage",
    "OverviewPage",
    "PoliciesPage",
    "ProjectsPage",
    "ReportsPage",
    "ResourcesPage",
    "ScopePage",
    "SettingsPage",
    "TestLabPage",
    "TrafficPage",
]
