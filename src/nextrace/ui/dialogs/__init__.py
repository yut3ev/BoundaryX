"""NEXTRACE Dialogs Package.

Provides modal dialogs for project management, identity authoring, resource provisioning,
policy editing, and pre-flight test execution plans.
"""

from __future__ import annotations

from nextrace.ui.dialogs.identity_dialog import IdentityDialog
from nextrace.ui.dialogs.policy_dialog import PolicyDialog
from nextrace.ui.dialogs.project_dialog import ProjectDialog
from nextrace.ui.dialogs.resource_dialog import ResourceDialog
from nextrace.ui.dialogs.test_preview_dialog import TestPreviewDialog

__all__ = [
    "IdentityDialog",
    "PolicyDialog",
    "ProjectDialog",
    "ResourceDialog",
    "TestPreviewDialog",
]
