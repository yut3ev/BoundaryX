# Standards checklist backend

This module provides an intentionally small curated OWASP WSTG 4.2 / ASVS 5.0.0 catalog, local checklist persistence, and project-bound evidence/finding associations. Catalog IDs and short application-authored labels are metadata, not a complete reproduction or implementation of either standard. See `catalog.py` for each source/version/link.

Apply the normal engine migrations before using `StandardsChecklistRepository`. Add a catalog control with `add_control(program_id, control_id)`, set its explicit status to `tested` or `untested`, and call `link_evidence` / `link_finding` to associate existing database records. Linking rejects missing IDs and records belonging to another program. Coverage is `covered` only if at least one persisted association exists; otherwise explicit tested status yields `tested-but-uncovered`, and all remaining items are `untested`. Notes and checkbox/status alone never produce coverage.

The repository is intentionally not wired into IPC, React, or report serialization in this change; those are separate integration tasks. No network access or extra dependencies are required.
