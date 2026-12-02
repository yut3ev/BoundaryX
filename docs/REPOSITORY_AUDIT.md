# NEXTRACE — Repository Audit Baseline

**Audit date:** 2026-12-02 08:19 (+02:00)
**Repository:** `yut3ev/BoundaryX` (cloned locally before implementation)
**Commit audited:** `fae1683` (`Rebrand desktop workspace as NexTrace`)
**Audit mode:** Read-first implementation baseline; no functional changes were made before this report.

## Executive summary

The repository is a multi-layer desktop security research workbench with a React/TypeScript frontend, Tauri v2 host, Python engine sidecar, a separate root PySide6 Python application, SQLite persistence, bounded external-tool adapters, importers, reporting, optional Gemini analysis, and security-focused tests.

The visible product had already been partially rebranded to `NexTrace`, but the repository was not consistently migrated. The main gaps were legacy Python package/module names, CLI and executable names, environment variables, package metadata, Tauri package metadata, packaging specifications, asset filenames, workflow references, documentation image paths, test expectations, and active user-facing strings.

## Inventory

- **Frontend:** `apps/desktop` — React, TypeScript, Vite, Tauri v2 integration.
- **Native host:** `apps/desktop/src-tauri` — Rust shell, IPC smoke tests, sidecar configuration.
- **Engine:** `engine` — Python sidecar, scope guard, adapters, jobs, importers, findings, reporting, AI provider, storage, IPC.
- **Root application:** `src` — separate Python/PySide6 desktop application with domain, UI, security, database, import and report layers.
- **Tests:** `engine/tests`, `tests`, `tests/gui`, `tests/security`, `tests/unit`.
- **Documentation:** root Markdown files and `docs/` including architecture, security, data model, testing, packaging, user guide, Arabic quickstart, and release audit.
- **CI/CD:** `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/workflows/ui-smoke.yml`.
- **Assets:** existing `nextrace-mark.svg`, two architecture/workflow SVGs still named with the legacy identity, and Tauri icons.
- **Packaging:** PyInstaller spec, Linux/Windows build scripts, Tauri bundle configuration, SBOM tooling.

## Baseline branding search

The case-sensitive token counts from tracked non-lock files were:

| Token | Occurrences |
|---|---:|
| `BoundaryX` | 221 |
| `boundaryx` | 806 |
| `BOUNDARYX` | 19 |
| `NexTrace` | 105 |
| `nextrace` | 6 |
| `NEXTRACE` | 9 |

**Files containing a case-insensitive legacy reference:** 230.
**Paths containing the legacy name:** 6.

The lowercase references included both technical identifiers and visible strings. They were not safe to replace blindly because they also appeared in Python import paths, package discovery rules, executable names, environment variables, file names, test fixtures, importer schemas, and example hostnames.

## Verified implemented areas

The source tree and tests verify the presence of these areas; documentation must not imply broader capabilities than these implementations provide:

- Program and scope-rule modeling with preflight/redirect checks.
- Asset and observation storage.
- Bounded adapters including Subfinder, HTTPX, dnsx and other registered adapter implementations, subject to their individual support and configuration.
- HAR, raw HTTP, OpenAPI/Swagger, CSV and JSON import paths where implemented.
- Test planning and bounded execution orchestration.
- Evidence, findings, deduplication, reporting and export paths.
- SQLite database and migrations with optional encrypted-storage configuration.
- Local NDJSON IPC between desktop host and Python engine.
- Optional Gemini analysis with consent, redaction, citation validation and failure handling.
- Root PySide6 application with project, scope, traffic, test-lab, findings, evidence, reports and settings pages.
- React/Tauri desktop workspace with programs, assets, jobs, toolchain, traffic, test planner, findings, reports and settings screens.
- CI checks for engine lint/tests, frontend typecheck/build, and Rust/Tauri integration.

## Gaps and risks identified

1. Product naming was inconsistent across active code, metadata, docs and packaging.
2. The root README linked to `docs/assets/boundaryx-*.svg` even though the visible product name was already NexTrace.
3. `engine` package metadata and entry points still used `boundaryx` identifiers.
4. Root package metadata and entry points still used `boundaryx` identifiers.
5. Tauri package, library, binary and sidecar names still used `boundaryx` identifiers while the Tauri product name/identifier were already NEXTRACE.
6. Environment variables and default database names used the old identifier.
7. Packaging and build workflows referenced old sidecar/spec names.
8. The repository had useful technical documentation but lacked a single comprehensive feature/architecture/security navigation README and a verified visual-documentation index.
9. Real screenshots were not present in the repository; no screenshot may be fabricated.
10. Existing SVG diagrams were static; lightweight animated SVG documentation can be added without introducing runtime dependencies, but it must describe verified flows.
11. GitHub repository metadata and URL status required authenticated verification after local changes.

## Implementation constraints

- Do not rewrite Git history.
- Do not alter database schemas or delete data.
- Do not weaken scope, egress, consent, redaction, audit, or evidence controls.
- Rename technical identifiers only when all dependent imports, packaging, tests and workflows can be updated together.
- Preserve explicit legacy aliases for data formats or compatibility boundaries where removing them would break existing imports; document each retained alias.
- Do not claim screenshots or builds that were not actually produced or run.
