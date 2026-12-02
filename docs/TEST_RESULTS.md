# NEXTRACE Verification Record

## Repository audit run — December 2, 2026

Checks below were run in the Linux sandbox against the local working tree after the audit fixes. They are automated, fixture-based checks; no live external target was scanned. Playwright and Chromium were installed only inside the project for the browser smoke run.

| Check | Result | Notes |
| :--- | :--- | :--- |
| Engine tests | **147 passed, 1 skipped** | `cd engine && ./.venv/bin/python -m pytest tests -q`; Python 3.12.3. |
| Engine Ruff | **Passed** | `cd engine && ./.venv/bin/ruff check nextrace tests`. |
| Root Python package tests | **213 passed** | `.venv/bin/python -m pytest tests -q`; Python 3.12.3, PySide6 tests ran in the sandbox environment. |
| Desktop frontend typecheck and production build | **Passed** | `cd apps/desktop && npm run build`; TypeScript plus Vite 6.4.6. |
| Patch whitespace check | **Passed** | `git diff --check` after final changes. |
| Browser UI smoke | **Passed** | 11 pages at desktop and mobile viewports; includes engine-preview labeling, evidence-required verification, HAR secret redaction, OpenAPI/HAR security/id/shadow-path analysis with template matching, and Markdown/CSV exports. |

The skipped engine test is reported as skipped by pytest; this record does not infer its reason beyond the test's own skip condition. The successful unit suites validate local behavior and mocks/fixtures, not real active-scanner behavior.

## Not verified in this audit

- Windows or macOS runtime/install behavior. The current CI workflows run on Linux; launcher scripts and platform metadata are not a substitute for native verification.
- Native Tauri compilation, packaging, sidecar installation, and upgrade behavior in this audit.
- Actual active adapter execution against any live target, system egress enforcement in production, third-party tool compatibility, or findings accuracy on a real application.
- The first GitHub root-suite attempt stopped during `pytest-qt` setup, before test collection, because the runner lacked `libEGL.so.1`. The workflow now installs Qt's headless runtime libraries; this CI fix still needs a remote rerun to verify.

## Running the checks

```bash
# Engine
cd engine
python -m pytest tests -q
ruff check nextrace tests

# Separate root PySide6 package
cd ..
python -m pytest tests -q

# React/Tauri UI typecheck and production bundle
cd apps/desktop
npm ci
npm run build
```

For this feature increment, `cd apps/desktop && npm run build` passed (TypeScript plus Vite 6.4.6). Browser UI smoke passed with `PLAYWRIGHT_BROWSERS_PATH="$PWD/.playwright" node scripts/ui-smoke.mjs`; Chromium was installed only under `apps/desktop/.playwright`, and the smoke ran against a local Vite preview. The test exercised an OpenAPI no-security override and an empty security alternative, an ID-like `user_id` parameter, a matching `/users/{user_id}` HAR path, one HAR-only candidate, and the existing HAR secret-redaction assertions. No target network requests were made. The workflow installs Playwright and Chromium before running `scripts/ui-smoke.mjs`, and runs on pushes, pull requests targeting `main`, and manual dispatch. The full Python engine/root suites were not rerun as part of this UI-only increment; their Stage 7 results are recorded above.

## GitHub Actions Qt runtime follow-up — December 2, 2026

The root Python job's `python -m pytest tests -q` invocation exited during pytest configuration: `pytest-qt` imported QtGui and failed with `ImportError: libEGL.so.1: cannot open shared object file`. This occurred before test collection and is a runner system-library issue, not a reported test assertion failure. The CI workflow now installs Qt/EGL and common headless Qt platform libraries before installing/running the root package tests. Re-running `./.venv/bin/python -m pytest tests -q` in the existing project-local environment passed: **213 passed** (Python 3.12.3). The CI workflow YAML also parsed successfully with the existing engine virtual environment's PyYAML. These local checks do not verify the hosted runner fix; do not treat the remote suite as passing until Actions completes.

## OSINT provenance and source catalogue — December 2, 2026

After the sandbox reset, the clean `main` checkout was reconstructed and the restored feature files were compared with the remote repository before being reapplied. All checks below were rerun against that reconstructed working tree. Python and JavaScript test dependencies and Chromium were installed only in project-local environments/directories.

| Check | Result | Notes |
| :--- | :--- | :--- |
| Engine tests | **149 passed, 1 skipped** | `cd engine && ../.venv/bin/python -m pytest tests -q`; includes provider provenance, out-of-scope rejection, IPC program ownership, and JSON decoding fixtures. |
| Engine Ruff | **Passed** | `cd engine && ../.venv/bin/ruff check nextrace tests`. |
| Root Python package tests | **213 passed** | `QT_QPA_PLATFORM=offscreen QTWEBENGINE_DISABLE_SANDBOX=1 ./.venv/bin/python -m pytest tests -q`. |
| Desktop production build | **Passed** | `cd apps/desktop && npm run build`. |
| Browser UI smoke | **Passed** | `PLAYWRIGHT_BROWSERS_PATH="$PWD/.playwright" node scripts/ui-smoke.mjs`; 11 pages at desktop and mobile sizes, including source, collector, and collection-time rendering from an explicit fixture. |
| Patch whitespace check | **Passed** | `git diff --check`. |

The smoke and unit tests used only local fixtures/mocks. No OSINT provider, external target, URL submission service, or personal-data source was queried. The requested BuiltWith, Wappalyzer, Wayback Machine, crt.sh, DNSdumpster, SecurityTrails, Shodan, Censys, URLScan, ViewDNS, Netcraft, SpyOnWeb, and Web-Check integrations remain documented as backlog items. Subfinder is represented by an existing adapter; HTTPx remains an active adapter subject to scope/egress controls. Hosted GitHub Actions has not yet been checked for this new commit.

## Local capability trial — December 3, 2026

At the user's request, the available local checks were run again. Engine tests: **149 passed, 1 skipped**; Ruff passed. Root package tests: **213 passed** with Qt offscreen. The desktop production build passed, and browser smoke passed on 11 pages at desktop and mobile sizes. The tool registry health check found all six manifest tools (`subfinder`, `dnsx`, `httpx`, `katana`, `nuclei`, `ffuf`) missing from this environment. The active tools also report execution blocked because no verified OS-level per-process egress backend is configured. No tool installation, live target scan, DNS/provider lookup, or external URL submission was performed. GitHub Actions still showed no run for commit `2ecca4f` at the time of this check.
