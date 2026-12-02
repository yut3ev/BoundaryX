<div align="center">
  <img src="apps/desktop/public/nextrace-mark.svg" alt="NEXTRACE mark" width="92" />
  <h1>NEXTRACE</h1>
  <p><strong>Authorized security research, with scope and evidence built in.</strong></p>
  <p>Local desktop workbench · React + Tauri · Python engine · Audit-ready outputs</p>
</div>

<p align="center">
  <img src="docs/assets/nextrace-readme.gif" alt="Animated NEXTRACE workflow: define, discover, verify, report" width="100%" />
</p>

[![CI](https://github.com/yut3ev/NEXTRACE/actions/workflows/ci.yml/badge.svg)](https://github.com/yut3ev/NEXTRACE/actions/workflows/ci.yml)
[![Release](https://github.com/yut3ev/NEXTRACE/actions/workflows/release.yml/badge.svg)](https://github.com/yut3ev/NEXTRACE/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.12+](https://img.shields.io/badge/Python-3.12%2B-brightgreen.svg)](https://www.python.org/)
[![Tauri: v2](https://img.shields.io/badge/Tauri-v2-orange.svg)](https://v2.tauri.app/)
[![TypeScript: 5.6](https://img.shields.io/badge/TypeScript-5.6-blue.svg)](https://www.typescriptlang.org/)

**NEXTRACE is a local desktop workbench for authorized web-application security research, scope-aware reconnaissance, evidence management, and assessment reporting.** It organizes the records and decisions around a security assessment; it is not a general-purpose internet scanner or an automated exploit platform.

![NEXTRACE architecture](docs/assets/nextrace-architecture.svg)

- [Quick start](#quick-start)
- [What NEXTRACE does](#what-nextrace-does)
- [Feature reference](#feature-reference)
- [Architecture](#architecture)
- [Security model](#security-model)
- [Installation and development](#installation-and-development)
- [Usage workflow](#usage-workflow)
- [CLI reference](#cli-reference)
- [API and IPC reference](#api-and-ipc-reference)
- [AI-assisted analysis](#ai-assisted-analysis)
- [Testing and quality](#testing-and-quality)
- [Documentation map](#documentation-map)
- [Roadmap and limitations](#roadmap-and-limitations)
- [Contributing and license](#contributing-and-license)

> **Authorization notice:** Use NEXTRACE only for systems and programs for which you have explicit permission. You are responsible for confirming the applicable scope, rules, and safe operating conditions before any active operation.

## What NEXTRACE does

NEXTRACE keeps an assessment's program definition, scope rules, assets, observations, imported traffic or API descriptions, planned tests, jobs, findings, evidence, and reports in a local workflow. The React/Tauri desktop workspace talks to a Python engine over a newline-delimited JSON (NDJSON) sidecar protocol. A separate PySide6 application remains in the repository as a second desktop client over the same root-domain model and local database layer.

The operating model is deliberately conservative:

- define and review authorization boundaries before supported operations;
- ingest imported data without replaying the requests represented by that data;
- run only registered, bounded adapters and re-check scope at the engine boundaries that support it;
- store evidence and findings locally for human review;
- keep optional AI analysis disabled unless the user configures it, previews redacted context, and gives consent.

NEXTRACE does not claim complete vulnerability coverage. Adapter availability, a planned test, or an AI hypothesis is not proof that a vulnerability exists.

## Feature reference

The following list describes implemented repository components, their inputs and outputs, and important limits. See the linked technical documents for algorithms and invariants.

### Scope enforcement and authorization boundaries

**What it does:** records inclusions, exclusions, host/path rules, and program-specific policy decisions. **How:** canonicalization, IDNA/punycode handling, matcher evaluation, exclusion precedence, preflight checks, and redirect-hop validation where the engine path supports it. **Components:** `engine/nextrace/scope`, `engine/nextrace/security/egress.py`, root `src/nextrace/security/scope.py`, and the scope UI/pages. **Inputs/outputs:** target URLs, scope rules, and redirect destinations become normalized decisions and audit/job events. **Controls/limits:** scope checks are application controls, not a universal firewall for arbitrary third-party processes; external tools also depend on OS-level egress controls and their own behavior. **Use:** create a program, define scope, review the decision, then run a supported operation.

### Asset discovery and toolchain orchestration

**What it does:** stores assets and observations and coordinates registered tool adapters. **How:** the adapter registry validates configuration and the job/process supervisors bound execution, timeouts, concurrency, and output parsing. **Components:** `engine/nextrace/adapters`, `engine/nextrace/jobs`, `engine/nextrace/storage`, and the Toolchain/Recon Operations screens. **Inputs/outputs:** authorized program scope and adapter options produce normalized asset observations, job events, and tool-run records. **Controls/limits:** supported adapter behavior is narrower than a full scanner; availability of Subfinder, HTTPX, dnsx, ffuf, Katana, or Nuclei does not mean every capability is enabled or safe for every target.

### Reconnaissance and testing planning

**What it does:** presents discovery jobs and produces evidence-backed test plans. **How:** the planner consumes program, asset, policy, identity, and imported-traffic records; planning itself does not launch a tool. **Components:** `engine/nextrace/planning`, IPC dispatcher/protocol, and the Test Planner UI. **Inputs/outputs:** stored assessment context becomes ordered candidate tests with prerequisites, rationale, and approval state. **Controls/limits:** plans are recommendations; active execution is separate, bounded, and subject to scope and configuration.

### Traffic and specification importers

**What it does:** parses HAR, raw HTTP, OpenAPI/Swagger, CSV, and JSON inputs where the corresponding importer is implemented. **How:** local parsers normalize records, redact configured secrets, and store or display the result. **Components:** `engine/nextrace/http`, root importers, and the Traffic & API Explorer. **Inputs/outputs:** local files become exchanges, endpoints, or imported records. **Controls/limits:** importing a capture or API description does not replay requests, probe hosts, or send data to the represented target.

### Evidence integrity and Audit Vault

**What it does:** stores evidence, hashes, review state, and relationships to findings. **How:** evidence paths are sanitized, content is redacted according to policy, and SHA-256/integrity metadata is used where implemented. **Components:** storage repositories, evidence domain models, exporters, audit logging, and the Evidence/Reports views. **Inputs/outputs:** local evidence files or captured records become indexed evidence and report attachments. **Controls/limits:** local SQLite storage is not encrypted at rest by default; protect the host and configure optional encrypted storage when appropriate.

### Findings management and reporting

**What it does:** records candidate and verified findings, confidence, status, impact, evidence IDs, duplicates, and exports. **How:** findings are created from workspace records and remain subject to human review; exports can be Markdown, HTML, JSON, CSV, and SARIF where the UI/engine path supports them. **Components:** findings services/models, report generators/exporters, desktop Findings and Reports pages. **Inputs/outputs:** reviewed records become report files; reports do not assert tests that are not recorded. **Controls/limits:** an unverified finding or AI hypothesis must not be presented as a confirmed vulnerability.

### Optional AI-assisted analysis

**What it does:** sends selected, redacted assessment context to a configured Gemini provider for bounded analyst assistance. **How:** consent, preview, redaction, prompt construction, provider call, schema parsing, citation validation, and failure handling form a separate pipeline. **Components:** `engine/nextrace/ai`, Gemini settings, citation validator, and settings/analysis UI. **Inputs/outputs:** explicitly selected context becomes a structured hypothesis, explanation, correlation, next-test plan, or report draft. **Controls/limits:** AI is optional, can be disabled for offline/no-AI operation, cannot invoke network or shell tools through the configured boundary, and its output requires citation/evidence and human verification.

### CLI, desktop application, and API boundary

The engine exposes the `nextrace-engine` command and an NDJSON IPC dispatcher. The root package exposes `nextrace` and `nextrace-gui` entry points. The Tauri host launches the engine sidecar and the React client calls the allowlisted IPC operations in `apps/desktop/src/services/ipc.ts`. This is a local application boundary, not a public HTTP API server. The exact message schemas and operations are documented in [Architecture](docs/architecture.md), [the engine README](engine/README.md), and the IPC protocol modules.

## Architecture

![NEXTRACE workflow](docs/assets/nextrace-workflow.svg)

![Animated system flow](docs/assets/animated/architecture-flow.svg)

The repository has four practical layers:

1. **Presentation:** React 18 + TypeScript + Vite in `apps/desktop`; the separate PySide6 client lives under `src/nextrace/ui`.
2. **Native host:** Tauri v2 owns the desktop window, sidecar lifecycle, resource policy, and Rust integration tests.
3. **Engine and domain:** Python 3.12+ implements scope, adapters, jobs, importers, planning, findings, reporting, AI boundaries, and NDJSON IPC in `engine/nextrace`.
4. **Persistence and evidence:** SQLite migrations, repositories, evidence metadata, audit events, and local report outputs.

The main flow is **user → desktop UI → Tauri host → NDJSON IPC → Python engine → bounded services/adapters → SQLite/evidence vault**. Scope and redaction decisions are applied at the relevant engine boundaries; external process behavior still requires host-level controls and explicit authorization.

## Quick start

For Arabic instructions, see [دليل البدء السريع](docs/QUICKSTART_AR.md). For the full user workflow, see [User Guide](docs/user_guide.md).

### Prerequisites

- Python 3.12 or newer
- Node.js 20 or newer and npm
- Rust stable and Tauri platform prerequisites for native packaging
- Optional external tools only when their adapter is configured and their use is authorized

### Development setup

```bash
# Engine sidecar
cd engine
python3 -m venv .venv
source .venv/bin/activate                 # Windows: .venv\\Scripts\\Activate.ps1
pip install -e ".[dev]"
pytest tests/ -v

# Desktop frontend
cd ../apps/desktop
npm ci
npm run build
npm run dev
```

For the separate root Python client:

```bash
cd ../..
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest tests/ -v
```

Copy `.env.example` only as a development reference. Secrets belong in OS-backed secret storage or an uncommitted environment. See [Configuration](docs/INTEGRATIONS.md), [Security Boundaries](docs/SECURITY_BOUNDARIES.md), and [Packaging](docs/packaging.md).

## Installation and development

Linux native builds may need WebKitGTK, GTK, AppIndicator, librsvg, and compiler packages; consult [Linux and release notes](docs/LINUX_AND_RELEASE.md). Windows builds use the scripts in `scripts/` and the PyInstaller specification in `packaging/nextrace.spec`. The Tauri bundle uses the sidecar name `nextrace-engine` and the identifier `io.yut3ev.nextrace`.

Production builds must be treated as packaging operations, not as proof of runtime security. Run the engine tests, frontend build, Rust checks, IPC smoke tests, and clean-install checks described in [Test Plan](docs/TEST_PLAN.md) and [Packaging](docs/packaging.md).

## Usage workflow

1. **Create a program:** choose a descriptive local name and record the authorization context.
2. **Define scope:** add inclusions and exclusions; test representative in-scope, out-of-scope, deceptive-suffix, and redirect cases.
3. **Review assets:** import or discover assets using only supported, authorized adapters.
4. **Import specifications:** load HAR/OpenAPI/CSV/JSON locally; confirm that the UI reports parsing rather than replay.
5. **Plan tests:** inspect generated prerequisites and approval state; planning does not execute a tool.
6. **Execute supported checks:** confirm scope and adapter settings, then monitor the job tray and audit events.
7. **Review findings:** validate impact, confidence, status, duplicates, and evidence links manually.
8. **Attach evidence:** sanitize sensitive values, verify integrity metadata, and keep evidence local when possible.
9. **Generate reports:** select Markdown, HTML, JSON, CSV, or SARIF where supported; review before sharing.

## CLI reference

The installed entry points are:

```bash
nextrace-engine --help
nextrace-engine --ping
python -m nextrace.cli --help
nextrace --help
nextrace-gui --help
```

The engine CLI also supports the local IPC mode documented in `engine/README.md` and the CLI parser in `engine/nextrace/cli.py`. Command options are intentionally not duplicated here; use `--help` against the installed version so generated usage matches the checked-out code. Do not treat CLI availability as permission to target a system.

## API and IPC reference

NEXTRACE does not expose a public web API in this repository. The desktop application uses a local NDJSON protocol over the sidecar process. Requests and responses are defined in `engine/nextrace/ipc/protocol.py` and dispatched in `engine/nextrace/ipc/dispatcher.py`; the TypeScript client and allowlisted operation names are in `apps/desktop/src/services/ipc.ts`. Frames are local, newline-delimited JSON and are subject to size, operation, timeout, and error handling limits. Unknown or malformed operations fail closed.

## Security model

- **Scope enforcement:** canonicalization, matching, exclusions, preflight checks, and redirect-hop validation where supported.
- **Authorization boundaries:** explicit program scope and approval state separate planning from execution.
- **Egress:** engine policies and optional Linux enforcement reduce unintended network access, but arbitrary child-process behavior still depends on OS controls.
- **Credential handling:** redaction, secret-store helpers, sanitized paths, and no committed real keys.
- **Evidence integrity:** local metadata, hashes, audit events, and human review connect evidence to findings.
- **AI privacy:** disabled by default, consent-gated, previewable, redacted, citation-checked, and unable to use network/shell tools through the configured AI boundary.
- **Auditability:** job events, tool runs, scope decisions, evidence relationships, and exports remain reviewable.

Read [Security Boundaries](docs/SECURITY_BOUNDARIES.md), [Scope and Safety](docs/scope_and_safety.md), and [Threat Model](docs/THREAT_MODEL.md) before operating the application.

## AI-assisted analysis

Gemini assistance is optional and requires a configured provider key plus explicit user confirmation. The pipeline is: select context → redact → preview and consent → build bounded prompt → call provider → parse schema → validate citations/evidence IDs → human review. Offline/no-AI workflows remain supported by leaving AI disabled. Provider failures, invalid responses, missing citations, or consent denial must fail without silently promoting an AI output to a verified finding.

See [Gemini Analyst Specification](docs/GEMINI_ANALYST.md) and [Integrations](docs/INTEGRATIONS.md).

## Testing and quality

The repository defines separate root and engine Python suites, frontend type/build checks, Tauri/Rust checks, IPC smoke tests, security tests, and CI workflows. Run only commands for dependencies available in your environment and record failures rather than disabling tests. The latest checked-in verification notes are in [Test Results](docs/TEST_RESULTS.md); they are historical documentation and do not replace a fresh local run.

```bash
python3 -m compileall -q src/nextrace engine/nextrace
python3 -m pytest engine/tests -v
python3 -m pytest tests -v
cd apps/desktop && npm ci && npm run build
cargo check --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
```

## Documentation map

- [Architecture](docs/architecture.md)
- [Arabic quick start](docs/QUICKSTART_AR.md)
- [User guide](docs/user_guide.md)
- [Scope and safety architecture](docs/scope_and_safety.md)
- [Security boundaries](docs/SECURITY_BOUNDARIES.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Data model](docs/DATA_MODEL.md)
- [Integrations](docs/INTEGRATIONS.md)
- [Gemini analyst](docs/GEMINI_ANALYST.md)
- [Packaging](docs/packaging.md)
- [Testing plan](docs/TEST_PLAN.md)
- [Test results](docs/TEST_RESULTS.md)
- [Animated technical workflows](docs/ANIMATED_WORKFLOWS.md)
- [Repository audit](docs/REPOSITORY_AUDIT.md)

## Visual system tour

The visual language of NEXTRACE follows the product workflow rather than decorating it: **define authorization → discover within bounds → verify with evidence → report for review**.

<div align="center">
  <img src="docs/assets/nextrace-readme.gif" alt="NEXTRACE animated workflow" width="100%" />
</div>

<p align="center">
  <img src="docs/assets/animated/architecture-flow.svg" alt="NEXTRACE architecture flow animation" width="31%" />
  <img src="docs/assets/animated/scope-enforcement.svg" alt="NEXTRACE scope enforcement animation" width="31%" />
  <img src="docs/assets/animated/evidence-lifecycle.svg" alt="NEXTRACE evidence lifecycle animation" width="31%" />
</p>

The GIF is intentionally a documentation visual, not a fabricated application screenshot. The SVG set contains the detailed animated architecture, security boundaries, evidence flow, and reporting paths; see the [animated workflow index](docs/ANIMATED_WORKFLOWS.md) for the full catalog and static fallbacks.

## Roadmap and limitations

**Implemented:** local project/scope records, supported adapters, importers, planning, bounded execution paths, findings/evidence/reporting, local IPC, optional AI safety pipeline, React/Tauri workspace, PySide6 client, and CI definitions.

**In progress:** broader visual documentation, cross-platform packaging validation, and continued hardening of adapter/runtime integrations.

**Planned:** additional integrations and workflow improvements only when their scope, safety, and test coverage are specified. Planned work is not represented as implemented here.

**Blocked or environment-dependent:** real external-tool runs, native packaging without platform dependencies, GitHub metadata changes without repository permission, and screenshots for screens that are not accessible in the current runtime.

## Contributing and license

Read [CONTRIBUTING.md](CONTRIBUTING.md), preserve security boundaries, add tests for behavior changes, and keep documentation aligned with verified source behavior. Report vulnerabilities privately according to [SECURITY.md](SECURITY.md). NEXTRACE is distributed under the [MIT License](LICENSE).
