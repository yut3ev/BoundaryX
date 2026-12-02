# NexTrace

[![CI](https://github.com/yut3ev/NexTrace/actions/workflows/ci.yml/badge.svg)](https://github.com/yut3ev/NexTrace/actions/workflows/ci.yml)
[![Release](https://github.com/yut3ev/NexTrace/actions/workflows/release.yml/badge.svg)](https://github.com/yut3ev/NexTrace/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python: 3.12+](https://img.shields.io/badge/Python-3.12%2B-brightgreen.svg)](https://www.python.org/)
[![Tauri: v2](https://img.shields.io/badge/Tauri-v2-orange.svg)](https://v2.tauri.app/)
[![TypeScript: 5.6](https://img.shields.io/badge/TypeScript-5.6-blue.svg)](https://www.typescriptlang.org/)

NexTrace is an open-source desktop workbench for authorized web-application security research. It brings program scope, assets, imported traffic and API specifications, test planning, evidence, findings, and reporting into a local workflow. It is not a general-purpose internet scanner or an automated exploit platform.

For setup in Arabic, see the [Arabic quickstart](docs/QUICKSTART_AR.md). For safety limitations, see [Security Boundaries](docs/SECURITY_BOUNDARIES.md).

## What it does

- **Scope-aware work organization:** Record programs and scope rules, review assets, and evaluate targets before supported operations. Scope checks are application controls, not a universal network firewall; limitations of external processes are described in the security documentation.
- **Bounded tool adapters:** The current integrations include adapters for Subfinder, ProjectDiscovery HTTPx, and dnsx, with behavior limited to each adapter's implemented capabilities and the configured, authorized scope. dnsx is used for DNS resolution. Adapter availability does not imply that every security check is implemented or performed. Some active operations may be disabled or fail closed where enforcement prerequisites are unavailable.
- **Local imports:** Import HAR, OpenAPI/Swagger, CSV, and JSON data for review and planning. Importing traffic or an API description parses and stores data; it does **not** replay traffic, make the represented requests, or probe the imported hosts.
- **Evidence and reporting:** Store evidence and findings locally, with review states and exports in HTML, Markdown, JSON, and CSV where supported.
- **Optional Gemini assistance:** The optional analyst requires a Google AI Studio API key and user confirmation before context is sent. Local workflows do not require AI.

NexTrace is intended for systems and programs for which you have explicit authorization. You are responsible for confirming the applicable rules and scope before any active testing.

## Architecture

![NexTrace architecture overview](docs/assets/boundaryx-architecture.svg)

![NexTrace workflow](docs/assets/boundaryx-workflow.svg)

The desktop app uses Tauri v2, React, and TypeScript. Its Python engine communicates with the desktop shell over newline-delimited JSON (NDJSON). SQLite stores application data locally. Existing package, module, database, and environment-variable names may retain legacy `boundaryx` identifiers; these are implementation details and are not the visible product name.

## Requirements

- Python 3.12 or newer
- Node.js 20 or newer and npm
- Rust stable and platform-specific Tauri prerequisites only when building the native desktop shell

Linux package building may require WebKitGTK and other system development libraries; see [Linux and release notes](docs/LINUX_AND_RELEASE.md). Requirements for a packaged app differ from those for running the frontend in Vite development mode.

## Build and test from a checkout

The following commands correspond to the repository's current package configuration. Run them from the indicated directories. They are instructions, not a claim that they were run in your environment.

### Python engine

```bash
cd engine
python3 -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest tests/ -v
```

The engine's `pyproject.toml` configures pytest to discover `engine/tests/`. These tests exercise implemented code, including fixtures and mocks where applicable; they do not mean that all checks are performed against real external targets.

### Desktop frontend

```bash
cd apps/desktop
npm install
npm run build
npm run dev
```

`npm run build` runs the configured TypeScript compiler followed by the Vite production build. `npm run dev` starts the frontend development server; it is not by itself a packaged native desktop build.

### Root Python package (separate from `engine`)

The repository also has a root Python package and separate tests under `tests/`. To install and run those tests:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest tests/ -v
```

This root package is distinct from the Python sidecar in `engine`; its tests should not be conflated with the engine test suite.

### Native desktop packaging

The desktop package exposes the Tauri CLI through `npm run tauri`. For example, from `apps/desktop`, a native build can be invoked with:

```bash
npm run tauri -- build
```

This requires the Rust toolchain and the platform's Tauri prerequisites. A successful frontend build alone does not verify a native package, installation, or runtime behavior. Consult the platform documentation before packaging.

## Security, privacy, and operational limits

- Scope preflight and redirect validation apply to supported engine paths. They do not replace network-level egress controls for arbitrary third-party programs.
- Adapter tools have different capabilities and modes. Use only supported operations, review their target selection and options, and stay within written authorization. A configured adapter is not a claim of comprehensive vulnerability testing.
- Importing HAR or other traffic captures is data ingestion only. The application does not send the captured requests as a side effect of import.
- SQLite data is local; encryption at rest is not the default. Protect the host account and storage, and review the documented optional encrypted-storage configuration before relying on it.
- Optional AI processing is separate from local operation and requires explicit confirmation. Review and redact the selected context before sending it to a third-party API.

See [Data Model](docs/DATA_MODEL.md), [Threat Model](docs/THREAT_MODEL.md), and [Security Boundaries](docs/SECURITY_BOUNDARIES.md) for detail.

## Contributing and license

Read [CONTRIBUTING.md](CONTRIBUTING.md) before contributing. Report vulnerabilities privately according to [SECURITY.md](SECURITY.md). NexTrace is distributed under the [MIT License](LICENSE).
