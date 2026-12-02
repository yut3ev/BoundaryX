# NexTrace Python Engine

This package supplies the local Python sidecar used by the NexTrace desktop workbench. It includes scope validation, bounded tool adapters, local storage, IPC handling, evidence and finding workflows, and optional assisted analysis. It is not a general internet scanner and does not guarantee vulnerability discovery.

## Development setup

From this directory, install the engine and its development dependencies, then run the engine test suite:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest tests/ -v
```

To start the newline-delimited JSON IPC process for a local integration test:

```bash
python -m boundaryx.cli --ipc
```

Active third-party tool execution is subject to the adapter's implemented capabilities, program scope, and configured OS-level egress enforcement. Do not use the engine on targets without explicit authorization. Tests run against fixtures and mocks unless a specific integration test states otherwise.

The import package and IPC command retain the legacy `boundaryx` identifier for compatibility; NexTrace is the product name.
