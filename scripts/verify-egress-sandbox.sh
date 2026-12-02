#!/usr/bin/env bash
set -euo pipefail

# Read-only validation for a disposable Linux lab host. It never changes sudoers,
# firewall rules, or the host network policy.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENGINE_DIR="$ROOT_DIR/engine"

command -v sudo >/dev/null || { echo "missing: sudo" >&2; exit 1; }
command -v systemd-run >/dev/null || { echo "missing: systemd-run" >&2; exit 1; }

sudo -n systemd-run --wait --pipe --collect \
  -p IPAddressDeny=any /bin/true

PYTHONPATH="$ENGINE_DIR" BOUNDARYX_EGRESS_BACKEND=systemd \
  python3 - <<'PY'
from boundaryx.security.egress import NetworkEgressPolicy

decision = NetworkEgressPolicy().evaluate("active_http")
print(decision.reason)
if not decision.allowed or decision.backend is None:
    raise SystemExit("Linux Egress backend did not pass verification")
PY

echo "Linux Egress Sandbox self-check passed; no host policy was modified."
