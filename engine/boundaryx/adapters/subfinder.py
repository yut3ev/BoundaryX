import ipaddress
import json
import re
from typing import Any, Dict, List

from boundaryx.adapters.base import ToolAdapter
from boundaryx.scope.canonicalizer import canonicalize_host, parse_and_canonicalize_target


class SubfinderAdapter(ToolAdapter):
    def __init__(self, custom_path: str = None):
        super().__init__("subfinder", custom_path)

    def version(self) -> str:
        bin_path = self.get_binary_path()
        if not bin_path:
            return "unknown"
        try:
            _, out, err = self.supervisor.run_command([bin_path, "-version"], timeout_seconds=10)
            match = re.search(r"v?(\d+\.\d+\.\d+)", out + err)
            return match.group(1) if match else "unknown"
        except Exception:
            return "unknown"

    def capabilities(self) -> Dict[str, Any]:
        return {
            "name": "Subfinder",
            "operation": "passive_subdomain_discovery",
            "network_activity": "passive_provider_dependent",
            "output_format": "jsonl",
            "supports_cancellation": True,
        }

    def validate_config(self, config: Dict[str, Any]) -> None:
        all_sources = config.get("all_sources", False)
        if not isinstance(all_sources, bool):
            raise ValueError("all_sources must be a boolean")
        timeout = config.get("timeout", 300)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 3600:
            raise ValueError("Job timeout must be an integer between 1 and 3600 seconds")
        rate_limit = config.get("rate_limit", 5)
        if isinstance(rate_limit, bool) or not isinstance(rate_limit, int) or not 1 <= rate_limit <= 20:
            raise ValueError("Subfinder rate_limit must be an integer between 1 and 20 requests/sec")

    @staticmethod
    def _domain_target(target: str) -> str:
        host, _, _, _ = parse_and_canonicalize_target(target)
        try:
            ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return host
        raise ValueError("Subfinder requires domain targets; IP literals are not valid domains")

    def build_argv(self, targets: List[str], config: Dict[str, Any]) -> List[str]:
        self.validate_config(config)
        bin_path = self.get_binary_path()
        if not bin_path:
            raise RuntimeError("subfinder executable not found")
        if not targets:
            raise ValueError("At least one in-scope domain target is required")
        domains = list(dict.fromkeys(self._domain_target(target) for target in targets))
        argv = [bin_path, "-silent", "-json", "-rl", str(config.get("rate_limit", 5))]
        for domain in domains:
            argv.extend(["-d", domain])
        if config.get("all_sources", False):
            argv.append("-all")
        return argv

    def parse_output(self, stdout: str, stderr: str) -> List[Dict[str, Any]]:
        results = []
        seen = set()
        for line in stdout.splitlines():
            clean = line.strip()
            if not clean or not clean.startswith("{"):
                continue
            try:
                data = json.loads(clean)
                raw_host = data.get("host")
                if not isinstance(raw_host, str) or not raw_host.strip():
                    continue
                host = canonicalize_host(raw_host)
                try:
                    ipaddress.ip_address(host.strip("[]"))
                except ValueError:
                    pass
                else:
                    continue
                if host in seen:
                    continue
                seen.add(host)
                results.append({
                    "asset_type": "subdomain",
                    "value": host,
                    "source": data.get("source", "subfinder"),
                    "input": data.get("input"),
                })
            except (json.JSONDecodeError, ValueError):
                continue
        return results
