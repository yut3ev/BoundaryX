import ipaddress
import json
import re
from typing import Any, Dict, List

from boundaryx.adapters.base import ToolAdapter
from boundaryx.scope.canonicalizer import canonicalize_host, parse_and_canonicalize_target


class DnsxAdapter(ToolAdapter):
    """Conservative ProjectDiscovery dnsx adapter for explicit DNS resolution only."""

    def __init__(self, custom_path: str = None):
        super().__init__("dnsx", custom_path)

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
            "name": "dnsx",
            "operation": "dns_resolution",
            "network_activity": "active_dns",
            "output_format": "jsonl",
            "supports_cancellation": True,
            "query_types": ["A", "AAAA", "CNAME"],
        }

    def validate_config(self, config: Dict[str, Any]) -> None:
        rate_limit = config.get("rate_limit", 2)
        if isinstance(rate_limit, bool) or not isinstance(rate_limit, int) or not 1 <= rate_limit <= 20:
            raise ValueError("DNS rate_limit must be an integer between 1 and 20 queries/sec")
        timeout = config.get("timeout", 300)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 3600:
            raise ValueError("Job timeout must be an integer between 1 and 3600 seconds")
        for key in ("record_a", "record_aaaa", "record_cname"):
            if key in config and not isinstance(config[key], bool):
                raise ValueError(f"{key} must be a boolean")
        if not any(config.get(key, True) for key in ("record_a", "record_aaaa", "record_cname")):
            raise ValueError("At least one DNS record type must be enabled")

    def build_argv(self, targets: List[str], config: Dict[str, Any]) -> List[str]:
        self.validate_config(config)
        if not targets:
            raise ValueError("At least one in-scope DNS target is required")
        bin_path = self.get_binary_path()
        if not bin_path:
            raise RuntimeError("dnsx executable not found")

        argv = [
            bin_path,
            "-silent",
            "-json",
            "-resp",
            "-rl",
            str(config.get("rate_limit", 2)),
        ]
        if config.get("record_a", True):
            argv.append("-a")
        if config.get("record_aaaa", True):
            argv.append("-aaaa")
        if config.get("record_cname", True):
            argv.append("-cname")
        for target in targets:
            host, _, _, _ = parse_and_canonicalize_target(target)
            try:
                ipaddress.ip_address(host.strip("[]"))
            except ValueError:
                argv.extend(["-d", host])
            else:
                raise ValueError("dnsx accepts domain targets only; IP literals are not DNS names")
        return argv

    def parse_output(self, stdout: str, stderr: str) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        seen = set()
        for line in stdout.splitlines():
            clean = line.strip()
            if not clean:
                continue
            try:
                data = json.loads(clean)
            except json.JSONDecodeError:
                continue
            host = data.get("host") or data.get("input")
            if not isinstance(host, str) or not host.strip():
                continue
            try:
                host = canonicalize_host(host)
            except ValueError:
                continue
            try:
                ipaddress.ip_address(host.strip("[]"))
            except ValueError:
                pass
            else:
                # dnsx output should identify a hostname, not an IP literal.
                continue
            if host and ("domain", host) not in seen:
                results.append({
                    "asset_type": "domain",
                    "value": host,
                    "record_type": "DNS_RESPONSE",
                    "source": "dnsx",
                })
                seen.add(("domain", host))

            for key, asset_type in (("a", "ip"), ("aaaa", "ip"), ("cname", "domain")):
                answers = data.get(key, [])
                if isinstance(answers, str):
                    answers = [answers]
                if not isinstance(answers, list):
                    continue
                for answer in answers:
                    if not isinstance(answer, str):
                        continue
                    value = answer.strip().rstrip(".")
                    if not value:
                        continue
                    if asset_type == "ip":
                        try:
                            value = str(ipaddress.ip_address(value))
                        except ValueError:
                            continue
                    else:
                        try:
                            value = canonicalize_host(value)
                        except ValueError:
                            continue
                        try:
                            ipaddress.ip_address(value.strip("[]"))
                        except ValueError:
                            pass
                        else:
                            continue
                    marker = (asset_type, value)
                    if marker in seen:
                        continue
                    seen.add(marker)
                    results.append({
                        "asset_type": asset_type,
                        "value": value,
                        "record_type": key.upper(),
                        "source": "dnsx",
                        "input": host,
                    })
        return results
