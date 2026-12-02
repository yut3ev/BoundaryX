"""Explicit-template Nuclei adapter. No automatic broad template execution."""
import json
import re
from typing import Any, Dict, List
from urllib.parse import urlsplit

from boundaryx.adapters.base import ToolAdapter


class NucleiAdapter(ToolAdapter):
    def __init__(self, custom_path: str = None):
        super().__init__("nuclei", custom_path)

    def version(self) -> str:
        binary = self.get_binary_path()
        if not binary:
            return "unknown"
        try:
            _, out, err = self.supervisor.run_command([binary, "-version"], timeout_seconds=10)
            match = re.search(r"v?(\d+\.\d+\.\d+)", out + err)
            return match.group(1) if match else "unknown"
        except Exception:
            return "unknown"

    def capabilities(self) -> Dict[str, Any]:
        return {"name": "nuclei", "operation": "explicit_template_validation",
                "network_activity": "active_http", "output_format": "jsonl",
                "supports_cancellation": True}

    def validate_config(self, config: Dict[str, Any]) -> None:
        ids = config.get("template_ids")
        if not isinstance(ids, list) or not 1 <= len(ids) <= 20:
            raise ValueError("Nuclei requires 1-20 explicitly selected template_ids")
        if any(not isinstance(x, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}", x) for x in ids):
            raise ValueError("Invalid Nuclei template ID")
        if len(set(ids)) != len(ids):
            raise ValueError("Nuclei template IDs must be unique")
        rate = config.get("rate_limit", 1)
        timeout = config.get("timeout", 300)
        if isinstance(rate, bool) or not isinstance(rate, int) or not 1 <= rate <= 5:
            raise ValueError("Nuclei rate_limit must be between 1 and 5")
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 1800:
            raise ValueError("Nuclei timeout must be between 1 and 1800 seconds")
        if config.get("templates_path"):
            raise ValueError("Custom template paths are disabled; use reviewed template IDs only")

    def build_argv(self, targets: List[str], config: Dict[str, Any]) -> List[str]:
        self.validate_config(config)
        binary = self.get_binary_path()
        if not binary:
            raise RuntimeError("nuclei executable not found")
        if not targets or len(targets) > 50:
            raise ValueError("Nuclei requires 1-50 prevalidated in-scope targets")
        argv = [binary, "-silent", "-jsonl", "-rl", str(config.get("rate_limit", 1)),
                "-c", "1", "-timeout", "5", "-retries", "0", "-duc"]
        for template_id in config["template_ids"]:
            argv.extend(["-id", template_id])
        for target in targets:
            parsed = urlsplit(target if "://" in target else "https://" + target)
            if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
                raise ValueError("Nuclei targets must be valid HTTP(S) URLs without credentials")
            argv.extend(["-target", target])
        return argv

    def parse_output(self, stdout: str, stderr: str) -> List[Dict[str, Any]]:
        findings, seen = [], set()
        for line in stdout.splitlines():
            try:
                row = json.loads(line)
            except (TypeError, json.JSONDecodeError):
                continue
            info = row.get("info") if isinstance(row.get("info"), dict) else {}
            matched = row.get("matched-at") or row.get("url")
            template_id = row.get("template-id")
            if not isinstance(matched, str) or not isinstance(template_id, str):
                continue
            parsed = urlsplit(matched)
            if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
                continue
            key = (template_id, matched)
            if key in seen:
                continue
            seen.add(key)
            findings.append({"asset_type": "url", "value": matched, "source": "nuclei",
                             "finding_candidate": True, "template_id": template_id,
                             "title": info.get("name"), "severity": info.get("severity", "unrated"),
                             "matcher_name": row.get("matcher-name"),
                             "evidence_type": "scanner_match_requires_review",
                             "confidence": "medium"})
        return findings
