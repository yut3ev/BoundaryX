# Security Boundaries and Operational Guarantees

This document describes what BoundaryX enforces today and what still requires additional isolation.

## Scope enforcement

- The engine evaluates every supplied job target against the program's include/exclude rules before launching an adapter. This is a preflight decision, not packet-level or socket-level enforcement.
- Parsed output is evaluated again before it is persisted as an asset. Out-of-scope observations may be retained with an out-of-scope status for auditability; they are not authorization to interact with that asset.
- The built-in `HardenedHttpClient` checks the initial URL and every redirect hop, limits response bodies, and applies TLS certificate verification by default.
- The ProjectDiscovery HTTPx adapter disables redirect following and applies a validated per-second rate limit.

**Important limitation:** ScopeGuard checks in the Python engine do not automatically intercept network connections made internally by third-party command-line tools. DNS resolution, crawler-discovered links, template payloads, and tool-specific redirect behavior can occur inside those tools. Until a dedicated adapter and enforceable egress boundary exist for a tool, BoundaryX refuses to execute it through the generic fallback. In addition, the orchestrator now fails closed for every adapter declaring `active_dns` or `active_http` unless an injected egress controller positively confirms OS-level enforcement for the exact targets and activity. Merely setting a proxy or environment variable does not satisfy this check. In addition, the orchestrator now fails closed for adapters declaring `active_dns`, `active_http`, or `active_network`: those jobs receive `EGRESS_BLOCKED` because no verified OS-level per-process firewall backend is currently integrated. Subfinder remains provider-dependent passive and still requires program authorization and provider policy compliance. A future adapter must document its redirect, DNS, concurrency, rate, and scope behavior and include tests before execution is enabled.

The built-in HTTP client validates hostnames before dispatch, but it does not pin a validated DNS answer to the socket connection. DNS rebinding and ambient proxy configuration therefore remain outside the guarantee of hostname-level ScopeGuard checks.

For high-assurance use, run active tools in an isolated environment with an explicit outbound allowlist enforced outside the process (for example, a controlled proxy or network namespace/firewall). Application-level target validation alone is not a substitute for network egress enforcement.

## Tool support status

Subfinder, ProjectDiscovery HTTPx, and dnsx have dedicated adapters. Subfinder's passive/provider-dependent operation is not blocked by the active egress gate; HTTPx and dnsx remain blocked by default until a verified egress controller is integrated. Tool status metadata distinguishes `network_scope_enforcement=preflight_only` from true network egress enforcement; `egress_enforced` remains `false` until an OS-level enforcement backend is configured and verified. The dnsx adapter performs bounded A/AAAA/CNAME resolution only; it does not crawl URLs or initiate HTTP requests. Other manifest entries may appear in tool discovery, but discovery/version reporting does not mean execution support is implemented. The generic adapter intentionally raises `NotImplementedError` for validation, command construction, and parsing. Do not bypass this guard by invoking the binaries manually through BoundaryX.

## HTTP resource limits

The built-in HTTP client defaults to a 5 MiB response-body limit, a 10-second timeout, and at most five redirects. Oversized responses raise `ResponseTooLargeError`; callers should surface this as a bounded request failure rather than retrying without a limit. TLS verification is enabled by default. Disabling it should be an explicit test-only or operator-approved choice.

## Local database and secrets

BoundaryX currently uses Python's standard SQLite database in WAL mode. **The SQLite database file is not encrypted at rest by this implementation.** The current `SecretStore` uses a Fernet-encrypted `secrets.enc` file but stores its Fernet key in a sibling `.secret_key` file. This is not OS-keyring-backed and does not protect secrets if an attacker can read the application data directory. It also does not encrypt asset, job, finding, or evidence metadata stored in SQLite.

Protect the application data directory with operating-system account permissions and full-disk encryption. Do not store the database in a shared or untrusted directory. Optional SQLCipher storage is now available after installing the optional driver with `pip install sqlcipher3-binary`. New encrypted databases can be opened with `Database(path, encryption_key=key_bytes)`; the caller must obtain the key from an OS-backed secret store and must not hard-code it. Existing plaintext databases are not converted automatically. `Database.encrypt_existing_database(source, backup, key)` is an explicit offline conversion: stop every process using the database, choose a new backup path, retain the plaintext backup securely, and verify the encrypted database before reopening the application. The application UI/keyring integration is not yet wired, so normal app startup remains on plaintext SQLite unless a caller explicitly opts in.

## Reporting vulnerabilities

Report security issues privately to the repository maintainer. Include the affected commit, reproduction steps, expected authorization boundary, and impact. Do not include real user credentials or sensitive target data in public issues.
