# Security Boundaries and Operational Guarantees

This document describes what BoundaryX enforces today and what still requires additional isolation.

## Scope enforcement

- The engine evaluates every supplied job target against the program's include/exclude rules before launching an adapter. This is a preflight decision, not packet-level or socket-level enforcement.
- Parsed output is evaluated again before it is persisted as an asset. Out-of-scope observations may be retained with an out-of-scope status for auditability; they are not authorization to interact with that asset.
- The built-in `HardenedHttpClient` checks the initial URL and every redirect hop, limits response bodies, and applies TLS certificate verification by default.
- The ProjectDiscovery HTTPx adapter disables redirect following and applies a validated per-second rate limit.

**Important limitation:** ScopeGuard checks in the Python engine do not automatically intercept network connections made internally by third-party command-line tools. DNS resolution, crawler-discovered links, template payloads, and tool-specific redirect behavior can occur inside those tools. Until a dedicated adapter and enforceable egress boundary exist for a tool, BoundaryX refuses to execute it through the generic fallback. The orchestrator also fails closed for adapters declaring `active_dns`, `active_http`, or `active_network`. No production OS-level egress controller is currently integrated, so active DNS/HTTP jobs receive `EGRESS_BLOCKED` by default. Merely setting a proxy or environment variable does not satisfy this check. Subfinder remains provider-dependent passive and still requires program authorization and provider policy compliance. A future adapter must document its redirect, DNS, concurrency, rate, and scope behavior and include tests before execution is enabled.

The built-in HTTP client now resolves each request hop once, pins the resulting IP addresses to the socket connection, disables ambient proxy settings, and rejects non-public destination addresses by default. Internal/private network testing requires an explicit `allow_private_networks=True` setting and an in-scope target. Each redirect hop is revalidated and resolved independently. These guarantees apply to the built-in client only, not to external scanner binaries.

For high-assurance use, run active tools in an isolated environment with an explicit outbound allowlist enforced outside the process (for example, a controlled proxy or network namespace/firewall). Application-level target validation alone is not a substitute for network egress enforcement.

## Tool support status

Subfinder, ProjectDiscovery HTTPx, and dnsx have dedicated adapters. Subfinder's passive/provider-dependent operation is not blocked by the active egress gate; HTTPx and dnsx remain blocked by default until a verified egress controller is integrated. Tool status metadata distinguishes `network_scope_enforcement=preflight_only` from true network egress enforcement; `egress_enforced` remains `false` until an OS-level enforcement backend is configured and verified. The dnsx adapter performs bounded A/AAAA/CNAME resolution only; it does not crawl URLs or initiate HTTP requests. Other manifest entries may appear in tool discovery, but discovery/version reporting does not mean execution support is implemented. The generic adapter intentionally raises `NotImplementedError` for validation, command construction, and parsing. Do not bypass this guard by invoking the binaries manually through BoundaryX.

## HTTP resource limits

The built-in HTTP client defaults to a 5 MiB response-body limit, a 10-second timeout, and at most five redirects. Oversized responses raise `ResponseTooLargeError`; callers should surface this as a bounded request failure rather than retrying without a limit. TLS verification is enabled by default. Disabling it should be an explicit test-only or operator-approved choice.

## Local database and secrets

Plain SQLite in WAL mode remains the default storage backend. **The database is not encrypted at rest unless the operator explicitly enables the SQLCipher mode described below.** `SecretStore` now prefers the OS credential manager through the optional `os-keyring` extra and migrates a matching legacy `.secret_key` into the keyring only after read-back verification. Known fail/null/plaintext-file keyring backends are rejected. If the keyring package/backend is unavailable, it retains a permission-restricted local key-file fallback for compatibility; set `BOUNDARYX_REQUIRE_OS_KEYRING=1` to fail closed instead. Vault writes are atomic, and corrupted vault data raises an error instead of being treated as an empty store and overwritten. This still does not encrypt asset, job, finding, or evidence metadata stored in SQLite.

The default POSIX application data directory is restricted to owner-only access (0700), and database/backup files are created with owner-only permissions (0600). Custom data directories must still be protected with operating-system account permissions and full-disk encryption. Do not store the database in a shared or untrusted directory. Optional SQLCipher storage is now available after installing the engine extra with `pip install -e '.[encrypted-storage]'` (from the `engine` directory). Install the `os-keyring` extra separately with `pip install -e '.[os-keyring]'` when OS credential-manager support is desired. New encrypted databases can be opened with `Database(path, encryption_key=key_bytes)`; the caller must obtain the key from an OS-backed secret store and must not hard-code it. Existing plaintext databases are converted only when the operator explicitly enables encrypted startup or calls the offline conversion API. `Database.encrypt_existing_database(source, backup, key)` is an explicit offline conversion: stop every process using the database, choose a new backup path, retain the plaintext backup securely, and verify the encrypted database before reopening the application. The engine CLI supports `--encrypted-db` or `BOUNDARYX_ENCRYPT_DATABASE=1`; this opts into per-database OS-keyring key management and converts a legacy plaintext DB after creating a unique pre-encryption backup. Do not enable this while another BoundaryX process is using the database. Normal startup remains plaintext unless explicitly opted in. The desktop UI does not yet expose this setting.

## Reporting vulnerabilities

Report security issues privately to the repository maintainer. Include the affected commit, reproduction steps, expected authorization boundary, and impact. Do not include real user credentials or sensitive target data in public issues.
