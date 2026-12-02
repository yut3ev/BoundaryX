# OSINT provenance increment

This increment makes the existing asset-observation provenance visible in the asset details drawer and labels passive-provider observations as `osint`. It does not add new providers or start provider lookups automatically.

## Current behavior

- The job orchestrator still applies the program's `ScopeGuard` to every parsed result before storing it. An out-of-scope result is not stored as an asset and is recorded as a scope-denial event.
- When an adapter declares passive network activity, its observation is saved with `source_type: osint`. If the output includes a printable provider `source`, that value is used as the source name; otherwise the adapter name is used. The collector name is retained in the observation summary.
- `observed_at` means the local time NEXTRACE recorded the observation. It is not a claim about when the upstream provider first observed the domain.
- The IPC read command checks that the asset belongs to the requested program and returns at most the latest 200 observations. The desktop UI shows the source type, provider/collector, and collection time. Browser preview displays only explicitly seeded local test records; it does not invent data.
- Existing passive Subfinder parsing can provide a provider label. This increment did not query Subfinder, CT services, or any target. Tests use a local mock adapter and fixtures only.

## Requested provider catalogue and status

The following are requested integration candidates, not integrations delivered by this increment. Classify each API operation by what it actually does; a service's marketing description is not sufficient to mark a request passive.

| Source | Requested capability | Current status / safety classification |
| :--- | :--- | :--- |
| BuiltWith | Technology-stack profile | Not integrated; provider lookup/API, terms and quotas must be confirmed. |
| Wappalyzer | Technology fingerprints | Not integrated; browser extension/local use is distinct from an API. Do not browse targets automatically. |
| Wayback Machine | Historical pages and URLs | Not integrated; archive lookup, and results must be marked historical/stale candidates. |
| crt.sh | Certificate Transparency names | Not integrated; passive-index lookup candidate. |
| DNSdumpster | Subdomains and DNS overview | Not integrated; third-party lookup with provider limits to verify. |
| SecurityTrails | Historical DNS and WHOIS | Not integrated; API credentials belong in the configured secret store. |
| Shodan | Indexed hosts, ports, services, and banners | Not integrated; query provider-held scan data only, with API quotas. |
| Censys | Indexed hosts, services, and certificates | Not integrated; query provider-held data only, with API quotas. |
| URLScan | URL scan, DOM, network requests, and indicators | Not integrated; submission may cause a third party to fetch the URL and expose submitted data. Require explicit per-submission consent and scope review; never submit secrets by default. |
| ViewDNS | DNS, reverse IP, WHOIS, headers, and port tools | Not integrated; split query-only lookups from port/header functions that may actively contact targets. |
| Netcraft | Site, hosting-history, risk, and phishing reports | Not integrated; provider collection method, access terms, and quotas need review. |
| SpyOnWeb | Shared analytics, IP, and nameserver associations | Not integrated; provider-index lookup candidate. |
| Web-Check | Combined DNS, headers, TLS, technology, and WHOIS checks | Not integrated; mixed behavior. Any module that contacts a target must be separately scope-gated and approval-gated. |
| Subfinder | Passive subdomain discovery through configured sources | Adapter already exists; this increment records provider/collector provenance. No real provider query was run. |
| HTTPx | HTTP status/title/technology probing | Adapter already exists but is active. Each target must pass backend ScopeGuard and egress policy; no live probe was run. |

## Interpretation and limitations

A source label is provenance metadata supplied by a tool output, not independent verification that the provider's underlying record is accurate. OSINT observations remain candidate intelligence. A missing observation means only that no observation has been persisted for that asset; it does not mean the asset is absent from public sources.

The other previously requested sources and data classes (including RDAP/WHOIS, DNS/mail records, ASN/BGP, reverse DNS, FOFA, CommonCrawl, code-leak searches, HIBP, and typosquatting) remain unimplemented. No personal data is collected by this increment. Provider-specific API keys, rate-limit policies, retention controls, data-exposure warnings, and legal notices must be implemented and reviewed before those integrations are added.

This provenance view is read-only: opening an asset does not initiate network activity. Any future active checks must continue to pass the backend Scope Guard and the existing egress policy; the user interface is not an authorization boundary.
