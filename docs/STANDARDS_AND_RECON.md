# Standards, Coverage, Recon, and CLI

NEXTRACE includes a **curated starter checklist**, not a complete implementation of OWASP WSTG or ASVS: six WSTG 4.2 controls and four ASVS 5.0.0 controls are currently catalogued. The UI materializes these records per program. Each item can be marked tested/untested and linked only to findings or evidence belonging to the same program. Coverage is evidence-derived: a saved finding/evidence link means `covered`; `tested` without a link is `tested-but-uncovered`; otherwise it is `untested`. A test-state toggle by itself never increases coverage.

The findings workbench and report exports include conservative CWE and OWASP Top 10 mappings from high-signal vulnerability labels. Unmatched/ambiguous findings remain unmapped, and the rationale and confidence are shown. The current classifier does not assign MITRE ATT&CK techniques; vulnerability names are not behavior evidence, and the current UI/report flow does not yet provide analyst-authored ATT&CK mappings. This avoids presenting speculative techniques as facts. Taxonomy is derived for display/export and is not persisted as an analyst-verified classification.

## Cloud naming candidates

The Standards & Recon page can generate bounded name candidates for AWS, Azure, and GCP storage, functions, and container registries from a canonical in-scope domain. The engine checks the domain against the selected program's scope before generation. Candidate generation is deterministic and offline: it does not perform DNS, HTTP, cloud API, or registry queries. Every row is explicitly marked `candidate` and `verified: false`; it is not evidence that a resource exists and must not be reported as discovered infrastructure without independent authorized verification.

## Local wordlists

The page accepts up to 20 files explicitly selected by the user. Text is processed locally in memory, up to 512 KiB total, using bounded extraction and deduplication of route fragments, URL paths, JavaScript request literals, and JSON keys. It filters obvious credential/token-like material. No URLs are fetched. Generated values are suggestions, not validated endpoints or proof of reachability. The generated text can be downloaded from the page. The CLI variant reads explicitly named local files (up to 128 files, 2 MiB per file and 8 MiB total); it rejects HTTP(S) inputs and applies the same parsing, word-count and token filtering limits.

## Read-only/headless CLI

Install the engine package (or use the packaged `nextrace-cli` console script) and point it at a local, standard (non-SQLCipher-encrypted) SQLite database. Query commands open the DB read-only. `cloud-candidates` and `wordlist` additionally require a program and an in-scope canonical hostname.

```bash
nextrace-cli programs --db /path/to/nextrace.db
nextrace-cli findings --program-id PROGRAM_ID --db /path/to/nextrace.db
nextrace-cli coverage --program-id PROGRAM_ID --db /path/to/nextrace.db
nextrace-cli cloud-candidates --program-id PROGRAM_ID --domain example.org --db /path/to/nextrace.db
nextrace-cli wordlist --program-id PROGRAM_ID --domain example.org --files ./app.js ./urls.txt --db /path/to/nextrace.db
```

Commands emit a single JSON envelope on stdout and use non-zero exit codes for invalid input, unavailable databases, or denied scope. `programs`, `assets`, `findings`, and `coverage` inspect local records; `cloud-candidates` and `wordlist` are offline suggestion generators. These commands do not start scanners or probe targets. The CLI's cloud output is explicitly unverified, and wordlist input must be a local file path (HTTP(S) URLs are rejected).

The IPC protocol has a 10 MiB per-message ceiling; the selected-file wordlist handler applies a tighter 512 KiB content ceiling and a maximum of 20 files. Server-side scope and program ownership checks remain authoritative regardless of what the UI sends.
