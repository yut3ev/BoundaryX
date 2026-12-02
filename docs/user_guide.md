# NEXTRACE User Guide

This guide describes the current React/TypeScript desktop application and **Local Full Mode**. It replaces older instructions for a multi-tenant Test Lab workflow: the current UI does not provide identity, tenant, authentication-profile, or arbitrary HTTP test-matrix execution screens. The **Test Planner** produces recommendations; it does not launch tools.

## 1. Start NEXTRACE

For the native desktop app, install the release package for your platform. For a local browser session backed by the real Python engine, follow the **Local Full Mode** instructions in the repository [README](../README.md). That mode listens on `127.0.0.1`; keep its terminal open while using it. It is not a hosted or network-exposed service.

The Vite development preview (`npm run dev` from `apps/desktop`) is UI-only and uses explicitly labeled browser-preview storage. It does not start the real engine or represent authoritative workspace data. Check the engine status shown on **Recon Operations** before relying on engine-backed features.

## 2. Create a program and define scope

1. Open **Programs & Scope**, choose **New Program**, and enter a program name and (optionally) its policy URL.
2. Select the program in the workspace selector.
3. Add one or more **Include** rules for authorized domains. Use the **Wildcard** checkbox only when that wildcard is explicitly authorized. Add **Exclude** rules for prohibited domains or subdomains.
4. Use **Live Boundary Guard Checker** to evaluate representative URLs, hostnames, or IPs against the saved rules. This is a local policy decision, not a network test.
5. Recheck the selected program and its written authorization before any active operation. Scope controls are not a substitute for external network egress enforcement.

## 3. Review assets and run supported reconnaissance

- **Attack Surface** shows the selected program's recorded assets and scope classification.
- **Recon Operations** shows job history and the engine's connection state. **Scope Preflight** checks submitted targets without making network requests.
- A reconnaissance job is not a general-purpose scanner. Available stages, adapters, configuration, tool availability, scope checks, and egress policy constrain what can run. Some adapters remain blocked unless the configured OS-level egress enforcement verifies successfully.
- Jobs and tool output are persisted for review. Candidate findings are not proof of a vulnerability and are not automatically verified. Use cancellation where available; inspect the job event trail for recorded decisions and outcomes.

## 4. Use the Test Planner

**Test Planner** requests deterministic, engine-backed recommendations for eligible in-scope assets. It displays the suggested stage, adapter, rationale, priority, prerequisites, and approval requirement. Planning itself does not start a tool, send a request, or verify a finding. To perform a supported operation, use **Recon Operations** and its separate job controls, after reviewing authorization, scope, and the adapter's policy gates.

## 5. Import traffic and API specifications

**Traffic & APIs** accepts one local HAR and/or one OpenAPI JSON file per import (10 MiB maximum per file). Parsing and comparison happen in the browser; no requests are sent to represented hosts and the preview is not saved to the database. With an OpenAPI file, the page reports operations where security is optional or undeclared under the spec (including an empty security alternative), ID-like parameters, and—when a HAR is also supplied—HAR method/path pairs that do not match a documented path template. These are review candidates only: OpenAPI declarations do not prove the target's runtime authorization behavior, and an unmatched HAR path may result from an incomplete, stale, or differently versioned specification. Path-template matching uses exact HTTP methods and path segments; query strings are ignored. The page redacts supported secret fields in the displayed HAR preview. Do not treat an imported record as proof that NEXTRACE replayed a request or tested the host. Other import formats may be available through engine/CLI interfaces, but are not presented as this UI flow.

## 6. Review findings and evidence

Open **Vulnerabilities** to inspect findings recorded for the selected program. Review the linked evidence and taxonomy mapping where available. A finding can be marked verified only with linked evidence and a written review reason; otherwise choose an appropriate non-verified decision or gather evidence first. Scanner matches and AI suggestions remain unverified until an analyst reviews them.

## 7. Standards, coverage, and offline recon

**Standards & Recon** provides a curated, limited starter checklist—not the entirety of OWASP WSTG or ASVS—and evidence-linked coverage states. Offline cloud-name candidates are pattern-based and unverified; they do not show that a resource exists or query a cloud provider. Local wordlist generation uses user-selected local text and is bounded; it does not fetch URLs.

The `nextrace-cli` offers selected local read-only queries and bounded candidate/wordlist operations. See [Standards, Coverage, Recon & CLI](STANDARDS_AND_RECON.md) for command syntax, prerequisites, and limitations.

## 8. Export reports

Open **Reports**, choose Markdown, offline HTML, JSON, CSV, or SARIF, and use **Export Report** to download a file generated from the records currently loaded in the workspace. Inspect it before sharing: sanitization reduces disclosure risk but does not replace analyst review. Exports do not certify that unrecorded tests were run.

## 9. Safety and known boundaries

Use NEXTRACE only with explicit authorization. Imports, scope evaluations, planner recommendations, and offline candidate generation do not contact their represented targets. Active adapter jobs are separate and remain constrained by scope, adapter support, rate/process controls, and egress policy. Do not infer successful cross-platform support from launcher scripts: current CI is Linux-based, and Windows/macOS runtime behavior still needs direct CI or device verification. See [Security Boundaries](SECURITY_BOUNDARIES.md) and [Test Results](TEST_RESULTS.md) for implementation limits and the checks actually run.
