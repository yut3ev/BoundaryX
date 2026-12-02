# NexTrace — UI / UX Specification

## Visual direction

Professional security-research desktop application: charcoal/near-black surfaces, restrained cyan/blue accents, readable typography, sparing severity colors, and meaningful whitespace. Avoid neon overload, gratuitous animation, decorative terminal noise, and a generic “AI-generated template” appearance.

## Shell layout

- Left sidebar with workspace/program selector and primary navigation.
- Top bar with active program, global search, job indicator, notifications, and settings.
- Main content with data-rich tables, filters, detail panels, and split panes where useful.
- Right detail drawer for asset, finding, or evidence previews where space allows.
- Job area showing actual available job state, events, and cancellation controls where supported.
- Document the minimum desktop window size and keep core workflows usable at narrower widths.

## Navigation

1. Overview
2. Programs & Scope
3. Assets
4. Recon Jobs
5. Traffic & API
6. Test Planner
7. Findings
8. Reports
9. Toolchain
10. Settings

## Key components

- Display scope as explicit `In scope`, `Out of scope`, or `Unknown` text; never communicate status with color alone.
- Tables should provide clear headers, sorting, filtering, and pagination/virtualization for large results where implemented.
- Search should indicate the query, provide a clear action, and show result counts.
- Keep severity and confidence as separate concepts.
- Show evidence provenance (for example, manual, imported, adapter output, or AI suggestion) accurately.
- Visually distinguish AI suggestions from verified observations and link to evidence only when valid evidence references exist.
- Before an adapter operation, show the targets, supported operation and options, scope status, limits, and active/passive classification to the extent the adapter exposes them.
- Do not imply comprehensive scanning: available actions are limited to the adapter's implemented capabilities and the authorized scope. Some active operations may be disabled or fail closed if required enforcement is unavailable.
- Destructive or network-active actions require clear review and confirmation appropriate to their impact.
- Label traffic/API imports as data ingestion. Importing HAR or API specifications must not suggest that requests will be sent or replayed.

## States

Where relevant to the implemented feature, provide:

- Initial loading state.
- Empty state with a useful next step, not fabricated sample results.
- Success state backed by actual data.
- Partial state with warnings, such as an unavailable optional tool.
- Error state with a safe explanation and recovery guidance.
- Offline, AI-unavailable, and tool-unavailable states where applicable.

## Interaction quality

- Support keyboard navigation, visible focus, accessible labels/names, and readable contrast (WCAG AA as a target where feasible).
- Avoid hover-only actions.
- Loading indicators must not imply completion.
- Toasts are supplementary; important errors also remain visible in context.
- Show progress only from real engine/tool events. When no meaningful progress value is available, use an indeterminate indicator.
- Reserve confirmation dialogs for meaningful safety, privacy, or destructive implications.
- Clearly distinguish actions currently supported by the app from planned or unavailable functionality.

## RTL and localization

English is the current default in the interface. Structure layout and CSS to support Arabic/RTL without hardcoded text widths or direction assumptions. Do not translate technical identifiers. Keep user-facing copy localizable where practical.

## UX acceptance checklist

This is a design/acceptance checklist, not a statement that every item is already implemented or tested:

- No dead buttons or fabricated data presented as real results.
- Forms validate inputs and show field-level errors where implemented.
- Search and filter state behave consistently.
- A cancel action corresponds to an actual cancellable operation.
- Scope-denied operations explain the decision and do not issue a request through that blocked path.
- Importing traffic does not replay requests.
- Gemini sends no context until the user accepts the selected content.
- Reports can be previewed and their redactions reviewed before export.
