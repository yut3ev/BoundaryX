# NEXTRACE — Animated Technical Workflows

These SVGs are lightweight, self-contained documentation assets. They use native SVG animation only, so GitHub and offline viewers can still display the surrounding static explanation when animation is reduced or unsupported.

| Workflow | Animated asset | Static source / explanation |
|---|---|---|
| System architecture | [architecture-flow.svg](assets/animated/architecture-flow.svg) | [architecture.md](architecture.md) and [nextrace-architecture.svg](assets/nextrace-architecture.svg) |
| Scope enforcement | [scope-enforcement.svg](assets/animated/scope-enforcement.svg) | [scope_and_safety.md](scope_and_safety.md) |
| Asset discovery | [asset-discovery.svg](assets/animated/asset-discovery.svg) | [INTEGRATIONS.md](INTEGRATIONS.md) |
| Testing lifecycle | [testing-lifecycle.svg](assets/animated/testing-lifecycle.svg) | [user_guide.md](user_guide.md) and [TEST_PLAN.md](TEST_PLAN.md) |
| Evidence lifecycle | [evidence-lifecycle.svg](assets/animated/evidence-lifecycle.svg) | [DATA_MODEL.md](DATA_MODEL.md) |
| AI analysis | [ai-analysis.svg](assets/animated/ai-analysis.svg) | [GEMINI_ANALYST.md](GEMINI_ANALYST.md) |

## Interpretation

The animations describe repository-verified boundaries, not a promise that every adapter or external tool is always available. Scope validation, redaction, consent, citation checks, human review, and local storage are shown as explicit gates because they are safety controls rather than decorative UI.

If an SVG animation is not rendered by a host, the labels, arrows, and static diagrams remain usable. No JavaScript or runtime dependency is required.
