# Release notes

## Proposed v0.1.0 — development milestone, unpublished

- Offline manifest-based evidence import and normalization.
- Reviewed manual, Trivy vulnerability, minimized Gitleaks, selected Windows-control and raw effective-firewall adapters.
- Stable finding IDs, duplicate evidence preservation, categorical priority and JSON/Markdown reports.
- A limited signed read-only scope, shared connection ledger and one static Windows Firewall collection module; synthetic failure tests only in this phase.
- Synthetic example case, unit tests, lint/format checks, repeated source/wheel builds, artifact inspection, dependency audit, secret scan and private GitHub CI.
- Hash-verified build/test and audit dependency locks, a pinned trusted-signer file and expected authorizer principal, and unsigned release manifest and provenance records.

Known limitations: no broad scanner execution or live asset discovery; the signed scope does not itself prove legal authorization; HMAC budget storage cannot detect rollback by a local operator with file control; offline firewall imports do not verify asset identity; no Windows ACL validation, compliance conclusion or client-facing service. The release records are unsigned and cannot authenticate the builder. The v0.1.0 tag, package and public release remain pending founder approval and a clean independent release review.
