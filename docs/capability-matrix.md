# v0.1.0 capability and evidence matrix

This matrix describes the code and synthetic checks in this release candidate. It is not evidence that any real asset is secure.

| Capability | Demonstrated evidence | Limit | Claim to avoid |
|---|---|---|---|
| Import supported evidence | Fictional manual, Trivy vulnerability, redacted Gitleaks, selected Windows baseline and firewall-shaped JSON fixtures are parsed in tests and the packaged example | Inputs are operator-supplied; source identity and completeness are not authenticated by the importer | Comprehensive vulnerability discovery |
| Classify outcomes | Example has five findings, a collector `ERROR`, and `NOT_TESTED` controls; tests check that the query failure produces no finding | Status and severity for manual findings rely on reviewer input; scanner matches need validation | Every reported candidate is a confirmed vulnerability |
| Preserve context | Output includes source hashes, declared methods/times, historical and synthetic labels, and scope references | A declared timestamp or scope hash does not prove live collection or legal authority | Continuous or live assurance |
| Reproducible reports | CI compares fictional JSON and Markdown output to versioned expected files; repeated builds are compared | Reproducibility depends on fixed inputs and build environment | Signed provenance or authenticated builder |
| Authorization refusal | Synthetic tests exercise SSH-signed scope validation, tampering, expiration, unauthorized targets, connection limits, concurrency and stop behavior | Signer custody, storage rollback and revocation require external controls; no approved live validation of this collector | Tamper-proof authorization or validated endpoint enforcement |
| Software supply chain | Hash-locked build/test tools, CI dependency audit, secret scan and artifact inventory | Advisory results are a point-in-time check; MIT applies only to material Aithos may license | Absence of vulnerabilities or certified compliance |
