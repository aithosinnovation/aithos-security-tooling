# Proposed v0.1.0 release candidate — private, unpublished

This is a development milestone. The repository must remain private, and no tag, GitHub release, package-index upload or visibility change is authorized by this checklist.

## Technical gate

- [x] Phase 5 pull request independently reviewed by Claude Code, with blockers resolved in the private main baseline.
- [ ] Phase 6 release-tree review by Claude Code, with blockers resolved and disposition retained privately.
- [ ] CI passes on the final private `main` commit: Python 3.10/3.11/3.12 tests, schema checks, Ruff lint/format, fictional report reproduction, package builds, archive inspection, dependency audit and Gitleaks.
- [ ] Resolve or accurately disposition all GitHub Dependabot alerts after the patched build pin merges. Do not suppress an alert solely for a green status.
- [ ] Verify source and wheel contents, zero runtime dependencies, expected MIT metadata, fixed-epoch byte reproducibility, and SHA256 hashes in an owner-only release artifact manifest.
- [ ] Validate a separately authorized supervised live run of the new collector and scope budget before advertising endpoint collection as supported. Phase 5 synthetic tests are insufficient for that claim.
- [x] Establish hash-verified locks for build/test and audit inputs. Recheck advisories and artifact availability immediately before publication.
- [ ] Compare local and GitHub Actions artifacts and verify their unsigned provenance records against the exact proposed commit. These records are integrity evidence, not authenticated attestations.

## Publication and operations gate

- [ ] Founder confirms ownership and publication rights for all original code, text and fixtures, MIT license choice, trademark use, contributor terms, and third-party notice sufficiency.
- [ ] Founder approves the exact release commit, artifacts, public repository visibility, version tag and publication destination in a separate decision.
- [ ] Owner designates a private security reporting channel and enables GitHub private vulnerability reporting after public visibility is separately approved.
- [ ] Document private client workspace provisioning, authorizer private-key custody, trusted signer file and ledger-key protection, rollback-resistant ledger storage, evidence access, encryption, retention/deletion, incident escalation and independent report review.
- [ ] Complete legal/contractual and professional liability review before commercial assessments; do not claim certification or HIPAA compliance.

The current defensible use is an **internal consulting aid for supervised, nonregulated assessments**, with offline evidence import as the most mature path. The optional live firewall collector is a limited prototype. A zero-finding report is not a security certificate. See [commercial readiness](commercial-readiness.md) and [limitations](limitations.md).
