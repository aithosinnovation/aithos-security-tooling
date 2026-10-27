# Aithos Security Tooling

An early-stage framework for importing **authorized, minimized** assessment evidence and producing traceable JSON and Markdown reports. The optional scope-gated Windows Firewall collector is a limited prototype; no broad network scanner or endpoint discovery is included.

**Status:** v0.1.0 development candidate. Aithos Innovation has not approved public release. This software does not certify that an asset is secure or compliant with any regulation. A report with no findings is not a security assurance.

## Quick start

Python 3.10 or newer is required. Runtime code uses only the Python standard library. From a checkout:

```sh
python3 -m venv .venv
PYTHONPATH=src .venv/bin/python scripts/run_tests.py
PYTHONPATH=src .venv/bin/python -m aithos_security_tooling.assess examples/cases/synthetic-smallbiz _generated
```

The example is wholly fictional. Open `_generated/assessment.md` and `_generated/assessment.json`. The output directory is private to the current user on POSIX systems. Do not use the fixture's `authorized: true` flag as a substitute for written authority in a real engagement.

## What works today

- Explicit asset and method scope in a versioned manifest.
- Read-only import of reviewed manual findings, Trivy vulnerability JSON, minimized redacted Gitleaks JSON, and selected Windows control records.
- Stable finding IDs from client, asset and root cause; duplicate evidence retention; manual adjudication of scanner candidates.
- File hashes, tool versions, source times where known, and clear historical/unknown labels.
- A signed read-only scope, shared connection budget and one bounded Windows Firewall ActiveStore collector, tested only with fictional inputs in this phase.
- Separate `PASS`, `FAIL`, `ERROR` and `NOT_TESTED` collection results; collection errors do not become vulnerabilities.
- Matching machine-readable JSON and human-readable Markdown from one result object.
- Local path, symlink, size, redacted-Gitleaks-input, timestamp and output-permission checks.

The linked offline profile remains documentation for operators. The case manifest is a **declared scope**; live execution requires a separate signed scope and budget ledger. Neither proves legal authority or asset ownership. A human operator must verify written authorization and data-handling rules before creating a real case. Source inputs must already be minimized and free of credentials or sensitive personal data.

## Documentation

- [Architecture and schema](docs/architecture.md)
- [Signed scope and connection budget](docs/scope-enforcement.md) and [Windows Firewall collector](docs/firewall-collector.md)
- [Build dependency security](docs/dependency-security.md), [release process](docs/release-process.md) and [release candidate checklist](docs/release-candidate.md)
- [Assessment safety and authorization](docs/safety.md)
- [Offline execution profile](profiles/offline-import.json) and [generic report template](templates/assessment-report.md)
- [Development and CI reproduction](docs/development.md)
- [Supported environments and limitations](docs/limitations.md)
- [Licensing and dependencies](docs/licensing.md)
- [Release notes](docs/release-notes.md) and [roadmap](docs/roadmap.md)
- [Security policy](SECURITY.md) and [contribution guide](CONTRIBUTING.md)

This repository contains **synthetic examples only**. Client records, Aithos infrastructure assessments, production configurations, keys and scanner caches belong in separate private workspaces. Aithos Innovation retains ownership of its internal pilot evidence, which is not distributed here.
