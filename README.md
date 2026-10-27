# Aithos Security Tooling

An early-stage, offline framework for importing **authorized, minimized** assessment evidence and producing traceable JSON and Markdown findings reports. It runs no network scanner and performs no endpoint discovery by itself.

**Status:** v0.1.0 development candidate. Aithos Innovation has not approved public release. This software does not certify that an asset is secure or compliant with any regulation. A report with no findings is not a security assurance.

## Quick start

Python 3.10 or newer is required. Runtime code uses only the Python standard library. From a checkout:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --no-deps -e .
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m aithos_security_tooling.assess examples/cases/synthetic-smallbiz _generated
```

The example is wholly fictional. Open `_generated/assessment.md` and `_generated/assessment.json`. The output directory is private to the current user on POSIX systems. Do not use the fixture's `authorized: true` flag as a substitute for written authority in a real engagement.

## What works today

- Explicit asset and method scope in a versioned manifest.
- Read-only import of reviewed manual findings, Trivy vulnerability JSON, minimized redacted Gitleaks JSON, and selected Windows control records.
- Stable finding IDs from client, asset and root cause; duplicate evidence retention; manual adjudication of scanner candidates.
- File hashes, tool versions, source times where known, and clear historical/unknown labels.
- Matching machine-readable JSON and human-readable Markdown from one result object.
- Local path, symlink, size, redacted-Gitleaks-input, timestamp and output-permission checks.

The linked offline profile is documentation for operators; v0.1.0 does not load or enforce that file. The manifest is a **declared scope**, not cryptographic authorization. A human operator must check a signed engagement agreement and data-handling rules before creating or running a real case. Source inputs must already be minimized and free of credentials or sensitive personal data.

## Documentation

- [Architecture and schema](docs/architecture.md)
- [Assessment safety and authorization](docs/safety.md)
- [Offline execution profile](profiles/offline-import.json) and [generic report template](templates/assessment-report.md)
- [Development and CI reproduction](docs/development.md)
- [Supported environments and limitations](docs/limitations.md)
- [Licensing and dependencies](docs/licensing.md)
- [Release notes](docs/release-notes.md) and [roadmap](docs/roadmap.md)
- [Security policy](SECURITY.md) and [contribution guide](CONTRIBUTING.md)

This repository contains **synthetic examples only**. Client records, Aithos infrastructure assessments, production configurations, keys and scanner caches belong in separate private workspaces. Aithos Innovation retains ownership of its internal pilot evidence, which is not distributed here.
