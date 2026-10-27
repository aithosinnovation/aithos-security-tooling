# Development and local CI reproduction

Use Python 3.10 or newer on Linux for the optional scope executor. The offline importer uses only the standard library. From the repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --disable-pip-version-check -r requirements-ci.txt
.venv/bin/python -m pip install --no-deps -e .
.venv/bin/python -m compileall -q src tests scripts
.venv/bin/python scripts/check_style.py
.venv/bin/python scripts/check_public_boundary.py
.venv/bin/python scripts/validate_schemas.py
.venv/bin/ruff check src tests scripts --select E4,E7,E9,F,S
.venv/bin/ruff format --check src tests scripts
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m pip check
.venv/bin/pip-audit --requirement requirements-ci.txt --progress-spinner off
.venv/bin/python -m aithos_security_tooling.assess examples/cases/synthetic-smallbiz _generated
.venv/bin/python scripts/verify_example.py _generated
cmp _generated/assessment.json examples/reports/assessment.json
cmp _generated/assessment.md examples/reports/assessment.md
export SOURCE_DATE_EPOCH=1793088000
.venv/bin/python -m build --sdist --wheel --outdir dist
.venv/bin/python scripts/normalize_sdist.py dist/aithos_security_tooling-0.1.0.tar.gz
.venv/bin/python scripts/inspect_artifacts.py dist
```

The `build` command uses isolated PEP 517 environments and prints the resolved `setuptools` version. Set `SOURCE_DATE_EPOCH=1793088000` for both the build and source-archive normalization when comparing bytes; CI builds twice and compares both artifacts. The package has no runtime dependencies. `pip-audit` checks the pinned development and build requirements against current advisories; `pip check` only checks installed dependency consistency. The local Gitleaks binary should come from its official release after checksum verification; CI verifies a pinned archive before scanning Git history and the checkout. Keep raw secret scan output out of logs and Git.

`public-files.txt` is the reviewed trackable-file allowlist. Update it for every added or removed tracked file and inspect the staged diff and history; `.gitignore` alone is insufficient. The schema script performs structural checks and is not a full Draft 2020-12 validator. CI runs unit tests and artifact checks on Python 3.10, 3.11 and 3.12; a separate dependency job runs on 3.12. It has `contents: read`, no production credentials, and no live collection or deployment step.

Only fictional fixtures belong in `examples/` and `tests/fixtures/`. Live evidence, signed scopes, authorizer private keys, trusted signer files, ledger keys and files, release artifact manifests and client reports stay in separate private workspaces. The authorizer signs scope documents out of band; the executor only verifies signatures and uses a separate ledger key. The optional collector has no CLI that silently creates authorization. A ledger can be initialized only at the directory named in the signed scope and cannot be reinitialized by the API. Review [scope enforcement](scope-enforcement.md) before integrating it into any approved live workflow.
