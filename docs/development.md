# Development and local CI reproduction

Use Python 3.10 or newer on Linux for the optional scope executor. The offline importer uses only the standard library. From the repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --disable-pip-version-check --require-hashes --only-binary=:all: -r requirements-ci.lock
.venv/bin/python -m pip install --no-build-isolation --no-deps -e .
.venv/bin/python -m compileall -q src tests scripts
.venv/bin/python scripts/check_style.py
.venv/bin/python scripts/check_public_boundary.py
.venv/bin/python scripts/validate_schemas.py
.venv/bin/ruff check src tests scripts --select E4,E7,E9,F,S
.venv/bin/ruff format --check src tests scripts
(umask 022; .venv/bin/python scripts/run_tests.py)
.venv/bin/python -m pip check
.venv/bin/python -m aithos_security_tooling.assess examples/cases/synthetic-smallbiz _generated
.venv/bin/python scripts/verify_example.py _generated
cmp _generated/assessment.json examples/reports/assessment.json
cmp _generated/assessment.md examples/reports/assessment.md
export SOURCE_DATE_EPOCH=1793088000
.venv/bin/python -m build --no-isolation --sdist --wheel --outdir dist
.venv/bin/python scripts/normalize_sdist.py dist/aithos_security_tooling-0.1.1.tar.gz
.venv/bin/python scripts/inspect_artifacts.py dist
.venv/bin/python -m build --no-isolation --sdist --wheel --outdir dist-repeat
.venv/bin/python scripts/normalize_sdist.py dist-repeat/aithos_security_tooling-0.1.1.tar.gz
.venv/bin/python scripts/inspect_artifacts.py dist-repeat
```

For byte-identical release builds, follow the [checkout and build umask instructions](release-process.md#local-reproduction) before cloning.

The test subshell uses `umask 022` so the temporary trusted signer fixture passes the scope verifier's file-mode check. If your shell uses `umask 002`, the unwrapped test command can fail with `trusted signer file is unsafe`. The subshell preserves your interactive shell's umask.

Before pushing a workflow edit, run actionlint 1.7.12 against `.github/workflows/ci.yml` using its official checksum-verified binary. CI also runs that validation, but an invalid workflow may fail before any CI job starts. Review the [release process](release-process.md) for the fixed build profile.

On Python 3.12 with a clean checkout, also run `.venv/bin/python scripts/release_manifest.py` and `.venv/bin/python scripts/release_manifest.py --verify --expected-commit <reviewed-commit>`.

The build uses the hash-verified setuptools already installed from `requirements-ci.lock`; `--no-isolation` prevents a second unverified backend download. Set `SOURCE_DATE_EPOCH=1793088000` for both builds and normalization. A separate Python 3.12 audit environment installs `requirements-audit.lock` with `--require-hashes --only-binary=:all:` and runs `pip-audit --requirement <lock> --require-hashes --disable-pip` for both locks. `pip check` checks installed consistency, not advisories. The package has no runtime dependencies. CI builds twice, compares bytes, installs the wheel, runs tests and rebuilds from the extracted source archive, reproduces the packaged fictional report, and retains a candidate artifact for seven days. The local Gitleaks binary should come from its official release after checksum verification; CI verifies a pinned archive before scanning Git history and the checkout. Keep raw secret scan output out of logs and Git.

`public-files.txt` is the reviewed trackable-file allowlist. Update it for every added or removed tracked file and inspect the staged diff and history; `.gitignore` alone is insufficient. The schema script performs structural checks and is not a full Draft 2020-12 validator. CI runs unit tests and artifact checks on Python 3.10, 3.11 and 3.12; a separate dependency job runs on 3.12. It has `contents: read`, no production credentials, and no live collection or deployment step.

Only fictional fixtures belong in `examples/` and `tests/fixtures/`. Live evidence, signed scopes, authorizer private keys, trusted signer files, ledger keys and files, release artifact manifests and client reports stay in separate private workspaces. The authorizer signs scope documents out of band; the executor only verifies signatures and uses a separate ledger key. The optional collector has no CLI that silently creates authorization. A ledger can be initialized only at the directory named in the signed scope and cannot be reinitialized by the API. Review [scope enforcement](scope-enforcement.md) before integrating it into any approved live workflow.
