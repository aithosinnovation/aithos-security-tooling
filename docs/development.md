# Development and local CI reproduction

Use Python 3.10 or newer. No runtime packages are required beyond the standard library. From the repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --no-deps -e .
.venv/bin/python -m compileall -q src tests scripts
.venv/bin/python scripts/check_style.py
.venv/bin/python scripts/check_public_boundary.py
.venv/bin/python scripts/validate_schemas.py
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -m pip check
.venv/bin/python -m aithos_security_tooling.assess examples/cases/synthetic-smallbiz _generated
.venv/bin/python scripts/verify_example.py _generated
```

`public-files.txt` is the reviewed trackable-file allowlist. Every added or removed file must update it and receive a privacy review; `.gitignore` alone is insufficient. The style check covers Python syntax, trailing whitespace, tabs and final newlines; it is intentionally smaller than a full linter. The schema script checks required fields, constants, patterns and array/string types on the synthetic case; it is not a full Draft 2020-12 validator. `pip check` detects broken installed dependencies; it is not a vulnerability advisory check. This release has no runtime dependencies. CI runs the source directly with `PYTHONPATH=src` and does not install the build backend. The editable local install above requires the pinned setuptools build dependency; review its provenance before packaging for release. Dependabot is configured to propose build-backend and GitHub Actions updates once the private GitHub repository exists; advisories and PRs require maintainer review. CI also runs a pinned Gitleaks release against repository history and the working tree. Locally, run the same binary from its official release and verify its pinned SHA256 before scanning. Keep raw secret scan output out of logs and Git.

Do not add real assessment cases to `examples/`. The test suite uses temporary directories and fictional fixture values. CI has read-only repository permissions, no production credentials, and no endpoint scan step. Changes to a future scanner runner or authorization boundary require an independent security review.
