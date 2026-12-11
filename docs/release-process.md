# v0.1.1 build and verification

This is an experimental, limited assessment framework. Aithos approves the exact commit, artifacts and publication operation separately. Passing checks do not certify a system or establish compliance.

## Build profile v1

The authorized source is one reviewed Git commit with a clean working tree. Use umask 022 for checkout and build. CI uses Python 3.10, 3.11 and 3.12 on Ubuntu 24.04. The release artifacts are built on each version with `build --no-isolation`; the pinned, hash-verified `setuptools==84.1.0` installed from `requirements-ci.lock` is the build backend. `SOURCE_DATE_EPOCH=1793088000` is fixed for both builds and source-archive normalization. Source and wheel bytes must match across two builds on the same runner. The wheel is installed and imported without `PYTHONPATH=src`. CI also extracts the source archive, runs its included tests against its own `src`, rebuilds a wheel from it, and reproduces the fictional report using the installed wheel and archived fixture.

The Python 3.12 job writes `_generated/test-results.json`, `_generated/release-manifest.json` and `_generated/provenance.intoto.json`. The manifest binds the checked-out commit and tree, input-file hashes, installed tool versions, test summary, artifact names, sizes and SHA256 digests. The in-toto Statement uses the SLSA provenance v1 predicate shape. **It is unsigned and does not claim a SLSA level.** The build script cannot know the final GitHub job conclusion while it is running; an operator must verify the completed run separately.

The inspected artifacts and records are retained for seven days as a GitHub Actions artifact. Artifact upload does not publish a release. This project does not claim a signed GitHub artifact attestation. If that capability becomes available, add a separately reviewed signed attestation and verify it before publication.

Validate workflow edits locally with checksum-verified actionlint 1.7.12 before pushing; an invalid workflow may fail before its own validation job starts. CI repeats actionlint once the workflow parses.

## Local reproduction

Start in a new shell, set the shell variable reviewed_commit to the exact reviewed commit, and set the umask before cloning or checking out the source. The wheel preserves file modes from the checkout. Setting the umask only after checkout can leave group-writable source files and produce a different wheel digest. Use a fresh checkout if the files were created under a different umask.

```sh
umask 022
git clone https://github.com/aithosinnovation/aithos-security-tooling.git
cd aithos-security-tooling
git checkout --detach "$reviewed_commit"
```

Use an isolated Python 3.12 environment and install the pinned tools with `python -m pip install --require-hashes --only-binary=:all: -r requirements-ci.lock`. Use the same checkout and umask for both builds:

```sh
export PYTHONPATH=src SOURCE_DATE_EPOCH=1793088000
python scripts/run_tests.py
python -m build --no-isolation --sdist --wheel --outdir dist
python scripts/normalize_sdist.py dist/aithos_security_tooling-0.1.1.tar.gz
python scripts/inspect_artifacts.py dist
python -m build --no-isolation --sdist --wheel --outdir dist-repeat
python scripts/normalize_sdist.py dist-repeat/aithos_security_tooling-0.1.1.tar.gz
python scripts/inspect_artifacts.py dist-repeat
python scripts/release_manifest.py
python scripts/release_manifest.py --verify --expected-commit "$reviewed_commit"
```

The manifest generator refuses a dirty tracked worktree, an unexpected build-backend version, missing tests or differing artifact bytes. It checks every source/wheel member against the reviewed public-file allowlist and compares included source bytes with the checkout. The verifier recomputes artifact and test-summary digests and checks the unsigned Statement against the manifest. Use the successful **push** workflow artifact for a release commit: its run `head_sha` and manifest source commit must both equal that commit. A pull-request workflow may build a synthetic merge commit even when its package bytes match. A local reproduction is recorded as `builder.kind=local`; it must not be described as an independent GitHub verification.

## Dependency update procedure

`requirements-ci.txt` defines Python 3.10–3.12 build/test inputs. `requirements-audit.txt` defines the Python 3.12-only advisory toolchain. The two lock files include transitive versions and SHA256 hashes. To update, review each upstream release/advisory and license, then regenerate with reviewed uv 0.13.5:

```sh
uv pip compile requirements-ci.txt --universal --python-version 3.10 --generate-hashes --only-binary=:all: --output-file requirements-ci.lock
uv pip compile requirements-audit.txt --universal --python-version 3.12 --generate-hashes --only-binary=:all: --output-file requirements-audit.lock
```

Verify the uv binary against its official PyPI or release checksum before using it. Do not run a remote installation script without review. Install both locks in fresh environments with pip's `--require-hashes --only-binary=:all:`, run `pip check`, audit both locks, and test all three Python versions in CI. Review changed transitive packages rather than accepting a lockfile diff mechanically. The runtime package has no Python dependencies.

## Publication decision

Before a tag or public release, the founder must approve publication rights, the MIT grant, trademark use, supported versions, security-report retention, the exact merged commit, CI artifact hashes, reporting channel and responders, repository visibility and destination. A reviewer must confirm no actual assessment material or private endpoint appears in Git history or the exact artifacts. The [release verification note](release-candidate.md) explains what the build checks establish.
