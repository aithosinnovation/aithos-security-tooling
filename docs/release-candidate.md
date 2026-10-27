# Release verification

The v0.1.0 source archive and wheel are built from one reviewed commit. Their manifest records the commit, dependency lock hashes, test summary and artifact hashes. The manifest is unsigned; readers must verify the GitHub workflow run and downloaded assets separately.

The release procedure checks installation, tests from the extracted source archive, the fictional example, reproducible builds, package contents, dependency advisories and secret detection. Python 3.10–3.12 are exercised in CI. See [release process](release-process.md) for commands and [known limitations](limitations.md) for the limits of these checks.

The experimental collector has synthetic authorization tests only. Neither a passing CI run nor an empty report establishes that an assessed system is secure.
