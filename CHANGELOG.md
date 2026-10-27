# Changelog

## Unreleased — proposed v0.1.0 release candidate

- Added signed read-only scope validation and a process-shared connection/request ledger.
- Added a limited Windows Firewall ActiveStore collector and four-state result parser.
- Kept collection errors and scope violations separate from security findings.
- Expanded finding provenance and report output; added synthetic regression cases.
- Updated the isolated setuptools build pin to 84.1.0 and added package, dependency, lint and artifact CI gates.
- Kept all actual infrastructure assessment evidence outside the distribution.
- Bound a trusted OpenSSH signer file and expected principal to independent authorization inputs, and bound the shared ledger to both.
- Split Python 3.10-compatible build/test and Python 3.12 audit dependencies into hash-verified locks; resolved the filelock advisory chain without suppressions.
- Added repeat-build comparison, source/artifact inventory checks, test-summary capture and an unsigned release provenance statement.

No public version has been published.
