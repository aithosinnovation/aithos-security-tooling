# Supported environments and known limitations

- Tested locally with Python 3.12 on Linux. Private GitHub CI checks Python 3.10, 3.11 and 3.12 on Ubuntu for each proposed change; consult the specific commit's CI run before relying on that result.
- The importer writes private files and checks POSIX permissions. Windows ACL behavior and path handling have not been validated. Windows records may be imported on Linux from minimized JSON, but that is not a Windows endpoint assessment.
- No broad scanner runner, credentialed inventory, cloud integration, sandbox, database, browser UI or PDF renderer is included. The optional Windows Firewall collector has signed scope and budget controls but only synthetic Phase 5 validation.
- Malformed data is rejected in many common cases; this is not a formally verified parser. Only reviewed, minimized inputs belong in a case.
- Trivy vulnerability JSON, minimized Gitleaks hits, manual findings and selected Windows controls are supported. Other Trivy result classes explicitly error.
- Stable IDs depend on semantic root-cause keys supplied by the operator. Renames require aliases; the engine does not infer that two differently named issues are identical.
- Passing historical controls and zero scanner findings are not current assurance. A live selected-control import is one point-in-time observation, not a complete endpoint assessment. The earlier Phase 4 private collector and its asserted raw-source hash are not bundled or independently reverified by this repository; reviewers must inspect retained private evidence. Risk ratings require human analysis of reachability, impact and compensating controls.
- The new bundled firewall collector is distinct from the earlier private Phase 4 collector. It has not been executed against a live asset. The authorizer signs scopes with a private OpenSSH key unavailable to the executor; the file ledger prevents routine accidental overrun but cannot detect rollback by a local operator who can replace it. Automatic retention/deletion is not implemented. Offline raw firewall imports only declare scope identity and do not prove asset identity.
- No clinical or regulatory compliance conclusion can be drawn from this software.

External scanners have separate permissions, licenses and operational risks. Check their current releases and advisories before use. This repository does not include private assessment results or production configuration.
