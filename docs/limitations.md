# Supported environments and known limitations

- Tested locally with Python 3.12 on Linux. CI is designed for Python 3.10, 3.11 and 3.12 on Ubuntu; those remote jobs are unverified until a GitHub repository exists.
- The importer writes private files and checks POSIX permissions. Windows ACL behavior and path handling have not been validated. Windows records may be imported on Linux from minimized JSON, but that is not a Windows endpoint assessment.
- No scanner runner, credentialed inventory, cloud integration, authorization signature, sandbox, database, browser UI or PDF renderer is included.
- Malformed data is rejected in many common cases; this is not a formally verified parser. Only reviewed, minimized inputs belong in a case.
- Trivy vulnerability JSON, minimized Gitleaks hits, manual findings and selected Windows controls are supported. Other Trivy result classes explicitly error.
- Stable IDs depend on semantic root-cause keys supplied by the operator. Renames require aliases; the engine does not infer that two differently named issues are identical.
- Passing historical controls and zero scanner findings are not current assurance. A live selected-control import is one point-in-time observation by a separate collector, not a complete endpoint assessment. The repository does not contain or independently verify that collector or its asserted raw-source hash; reviewers must inspect retained private evidence. Risk ratings require human analysis of reachability, impact and compensating controls.
- No clinical or regulatory compliance conclusion can be drawn from this software.

External scanners have separate permissions, licenses and operational risks. Check their current releases and advisories before use. This repository does not include private assessment results or production configuration.
