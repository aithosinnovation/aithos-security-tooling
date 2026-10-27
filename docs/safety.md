# Assessment safety and authorization

Use this framework only with written permission from the legal asset owner. Verify that the named hosts, applications, repositories, cloud accounts and source networks belong to the authorized scope. Record permitted methods, rate limits, windows, exclusions, emergency contacts, stop conditions and data handling before collecting evidence. A manifest flag is not consent.

The offline importer generates local reports and does **not** run network scans. The separate optional executor can run only its reviewed, read-only Windows Firewall module after validating a signed scope and reserving a connection. It has only synthetic validation in this release tree. Do not pass untrusted client strings to shells or external scanners. Do not run exploit payloads, brute-force checks, denial-of-service tests or high-volume probes on production under this framework's default profile.

Keep each client in a separate encrypted workspace with client-specific credentials and access controls. Before importing, minimize data and remove secrets, patient data, personal information, message bodies and unnecessary network details. The Gitleaks adapter accepts only fully redacted `Secret` and `Match` fields; it is not a general-purpose redactor. Do not upload confidential evidence to public services for convenience. Protect raw evidence and reviewer transfers, define retention and deletion dates, and record source, tool version, collection time, hash and custody.

Stop an assessment if service health degrades, scope changes unexpectedly, credentials or sensitive data appear, or the owner requests a stop. Escalate through the engagement contact. Preserve uncertainty: `filtered` on an internal network does not prove Internet denial, a historical record does not prove current state, and an empty scanner report does not certify safety.

For healthcare settings, use synthetic or de-identified data by default and account for clinical continuity, vendor responsibilities, ePHI handling and contractual obligations. This framework is **not** a validated HIPAA compliance assessment.
