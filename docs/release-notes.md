# Release descriptions

## v0.1.1

This patch updates the audit tooling's filelock pin to 4.3.0 and clarifies the
file permissions required for offline scope tests and reproducible builds.
Runtime behavior, dependencies and supported Python versions are unchanged.
The experimental collector still has synthetic test coverage only.

## v0.1.0

Aithos Security Tooling v0.1.0 is an experimental open source toolkit for importing selected, minimized security evidence and generating reproducible JSON and Markdown assessment reports. Its fictional example demonstrates a reviewed finding, a scanner candidate, a historical control, a collector error and an untested control without connecting to any system.

The package includes a limited signed-scope Windows Firewall collector prototype with synthetic authorization-refusal tests. It has not been validated on a live endpoint in this release tree. The toolkit does not scan broadly, certify security, assess HIPAA compliance or turn missing findings into assurance. The build record links source, dependencies, tests and artifacts by hash but is unsigned.

See the README for the package-level demonstration, SECURITY.md for private vulnerability reporting, and THIRD_PARTY_NOTICES.md for external tool licenses.
