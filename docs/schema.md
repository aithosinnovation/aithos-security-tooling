# `aithos.findings/1.0` schema

## Case manifest

Required top-level fields: `schema`, `authorized` (literal JSON boolean `true`), `client_id`, `assessment_id`, `as_of_utc`, `scope`, `limitations`, `assets`, `permitted_methods`, and `evidence`.

Each asset has an `id` and `description`. Each evidence entry has `path`, `kind`, `asset_id`, `method`, `tool`, `version`, and `observed_utc`. The path is relative to the case directory. `as_of_utc` and known `observed_utc` values must use `YYYY-MM-DDTHH:MM:SSZ`; use `unknown` when the source time is not trustworthy.

Kinds:

| Kind | Input | Output treatment |
|---|---|---|
| `manual` | `{"findings": [...]}` with root cause, title, status and priority | Reviewer-supplied disposition; conflicts error. |
| `trivy` | Trivy JSON vulnerability report | Advisory candidate, `unrated`; unsupported result classes and missing advisory identities error. |
| `gitleaks` | Reviewed, minimized JSON array with only `Secret`, `Match`, `File`, `RuleID`, `StartLine` and `Fingerprint`; the first two must be literal `REDACTED` | Secret candidate, `unrated`; raw matches error. |
| `windows_baseline` | Non-empty selected controls list with literal boolean `passed`; optional `basis` is `historical` (default) or `live`. Live imports require a lowercase source SHA256, a timestamp no later than report time, and a `read-only-authenticated` or `read-only-local` method. | Historical or observed control, or unrated potential issue. The source hash is asserted by the case author and must be checked against retained raw evidence during review. A live label only describes the selected observation at its timestamp; it does not establish whole-system assurance. Conflicting historical and live states require manual adjudication. |

Allowed statuses are defined in `assess.py` and include confirmed vulnerability, confirmed configuration weakness, potential requiring validation, defense in depth, false positive, previously remediated, not applicable, accepted residual risk, observed control and historical control. Priorities are categorical: critical, high, medium, low, informational and unrated. No scanner rating is mapped automatically to a priority.

The report JSON includes the manifest SHA256, case metadata, asset list, per-evidence hashes/tool/version/time, normalized findings and review state. Markdown is rendered from the same result object. The example case is fictional and is the only case intended to be tracked in this repository.

A raw or merely `gitleaks --redact` report may still include surrounding match text and other fields. Minimize it locally before import; the adapter rejects unsupported or partially redacted hits.
