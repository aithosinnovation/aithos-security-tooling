# `aithos.findings/1.0` schema

## Case manifest

Required top-level fields: `schema`, `authorized` (literal JSON boolean `true`), `client_id`, `assessment_id`, `as_of_utc`, `scope`, `limitations`, `assets`, `permitted_methods`, and `evidence`. Raw firewall evidence additionally requires declared `scope_id` and `scope_sha256`; the offline importer does not verify their signature. The separate executable signed scope uses `aithos.scope/1.0`; a case manifest is not a signed approval.

Each asset has an `id` and `description`. Each evidence entry has `path`, `kind`, `asset_id`, `method`, `tool`, `version`, and `observed_utc`. The path is relative to the case directory. `as_of_utc` and known `observed_utc` values must use `YYYY-MM-DDTHH:MM:SSZ`; use `unknown` when the source time is not trustworthy.

Kinds:

| Kind | Input | Output treatment |
|---|---|---|
| `manual` | `{"findings": [...]}` with root cause, title, status and priority | Reviewer-supplied disposition; conflicts error. |
| `trivy` | Trivy JSON vulnerability report | Advisory candidate, `unrated`; unsupported result classes and missing advisory identities error. |
| `gitleaks` | Reviewed, minimized JSON array with only `Secret`, `Match`, `File`, `RuleID`, `StartLine` and `Fingerprint`; the first two must be literal `REDACTED` | Secret candidate, `unrated`; raw matches error. |
| `windows_baseline` | Non-empty selected controls list with literal boolean `passed`; optional `basis` is `historical` (default) or `live`. Live imports require a lowercase source SHA256, a timestamp no later than report time, and a `read-only-authenticated` or `read-only-local` method. | Historical or observed control, or unrated potential issue. The source hash is asserted by the case author and must be checked against retained raw evidence during review. A live label only describes the selected observation at its timestamp; it does not establish whole-system assurance. Conflicting historical and live states require manual adjudication. |
| `windows_firewall` | Exact `aithos.windows-firewall/1.0` raw ActiveStore output with start/completion time and numeric values. | `PASS`/`FAIL` selected values become cautious findings; `ERROR`/`NOT_TESTED` remain separate control results. Missing or contradictory evidence requires review and is never silently treated as a security failure or pass. |

Allowed statuses are defined in `assess.py` and include confirmed vulnerability, confirmed configuration weakness, potential requiring validation, defense in depth, false positive, previously remediated, not applicable, accepted residual risk, observed control and historical control. Priorities are categorical: critical, high, medium, low, informational and unrated. No scanner rating is mapped automatically to a priority.

The report JSON includes the manifest SHA256, case metadata, **declared** scope identifier/hash when supplied, asset list, per-evidence hashes/tool/version/time, normalized findings, structured `control_results`, separate asset/source-linked `collection_errors`, and review state. The offline importer does not verify the scope signature or bind a raw firewall file to an asset; these rows have `operator-supplied-raw` evidence basis. Each finding includes its asset, source reference, collection time, collector/version, parser version, evidence basis, criterion, confidence label and reviewer disposition. Legacy imports may show `scope_id=unbound` and `unknown` time; those markers are limits, not assurance. Markdown is rendered from the same result object and displays the same finding and control states. The example case is fictional and is the only case intended to be tracked in this repository.

A raw or merely `gitleaks --redact` report may still include surrounding match text and other fields. Minimize it locally before import; the adapter rejects unsupported or partially redacted hits.
