# Architecture and data model

The v0.1.0 code path is deliberately offline:

```text
signed scope checked by operator
         ↓
private case directory + manifest.json
         ↓
read-only import and adapter normalization
         ↓
finding IDs, provenance and deduplication
         ↓
one result object → JSON + Markdown
```

`src/aithos_security_tooling/assess.py` contains the importer and renderer; `src/aithos_security_tooling/adapters/` holds the current evidence adapters. They understand `manual`, `trivy`, `gitleaks` and `windows_baseline` evidence. Unsupported Trivy secrets or misconfiguration findings cause an explicit error; they are never silently discarded. Scanner severity remains `unrated` pending human assessment. No subprocess, shell, network client or credential reader is present.

The manifest uses schema marker `aithos.findings/1.0`. It names a pseudonymous client ID, assessment ID, import/report time, authorized assets, permitted methods, evidence files, limits and reviewer state. Each evidence entry includes a relative file path, kind, asset ID, method, tool/version and observation time or `unknown`. Inputs are capped at 8 MiB each, hashed from the same bytes that are parsed, and reject symlinks and paths outside the case directory at validation time. A concurrently writable case directory is outside the current safety model; read input from a private, operator-controlled directory. Reports retain original scanner identifiers and all deduplicated evidence references.

The stable ID is `ATH-` plus 12 hexadecimal characters from SHA256 of client ID, asset ID and root-cause key. A changed root-cause key yields a new ID; carry an alias in the findings register when renaming. The engine rejects conflicting manual dispositions and conflicting non-manual statuses or priorities for a shared ID unless a reviewed manual finding adjudicates them. Neither a scanner alert nor a historical passing flag is proof of current security. See [schema reference](schema.md) and [synthetic case](../examples/cases/synthetic-smallbiz/manifest.json).

The current `authorized: true` manifest flag is a guard against accidental unscoped imports. It cannot establish ownership or legal permission. A future runner must verify signed scope before any active checks and keep client data isolated. v0.1.0 contains no scanner executor, database, dashboard or remote API.
