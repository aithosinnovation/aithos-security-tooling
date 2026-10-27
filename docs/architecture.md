# Architecture and data model

The established importer remains offline:

```text
written authorization checked by operator
         ↓
private case directory + manifest.json
         ↓
read-only import and adapter normalization
         ↓
finding IDs, provenance and deduplication
         ↓
one result object → JSON + Markdown
```

`src/aithos_security_tooling/assess.py` contains the importer and renderer; `src/aithos_security_tooling/adapters/` handles manual, Trivy, Gitleaks and selected Windows baseline evidence. `windows_firewall` raw evidence is normalized by `firewall.py`. Unsupported Trivy secrets or misconfiguration findings cause an explicit error; scanner severity remains `unrated` pending human assessment. `scope.py` and `executor.py` form a separate, optional read-only SSH collector path. No collector runs during offline import or CI.

The manifest uses schema marker `aithos.findings/1.0`. It names a pseudonymous client ID, assessment ID, import/report time, authorized assets, permitted methods, evidence files, limits and reviewer state. Each evidence entry includes a relative file path, kind, asset ID, method, tool/version and observation time or `unknown`. Inputs are capped at 8 MiB each, hashed from the same bytes that are parsed, and reject symlinks and paths outside the case directory at validation time. A concurrently writable case directory is outside the current safety model; read input from a private, operator-controlled directory. Reports retain original scanner identifiers and all deduplicated evidence references.

The stable ID is `ATH-` plus 12 hexadecimal characters from SHA256 of client ID, asset ID and root-cause key. A changed root-cause key yields a new ID; carry an alias in the findings register when renaming. The engine rejects conflicting manual dispositions and conflicting non-manual statuses or priorities for a shared ID unless a reviewed manual finding adjudicates them. Neither a scanner alert nor a historical passing flag is proof of current security. See [schema reference](schema.md) and [synthetic case](../examples/cases/synthetic-smallbiz/manifest.json).

The current `authorized: true` manifest flag is a guard against accidental unscoped imports. It cannot establish ownership or legal permission. The optional executor verifies an independently signed `aithos.scope/1.0` document and reserves a connection from a shared ledger before invoking its one static module. It has no arbitrary command interface or credential reader. See [scope enforcement](scope-enforcement.md) for its operational limits. v0.1.0 has no database, dashboard or remote API.
