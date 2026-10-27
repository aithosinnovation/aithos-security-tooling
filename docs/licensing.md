# Licensing and publication boundary

**Provisional choice: MIT** for original Aithos framework code. MIT is short, familiar and permissive for reuse. Apache-2.0 is also permissive and adds an explicit patent license and NOTICE process; it may be preferable if Aithos later distributes a larger platform or seeks patent clarity. The founder should approve the final license and confirm ownership of all contributed code before public publication. This document is operational inventory, not legal advice.

The repository currently copies only a locally authored internal importer into a generic package and uses original synthetic fixtures and documentation. It does **not** incorporate third-party audit skills, unrelated website code, internal infrastructure records, scanner templates or any third-party binary. The MIT `LICENSE` applies only to material Aithos has rights to license; it does not relicense external tools.

Runtime dependency inventory: Python standard library only. Build dependency: setuptools `75.8.0` under its own MIT license. CI uses SHA-pinned actions/checkout v4.2.2 and actions/setup-python v5.6.0, and downloads Gitleaks v8.30.1 to a temporary runner directory after checksum verification. See [third-party notices](../THIRD_PARTY_NOTICES.md). Nmap, Lynis, Trivy, Semgrep and other assessment tools remain separately installed by operators and retain their own license terms.

Before publication, confirm Aithos employment/contractor assignments, any generated-code policy, trademark use, contributor agreement strategy, and whether MIT is the intended public grant. The source can be developed privately while that decision is pending. No public release or visibility change is authorized by this document.
