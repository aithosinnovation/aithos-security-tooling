# Third-party notices

No third-party source code, binaries, scanner rules, certificate data, images or assessment records are bundled in this repository. The framework's runtime uses the Python standard library.

Development and CI invoke external tools without incorporating them into the licensed source:

| Tool | Use | License / source |
|---|---|---|
| Python and standard library | Runtime and tests | [Python Software Foundation License](https://docs.python.org/3/license.html) |
| setuptools | Source-package build backend only | [MIT](https://github.com/pypa/setuptools/blob/main/LICENSE) |
| Gitleaks 8.30.1 | Optional local and CI secret detection | [MIT](https://github.com/gitleaks/gitleaks/blob/master/LICENSE) |
| actions/checkout v4.2.2 | CI checkout action, SHA pinned | [MIT](https://github.com/actions/checkout/blob/main/LICENSE) |
| actions/setup-python v5.6.0 | CI Python setup action, SHA pinned | [MIT](https://github.com/actions/setup-python/blob/main/LICENSE) |

Trivy, Lynis, Nmap, Semgrep, Nuclei and other scanners are **not** dependencies of this repository or automatically run by the framework. Their own licenses and operational permissions apply if an operator uses them separately. In particular, Nmap's NPSL is not an MIT license. External tool license terms are not replaced by this repository's MIT license.
