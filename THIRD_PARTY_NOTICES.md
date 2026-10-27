# Third-party notices

No third-party source code, binaries, scanner rules, certificate data, images or assessment records are bundled in this repository. The framework's runtime uses the Python standard library.

Development and CI invoke external tools without incorporating them into the licensed source:

| Tool | Use | License / source |
|---|---|---|
| Python and standard library | Runtime and tests | [Python Software Foundation License](https://docs.python.org/3/license.html) |
| setuptools 84.1.0 | Source-package build backend only | [MIT](https://github.com/pypa/setuptools/blob/main/LICENSE) |
| build 1.6.1 | Local and CI source/wheel packaging | [MIT](https://github.com/pypa/build/blob/main/LICENSE) |
| Ruff 0.17.3 | Local and CI lint and formatting checks | [MIT](https://github.com/astral-sh/ruff/blob/main/LICENSE) |
| pip-audit 2.10.1 | Local and CI dependency advisory check | [Apache-2.0](https://github.com/pypa/pip-audit/blob/main/LICENSE) |
| filelock 4.2.4 | Patched transitive dependency in the Python 3.12 audit toolchain | [MIT](https://github.com/tox-dev/filelock/blob/main/LICENSE) |
| uv 0.13.5 | Local lockfile generation only; not bundled or installed in CI | [MIT OR Apache-2.0](https://github.com/astral-sh/uv/blob/main/docs/reference/policies/license.md) |
| Gitleaks 8.30.1 | Optional local and CI secret detection | [MIT](https://github.com/gitleaks/gitleaks/blob/master/LICENSE) |
| actionlint 1.7.12 | Local and CI GitHub Actions validation; checksum-verified external binary | [MIT](https://github.com/rhysd/actionlint/blob/main/LICENSE) |
| OpenSSH ssh and ssh-keygen | Optional signed-scope verification and read-only SSH transport; external operating-system tools | [OpenSSH licenses](https://www.openssh.com/portable.html) |
| actions/checkout v4.2.2 | CI checkout action, SHA pinned | [MIT](https://github.com/actions/checkout/blob/main/LICENSE) |
| actions/setup-python v5.6.0 | CI Python setup action, SHA pinned | [MIT](https://github.com/actions/setup-python/blob/main/LICENSE) |
| actions/upload-artifact v6.0.0 | Retains private CI candidate artifacts for seven days, SHA pinned | [MIT](https://github.com/actions/upload-artifact/blob/main/LICENSE) |

Trivy, Lynis, Nmap, Semgrep, Nuclei and other scanners are **not** dependencies of this repository or automatically run by the framework. Their own licenses and operational permissions apply if an operator uses them separately. In particular, Nmap's NPSL is not an MIT license. External tool license terms are not replaced by this repository's MIT license.
