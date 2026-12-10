# Aithos Security Tooling

Experimental open source toolkit for turning **authorized, minimized security evidence** into traceable JSON and Markdown assessment reports. It is useful to developers and assessors who already have evidence and need to distinguish a reviewed finding from a scanner candidate, a collection error, an untested control, or a historical observation.

It is **not** a comprehensive vulnerability scanner, penetration testing agent, endpoint assurance system, or compliance certification tool. It does not establish legal authority to assess an asset. No findings does not mean a system is secure.

## Reproduce the fictional demonstration

Use Python 3.10–3.12 on Linux. Obtain both `aithos_security_tooling-0.1.0-py3-none-any.whl` and `aithos_security_tooling-0.1.0.tar.gz` from the same verified release build, and compare their SHA256 values with its release manifest. The source archive carries the example; the wheel carries the runtime. Run these commands in an empty directory containing only those two archives:

```sh
python3 -m venv demo-env
./demo-env/bin/python -m pip install --no-index --no-deps ./aithos_security_tooling-0.1.0-py3-none-any.whl
mkdir source
python3 -m tarfile -e ./aithos_security_tooling-0.1.0.tar.gz ./source
./demo-env/bin/python -m aithos_security_tooling.assess \
  ./source/aithos_security_tooling-0.1.0/examples/cases/synthetic-smallbiz ./report
cmp ./report/assessment.json ./source/aithos_security_tooling-0.1.0/examples/reports/assessment.json
cmp ./report/assessment.md ./source/aithos_security_tooling-0.1.0/examples/reports/assessment.md
```

Read `report/assessment.md` and `report/assessment.json`. The case is **entirely fictional**: three invented assets, five example findings, a simulated firewall query error, and a second firewall collection explicitly marked `NOT_TESTED`. The query error produces no security finding. A historical selected-control record is labelled historical and says current state is unknown. The synthetic scope label and hash are **unverified placeholders**, not permission to connect to a host. The report is reproducible because its fictional input and expected output ship in the source archive.

The source archive also contains its tests and supporting scripts. To run the synthetic scope-refusal tests from that extracted archive, use:

```sh
cd ./source/aithos_security_tooling-0.1.0
(umask 022; PYTHONPATH=src ../../demo-env/bin/python -m unittest discover -s tests -p test_scope.py -v)
```

The subshell's `umask 022` keeps the generated trusted signer fixture from being group- or other-writable. An inherited `umask 002` can cause `trusted signer file is unsafe`. The tests create temporary local signatures, mock SSH execution, and contact no endpoint. The [development instructions](docs/development.md) give the full build and test commands.

## Supported work

- Import reviewed manual records, Trivy vulnerability JSON, **minimized and redacted** Gitleaks JSON, selected historical Windows records, and a narrow Windows Firewall collector JSON format.
- Preserve evidence source, time, file digest, parser version, declared method, review status and uncertainty where available. Source labels do not authenticate an asset or prove a live collection occurred.
- Keep scanner candidates and collection failures separate from reviewed findings; report `PASS`, `FAIL`, `ERROR` and `NOT_TESTED` selected controls explicitly.
- Deduplicate findings by an operator-supplied semantic root cause and generate matching JSON and Markdown from one normalized result.
- Demonstrate a signed scope and bounded, read-only Windows Firewall collector **in synthetic tests only**. The offline importer makes no network connection. The collector is experimental and has not been validated on a live asset in this release tree.

A case's `authorized: true` field is a declaration by its preparer, not proof of written authorization. Do not import secrets, patient data, private assessment records, or unredacted scanner hits. Store real cases in a separate access-controlled workspace. See [capabilities and evidence](docs/capability-matrix.md), [safety](docs/safety.md), [schema](docs/schema.md), and [scope limits](docs/scope-enforcement.md).

## Limits and project information

Python compatibility is checked in Ubuntu CI; Windows runtime and ACL behavior are not validated. The scope budget uses local storage and cannot resist rollback by a person who controls that storage. The release manifest and provenance-shaped record are **unsigned**. Reviewers must verify the source commit, CI run, dependency locks and artifact hashes independently. See [known limitations](docs/limitations.md) and [development setup](docs/development.md).

The [MIT license](LICENSE) covers original copyrightable contributions that Martin Valdes has authorized for publication. Aithos Innovation is the project brand. External tools keep their own licenses; see [third-party notices](THIRD_PARTY_NOTICES.md). Contributions should use fictional reproducers and follow [CONTRIBUTING.md](CONTRIBUTING.md). Report framework vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Do not put sensitive details in a public issue.
