#!/usr/bin/env python3
"""Create or verify an unsigned release record for inspected, repeated builds.

The in-toto Statement uses the SLSA provenance v1 predicate shape. It is not a
cryptographic attestation or a claim to any SLSA level.
"""

import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import subprocess

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 uses the hash-locked build dependency.
    import tomli as tomllib

if __package__:
    from .inspect_artifacts import inspect_sdist, inspect_wheel
else:
    from inspect_artifacts import inspect_sdist, inspect_wheel

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "aithos_security_tooling-0.1.1"
ARTIFACTS = (PACKAGE + ".tar.gz", PACKAGE + "-py3-none-any.whl")
REPOSITORY = "https://github.com/aithosinnovation/aithos-security-tooling"
SOURCE_DATE_EPOCH = "1793088000"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def git(*args):
    return subprocess.run(  # noqa: S603 - fixed git executable and internal arguments
        ["/usr/bin/git", *args],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    ).stdout.strip()


def artifacts(directory, repeated):
    directory, repeated = Path(directory), Path(repeated)
    expected = set(ARTIFACTS)
    if {path.name for path in directory.iterdir()} != expected or {
        path.name for path in repeated.iterdir()
    } != expected:
        raise ValueError(
            "build directories must contain exactly the expected artifacts"
        )
    counts = {
        ARTIFACTS[0]: inspect_sdist(directory / ARTIFACTS[0]),
        ARTIFACTS[1]: inspect_wheel(directory / ARTIFACTS[1]),
    }
    rows = []
    for name in ARTIFACTS:
        first = directory / name
        if first.read_bytes() != (repeated / name).read_bytes():
            raise ValueError("release artifact bytes differ between builds")
        rows.append(
            {
                "name": name,
                "sha256": sha256(first),
                "bytes": first.stat().st_size,
                "members": counts[name],
            }
        )
    return rows


def generate(directory, repeated, test_file):
    if git("status", "--porcelain=v1"):
        raise ValueError("release manifest requires a clean tracked worktree")
    commit, tree = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
    if (
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("GITHUB_SHA") != commit
    ):
        raise ValueError("Actions source SHA differs from checked-out commit")
    if os.environ.get("SOURCE_DATE_EPOCH") != SOURCE_DATE_EPOCH:
        raise ValueError("unexpected source date epoch")
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    if project["project"]["version"] != "0.1.1" or project["build-system"][
        "requires"
    ] != ["setuptools==84.1.0"]:
        raise ValueError("release version or build backend changed")
    installed = {
        package: importlib.metadata.version(package)
        for package in ("setuptools", "build", "ruff")
    }
    if installed != {"setuptools": "84.1.0", "build": "1.6.1", "ruff": "0.17.3"}:
        raise ValueError("installed build tools differ from reviewed pins")
    test_file = Path(test_file)
    tests = json.loads(test_file.read_text(encoding="utf-8"))
    if (
        tests.get("schema") != "aithos.test-results/1.0"
        or tests.get("status") != "passed"
        or tests.get("tests_run", 0) < 43
        or tests.get("failures") != 0
        or tests.get("errors") != 0
        or tests.get("skips") != 0
        or tests.get("python") != platform.python_version()
    ):
        raise ValueError("test summary is incomplete or inconsistent")
    inputs = {
        name: sha256(ROOT / name)
        for name in (
            "pyproject.toml",
            "requirements-ci.lock",
            "requirements-audit.lock",
            ".github/workflows/ci.yml",
            "public-files.txt",
        )
    }
    ci = os.environ.get("GITHUB_ACTIONS") == "true"
    run_id = os.environ.get("GITHUB_RUN_ID") if ci else None
    if ci and (not run_id or not run_id.isdecimal()):
        raise ValueError("GitHub run identity is missing")
    rows = artifacts(directory, repeated)
    manifest = {
        "schema": "aithos.release-manifest/1.0",
        "release_target": "v0.1.1",
        "published": False,
        "signed": False,
        "source": {"repository": REPOSITORY, "commit": commit, "tree": tree},
        "builder": {
            "kind": "github-actions" if ci else "local",
            "run_id": run_id,
            "workflow": ".github/workflows/ci.yml",
            "python": platform.python_version(),
            "tools": installed,
            "source_date_epoch": SOURCE_DATE_EPOCH,
        },
        "inputs_sha256": inputs,
        "tests": {"summary_sha256": sha256(test_file), **tests},
        "artifacts": rows,
    }
    invocation = f"{REPOSITORY}/actions/runs/{run_id}" if ci else f"local:{commit}"
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": row["name"], "digest": {"sha256": row["sha256"]}} for row in rows
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": f"{REPOSITORY}/blob/{commit}/docs/release-process.md#build-profile-v1",
                "externalParameters": {
                    "source": f"git+{REPOSITORY}@{commit}",
                    "sourceDateEpoch": SOURCE_DATE_EPOCH,
                },
                "resolvedDependencies": [
                    {
                        "uri": f"git+{REPOSITORY}@{commit}",
                        "digest": {"gitCommit": commit},
                    },
                    *[
                        {"uri": name, "digest": {"sha256": digest}}
                        for name, digest in sorted(inputs.items())
                    ],
                ],
            },
            "runDetails": {
                "builder": {
                    "id": f"{REPOSITORY}/actions/workflows/ci.yml"
                    if ci
                    else "urn:aithos:local-release-build"
                },
                "metadata": {"invocationId": invocation},
                "byproducts": [
                    {
                        "name": "test-results.json",
                        "digest": {"sha256": sha256(test_file)},
                    }
                ],
            },
        },
    }
    return manifest, statement


def verify(
    manifest_path, statement_path, directory, expected_commit=None, test_file=None
):
    if expected_commit is None or test_file is None:
        raise ValueError("expected reviewed commit and test summary are required")
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    statement = json.loads(Path(statement_path).read_text(encoding="utf-8"))
    if (
        manifest.get("schema") != "aithos.release-manifest/1.0"
        or manifest.get("release_target") != "v0.1.1"
        or manifest.get("published") is not False
        or manifest.get("signed") is not False
        or statement.get("_type") != "https://in-toto.io/Statement/v1"
        or statement.get("predicateType") != "https://slsa.dev/provenance/v1"
    ):
        raise ValueError("release record identity or unsigned state is invalid")
    source = manifest["source"]
    if (
        source["repository"] != REPOSITORY
        or source["commit"] != expected_commit
        or git("rev-parse", "HEAD") != expected_commit
        or source["tree"] != git("rev-parse", "HEAD^{tree}")
    ):
        raise ValueError("release source is unexpected")
    reviewed_inputs = {
        name: sha256(ROOT / name)
        for name in (
            "pyproject.toml",
            "requirements-ci.lock",
            "requirements-audit.lock",
            ".github/workflows/ci.yml",
            "public-files.txt",
        )
    }
    if manifest["inputs_sha256"] != reviewed_inputs:
        raise ValueError("release inputs differ from reviewed checkout")
    builder = manifest["builder"]
    if (
        builder.get("kind") not in {"local", "github-actions"}
        or builder.get("workflow") != ".github/workflows/ci.yml"
        or builder.get("source_date_epoch") != SOURCE_DATE_EPOCH
        or builder.get("tools")
        != {"setuptools": "84.1.0", "build": "1.6.1", "ruff": "0.17.3"}
        or not str(builder.get("python", "")).startswith("3.12.")
    ):
        raise ValueError("release builder differs from reviewed profile")
    run_id = builder.get("run_id")
    if builder["kind"] == "github-actions":
        if not isinstance(run_id, str) or not run_id.isdecimal():
            raise ValueError("GitHub run identity is invalid")
    elif run_id is not None:
        raise ValueError("local build has a GitHub run identity")
    tests = json.loads(Path(test_file).read_text(encoding="utf-8"))
    if (
        manifest["tests"] != {"summary_sha256": sha256(test_file), **tests}
        or tests.get("schema") != "aithos.test-results/1.0"
        or tests.get("status") != "passed"
        or tests.get("python") != builder["python"]
        or tests.get("tests_run", 0) < 43
        or any(tests.get(key) != 0 for key in ("errors", "failures", "skips"))
    ):
        raise ValueError("release test summary is invalid")
    rows = manifest["artifacts"]
    if {row["name"] for row in rows} != set(ARTIFACTS) or len(rows) != 2:
        raise ValueError("release artifact list is incomplete")
    for row in rows:
        path = Path(directory) / row["name"]
        if sha256(path) != row["sha256"] or path.stat().st_size != row["bytes"]:
            raise ValueError("release artifact digest or size mismatch")
        members = (
            inspect_sdist(path) if row["name"] == ARTIFACTS[0] else inspect_wheel(path)
        )
        if members != row["members"]:
            raise ValueError("release artifact members differ from manifest")
    expected_subjects = [
        {"name": row["name"], "digest": {"sha256": row["sha256"]}} for row in rows
    ]
    if statement.get("subject") != expected_subjects:
        raise ValueError("provenance subjects differ from manifest")
    definition = statement["predicate"]["buildDefinition"]
    if (
        definition["buildType"]
        != f"{REPOSITORY}/blob/{source['commit']}/docs/release-process.md#build-profile-v1"
        or definition["externalParameters"]["source"]
        != f"git+{REPOSITORY}@{source['commit']}"
        or definition["externalParameters"]["sourceDateEpoch"] != SOURCE_DATE_EPOCH
    ):
        raise ValueError("provenance source or build epoch mismatch")
    expected_dependencies = [
        {
            "uri": f"git+{REPOSITORY}@{source['commit']}",
            "digest": {"gitCommit": source["commit"]},
        },
        *[
            {"uri": name, "digest": {"sha256": digest}}
            for name, digest in sorted(reviewed_inputs.items())
        ],
    ]
    if definition["resolvedDependencies"] != expected_dependencies:
        raise ValueError("provenance dependencies differ from reviewed inputs")
    run_details = statement["predicate"]["runDetails"]
    expected_builder = (
        f"{REPOSITORY}/actions/workflows/ci.yml"
        if builder["kind"] == "github-actions"
        else "urn:aithos:local-release-build"
    )
    expected_invocation = (
        f"{REPOSITORY}/actions/runs/{run_id}"
        if builder["kind"] == "github-actions"
        else f"local:{source['commit']}"
    )
    if run_details["builder"] != {"id": expected_builder} or run_details[
        "metadata"
    ] != {"invocationId": expected_invocation}:
        raise ValueError("provenance builder or invocation differs from manifest")
    byproducts = run_details["byproducts"]
    if byproducts != [
        {
            "name": "test-results.json",
            "digest": {"sha256": manifest["tests"]["summary_sha256"]},
        }
    ]:
        raise ValueError("provenance tests differ from manifest")
    print("release manifest and unsigned provenance match both artifacts")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--dist", type=Path, default=Path("dist"))
    parser.add_argument("--repeat", type=Path, default=Path("dist-repeat"))
    parser.add_argument(
        "--tests", type=Path, default=Path("_generated/test-results.json")
    )
    parser.add_argument(
        "--output", type=Path, default=Path("_generated/release-manifest.json")
    )
    parser.add_argument(
        "--statement", type=Path, default=Path("_generated/provenance.intoto.json")
    )
    parser.add_argument("--expected-commit")
    args = parser.parse_args()
    if args.verify:
        verify(args.output, args.statement, args.dist, args.expected_commit, args.tests)
        return
    manifest, statement = generate(args.dist, args.repeat, args.tests)
    args.output.parent.mkdir(mode=0o700, exist_ok=True)
    args.output.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    args.statement.write_text(
        json.dumps(statement, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    verify(
        args.output, args.statement, args.dist, manifest["source"]["commit"], args.tests
    )


if __name__ == "__main__":
    main()
