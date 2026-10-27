"""Synthetic integrity checks for unsigned candidate records."""

from contextlib import ExitStack
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import release_manifest as release


class ReleaseRecordTests(unittest.TestCase):
    def test_verifier_rejects_mutated_builder_dependency_and_failed_tests(self):
        commit = "a" * 40
        tree = "b" * 40

        def git(*args):
            return {
                ("status", "--porcelain=v1"): "",
                ("rev-parse", "HEAD"): commit,
                ("rev-parse", "HEAD^{tree}"): tree,
            }[args]

        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            root = Path(temp)
            dist = root / "dist"
            repeat = root / "repeat"
            dist.mkdir()
            repeat.mkdir()
            for name in release.ARTIFACTS:
                (dist / name).write_bytes(name.encode())
                (repeat / name).write_bytes(name.encode())
            summary = root / "tests.json"
            summary.write_text(
                json.dumps(
                    {
                        "schema": "aithos.test-results/1.0",
                        "python": "3.12.3",
                        "tests_run": 46,
                        "failures": 0,
                        "errors": 0,
                        "skips": 0,
                        "status": "passed",
                    }
                )
            )
            stack.enter_context(patch.object(release, "git", side_effect=git))
            stack.enter_context(patch.object(release, "inspect_sdist", return_value=1))
            stack.enter_context(patch.object(release, "inspect_wheel", return_value=1))
            stack.enter_context(
                patch.object(release.platform, "python_version", return_value="3.12.3")
            )
            stack.enter_context(
                patch.object(
                    release.importlib.metadata,
                    "version",
                    side_effect={
                        "setuptools": "84.1.0",
                        "build": "1.6.1",
                        "ruff": "0.17.3",
                    }.get,
                )
            )
            stack.enter_context(
                patch.dict(
                    release.os.environ,
                    {"SOURCE_DATE_EPOCH": release.SOURCE_DATE_EPOCH},
                    clear=True,
                )
            )
            manifest, statement = release.generate(dist, repeat, summary)
            manifest_file = root / "manifest.json"
            statement_file = root / "statement.json"

            def check(record, predicate):
                manifest_file.write_text(json.dumps(record))
                statement_file.write_text(json.dumps(predicate))
                release.verify(manifest_file, statement_file, dist, commit, summary)

            check(manifest, statement)
            manifest["builder"]["tools"]["setuptools"] = "0.0.0"
            with self.assertRaisesRegex(ValueError, "builder differs"):
                check(manifest, statement)
            manifest["builder"]["tools"]["setuptools"] = "84.1.0"
            statement["predicate"]["buildDefinition"]["resolvedDependencies"][0][
                "digest"
            ]["gitCommit"] = "wrong"
            with self.assertRaisesRegex(ValueError, "dependencies differ"):
                check(manifest, statement)
            statement["predicate"]["buildDefinition"]["resolvedDependencies"][0][
                "digest"
            ]["gitCommit"] = commit
            tests = json.loads(summary.read_text())
            tests["status"] = "failed"
            summary.write_text(json.dumps(tests))
            manifest["tests"] = {"summary_sha256": release.sha256(summary), **tests}
            with self.assertRaisesRegex(ValueError, "test summary is invalid"):
                check(manifest, statement)


if __name__ == "__main__":
    unittest.main()
