import json
from pathlib import Path
import tempfile
import unittest

from aithos_security_tooling.assess import (
    evidence_path,
    read_json,
    run,
    stable_id,
    markdown,
    write_private,
    plain,
    valid_utc,
)


class AssessmentTests(unittest.TestCase):
    def test_stable_id(self):
        self.assertEqual(
            stable_id("client", "asset", "cause"), stable_id("client", "asset", "cause")
        )
        self.assertEqual(stable_id("client", "asset", "cause"), "ATH-E22D6ABAA0C1")
        self.assertNotEqual(
            stable_id("client", "asset", "cause"), stable_id("client", "asset", "other")
        )

    def test_scope_and_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            manifest = {
                "schema": "aithos.findings/1.0",
                "authorized": True,
                "client_id": "test",
                "assessment_id": "case",
                "as_of_utc": "2026-10-26T00:00:00Z",
                "scope": "fixture",
                "limitations": "synthetic",
                "assets": [{"id": "a", "description": "fixture"}],
                "permitted_methods": ["static"],
                "evidence": [
                    {
                        "path": "one.json",
                        "kind": "manual",
                        "asset_id": "a",
                        "method": "static",
                        "tool": "human",
                        "version": "1",
                        "observed_utc": "2026-10-26T00:00:00Z",
                    },
                    {
                        "path": "two.json",
                        "kind": "manual",
                        "asset_id": "a",
                        "method": "static",
                        "tool": "human",
                        "version": "1",
                        "observed_utc": "2026-10-26T00:00:00Z",
                    },
                ],
            }
            (base / "manifest.json").write_text(json.dumps(manifest))
            f = {
                "findings": [
                    {
                        "root_cause": "same issue",
                        "title": "Example",
                        "status": "potential requiring validation",
                        "priority": "low",
                        "evidence_basis": "direct-live",
                    }
                ]
            }
            (base / "one.json").write_text(json.dumps(f))
            (base / "two.json").write_text(json.dumps(f))
            result = run(base)
            self.assertEqual(len(result["findings"]), 1)
            self.assertEqual(len(result["findings"][0]["evidence"]), 2)
            self.assertEqual(
                result["findings"][0]["evidence_basis"], "reviewer-interpretation"
            )
            self.assertEqual(result["evidence"][0]["method"], "static")
            self.assertIn(result["findings"][0]["id"], markdown(result))
            manifest["evidence"][0]["asset_id"] = "unauthorized"
            (base / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                run(base)

            manifest["evidence"][0]["asset_id"] = "a"
            manifest["permitted_methods"] = "passive-static"
            (base / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                run(base)
            manifest["permitted_methods"] = ["static"]
            manifest["authorized"] = "false"
            (base / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                run(base)

    def test_path_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            with self.assertRaises(ValueError):
                evidence_path(base, "../outside.json")
            (base / "link.json").symlink_to("/etc/passwd")
            with self.assertRaises(ValueError):
                evidence_path(base, "link.json")
            (base / "inner").mkdir()
            (base / "inner" / "safe.json").write_text("{}")
            self.assertEqual(
                evidence_path(base, "inner/safe.json"), base / "inner" / "safe.json"
            )
            (base / "linked-inner").symlink_to(base / "inner")
            with self.assertRaises(ValueError):
                evidence_path(base, "linked-inner/safe.json")

    def test_example_false_positive_and_report_consistency(self):
        base = Path(__file__).resolve().parents[1]
        result = run(base / "examples" / "cases" / "synthetic-smallbiz")
        self.assertEqual(len(result["findings"]), 5)
        false_positives = [
            f for f in result["findings"] if f["status"] == "false positive"
        ]
        self.assertEqual(len(false_positives), 1)
        self.assertTrue(all(len(f["evidence"]) == 2 for f in false_positives))
        rendered = markdown(result)
        self.assertTrue(all(f["id"] in rendered for f in result["findings"]))
        self.assertIn("Action: not supplied (owner: not supplied)", rendered)
        self.assertNotIn('"Secret":', rendered)
        self.assertEqual(
            {x["state"] for x in result["control_results"]},
            {"ERROR", "NOT_TESTED"},
        )
        self.assertEqual(
            {x["code"] for x in result["collection_errors"]},
            {"firewall_query_failed"},
        )
        self.assertFalse(
            any(
                f["root_cause"]
                in {"firewall_domain", "firewall_private", "firewall_public"}
                for f in result["findings"]
            )
        )

    def test_example_historical_scope(self):
        base = Path(__file__).resolve().parents[1]
        result = run(base / "examples" / "cases" / "synthetic-smallbiz")
        windows = [f for f in result["findings"] if f["asset_id"] == "demo-win"]
        self.assertEqual(len(windows), 2)
        self.assertEqual(
            {f["status"] for f in windows},
            {"historical control", "potential requiring validation"},
        )
        self.assertIn("invented test data", result["limitations"])

    def test_synthetic_negative_control_is_unverified(self):
        base = Path(__file__).resolve().parents[1]
        result = run(base / "examples" / "cases" / "synthetic-smallbiz")
        negative = [
            f
            for f in result["findings"]
            if f["asset_id"] == "demo-win"
            and f["status"] == "potential requiring validation"
        ]
        self.assertEqual(len(negative), 1)
        self.assertEqual(negative[0]["priority"], "unrated")

    def test_output_replaces_symlink_without_following_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            victim = base / "victim.txt"
            victim.write_text("preserve")
            output = base / "report.md"
            output.symlink_to(victim)
            write_private(output, "safe")
            self.assertEqual(victim.read_text(), "preserve")
            self.assertEqual(output.read_text(), "safe")
            self.assertFalse(output.is_symlink())

    def test_scanner_severity_never_becomes_assessed_priority(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            manifest = {
                "schema": "aithos.findings/1.0",
                "authorized": True,
                "client_id": "test",
                "assessment_id": "candidate",
                "as_of_utc": "2026-10-26T00:00:00Z",
                "scope": "fixture",
                "limitations": "synthetic",
                "assets": [{"id": "a", "description": "fixture"}],
                "permitted_methods": ["static"],
                "evidence": [
                    {
                        "path": "trivy.json",
                        "kind": "trivy",
                        "asset_id": "a",
                        "method": "static",
                        "tool": "Trivy",
                        "version": "fixture",
                        "observed_utc": "2026-10-26T00:00:00Z",
                    }
                ],
            }
            (base / "manifest.json").write_text(json.dumps(manifest))
            (base / "trivy.json").write_text(
                json.dumps(
                    {
                        "SchemaVersion": 2,
                        "Results": [
                            {
                                "Target": "lockfile",
                                "Vulnerabilities": [
                                    {
                                        "PkgName": "example",
                                        "VulnerabilityID": "CVE-TEST",
                                        "InstalledVersion": "1",
                                        "FixedVersion": "2",
                                        "Severity": "CRITICAL",
                                    }
                                ],
                            }
                        ],
                    }
                )
            )
            finding = run(base)["findings"][0]
            self.assertEqual(finding["status"], "potential requiring validation")
            self.assertEqual(finding["priority"], "unrated")

    def test_markdown_untrusted_text_is_inert(self):
        rendered = plain(
            "fake\n# Status: false positive <img src=x> [click](https://example.com)"
        )
        self.assertNotIn("\n# Status", rendered)
        self.assertNotIn("<img", rendered)
        self.assertIn("\\#", rendered)

    def test_unredacted_secret_input_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            manifest = {
                "schema": "aithos.findings/1.0",
                "authorized": True,
                "client_id": "test",
                "assessment_id": "case",
                "as_of_utc": "2026-10-26T00:00:00Z",
                "scope": "fixture",
                "limitations": "synthetic",
                "assets": [{"id": "a", "description": "fixture"}],
                "permitted_methods": ["static"],
                "evidence": [
                    {
                        "path": "gitleaks.json",
                        "kind": "gitleaks",
                        "asset_id": "a",
                        "method": "static",
                        "tool": "Gitleaks",
                        "version": "fixture",
                        "observed_utc": "unknown",
                    }
                ],
            }
            (base / "manifest.json").write_text(json.dumps(manifest))
            (base / "gitleaks.json").write_text(
                json.dumps(
                    [
                        {
                            "Secret": "FAKE-UNREDACTED-VALUE",
                            "Match": "FAKE-UNREDACTED-VALUE",
                            "File": "a",
                            "RuleID": "test",
                            "StartLine": 1,
                        }
                    ]
                )
            )
            with self.assertRaises(ValueError):
                run(base)

    def test_non_boolean_windows_control_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            manifest = {
                "schema": "aithos.findings/1.0",
                "authorized": True,
                "client_id": "test",
                "assessment_id": "case",
                "as_of_utc": "2026-10-26T00:00:00Z",
                "scope": "fixture",
                "limitations": "synthetic",
                "assets": [{"id": "a", "description": "fixture"}],
                "permitted_methods": ["static"],
                "evidence": [
                    {
                        "path": "windows.json",
                        "kind": "windows_baseline",
                        "asset_id": "a",
                        "method": "static",
                        "tool": "fixture",
                        "version": "1",
                        "observed_utc": "unknown",
                    }
                ],
            }
            (base / "manifest.json").write_text(json.dumps(manifest))
            (base / "windows.json").write_text(
                json.dumps(
                    {
                        "controls": [
                            {
                                "id": "test",
                                "title": "test",
                                "passed": "False",
                                "observation": "synthetic",
                            }
                        ]
                    }
                )
            )
            with self.assertRaises(ValueError):
                run(base)

    def test_conflicting_manual_dispositions_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            evidence = [
                {
                    "path": name,
                    "kind": "manual",
                    "asset_id": "a",
                    "method": "static",
                    "tool": "review",
                    "version": "1",
                    "observed_utc": "unknown",
                }
                for name in ("one.json", "two.json")
            ]
            manifest = {
                "schema": "aithos.findings/1.0",
                "authorized": True,
                "client_id": "test",
                "assessment_id": "case",
                "as_of_utc": "2026-10-26T00:00:00Z",
                "scope": "fixture",
                "limitations": "synthetic",
                "assets": [{"id": "a", "description": "fixture"}],
                "permitted_methods": ["static"],
                "evidence": evidence,
            }
            (base / "manifest.json").write_text(json.dumps(manifest))
            for name, status in (
                ("one.json", "confirmed vulnerability"),
                ("two.json", "false positive"),
            ):
                (base / name).write_text(
                    json.dumps(
                        {
                            "findings": [
                                {
                                    "root_cause": "same",
                                    "title": "test",
                                    "status": status,
                                    "priority": "high",
                                }
                            ]
                        }
                    )
                )
            with self.assertRaises(ValueError):
                run(base)

    def test_unsupported_trivy_result_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            manifest = {
                "schema": "aithos.findings/1.0",
                "authorized": True,
                "client_id": "test",
                "assessment_id": "case",
                "as_of_utc": "2026-10-26T00:00:00Z",
                "scope": "fixture",
                "limitations": "synthetic",
                "assets": [{"id": "a", "description": "fixture"}],
                "permitted_methods": ["static"],
                "evidence": [
                    {
                        "path": "trivy.json",
                        "kind": "trivy",
                        "asset_id": "a",
                        "method": "static",
                        "tool": "Trivy",
                        "version": "fixture",
                        "observed_utc": "unknown",
                    }
                ],
            }
            (base / "manifest.json").write_text(json.dumps(manifest))
            (base / "trivy.json").write_text(
                json.dumps(
                    {
                        "SchemaVersion": 2,
                        "Results": [
                            {
                                "Target": "Dockerfile",
                                "Misconfigurations": [{"ID": "AVD-TEST"}],
                            }
                        ],
                    }
                )
            )
            with self.assertRaises(ValueError):
                run(base)

    def test_manifest_rejects_extra_client_fields(self):
        base = (
            Path(__file__).resolve().parents[1]
            / "examples"
            / "cases"
            / "synthetic-smallbiz"
        )
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            for source in base.iterdir():
                (target / source.name).write_bytes(source.read_bytes())
            manifest = json.loads((target / "manifest.json").read_text())
            manifest["assets"][0]["owner_email"] = "fictional-private-field"
            (target / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                run(target)

    def test_trivy_wrong_format_and_unsupported_class_fail_closed(self):
        from aithos_security_tooling.adapters import extract_candidates

        for payload in (
            {"bomFormat": "CycloneDX"},
            {"SchemaVersion": 2},
            {"SchemaVersion": 2, "Results": [{"Target": "lock", "Licenses": []}]},
            {
                "SchemaVersion": 2,
                "Results": [
                    {"Target": "lock", "Vulnerabilities": [{"PkgName": "pkg"}]}
                ],
            },
        ):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                extract_candidates("trivy", payload)

    def test_duplicate_and_nonfinite_json_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.json"
            for content in (
                '{"authorized": false, "authorized": true}',
                '{"value": NaN}',
            ):
                with self.subTest(content=content):
                    path.write_text(content)
                    with self.assertRaises(ValueError):
                        read_json(path)

    def test_timestamp_format_is_consistent(self):
        self.assertEqual(valid_utc("2026-10-26T12:34:56Z"), "2026-10-26T12:34:56Z")
        for value in (
            "2026-10-26T12:34Z",
            "2026-10-26 12:34:56Z",
            "2026-02-30T12:34:56Z",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                valid_utc(value)

    def test_structural_schema_distinguishes_boolean_from_integer(self):
        from scripts.validate_schemas import check_required

        with self.assertRaises(ValueError):
            check_required(
                {
                    "required": ["authorized"],
                    "properties": {"authorized": {"const": True}},
                },
                {"authorized": 1},
            )

    def test_conflicting_windows_controls_need_manual_adjudication(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            manifest = {
                "schema": "aithos.findings/1.0",
                "authorized": True,
                "client_id": "fiction",
                "assessment_id": "case",
                "as_of_utc": "2026-10-26T00:00:00Z",
                "scope": "fixture",
                "limitations": "synthetic",
                "assets": [{"id": "machine", "description": "fictional"}],
                "permitted_methods": ["offline"],
                "evidence": [
                    {
                        "path": "windows.json",
                        "kind": "windows_baseline",
                        "asset_id": "machine",
                        "method": "offline",
                        "tool": "fixture",
                        "version": "1",
                        "observed_utc": "unknown",
                    }
                ],
            }
            controls = {
                "controls": [
                    {
                        "id": "flag",
                        "title": "Control",
                        "passed": True,
                        "observation": "fictional",
                    },
                    {
                        "id": "flag",
                        "title": "Control",
                        "passed": False,
                        "observation": "fictional",
                    },
                ]
            }
            (base / "manifest.json").write_text(json.dumps(manifest))
            (base / "windows.json").write_text(json.dumps(controls))
            with self.assertRaisesRegex(ValueError, "conflicting non-manual"):
                run(base)
            manifest["evidence"].append(
                {
                    "path": "manual.json",
                    "kind": "manual",
                    "asset_id": "machine",
                    "method": "offline",
                    "tool": "reviewer",
                    "version": "1",
                    "observed_utc": "unknown",
                }
            )
            (base / "manifest.json").write_text(json.dumps(manifest))
            (base / "manual.json").write_text(
                json.dumps(
                    {
                        "findings": [
                            {
                                "root_cause": "flag",
                                "title": "Adjudicated control",
                                "status": "potential requiring validation",
                                "priority": "unrated",
                            }
                        ]
                    }
                )
            )
            result = run(base)
            self.assertEqual(len(result["findings"]), 1)
            self.assertEqual(
                result["findings"][0]["status"], "potential requiring validation"
            )
            self.assertEqual(len(result["findings"][0]["evidence"]), 3)
            manifest["evidence"].reverse()
            (base / "manifest.json").write_text(json.dumps(manifest))
            self.assertEqual(
                run(base)["findings"][0]["status"], "potential requiring validation"
            )

    def test_gitleaks_malformed_input_fails_closed(self):
        from aithos_security_tooling.adapters import extract_candidates

        hit = {
            "Secret": "REDACTED",
            "Match": "REDACTED",
            "File": "src/demo.py",
            "RuleID": "synthetic",
            "StartLine": 1,
            "Fingerprint": "fictional-fingerprint",
        }
        for payload in (
            {},
            [{"Secret": "REDACTED", "Match": "REDACTED"}],
            [{**hit, "StartLine": "1"}],
            [{**hit, "Author": "fictional"}],
        ):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                extract_candidates("gitleaks", payload)

    def test_windows_empty_and_malformed_controls_fail_closed(self):
        from aithos_security_tooling.adapters import extract_candidates

        for payload in (
            {"controls": []},
            {"controls": "none"},
            {
                "controls": [
                    {
                        "id": "flag",
                        "title": "Flag",
                        "passed": True,
                        "observation": "synthetic",
                        "owner_email": "fictional",
                    }
                ]
            },
            {
                "controls": [
                    {
                        "id": "",
                        "title": "Flag",
                        "passed": True,
                        "observation": "synthetic",
                    }
                ]
            },
        ):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                extract_candidates("windows_baseline", payload)

    def test_live_windows_control_needs_timestamp_and_source_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            manifest = {
                "schema": "aithos.findings/1.0",
                "authorized": True,
                "client_id": "fiction",
                "assessment_id": "case",
                "as_of_utc": "2026-10-26T00:00:00Z",
                "scope": "fixture",
                "limitations": "synthetic",
                "assets": [{"id": "machine", "description": "fictional"}],
                "permitted_methods": ["read-only-local"],
                "evidence": [
                    {
                        "path": "windows.json",
                        "kind": "windows_baseline",
                        "asset_id": "machine",
                        "method": "read-only-local",
                        "tool": "fixture",
                        "version": "1",
                        "observed_utc": "unknown",
                    }
                ],
            }
            data = {
                "basis": "live",
                "controls": [
                    {
                        "id": "flag",
                        "title": "Control",
                        "passed": True,
                        "observation": "fictional",
                    }
                ],
            }
            (base / "manifest.json").write_text(json.dumps(manifest))
            (base / "windows.json").write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "observation timestamp"):
                run(base)
            manifest["evidence"][0]["observed_utc"] = "2026-10-26T00:00:00Z"
            (base / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "source SHA256"):
                run(base)
            data["source_sha256"] = "a" * 64
            (base / "windows.json").write_text(json.dumps(data))
            result = run(base)
            self.assertEqual(result["findings"][0]["status"], "observed control")
            self.assertEqual(result["evidence"][0]["basis"], "live")
            self.assertIn("selected live observation", result["findings"][0]["impact"])
            self.assertIn("basis live", markdown(result))
            for bad_hash in ("A" * 64, "a" * 63, 4):
                data["source_sha256"] = bad_hash
                (base / "windows.json").write_text(json.dumps(data))
                with (
                    self.subTest(bad_hash=bad_hash),
                    self.assertRaisesRegex(ValueError, "source SHA256"),
                ):
                    run(base)
            data["source_sha256"] = "a" * 64
            (base / "windows.json").write_text(json.dumps(data))
            manifest["evidence"][0]["method"] = "offline"
            manifest["permitted_methods"].append("offline")
            (base / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "read-only live method"):
                run(base)
            manifest["evidence"][0]["method"] = "read-only-local"
            manifest["evidence"][0]["observed_utc"] = "2026-10-27T00:00:00Z"
            (base / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "newer than report time"):
                run(base)

    def test_manual_cannot_assert_control_status(self):
        from aithos_security_tooling.adapters import extract_candidates

        for status in ("observed control", "historical control"):
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                manifest = {
                    "schema": "aithos.findings/1.0",
                    "authorized": True,
                    "client_id": "fiction",
                    "assessment_id": "case",
                    "as_of_utc": "2026-10-26T00:00:00Z",
                    "scope": "fixture",
                    "limitations": "synthetic",
                    "assets": [{"id": "machine", "description": "fictional"}],
                    "permitted_methods": ["offline"],
                    "evidence": [
                        {
                            "path": "manual.json",
                            "kind": "manual",
                            "asset_id": "machine",
                            "method": "offline",
                            "tool": "fixture",
                            "version": "1",
                            "observed_utc": "unknown",
                        }
                    ],
                }
                (base / "manifest.json").write_text(json.dumps(manifest))
                (base / "manual.json").write_text(
                    json.dumps(
                        {
                            "findings": [
                                {
                                    "root_cause": "flag",
                                    "title": "Control",
                                    "status": status,
                                    "priority": "informational",
                                }
                            ]
                        }
                    )
                )
                with self.assertRaisesRegex(
                    ValueError, "manual evidence cannot assert control status"
                ):
                    run(base)
        with self.assertRaisesRegex(ValueError, "Windows baseline must be an object"):
            extract_candidates("windows_baseline", [])

    def test_windows_basis_is_explicit_and_rejects_unknown_value(self):
        from aithos_security_tooling.adapters import extract_candidates

        data = {
            "controls": [
                {
                    "id": "flag",
                    "title": "Control",
                    "passed": True,
                    "observation": "fictional",
                }
            ]
        }
        self.assertEqual(
            extract_candidates("windows_baseline", data)[0]["status"],
            "historical control",
        )
        with self.assertRaisesRegex(ValueError, "unsupported Windows evidence basis"):
            extract_candidates("windows_baseline", {**data, "basis": "current"})


if __name__ == "__main__":
    unittest.main()
