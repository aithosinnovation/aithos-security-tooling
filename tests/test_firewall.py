import json
from pathlib import Path
import tempfile
import unittest

from aithos_security_tooling.assess import markdown, run
from aithos_security_tooling.firewall import CollectionError, normalize, parse_json
from scripts.validate_schemas import check_required

FIXTURES = Path(__file__).parent / "fixtures" / "firewall"


def fixture(name):
    return parse_json((FIXTURES / name).read_bytes())


class FirewallTests(unittest.TestCase):
    def test_effective_policy_pass_and_real_failure(self):
        passed = normalize(fixture("pass.json"))
        self.assertEqual([x["state"] for x in passed["results"]], ["PASS"] * 3)
        failed = normalize(fixture("fail.json"))
        self.assertEqual(
            [x["state"] for x in failed["results"]], ["PASS", "FAIL", "FAIL"]
        )
        self.assertEqual(failed["collection_errors"], [])

    def test_missing_null_duplicate_and_query_error_do_not_become_failures(self):
        self.assertEqual(
            [x["state"] for x in normalize(fixture("missing.json"))["results"]],
            ["ERROR", "ERROR", "ERROR"],
        )
        self.assertEqual(
            [x["state"] for x in normalize(fixture("contradictory.json"))["results"]],
            ["ERROR", "ERROR", "ERROR"],
        )
        self.assertEqual(
            [x["state"] for x in normalize(fixture("query-error.json"))["results"]],
            ["ERROR"] * 3,
        )
        self.assertEqual(
            [x["state"] for x in normalize(fixture("not-tested.json"))["results"]],
            ["NOT_TESTED"] * 3,
        )

    def test_malformed_and_inconsistent_output_rejected(self):
        with self.assertRaises(CollectionError):
            parse_json((FIXTURES / "malformed.json").read_bytes())
        with self.assertRaises(CollectionError):
            parse_json(b'{"schema":1,"schema":2}')
        with self.assertRaises(CollectionError):
            parse_json(b"[" * 10000 + b"0" + b"]" * 10000)
        with self.assertRaises(CollectionError):
            parse_json(b'{"n":' + b"9" * 5000 + b"}")
        for change in (
            {"policy_store": "PersistentStore"},
            {"collection_status": "ok", "error_code": "firewall_query_failed"},
            {"observed_utc": "unknown"},
            {"completed_utc": "2026-10-26T12:00:00Z"},
        ):
            with self.subTest(change=change), self.assertRaises(CollectionError):
                normalize({**fixture("pass.json"), **change})
        data = fixture("pass.json")
        data["profiles"][0]["default_inbound_action"] = "Block"
        self.assertEqual(normalize(data)["results"][0]["state"], "ERROR")
        data["profiles"][0]["default_inbound_action"] = 0
        self.assertEqual(normalize(data)["results"][0]["state"], "ERROR")

    def test_report_keeps_collection_errors_separate_from_findings(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            manifest = {
                "schema": "aithos.findings/1.0",
                "authorized": True,
                "client_id": "fiction",
                "assessment_id": "synthetic-firewall",
                "as_of_utc": "2026-10-27T12:00:02Z",
                "scope": "fictional only",
                "scope_id": "fixture-scope",
                "scope_sha256": "a" * 64,
                "limitations": "synthetic",
                "assets": [{"id": "demo", "description": "fictional endpoint"}],
                "permitted_methods": ["read-only-authenticated"],
                "evidence": [
                    {
                        "path": "raw.json",
                        "kind": "windows_firewall",
                        "asset_id": "demo",
                        "method": "read-only-authenticated",
                        "tool": "windows-firewall-active",
                        "version": "1.0.0",
                        "observed_utc": "2026-10-27T12:00:00Z",
                    }
                ],
            }
            (base / "manifest.json").write_text(json.dumps(manifest))
            (base / "raw.json").write_text(json.dumps(fixture("missing.json")))
            report = run(base)
            self.assertEqual(len(report["findings"]), 0)
            self.assertEqual(
                [x["state"] for x in report["control_results"]],
                ["ERROR", "ERROR", "ERROR"],
            )
            self.assertIn(
                "missing_profile", {x["code"] for x in report["collection_errors"]}
            )
            rendered = markdown(report)
            self.assertIn("firewall\\_private: ERROR", rendered)
            self.assertIn("Collection errors:", rendered)
            report_schema = json.loads(
                (
                    Path(__file__).parents[1] / "schemas/report-1.0.schema.json"
                ).read_text()
            )
            for control in report["control_results"]:
                check_required(
                    report_schema["properties"]["control_results"]["items"], control
                )
            for error in report["collection_errors"]:
                check_required(
                    report_schema["properties"]["collection_errors"]["items"], error
                )
            (base / "raw.json").write_text(json.dumps(fixture("query-error.json")))
            query_report = run(base)
            self.assertEqual(query_report["findings"], [])
            self.assertEqual(
                {x["state"] for x in query_report["control_results"]}, {"ERROR"}
            )
            self.assertIn("firewall\\_public: ERROR", markdown(query_report))
            (base / "raw.json").write_text(json.dumps(fixture("not-tested.json")))
            skipped_report = run(base)
            self.assertEqual(skipped_report["findings"], [])
            self.assertEqual(
                {x["state"] for x in skipped_report["control_results"]},
                {"NOT_TESTED"},
            )
            self.assertEqual(skipped_report["collection_errors"], [])
            manifest["permitted_methods"] = ["synthetic-import"]
            manifest["evidence"][0]["method"] = "synthetic-import"
            (base / "manifest.json").write_text(json.dumps(manifest))
            synthetic_report = run(base)
            self.assertEqual(
                {x["state"] for x in synthetic_report["control_results"]},
                {"NOT_TESTED"},
            )
            (base / "raw.json").write_text(json.dumps(fixture("fail.json")))
            synthetic_fail = run(base)
            self.assertEqual(synthetic_fail["findings"], [])
            self.assertIn(
                "FAIL", {x["state"] for x in synthetic_fail["control_results"]}
            )

    def test_conflicting_records_require_review_without_security_finding(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            manifest = {
                "schema": "aithos.findings/1.0",
                "authorized": True,
                "client_id": "fiction",
                "assessment_id": "synthetic-firewall",
                "as_of_utc": "2026-10-27T12:00:02Z",
                "scope": "fictional only",
                "scope_id": "fixture-scope",
                "scope_sha256": "a" * 64,
                "limitations": "synthetic",
                "assets": [{"id": "demo", "description": "fictional endpoint"}],
                "permitted_methods": ["read-only-authenticated"],
                "evidence": [],
            }
            for name, source in (("a.json", "pass.json"), ("b.json", "fail.json")):
                (base / name).write_text(json.dumps(fixture(source)))
                manifest["evidence"].append(
                    {
                        "path": name,
                        "kind": "windows_firewall",
                        "asset_id": "demo",
                        "method": "read-only-authenticated",
                        "tool": "windows-firewall-active",
                        "version": "1.0.0",
                        "observed_utc": "2026-10-27T12:00:00Z",
                    }
                )
            (base / "manifest.json").write_text(json.dumps(manifest))
            report = run(base)
            self.assertIn(
                "contradictory_control_evidence",
                {x["code"] for x in report["collection_errors"]},
            )
            self.assertEqual(len(report["findings"]), 1)
            self.assertEqual(report["findings"][0]["root_cause"], "firewall_domain")
            self.assertEqual(
                [
                    x["state"]
                    for x in report["control_results"]
                    if x["control_id"] == "firewall_private"
                ],
                ["ERROR", "ERROR"],
            )


if __name__ == "__main__":
    unittest.main()
