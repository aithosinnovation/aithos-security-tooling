#!/usr/bin/env python3
"""Dependency-free structural checks; not a complete JSON Schema validator."""

import json
from pathlib import Path
import re

from aithos_security_tooling.assess import run

ROOT = Path(__file__).resolve().parents[1]


def check_required(schema, document):
    if not isinstance(document, dict):
        raise ValueError("expected an object")
    for key in schema["required"]:
        if key not in document:
            raise ValueError(f"missing required field: {key}")
    for key, rule in schema.get("properties", {}).items():
        if key not in document:
            continue
        value = document[key]
        if "const" in rule and (
            type(value) is not type(rule["const"]) or value != rule["const"]
        ):
            raise ValueError(f"invalid constant: {key}")
        if rule.get("type") == "array" and not isinstance(value, list):
            raise ValueError(f"expected array: {key}")
        if rule.get("type") == "string" and not isinstance(value, str):
            raise ValueError(f"expected string: {key}")
        if "pattern" in rule and not re.search(rule["pattern"], value):
            raise ValueError(f"invalid pattern: {key}")


def main():
    manifest_schema = json.loads(
        (ROOT / "schemas" / "manifest-1.0.schema.json").read_text()
    )
    report_schema = json.loads(
        (ROOT / "schemas" / "report-1.0.schema.json").read_text()
    )
    case = ROOT / "examples" / "cases" / "synthetic-smallbiz"
    check_required(manifest_schema, json.loads((case / "manifest.json").read_text()))
    report = run(case)
    check_required(report_schema, report)
    for finding in report["findings"]:
        check_required(report_schema["properties"]["findings"]["items"], finding)
    for control in report["control_results"]:
        check_required(report_schema["properties"]["control_results"]["items"], control)
    for error in report["collection_errors"]:
        check_required(report_schema["properties"]["collection_errors"]["items"], error)
    print("synthetic manifest and normalized report pass structural schema checks")


if __name__ == "__main__":
    main()
