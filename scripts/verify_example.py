#!/usr/bin/env python3
"""Confirm committed example output matches the fictional input exactly."""

import json
from pathlib import Path
import sys

from aithos_security_tooling.assess import markdown, run

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "examples" / "cases" / "synthetic-smallbiz"
EXPECTED = ROOT / "examples" / "reports"


def main():
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else EXPECTED
    result = run(CASE)
    if result["client_id"] != "fictional-exampleco" or len(result["findings"]) != 5:
        raise SystemExit("fictional fixture changed unexpectedly")
    if {x["state"] for x in result["control_results"]} != {"ERROR", "NOT_TESTED"}:
        raise SystemExit("fictional collection states changed unexpectedly")
    if {x["code"] for x in result["collection_errors"]} != {"firewall_query_failed"}:
        raise SystemExit("fictional collection error changed unexpectedly")
    expected_json = json.dumps(result, indent=2, sort_keys=True) + "\n"
    expected_markdown = markdown(result)
    if (output / "assessment.json").read_text() != expected_json:
        raise SystemExit("example JSON does not match input")
    if (output / "assessment.md").read_text() != expected_markdown:
        raise SystemExit("example Markdown does not match input")
    print("synthetic JSON and Markdown match the versioned fixture")


if __name__ == "__main__":
    main()
