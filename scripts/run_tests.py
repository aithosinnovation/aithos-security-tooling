#!/usr/bin/env python3
"""Run the synthetic unit suite and retain a small machine-readable summary."""

import json
from pathlib import Path
import platform
import sys
import unittest


def main():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    suite = unittest.defaultTestLoader.discover("tests")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    output = Path("_generated")
    output.mkdir(mode=0o700, exist_ok=True)
    summary = {
        "schema": "aithos.test-results/1.0",
        "python": platform.python_version(),
        "tests_run": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "skips": len(result.skipped),
        "status": "passed" if result.wasSuccessful() else "failed",
    }
    (output / "test-results.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if not result.wasSuccessful():
        sys.exit(1)


if __name__ == "__main__":
    main()
