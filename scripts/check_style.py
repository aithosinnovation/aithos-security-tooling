#!/usr/bin/env python3
"""Small dependency-free syntax and whitespace gate for this early project."""

import ast
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    sorted((ROOT / "src").rglob("*.py"))
    + sorted((ROOT / "tests").rglob("*.py"))
    + sorted((ROOT / "scripts").rglob("*.py"))
)


def main():
    errors = []
    for path in FILES:
        raw = path.read_bytes()
        name = str(path.relative_to(ROOT))
        if not raw.endswith(b"\n"):
            errors.append(f"{name}: missing final newline")
        if b"\t" in raw:
            errors.append(f"{name}: tabs are not allowed")
        for number, line in enumerate(raw.splitlines(), 1):
            if line.endswith((b" ", b"\t")):
                errors.append(f"{name}:{number}: trailing whitespace")
        try:
            ast.parse(raw.decode("utf-8"), filename=name)
        except (SyntaxError, UnicodeError) as ex:
            errors.append(f"{name}: {ex}")
    metadata = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    if not re.search(r"(?m)^dependencies = \[\]$", metadata):
        errors.append("runtime dependencies changed; review license and supply chain")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"checked {len(FILES)} Python files and dependency declaration")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
