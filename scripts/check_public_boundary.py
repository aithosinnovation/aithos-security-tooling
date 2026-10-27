#!/usr/bin/env python3
"""Fail CI if tracked files cross the synthetic example boundary."""

from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST = ROOT / "public-files.txt"
DENIED = {
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".kdbx",
    ".age",
    ".gpg",
    ".xml",
    ".nessus",
    ".sarif",
    ".pcap",
    ".pcapng",
    ".csv",
    ".xlsx",
}


def main():
    git = shutil.which("git")
    if not git:
        raise SystemExit("git is required for the public boundary check")
    tracked = subprocess.run(  # noqa: S603 - resolved git executable and fixed arguments
        [git, "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True
    ).stdout
    paths = [Path(item.decode("utf-8")) for item in tracked.split(b"\0") if item]
    expected = [
        Path(line)
        for line in ALLOWLIST.read_text(encoding="utf-8").splitlines()
        if line
    ]
    if len(expected) != len(set(expected)) or set(paths) != set(expected):
        raise SystemExit("tracked files differ from reviewed public file allowlist")
    for path in paths:
        if path.parts[:2] == ("examples", "cases") and (
            len(path.parts) < 3 or path.parts[2] != "synthetic-smallbiz"
        ):
            raise SystemExit("non-synthetic example case is tracked")
        if (
            path.suffix.lower() in DENIED
            or path.name == ".env"
            or path.name.startswith(".env.")
            or path.parts[0]
            in {
                "assessments",
                "backups",
                "clients",
                "data",
                "evidence",
                "internal",
                "private",
                "reports",
                "runs",
                "secrets",
            }
        ):
            raise SystemExit("restricted file category is tracked")
    print(f"public boundary checked for {len(paths)} tracked files")


if __name__ == "__main__":
    main()
