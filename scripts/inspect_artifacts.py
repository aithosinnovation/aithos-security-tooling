#!/usr/bin/env python3
"""Inspect local source and wheel archives before considering publication."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import zipfile

ROOT_NAME = "aithos_security_tooling-0.1.0"
PACKAGE = "aithos_security_tooling"
REQUIRED = {
    "assess.py",
    "executor.py",
    "firewall.py",
    "scope.py",
    "collectors/windows_firewall.ps1",
}
DENIED_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".age", ".pcap", ".db", ".sqlite"}
PRIVATE_TEXT = re.compile(
    rb"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----|(?i:cloudflare[_-]?tunnel[_-]?token)|\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2[0-9]|3[01])|100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])|192\.168)\.\d{1,3}\.\d{1,3}\b"
)


def check_member(name, data):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name or not path.parts:
        raise ValueError("unsafe archive path")
    if any(
        part.startswith(".env")
        or part.lower()
        in {
            "private",
            "evidence",
            "assessments",
            "clients",
            "backups",
            "phase2",
            "phase4",
            "phase5",
        }
        for part in path.parts
    ):
        raise ValueError("private path in artifact")
    if (
        path.suffix.lower() in DENIED_SUFFIXES
        or len(data) > 1048576
        or PRIVATE_TEXT.search(data)
    ):
        raise ValueError("sensitive or oversized artifact member")


def inspect_wheel(path):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or len(names) > 100:
            raise ValueError("duplicate or excessive wheel members")
        members = {}
        for info in archive.infolist():
            if (
                info.is_dir()
                or stat.S_ISLNK(info.external_attr >> 16)
                or info.file_size > 1048576
            ):
                raise ValueError("unsafe wheel member")
            data = archive.read(info)
            check_member(info.filename, data)
            members[info.filename] = data
    source = {
        name.removeprefix(PACKAGE + "/")
        for name in members
        if name.startswith(PACKAGE + "/")
    }
    if not REQUIRED <= source:
        raise ValueError("wheel is missing reviewed code or collector")
    if any(
        not (
            name.startswith(PACKAGE + "/") or name.startswith(ROOT_NAME + ".dist-info/")
        )
        for name in members
    ):
        raise ValueError("unexpected wheel path")
    metadata = members.get(ROOT_NAME + ".dist-info/METADATA", b"")
    if b"Requires-Dist:" in metadata or b"License-Expression: MIT" not in metadata:
        raise ValueError("wheel has unexpected dependency or license metadata")
    return len(members)


def inspect_sdist(path):
    with tarfile.open(path, "r:gz") as archive:
        names = archive.getnames()
        if len(names) != len(set(names)) or len(names) > 150:
            raise ValueError("duplicate or excessive source members")
        members = {}
        for info in archive.getmembers():
            if info.isdir():
                continue
            if not info.isfile() or info.size > 1048576:
                raise ValueError("unsafe source member")
            data = archive.extractfile(info).read()
            check_member(info.name, data)
            members[info.name] = data
    source = {
        name.removeprefix(ROOT_NAME + "/src/" + PACKAGE + "/")
        for name in members
        if name.startswith(ROOT_NAME + "/src/" + PACKAGE + "/")
    }
    if (
        not REQUIRED <= source
        or ROOT_NAME + "/tests/fixtures/firewall/pass.json" not in members
    ):
        raise ValueError("sdist is missing source or synthetic fixtures")
    root_files = {
        ROOT_NAME + "/" + name
        for name in (
            "LICENSE",
            "PKG-INFO",
            "README.md",
            "pyproject.toml",
            "setup.cfg",
            "MANIFEST.in",
        )
    }
    if any(
        not (
            name in root_files
            or name.startswith(ROOT_NAME + "/src/")
            or name.startswith(ROOT_NAME + "/tests/")
        )
        for name in members
    ):
        raise ValueError("unexpected source path")
    return len(members)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--manifest-out", type=Path)
    args = parser.parse_args()
    wheel = args.directory / (ROOT_NAME + "-py3-none-any.whl")
    sdist = args.directory / (ROOT_NAME + ".tar.gz")
    if {p.name for p in args.directory.iterdir()} != {wheel.name, sdist.name}:
        raise ValueError(
            "release directory must contain exactly the expected wheel and sdist"
        )
    counts = {wheel.name: inspect_wheel(wheel), sdist.name: inspect_sdist(sdist)}
    manifest = {
        "release_target": "v0.1.0",
        "published": False,
        "artifacts": [
            {
                "file": path.name,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "members": counts[path.name],
            }
            for path in (sdist, wheel)
        ],
    }
    if args.manifest_out:
        if (
            args.manifest_out.is_symlink()
            or args.manifest_out.parent.stat().st_mode & 0o077
        ):
            raise ValueError("release manifest output must be private")
        args.manifest_out.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n"
        )
        args.manifest_out.chmod(0o600)
    print(
        "source and wheel artifacts passed member, metadata and sensitive-content checks"
    )


if __name__ == "__main__":
    main()
