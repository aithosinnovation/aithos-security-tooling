#!/usr/bin/env python3
"""Rewrite a reviewed sdist with fixed archive metadata for byte-identical builds."""

import argparse
import gzip
import io
import os
from pathlib import Path
import tarfile
import tempfile

from inspect_artifacts import inspect_sdist


def normalize(path, epoch):
    inspect_sdist(path)
    with tarfile.open(path, "r:gz") as source:
        members = []
        for item in source.getmembers():
            data = source.extractfile(item).read() if item.isfile() else b""
            members.append((item.name, item.isdir(), data))
    fd, temporary = tempfile.mkstemp(prefix=".normalized-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as target:
            with gzip.GzipFile(
                fileobj=target, mode="wb", filename="", mtime=epoch, compresslevel=9
            ) as zipped:
                with tarfile.open(
                    fileobj=zipped, mode="w", format=tarfile.PAX_FORMAT
                ) as archive:
                    for name, directory, data in sorted(members):
                        info = tarfile.TarInfo(name)
                        info.mtime = epoch
                        info.uid = 0
                        info.gid = 0
                        info.uname = ""
                        info.gname = ""
                        info.mode = 0o755 if directory else 0o644
                        info.type = tarfile.DIRTYPE if directory else tarfile.REGTYPE
                        info.size = 0 if directory else len(data)
                        archive.addfile(info, None if directory else io.BytesIO(data))
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    inspect_sdist(path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("sdist", type=Path)
    args = parser.parse_args()
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if not epoch or not epoch.isdecimal() or not 315532800 <= int(epoch) <= 4102444800:
        raise ValueError(
            "SOURCE_DATE_EPOCH must be a fixed UTC epoch from 1980 through 2099"
        )
    normalize(args.sdist, int(epoch))
    print("source archive metadata normalized and contents re-inspected")


if __name__ == "__main__":
    main()
