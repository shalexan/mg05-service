# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

"""Private, non-overwriting output files and diagnostic archives."""

from contextlib import contextmanager
import json
import os
from zipfile import ZIP_DEFLATED, ZipFile, is_zipfile


@contextmanager
def private_output(path):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output:
            yield output
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def write_private(path, data):
    with private_output(path) as output:
        output.write(data)


def json_bytes(value):
    return (json.dumps(value, indent=2) + "\n").encode("utf-8")


def write_archive(path, members):
    with private_output(path) as output, ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        for name, content in members.items():
            archive.writestr(name, content)


def read_capture(path, address=None):
    from .logs import A1_PAGES, A2_PAGES, PAGE

    limits = (A1_PAGES * PAGE, A2_PAGES * PAGE)
    if not is_zipfile(path):
        if path.stat().st_size not in limits:
            raise ValueError("Expected a supported raw A1/A2 capture or a collect ZIP")
        return path.read_bytes()
    choices = (address,) if address else ("24", "25")
    with ZipFile(path) as archive:
        for label in choices:
            name = f"ata/gpl-{label}.bin"
            entries = [entry for entry in archive.infolist() if entry.filename == name]
            if len(entries) > 1:
                raise ValueError(f"Duplicate ZIP member: {name}")
            if entries and entries[0].file_size in limits:
                return archive.read(entries[0])
    raise ValueError("ZIP does not contain a complete selected A1/A2 capture")
