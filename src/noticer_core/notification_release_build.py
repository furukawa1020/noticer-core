"""Bind the three already-checked synthetic reports to a release manifest."""

import json
from pathlib import Path

from noticer_core.notification_release_contract import FILES, MAX_FILE_BYTES, SCHEMA
from noticer_core.notification_release_io import bounded_read, sha256


def manifest(root: Path) -> bytes:
    records = []
    for name, role in FILES:
        raw = bounded_read(root, name, MAX_FILE_BYTES)
        records.append({"name": name, "role": role, "bytes": len(raw), "sha256": sha256(raw)})
    data = {"schema": SCHEMA, "synthetic": True, "files": records}
    return (json.dumps(data, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")
