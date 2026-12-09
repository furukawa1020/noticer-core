"""Read only the reviewed manifest version and exact public purposes."""

import json
import re
from typing import Any

from noticer_core.notification_release_contract import (
    FILES,
    MAX_FILE_BYTES,
    MAX_MANIFEST_BYTES,
    SCHEMA,
)
from noticer_core.slot_mix_json import decode_json, exact_members

DIGEST = re.compile(r"[0-9a-f]{64}")


def entries(raw: bytes) -> tuple[dict[str, Any], ...]:
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError("manifest exceeds the byte budget")
    value = exact_members(decode_json(raw), {"schema", "synthetic", "files"})
    if value["schema"] != SCHEMA or value["synthetic"] is not True:
        raise ValueError("unexpected manifest scope")
    records = value["files"]
    if type(records) is not list or len(records) != len(FILES):
        raise ValueError("expected every registered file once")
    checked = []
    for row, (name, role) in zip(records, FILES, strict=True):
        entry = exact_members(row, {"name", "role", "bytes", "sha256"})
        if entry["name"] != name or entry["role"] != role:
            raise ValueError("unexpected file or role")
        size, digest = entry["bytes"], entry["sha256"]
        if type(size) is not int or not 0 < size <= MAX_FILE_BYTES:
            raise ValueError("invalid file size")
        if type(digest) is not str or not DIGEST.fullmatch(digest):
            raise ValueError("invalid digest")
        checked.append(entry)
    canonical = (json.dumps(value, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")
    if raw != canonical:
        raise ValueError("manifest is not canonical")
    return tuple(checked)
