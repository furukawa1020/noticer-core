"""Check that locally distributed bytes match their advertised release bundle."""

from pathlib import Path

from noticer_core.notification_release_contract import MANIFEST, MAX_FILE_BYTES, MAX_MANIFEST_BYTES
from noticer_core.notification_release_io import bounded_read, sha256
from noticer_core.notification_release_schema import entries


def verify_release(root: Path) -> bool:
    raw = bounded_read(root, MANIFEST, MAX_MANIFEST_BYTES)
    for row in entries(raw):
        actual = bounded_read(root, row["name"], MAX_FILE_BYTES)
        if len(actual) != row["bytes"] or sha256(actual) != row["sha256"]:
            return False
    return True
