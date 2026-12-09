"""Write a release manifest in the target directory before replacing its name."""

from pathlib import Path
from tempfile import NamedTemporaryFile

from noticer_core.notification_release_build import manifest
from noticer_core.notification_release_contract import MANIFEST


def publish(root: Path) -> None:
    raw = manifest(root)
    with NamedTemporaryFile(dir=root, prefix=".notification-", delete=False) as stream:
        staged = Path(stream.name)
    try:
        staged.write_bytes(raw)
        staged.replace(root / MANIFEST)
    finally:
        staged.unlink(missing_ok=True)
