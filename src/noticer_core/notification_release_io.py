"""Bound exact file reads before creating a public evidence manifest."""

import hashlib
from pathlib import Path


def bounded_read(root: Path, filename: str, limit: int) -> bytes:
    if Path(filename).name != filename or not filename or filename in (".", ".."):
        raise ValueError("expected a single fixed filename")
    path = root / filename
    if path.is_symlink() or path.resolve().parent != root.resolve() or not path.is_file():
        raise ValueError("expected a regular in-directory evidence file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError("evidence exceeds its byte budget or is empty")
    return data


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
