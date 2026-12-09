import json

import pytest

from noticer_core.notification_release_build import manifest
from noticer_core.notification_release_contract import FILES
from noticer_core.notification_release_schema import entries
from noticer_core.notification_release_verify import verify_release
from noticer_core.notification_release_write import publish


@pytest.fixture()
def inputs(tmp_path):
    for name, _ in FILES:
        (tmp_path / name).write_bytes(name.encode())
    return tmp_path


def test_publish_ignores_unspecified_files(inputs):
    (inputs / "private.txt").write_text("unpublished", encoding="utf-8")
    publish(inputs)
    row = (inputs / "manifest.json").read_bytes()
    assert row == manifest(inputs)
    assert b"private.txt" not in row
    assert verify_release(inputs)


def test_one_bit_drift_rejected_even_if_file_length_matches(inputs):
    publish(inputs)
    (inputs / "report.json").write_bytes(b"REport.json")
    assert not verify_release(inputs)


def test_missing_file_leaves_previous_manifest_intact(inputs):
    publish(inputs)
    previous = manifest(inputs)
    (inputs / "shared.json").unlink()
    with pytest.raises(ValueError):
        publish(inputs)
    assert (inputs / "manifest.json").read_bytes() == previous


def test_manifest_rejects_noncanonical_and_wrong_scope(inputs):
    raw = manifest(inputs)
    assert len(entries(raw)) == 3
    with pytest.raises(ValueError):
        entries(raw + b"\n")
    parsed = json.loads(raw)
    parsed["synthetic"] = False
    with pytest.raises(ValueError):
        entries(json.dumps(parsed).encode())
