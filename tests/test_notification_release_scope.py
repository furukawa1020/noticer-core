import json

import pytest

from noticer_core.notification_release_build import manifest
from noticer_core.notification_release_contract import FILES
from noticer_core.notification_release_schema import entries


@pytest.mark.parametrize("change", ["rename", "reorder", "wrong-role", "unsupported", "case"])
def test_allowlist_and_semantic_scope_are_part_of_the_manifest(tmp_path, change):
    for name, _ in FILES:
        (tmp_path / name).write_bytes(name.encode())
    data = json.loads(manifest(tmp_path))
    if change == "rename":
        data["files"][0]["name"] = "../report.json"
    elif change == "reorder":
        data["files"].reverse()
    elif change == "wrong-role":
        data["files"][0]["role"] = data["files"][1]["role"]
    elif change == "unsupported":
        data["schema"] = data["schema"] + "-other"
    else:
        data["files"][0]["sha256"] = "A" * 64
    raw = (json.dumps(data, separators=(",", ":"), sort_keys=True) + "\n").encode()
    with pytest.raises(ValueError):
        entries(raw)
