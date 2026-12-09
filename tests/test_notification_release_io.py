from hashlib import sha256 as reference

import pytest

from noticer_core.notification_release_io import bounded_read, sha256


def test_hash_binds_original_bytes_including_line_endings(tmp_path):
    data = b"a\r\nb\n"
    (tmp_path / "report.json").write_bytes(data)
    assert bounded_read(tmp_path, "report.json", len(data)) == data
    assert sha256(data) == reference(data).hexdigest()
    assert sha256(data) != sha256(data.replace(b"\r\n", b"\n"))


@pytest.mark.parametrize("content, limit", [(b"", 5), (b"abc", 2)])
def test_reader_refuses_empty_or_over_limit(tmp_path, content, limit):
    (tmp_path / "report.json").write_bytes(content)
    with pytest.raises(ValueError):
        bounded_read(tmp_path, "report.json", limit)


@pytest.mark.parametrize("name", ["../outside.json", "nested/input", ".", ".."])
def test_reader_refuses_non_direct_children(tmp_path, name):
    with pytest.raises(ValueError):
        bounded_read(tmp_path, name, 100)
