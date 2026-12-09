from noticer_core.notification_release_contract import FILES, MANIFEST
from noticer_core.notification_release_write import publish


def test_paths_and_input_creation_order_do_not_affect_bytes(tmp_path):
    left = tmp_path / "first"
    right = tmp_path / "second"
    left.mkdir()
    right.mkdir()
    for name, _ in FILES:
        (left / name).write_bytes(name.encode())
    for name, _ in reversed(FILES):
        (right / name).write_bytes(name.encode())
    publish(left)
    publish(right)
    assert (left / MANIFEST).read_bytes() == (right / MANIFEST).read_bytes()
