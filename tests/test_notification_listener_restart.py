from noticer_core.notification_receiver import receiver
from noticer_core.notification_run import exchange
from noticer_core.notification_store import delivered_at


def test_listener_restart_preserves_deduplication_in_same_database(tmp_path):
    path = tmp_path / "receipt.sqlite"
    with receiver(path, {3: "no-confirmation"}) as old:
        old.slot = 3
        assert exchange(old.port)[0] == 202
    with receiver(path, {}) as new:
        new.slot = 4
        assert exchange(new.port)[0] == 200
    assert delivered_at(path) == 3
