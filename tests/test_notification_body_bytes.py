from noticer_core.notification_contract import NOTICE
from noticer_core.notification_receiver import receiver
from noticer_core.notification_run import exchange


def test_accounting_counts_http_bodies_but_not_server_headers(tmp_path):
    with receiver(tmp_path / "bodies.sqlite", {2: "unavailable", 3: "no-confirmation"}) as lane:
        for slot, status, body in (
            (2, 503, b'{"status":"unavailable"}'),
            (3, 202, b'{"status":"not-confirmed"}'),
            (4, 200, b'{"status":"duplicate"}'),
        ):
            lane.slot = slot
            assert exchange(lane.port) == (status, len(NOTICE) + len(body))
